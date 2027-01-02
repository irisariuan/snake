package engine

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/dnsfwd"
	"github.com/irisariuan/snake/internal/dnsinspect"
	"github.com/irisariuan/snake/internal/health"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/sink"
	"github.com/irisariuan/snake/internal/sniproxy"
	"github.com/irisariuan/snake/internal/system"
	"github.com/irisariuan/snake/internal/webrtc"
)

// Run is the daemon main loop.
func (e *Engine) Run(ctx context.Context) error {
	e.mu.Lock()
	e.daemon = true
	e.mu.Unlock()
	if err := e.Load(); err != nil {
		return err
	}
	if e.Loaded != nil {
		e.Loaded()
	}
	e.Extensions()
	e.DetectCaps()
	ips := e.ipset()
	if e.Disabled() {
		logx.Warnf("snake is DISABLED (emergency switch): not installing any rules; enable it in the web UI or with: snake enable")
	} else if _, err := os.Stat(e.P.IPSetSave); err == nil {
		if err := ips.RestoreFile(e.P.IPSetSave); err != nil {
			logx.Warnf("restore saved ipsets: %v", err)
		}
	}
	e.importLegacyServers()
	e.LoadDNSRecords()
	timed := e.known.configure(e.runtime())
	e.loadKnown()
	e.learnKnown(e.runtime(), timed)
	e.SeedHealth()
	e.decide()
	if err := e.Apply("startup"); err != nil {
		logx.Warnf("startup apply had errors (continuing)")
	}
	e.startOverrideTimers()
	go e.refreshASNs(false)
	go e.PreResolve()
	go e.sniHeartbeatLoop(ctx)
	go e.helperLoop(ctx)
	go e.leadLoop(ctx)
	go e.clockLoop(ctx)
	go e.keepSettings(ctx)

	healthEvery, saveEvery := e.intervals()
	healthT := time.NewTicker(healthEvery)
	hookT := time.NewTicker(30 * time.Second)
	asnT := time.NewTicker(time.Hour)
	saveT := time.NewTicker(saveEvery)
	sessT := time.NewTicker(20 * time.Second) // renew live sessions, end expired ones
	defer sessT.Stop()
	idleT := time.NewTicker(idleTick) // policies with stop_idle
	defer idleT.Stop()
	defer healthT.Stop()
	defer hookT.Stop()
	defer asnT.Stop()
	defer saveT.Stop()

	// The periodic work runs beside the wait for shutdown: a health check
	// of a tunnel that is up but passes no traffic takes many seconds, and
	// a stop that waited for it outlasted "snake restart" and the restart
	// check after an update.
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.checkHealth(true)
		for {
			// health_interval and save_interval follow the settings
			// (seen at the latest at the next idle tick).
			if h, s := e.intervals(); h != healthEvery || s != saveEvery {
				if h != healthEvery {
					healthT.Reset(h)
				}
				if s != saveEvery {
					saveT.Reset(s)
				}
				healthEvery, saveEvery = h, s
			}
			select {
			case <-ctx.Done():
				return
			case <-healthT.C:
				e.checkHealth(false)
			case <-e.kick:
				e.checkHealth(true)
			case <-hookT.C:
				e.checkRules(time.Now())
				if e.manager() != nil || e.syncHome() != nil {
					e.followMainNet()
					e.followSyncAway()
				}
			case <-asnT.C:
				go e.refreshASNs(false)
				go e.lookAtMITMLists(time.Now())
				go e.keepRoom()
			case <-saveT.C:
				e.saveSets()
			case <-idleT.C:
				e.idleCheckNow()
			case <-sessT.C:
				if !e.Disabled() {
					e.refreshSessionsNow()
					e.compareNow()
				}
			}
		}
	}()
	<-ctx.Done()
	select {
	case <-done:
	case <-time.After(shutdownGrace):
		logx.Warnf("stopping while a health check or apply is still running")
	}
	e.saveSets()
	e.stopping.Store(true)
	e.endErrands()
	e.stopManage()
	e.stopSync()
	e.stopSNI()
	e.sink.Stop()
	e.rtc.Stop()
	e.dns.Stop()
	e.dnsBlock.Stop()
	e.reverse.Stop()
	e.decider.Stop()
	e.ext.Load().Close()
	e.fwd.Stop()
	e.sks.Stop()
	e.sk.StopAll()
	logx.Infof("daemon stopped")
	return nil
}

// checkRules applies again when the firewall was restarted, or when the last
// apply had errors and it is time for another try.
func (e *Engine) checkRules(now time.Time) {
	e.keepFlowsNow(now)
	e.mu.Lock()
	hooks := e.plan.Hooks
	e.mu.Unlock()
	nf := netfilter.Applier{R: e.R}
	if present, last := nf.CheckHooks(hooks); !present {
		logx.Warnf("firewall hooks missing (firewall restarted?), re-applying")
		_ = e.Apply("firewall restart detected")
	} else if e.retryDue(now) {
		_ = e.Apply("trying again after an error")
	} else if !last && e.applyMu.TryLock() { // an apply sees to it itself
		if err := nf.KeepLast(hooks); err != nil {
			logx.Debugf("raw hook: %v", err)
		}
		e.applyMu.Unlock()
	}
}

// intervals returns how often tunnels are health-checked and how often the
// learned sets are saved.
func (e *Engine) intervals() (health, save time.Duration) {
	s := e.runtime().Settings
	d := config.DefaultSettings()
	if s.HealthInterval <= 0 {
		s.HealthInterval = d.HealthInterval
	}
	if s.SaveInterval <= 0 {
		s.SaveInterval = d.SaveInterval
	}
	return time.Duration(s.HealthInterval) * time.Second, time.Duration(s.SaveInterval) * time.Second
}

// shutdownGrace is how long a stop waits for the periodic work in flight.
var shutdownGrace = 2 * time.Second

// checkHealth probes all used tunnels in parallel, runs failover and applies
// when needed.
func (e *Engine) checkHealth(geo bool) {
	asked := e.takeReconsider()
	cfg := e.runtime()
	if !e.DryRun && !e.Disabled() {
		e.restartOpenVPN(cfg) // clients that exited (server down, network change)
	}
	tunnels := usedTunnels(cfg)
	e.mon.Prune(tunnels)
	speed := speedTunnels(cfg)
	var wg sync.WaitGroup
	for _, t := range tunnels {
		if e.tunnelIdle(t) {
			continue // disconnected while idle: a probe would connect it
		}
		wg.Add(1)
		go func(t string) {
			defer wg.Done()
			e.mon.Check(cfg.Settings, t, geo, speed[t])
		}(t)
	}
	wg.Wait()

	snap := e.mon.Snapshot()
	if !e.DryRun {
		e.reresolveStale(cfg, snap)
	}
	var lk []string
	for _, t := range tunnels {
		s := snap[t]
		lk = append(lk, fmt.Sprintf("%s:%v%v%v", t, s.Exists, s.Up, s.IPv6Usable()))
	}
	// A reconnect can give the tunnel a new address: the rules that keep
	// its connections in it name the address.
	addrs := tunnelAddrs(tunnels)
	for _, t := range tunnels { // fixed order: the key must be stable
		ifc := config.TunnelInterface(t)
		lk = append(lk, ifc+"="+strings.Join(addrs[ifc], "/"))
	}
	// The inbound MSS clamp names the tunnel's MTU.
	mtus := e.tunnelMTUs(tunnels)
	for _, t := range tunnels {
		ifc := config.TunnelInterface(t)
		lk = append(lk, fmt.Sprintf("%s.mtu=%d", ifc, mtus[ifc]))
	}
	// Refresh WAN-affinity guards after a DHCP/PPPoE address change too.
	lk = append(lk, "wan="+strings.Join(e.wanAddrs(), "/"))
	linkKey := strings.Join(lk, ",")
	e.mu.Lock()
	linkChanged := linkKey != e.linkKey
	e.linkKey = linkKey
	e.mu.Unlock()

	changed := e.decideFresh(asked)
	e.noteReconsidered(asked, changed)
	if len(changed) > 0 || linkChanged {
		reason := "tunnel state change"
		if len(changed) > 0 {
			reason = "failover"
		}
		_ = e.Apply(reason)
		for _, id := range changed {
			e.flushConntrack(id)
		}
	}
}

func (e *Engine) saveSets() {
	if e.DryRun {
		return
	}
	if e.Disabled() {
		// The sets are gone; saving now would wipe what Enable restores.
		e.saveLearnings()
		e.saveDNSRecords()
		return
	}
	ips := e.ipset()
	var names []string
	for _, n := range ips.Names() {
		// Only DNS-learned sets are worth persisting; static sets are
		// rebuilt and server sets come from the learning store.
		if strings.HasSuffix(n, "_"+netfilter.KindDomain+"4") || strings.HasSuffix(n, "_"+netfilter.KindDomain+"6") {
			names = append(names, n)
		}
	}
	if err := ips.Save(e.P.IPSetSave, names); err != nil {
		logx.Warnf("save ipsets: %v", err)
	}
	if err := e.writeGuardSets(e.runtime(), e.Caps()); err != nil {
		logx.Warnf("kill switch for a missing USB drive: addresses: %v", err)
	}
	e.saveLearnings()
	e.saveDNSRecords()
	e.saveKnown()
}

// PolicyStatus is the runtime view of a policy.
type PolicyStatus struct {
	ID          int            `json:"id"`
	Name        string         `json:"name"`
	Enabled     bool           `json:"enabled"`
	ForNobody   bool           `json:"for_nobody,omitempty"` // on, but its device groups are empty: Enabled is false
	Scope       string         `json:"scope"`
	Active      string         `json:"active"`
	Synced      bool           `json:"synced,omitempty"` // on a snakey tunnel because devices are connected (sync.go)
	KillEngaged bool           `json:"kill_engaged"`
	Leaking     bool           `json:"leaking"` // no tunnel and no kill switch: traffic uses WAN
	IPv6Mode    string         `json:"ipv6_mode"`
	WebRTCMode  string         `json:"webrtc_mode"`
	Candidates  []Candidate    `json:"candidates"`
	Sets        map[string]int `json:"sets"`
	Packets     uint64         `json:"packets"`
	Bytes       uint64         `json:"bytes"`
	WebRTC      *webrtc.Stats  `json:"webrtc,omitempty"`
	ASNErrors   []string       `json:"asn_errors,omitempty"`
	DomainMode  string         `json:"domain_mode,omitempty"`
	DNSUpstream *dnsfwd.Stats  `json:"dns_upstream,omitempty"` // DoT/DoH forwarder
	SNIMatched  *uint64        `json:"sni_matched,omitempty"`  // connections routed by server name (sniff_sni)
	Sessions    int            `json:"sessions,omitempty"`     // active device sessions (session: rules, WebRTC peers)
	Country     string         `json:"country,omitempty"`
	// Override is the tunnel chosen by hand. Active differs from it while
	// that tunnel is not usable (Candidates say why).
	Override *Override `json:"override,omitempty"`
}

// Status is the API status document.
type Status struct {
	Version    string                   `json:"version"`
	Disabled   bool                     `json:"disabled"`
	DisabledAt *time.Time               `json:"disabled_at,omitempty"`
	Uptime     string                   `json:"uptime"`
	Caps       Caps                     `json:"caps"`
	LastApply  time.Time                `json:"last_apply"`
	ApplyCount int                      `json:"apply_count"`
	LastError  string                   `json:"last_error,omitempty"`
	WANIP      string                   `json:"wan_ip"`
	Tunnels    map[string]health.Status `json:"tunnels"`
	// IdleTunnels are disconnected until their policies have traffic
	// again (stop_idle); their status in Tunnels is from before.
	IdleTunnels []string `json:"idle_tunnels"`
	// Snakey: the connections of the snakey tunnels and the devices
	// connected to the snakey server (nil: none is set up).
	Snakey   *SnakeyStatus     `json:"snakey,omitempty"`
	Policies []PolicyStatus    `json:"policies"`
	Events   []Event           `json:"events"`
	DNS      *dnsinspect.Stats `json:"dns_inspector,omitempty"`
	// DNSRefused counts the lookups refused by blockdns=1 rules.
	DNSRefused uint64          `json:"dns_refused,omitempty"`
	SNI        *sniproxy.Stats `json:"sni_proxy,omitempty"`
	// DropSink: the connections held for policies whose drop mode is
	// "pretend" (nil: none has it, or the sink is not running).
	DropSink *sink.Stats `json:"drop_sink,omitempty"`
	Warnings []string    `json:"warnings,omitempty"`
}

// Status builds the status document.
func (e *Engine) Status() Status {
	cfg := e.runtime()
	e.mu.Lock()
	caps := e.caps
	st := Status{
		Version:    Version,
		Disabled:   e.disabled.Load(),
		Uptime:     time.Since(e.started).Round(time.Second).String(),
		Caps:       caps,
		LastApply:  e.lastApply,
		ApplyCount: e.applyCount,
		LastError:  e.lastError,
		Events:     append([]Event(nil), e.events...),
	}
	active := map[int]string{}
	for k, v := range e.active {
		active[k] = v
	}
	cands := map[int][]Candidate{}
	for k, v := range e.cands {
		cands[k] = v
	}
	overrides := map[int]Override{}
	for k, v := range e.overrides {
		overrides[k] = v
	}
	asnErr := map[int]string{}
	for k, v := range e.asnErrors {
		asnErr[k] = v
	}
	dnsOn := e.dnsOn
	sniErr := e.sniErr
	e.mu.Unlock()
	st.Warnings = e.Warnings()
	st.Snakey = e.snakeyStatus(cfg)
	var sniStats sniproxy.Stats
	if e.sni.Running() || sniErr != "" {
		sniStats = e.sni.Stats()
		if sniErr != "" {
			sniStats.LastError = sniErr
		}
		st.SNI = &sniStats
	}
	if e.sink.Running() {
		sinkStats := e.sink.Stats()
		st.DropSink = &sinkStats
	}
	if st.Disabled {
		if t := e.DisabledSince(); !t.IsZero() {
			st.DisabledAt = &t
		}
	}
	if dnsOn {
		ds := e.dns.Stats()
		st.DNS = &ds
	}
	st.DNSRefused = e.dnsBlock.Refused()
	st.WANIP = system.NVRAM{R: e.R}.Get("wan0_ipaddr")
	st.Tunnels = e.mon.Snapshot()
	st.IdleTunnels = e.IdleTunnels()
	setCounts := e.ipset().Counts()
	counters := (netfilter.Applier{R: e.R}).Counters(false)
	if caps.IPv6 {
		for k, v := range (netfilter.Applier{R: e.R}).Counters(true) {
			c := counters[k]
			counters[k] = [2]uint64{c[0] + v[0], c[1] + v[1]}
		}
	}
	rtcStats := e.rtc.Stats()
	fwdStats := e.fwd.Stats()
	states := e.states(cfg, caps)
	stByID := map[int]netfilter.PolicyState{}
	for _, s := range states {
		stByID[s.Policy.ID] = s
	}
	for _, p := range cfg.Policies {
		if p.ChoiceOf != 0 {
			continue // shown by the policy it belongs to
		}
		ps := PolicyStatus{ID: p.ID, Name: p.Name, Enabled: p.Enabled, ForNobody: p.ForNobody, Scope: p.Scope(), Sets: map[string]int{}}
		if p.Enabled {
			ps.Active = active[p.ID]
			ps.KillEngaged = ps.Active == "" && p.KillSwitch
			ps.Leaking = ps.Active == "" && !p.KillSwitch
			ps.Candidates = cands[p.ID]
			if o, ok := overrides[p.ID]; ok && !o.over(time.Now()) {
				ps.Override = &o
			}
			if _, ok := cfg.SnakeyTunnel(ps.Active); ok && syncs(p) && ps.Override == nil {
				e.mu.Lock()
				_, ps.Synced = e.sync[p.ID]
				e.mu.Unlock()
			}
			s := stByID[p.ID]
			ps.IPv6Mode, ps.WebRTCMode = s.IPv6Mode, s.WebRTCMode
			for _, kind := range []string{netfilter.KindDomain, netfilter.KindNet, netfilter.KindSession, netfilter.KindServer, netfilter.KindDrop, netfilter.KindDropNet, netfilter.KindHold, netfilter.KindHoldNet} {
				for _, v6 := range []bool{false, true} {
					if v6 && !caps.IPv6 {
						continue
					}
					n := netfilter.SetName(p.ID, kind, v6)
					if c, ok := setCounts[n]; ok {
						ps.Sets[n] = c
					}
				}
			}
			c := counters[netfilter.MarkChain(p.ID)]
			ps.Packets, ps.Bytes = c[0], c[1]
			if rs, ok := rtcStats[p.ID]; ok {
				rs := rs
				ps.WebRTC = &rs
			}
			for _, n := range p.ASNs {
				if msg, ok := asnErr[n]; ok {
					ps.ASNErrors = append(ps.ASNErrors, msg)
				}
			}
			if ps.Active != "" {
				ps.Country = st.Tunnels[ps.Active].Country
			}
			ps.Sessions = len(e.Sessions(p.ID))
			if p.Sniffs() && st.SNI != nil {
				n := sniStats.ByPolicy[p.ID]
				ps.SNIMatched = &n
			}
			if fs, ok := fwdStats[p.ID]; ok {
				fs := fs
				ps.DNSUpstream = &fs
			}
			if rules := e.domainSet(p); p.HasDomains() || len(rules.Drop) > 0 {
				switch {
				case dnsOn && rules.NeedsInspector():
					ps.DomainMode = "inspector"
				case dnsOn:
					ps.DomainMode = "dnsmasq + inspector (CNAME)"
				case rules.NeedsInspector():
					ps.DomainMode = "degraded: plain rules only"
				default:
					ps.DomainMode = "dnsmasq"
				}
			}
		}
		st.Policies = append(st.Policies, ps)
	}
	return st
}

// DomainTest is the result of the "test domain" tool.
type DomainTest struct {
	port     int              // where a redirect: rule leads; 0: to the port it was
	Domain   string           `json:"domain"`
	Chain    []string         `json:"chain,omitempty"` // CNAME chain
	Policy   string           `json:"policy,omitempty"`
	PolicyID int              `json:"policy_id,omitempty"`
	Matched  string           `json:"matched,omitempty"`     // rule that matched
	Blocked  bool             `json:"blocked,omitempty"`     // a drop: rule matched, or an address is in a drop set
	Via      string           `json:"matched_via,omitempty"` // name in the chain that matched
	Excluded []string         `json:"excluded,omitempty"`    // policies vetoed by an exclusion
	Tunnel   string           `json:"tunnel,omitempty"`
	Country  string           `json:"country,omitempty"`
	Addrs    []AddrResult     `json:"addrs"`
	Error    string           `json:"error,omitempty"`
	Notes    []string         `json:"notes,omitempty"`
	Others   []map[string]any `json:"other_matches,omitempty"`
	// IP is set when an IP address was tested instead of a name.
	IP bool `json:"ip,omitempty"`
	// Probes: TCP connection attempts from the router over the path the
	// traffic takes (TestTarget with a port).
	Probes []ProbeResult `json:"probes,omitempty"`
}

// AddrResult tells whether a resolved address is in the policy sets.
type AddrResult struct {
	IP      string `json:"ip"`
	InSet   string `json:"in_set,omitempty"`
	Blocked string `json:"blocked_by,omitempty"` // drop set holding the address
}

// MatchDomain finds the first enabled policy whose rules match name or (with
// CNAME following) any name of its chain.
func MatchDomain(cfg *config.Config, name string, chain ...string) (config.Policy, match.Result, []string, bool) {
	return matchDomain(cfg, config.Policy.DomainRules, name, chain...)
}

func matchDomain(cfg *config.Config, rules func(config.Policy) *match.Set, name string, chain ...string) (config.Policy, match.Result, []string, bool) {
	names := append([]string{match.Normalize(name)}, chain...)
	var excluded []string
	for _, p := range cfg.Policies {
		if !p.Enabled || (!p.HasDomains() && !p.HasDrops()) {
			continue
		}
		ns := names
		if p.IgnoreCNAME {
			ns = names[:1]
		}
		res := rules(p).MatchAny(ns...)
		if res.Matched {
			return p, res, excluded, true
		}
		if res.Excluded != "" {
			excluded = append(excluded, p.Name+" ("+res.Excluded+")")
		}
	}
	return config.Policy{}, match.Result{}, excluded, false
}

// TestDomain resolves a domain through dnsmasq (which also fills the sets)
// and reports how its traffic would be routed.
func (e *Engine) TestDomain(name string) DomainTest {
	cfg := e.runtime()
	name = match.Normalize(name)
	res := DomainTest{Domain: name}
	for _, p := range cfg.Policies {
		if !p.Enabled || p.TagOnly() {
			continue
		}
		// Not asked here either: nobody is to see the name.
		if rule, ok := e.domainSet(p).BlocksLookup(name, func(*match.Route) bool { return false }); ok {
			if q, err := match.Parse(rule); err != nil || !q.Drop {
				continue // an if: rule: depends on the device
			}
			res.Policy, res.PolicyID, res.Matched, res.Via, res.Blocked = p.Name, p.ID, rule, name, true
			res.Addrs = []AddrResult{}
			res.Notes = append(res.Notes, "blocked by a drop: rule with blockdns=1: the policy's devices are told that there is no such name, and no resolver is asked (not by this test either)")
			e.mu.Lock()
			why, no6 := e.dnsBlockNote, e.dnsBlockNo6
			e.mu.Unlock()
			if why != "" {
				res.Notes = append(res.Notes, "blockdns=1 does not work on this router, so the name is still looked up; connections to it are blocked")
			} else if no6 {
				res.Notes = append(res.Notes, "blockdns=1 works for lookups sent over IPv4 only on this router: over IPv6 the name is still looked up")
			}
			if len(p.Devices) > 0 {
				res.Notes = append(res.Notes, "policy is limited to selected devices")
				for _, o := range cfg.Policies {
					if r := e.domainSet(o).MatchAny(name); o.ID != p.ID && o.Enabled && !o.TagOnly() && r.Matched && !r.Drop {
						res.Notes = append(res.Notes, fmt.Sprintf("policy %q has a rule for this name too: %s. What it does for its other devices was not tested", o.Name, e.showRule(o.ID, r.Rule)))
					}
				}
			}
			return res
		}
	}
	if e.testRedirect(cfg, name, &res) {
		return res
	}
	ans, err := dnsinspect.Query("127.0.0.1:53", name, 4*time.Second)
	if err != nil {
		res.Error = err.Error()
	}
	res.Chain = ans.Chain
	p, mr, excl, ok := matchDomain(cfg, e.domainSet, name, ans.Chain...)
	res.Excluded = excl
	res.Addrs = e.addrResults(cfg, ans.IPs, &res, ok)
	if ok && mr.Drop {
		res.Policy, res.PolicyID, res.Matched, res.Via, res.Blocked = p.Name, p.ID, mr.Rule, mr.Name, true
		if match.Pretends(mr.DropType, p.Pretends()) {
			res.Notes = append(res.Notes, "blocked by a drop: rule that pretends: connections to these addresses open and are never answered for the policy's devices")
		} else {
			res.Notes = append(res.Notes, "blocked by a drop: rule: connections to these addresses are rejected for the policy's devices")
		}
		for _, a := range res.Addrs {
			if a.Blocked == "" {
				res.Notes = append(res.Notes, a.IP+" is not in the drop set yet: is the router's dnsmasq the resolver? (check DNS hijack / DoH blocking)")
			}
		}
		return res
	}
	for _, a := range res.Addrs {
		if a.Blocked != "" {
			res.Notes = append(res.Notes, a.IP+" is in "+a.Blocked+": connections to it are rejected (drop rule)")
		}
	}
	if ok {
		res.Policy, res.PolicyID, res.Matched, res.Via = p.Name, p.ID, e.showRule(p.ID, mr.Rule), mr.Name
		e.mu.Lock()
		res.Tunnel = e.active[p.ID]
		dnsOn := e.dnsOn
		e.mu.Unlock()
		if res.Tunnel != "" {
			if st, ok := e.mon.Get(res.Tunnel); ok {
				res.Country = st.Country
			}
		} else if p.KillSwitch {
			res.Notes = append(res.Notes, "no healthy tunnel: kill switch is blocking this traffic")
		} else {
			res.Notes = append(res.Notes, "no healthy tunnel: traffic currently goes via WAN")
		}
		if !dnsOn && (mr.Name != name || e.domainSet(p).NeedsInspector()) {
			res.Notes = append(res.Notes, "this match needs the DNS inspector, which is not running (kernel without NFQUEUE?)")
		}
		if mr.Route {
			steps := e.domainSet(p).StepsOf(mr.Names, mr.Name, name)
			if len(steps) > 1 {
				res.Notes = append(res.Notes, fmt.Sprintf("%d route/drop rules match: a device's lookup applies them top to bottom, so for an address the last one wins", len(steps)))
			}
			for _, st := range steps {
				for _, n := range stepNotes(st, e.sessionTTL(), p.Vars.Show, mr.Name, name) {
					if mr.Plain != "" {
						n = strings.TrimSuffix(strings.TrimSuffix(n, "; they are not added to the policy's sets"), "; the addresses are not added to the policy's sets")
					}
					res.Notes = append(res.Notes, n)
				}
				if st.Route != nil && st.Route.BlocksDNS(name) {
					res.Notes = append(res.Notes, "blockdns=1: while that rule blocks the name for a device, the device's lookups of it are refused too")
				}
			}
		}
		if mr.Plain != "" {
			res.Notes = append(res.Notes, fmt.Sprintf("the rule %s matches too: where none of these acts, it routes these addresses for every device", mr.Plain))
		}
		if _, ok := e.domainSet(p).Redirect(name, netip.Addr{}); ok {
			e.mu.Lock()
			works := e.leaders[p.ID] != nil && e.dnsBlockNote == ""
			e.mu.Unlock()
			if works {
				res.Notes = append(res.Notes, "a drop: rule for this site comes before its redirect: rule")
			} else {
				res.Notes = append(res.Notes, "redirect: does not work on this router, so devices still connect to this site itself")
			}
		}
		if len(mr.Cond) > 0 {
			res.Notes = append(res.Notes, "matches the if: part of a conditional rule: routed for every device, and connections to these addresses make that rule's condition hold for the device")
		}
		if mr.Session || mr.Route {
			ttl := e.sessionTTL()
			if mr.Opts.TTL > 0 {
				ttl = mr.Opts.TTL
			}
			if len(mr.Opts.Share) > 0 {
				res.Notes = append(res.Notes, "sessions are shared with: "+strings.Join(mr.Opts.Share, ", "))
			}
			if mr.Opts.OnLookup {
				res.Notes = append(res.Notes, fmt.Sprintf("sessions last %s from the lookup (onlookup=1)", ttl))
			}
			if mr.Session {
				res.Notes = append(res.Notes, fmt.Sprintf("session: rule: these addresses are routed only for the device that looked the name up, until %s after its last connection to them; they are not added to the policy's sets", ttl))
			}
			if n := len(e.Sessions(p.ID)); n > 0 {
				res.Notes = append(res.Notes, fmt.Sprintf("the policy has %d active session(s) (Activity → Learnings → Policy addresses, kind session)", n))
			}
		} else {
			for _, a := range res.Addrs {
				if a.InSet == "" {
					res.Notes = append(res.Notes, a.IP+" is not in any set yet: is the router's dnsmasq the resolver? (check DNS hijack / DoH blocking)")
				}
			}
		}
		if len(p.Devices) > 0 {
			res.Notes = append(res.Notes, "policy is limited to selected devices")
		}
		if n := len(p.ExcludeDevices); n > 0 {
			res.Notes = append(res.Notes, fmt.Sprintf("%d excluded device(s) or group(s) are never routed by this policy", n))
		}
	} else if len(res.Others) == 0 {
		res.Notes = append(res.Notes, "no policy matches: traffic goes via WAN")
	}
	return res
}

// addrResults reports which sets of the enabled policies hold each address.
// matched: a policy's rules matched the name (otherwise net-set hits are
// listed as other matches).
func (e *Engine) addrResults(cfg *config.Config, addrs []net.IP, res *DomainTest, matched bool) []AddrResult {
	ips := e.ipset()
	var out []AddrResult
	for _, ip := range addrs {
		ar := AddrResult{IP: ip.String()}
		v6 := ip.To4() == nil
		for _, pol := range cfg.Policies {
			if !pol.Enabled {
				continue
			}
			if pol.HasDrops() {
				for _, k := range []string{netfilter.KindDrop, netfilter.KindDropNet, netfilter.KindHold, netfilter.KindHoldNet} {
					if n := netfilter.SetName(pol.ID, k, v6); ar.Blocked == "" && ips.Test(n, ar.IP) {
						ar.Blocked = n
						res.Blocked = true
					}
				}
			}
			for _, k := range []string{netfilter.KindDomain, netfilter.KindNet} {
				n := netfilter.SetName(pol.ID, k, v6)
				if ips.Test(n, ar.IP) {
					if ar.InSet == "" {
						ar.InSet = n
					}
					if !matched && k == netfilter.KindNet {
						res.Others = append(res.Others, map[string]any{"policy": pol.Name, "set": n, "ip": ar.IP})
					}
				}
			}
		}
		out = append(out, ar)
	}
	return out
}

// SetMembers lists members of a snake set.
func (e *Engine) SetMembers(name string, limit int) ([]string, error) {
	if !strings.HasPrefix(name, netfilter.SetPrefix) {
		return nil, fmt.Errorf("not a snake set")
	}
	return e.ipset().Members(name, limit), nil
}

// FlushLearned empties DNS-learned and WebRTC sets of a policy. Learning
// groups are managed separately (Learnings tab).
func (e *Engine) FlushLearned(id int) {
	ips := e.ipset()
	e.clearSessions(id)
	for _, k := range []string{netfilter.KindDomain, netfilter.KindDrop, netfilter.KindHold, netfilter.KindSession} {
		for _, v6 := range []bool{false, true} {
			set := netfilter.SetName(id, k, v6)
			_ = ips.Flush(set)
			// The inspector skips answers it added recently: without
			// this the flushed addresses stayed out of the set until
			// its cache expired.
			e.dns.Forget(set, nil)
		}
	}
	e.decider.Forget(nil)
	e.event("", "flush", "flushed learned addresses of policy %d", id)
	go e.PreResolve()
}

// Client is a LAN client seen by the router.
type Client struct {
	MAC  string `json:"mac"`
	IP   string `json:"ip"`
	Name string `json:"name"`
}

// Clients merges dnsmasq leases and the ARP table.
func Clients() []Client {
	byMAC := map[string]*Client{}
	if f, err := os.Open("/var/lib/misc/dnsmasq.leases"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			x := strings.Fields(sc.Text())
			if len(x) >= 4 {
				if m, err := config.NormalizeMAC(x[1]); err == nil {
					name := x[3]
					if name == "*" {
						name = ""
					}
					byMAC[m] = &Client{MAC: m, IP: x[2], Name: name}
				}
			}
		}
		f.Close()
	}
	if f, err := os.Open("/proc/net/arp"); err == nil {
		sc := bufio.NewScanner(f)
		sc.Scan()
		for sc.Scan() {
			x := strings.Fields(sc.Text())
			if len(x) >= 6 && strings.HasPrefix(x[5], "br") {
				m, err := config.NormalizeMAC(x[3])
				if err != nil || m == "00:00:00:00:00:00" {
					continue
				}
				if _, ok := byMAC[m]; !ok {
					byMAC[m] = &Client{MAC: m, IP: x[0]}
				}
			}
		}
		f.Close()
	}
	out := make([]Client, 0, len(byMAC))
	for _, c := range byMAC {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := net.ParseIP(out[i].IP), net.ParseIP(out[j].IP)
		if a != nil && b != nil {
			return strings.Compare(string(a.To16()), string(b.To16())) < 0
		}
		return out[i].IP < out[j].IP
	})
	return out
}

// LeakCheck is a router-side audit of leak protections.
type LeakCheck struct {
	Policy string   `json:"policy"`
	OK     []string `json:"ok"`
	Warn   []string `json:"warn"`
}

// LeakChecks audits each policy's protections against the live state.
func (e *Engine) LeakChecks() []LeakCheck {
	cfg := e.runtime()
	st := e.Status()
	byID := map[int]PolicyStatus{}
	for _, p := range st.Policies {
		byID[p.ID] = p
	}
	var out []LeakCheck
	for _, p := range cfg.Policies {
		if !p.Enabled || p.ChoiceOf != 0 {
			continue
		}
		ps := byID[p.ID]
		lc := LeakCheck{Policy: p.Name}
		ok := func(f string, a ...any) { lc.OK = append(lc.OK, fmt.Sprintf(f, a...)) }
		warn := func(f string, a ...any) { lc.Warn = append(lc.Warn, fmt.Sprintf(f, a...)) }
		switch {
		case ps.Active != "":
			ok("routed via %s", ps.Active)
		case ps.KillEngaged:
			warn("no healthy tunnel: kill switch engaged (traffic blocked)")
		default:
			warn("no healthy tunnel and kill switch off: traffic is using WAN")
		}
		if p.ExpectedCountry != "" && ps.Active != "" {
			if ps.Country == p.ExpectedCountry {
				ok("exit country %s matches", ps.Country)
			} else if ps.Country == "" {
				warn("exit country unknown (geo lookup failed)")
			}
		}
		if p.HasDomains() {
			if p.Leak.HijackDNS {
				ok("hardcoded DNS (port 53) redirected to router")
			} else {
				warn("DNS hijack off: devices with hardcoded DNS bypass the domain sets")
			}
			s := cfg.Settings
			override := func(mode string) string {
				switch mode {
				case config.BlockAlways:
					return " (Settings: always, whole LAN)"
				case config.BlockNever:
					return " (Settings: never)"
				}
				return ""
			}
			sniffing := p.Sniffs() && st.SNI != nil && st.SNI.Listen != ""
			if p.Sniffs() {
				switch {
				case sniffing:
					ech := "Encrypted Client Hello connections are routed by their public name"
					switch p.Leak.ECH {
					case config.ECHDrop:
						ech = "Encrypted Client Hello connections are refused"
					case config.ECHRoute:
						ech = "Encrypted Client Hello connections all go through the tunnel, whatever their public name"
					case config.ECHPassthrough:
						ech = "Encrypted Client Hello connections are passed through via WAN untouched, unless an earlier policy takes them (no drop: rules apply to them)"
					}
					quic := "unclaimed QUIC is rejected so it falls back to TCP"
					if st.SNI.QUICQueue > 0 {
						quic = "so is QUIC (HTTP/3), from its Initial packets"
					}
					ok("HTTPS the domain sets miss is routed by TLS server name (SNI proxy %s); %s; %s", st.SNI.Listen, quic, ech)
					if st.Caps.IPv6 && !st.Caps.IPv6NAT {
						warn("IPv6 HTTPS over TCP is not sniffed (no ip6tables NAT): devices using encrypted DNS over IPv6 bypass the domain rules")
					}
				case st.SNI != nil && st.SNI.LastError != "":
					warn("SNI sniffing on but the proxy is not running: %s", st.SNI.LastError)
				default:
					warn("SNI sniffing on but the proxy is not running")
				}
			}
			if s.DoHBlocked(p) {
				ok("known DoH resolvers blocked%s", override(s.BlockDoH))
			} else if sniffing {
				ok("DoH allowed%s: lookups are hidden, connections are routed by SNI", override(s.BlockDoH))
			} else {
				warn("DoH not blocked%s: browsers/apps with DoH bypass the domain sets", override(s.BlockDoH))
			}
			if s.DoTBlocked(p) {
				ok("DoT/DoQ (853) blocked%s", override(s.BlockDoT))
			} else if sniffing {
				ok("DoT allowed%s: lookups are hidden, connections are routed by SNI", override(s.BlockDoT))
			} else {
				warn("DoT not blocked%s (Android Private DNS bypasses the domain sets)", override(s.BlockDoT))
			}
			if p.Leak.DNSViaTunnel {
				via := "plain DNS"
				switch p.Leak.DNSProtocol {
				case config.DNSDoT:
					via = "DNS over TLS (" + p.Leak.DNSTLSName + ")"
				case config.DNSDoH:
					via = "DNS over HTTPS (" + p.Leak.DNSTLSName + ")"
				}
				ok("policy domains resolved by %s with %s through the tunnel (CDN picks servers near the exit)", p.Leak.DNSServer, via)
				if u := ps.DNSUpstream; u != nil && u.LastError != "" && time.Since(u.LastErrAt) < 10*time.Minute {
					warn("%s lookups failing (%d of %d): %s", via, u.Errors, u.Queries, u.LastError)
				}
			} else {
				warn("policy domains resolved via WAN DNS: CDNs may pick servers near your real location")
			}
		}
		switch ps.IPv6Mode {
		case netfilter.V6Route:
			ok("IPv6 routed through tunnel")
		case netfilter.V6Block:
			ok("IPv6 blocked for policy traffic")
		default:
			if st.Caps.IPv6 {
				warn("IPv6 protection off: IPv6 traffic may leak")
			} else {
				ok("router has no IPv6")
			}
		}
		switch ps.WebRTCMode {
		case netfilter.RTCQueue:
			ok("WebRTC tracked (STUN learning via NFQUEUE; servers of learning groups routed via this policy are covered before a session starts)")
		case netfilter.RTCPorts:
			warn("WebRTC tracked in fallback mode (NFQUEUE unavailable: only STUN/TURN ports during sessions)")
		default:
			if p.Scope() == "whole-device" {
				ok("whole device routed: WebRTC included")
			} else {
				warn("WebRTC tracking off: peer-to-peer media of this service uses WAN")
			}
		}
		if rules := e.domainSet(p); p.HasDomains() || len(rules.Drop) > 0 {
			if rules.NeedsInspector() && !st.Caps.NFQueue {
				warn("wildcard/regex/keyword rules and exclusions need NFQUEUE, which this kernel lacks: only plain domain rules are active")
			} else if st.Caps.NFQueue && p.HasDomains() {
				ok("domain rules matched by DNS inspection (wildcards, regexes, CNAME chains)")
			}
		}
		if p.AsksExtensions() {
			if e.decider.Stats() == nil {
				warn("extension: rules do nothing: they need the experiment \"Let the apps' engine choose the tunnel\"")
			} else if !e.decidesUDP.Load() {
				warn("extension: rules are asked for TCP connections only: this router's system lacks what UDP needs, so UDP (QUIC, most calls) goes the way of the other rules")
			} else {
				ok("extension: rules are asked for each new connection")
			}
		}
		if ps.Sets[netfilter.SetName(p.ID, netfilter.KindDomain, false)] == 0 && p.HasDomains() && !p.Sniffs() {
			warn("domain set empty: no client has resolved these domains through the router yet")
		}
		out = append(out, lc)
	}
	return out
}

// stepNotes explains what a route/drop session rule does with a name.
func stepNotes(st match.Step, defTTL time.Duration, show func(rule string) string, names ...string) []string {
	what := func(kind string, o match.Opts) string {
		verb := "routed through the tunnel"
		if kind == match.ActDrop {
			verb = "blocked"
		}
		if o.Permanent() {
			switch o.SetMode() {
			case match.SetOff:
				return "no longer " + verb + " for that device (set=0 ends its " + kind + " session)"
			case match.SetToggle:
				return verb + " for that device if they were not, and no longer if they were (set=toggle; until the next toggle)"
			}
			s := verb + " for that device until a set=0 or set=toggle lookup (a permanent " + kind + " session"
			if len(o.Share) > 0 {
				s += "; shared with " + strings.Join(o.Share, ", ")
			}
			return s + ")"
		}
		ttl := defTTL
		if o.TTL > 0 {
			ttl = o.TTL
		}
		s := fmt.Sprintf("%s for that device (a %s session, %s", verb, kind, match.FormatTTL(ttl))
		if o.OnLookup {
			s += " from the lookup"
		} else {
			s += " after its last connection"
		}
		if len(o.Share) > 0 {
			s += "; shared with " + strings.Join(o.Share, ", ")
		}
		return s + ")"
	}
	act := func(a *match.Action) string {
		if a == nil {
			return "nothing (not handled by this rule)"
		}
		return what(a.Kind, a.Opts)
	}
	if st.Drop != nil {
		return []string{"drop[...] rule " + st.Raw() + ": a device's lookup of this name makes its addresses " + what(match.ActDrop, st.Drop.Opts) + "; other devices are not affected"}
	}
	rt := st.Route
	if rt.If == nil {
		return []string{"route: rule: a device's lookup of this name makes its addresses " + act(rt.Pick(true, names...)) + "; they are not added to the policy's sets"}
	}
	if config.AsksVar(rt.Raw) {
		cond, _, _ := strings.Cut(show(rt.Raw), ";then:")
		cond = strings.TrimPrefix(strings.TrimPrefix(cond, "if:"), "not:not:")
		var out []string
		for i, how := range []string{"holds", "does not hold"} {
			if a := rt.Pick(i == 0, names...); a != nil {
				out = append(out, fmt.Sprintf("rule with a variable: while %s %s for a device, the addresses of this name that it looked up are %s", cond, how, act(a)))
			}
		}
		return out
	}
	return []string{
		"conditional rule: when a device has a live connection to an address of the if: names, its lookup of this name makes the addresses " + act(rt.Pick(true, names...)),
		"otherwise: " + act(rt.Pick(false, names...)) + "; the addresses are not added to the policy's sets",
	}
}
