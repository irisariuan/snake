// Package engine turns configuration plus tunnel health into kernel state and
// runs the daemon loop.
package engine

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/irisariuan/snake-core/shared/asn"
	"github.com/irisariuan/snake-core/shared/extension/ask"
	"github.com/irisariuan/snake-core/shared/extension/keep"
	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake/internal/compare"
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/decide"
	"github.com/irisariuan/snake/internal/dnsfwd"
	"github.com/irisariuan/snake/internal/dnsinspect"
	"github.com/irisariuan/snake/internal/dnsmasq"
	"github.com/irisariuan/snake/internal/fwnet"
	"github.com/irisariuan/snake/internal/health"
	"github.com/irisariuan/snake/internal/helper"
	"github.com/irisariuan/snake/internal/learn"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/mitm"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/openvpn"
	"github.com/irisariuan/snake/internal/portal"
	"github.com/irisariuan/snake/internal/reversedns"
	"github.com/irisariuan/snake/internal/routing"
	"github.com/irisariuan/snake/internal/sink"
	"github.com/irisariuan/snake/internal/site"
	"github.com/irisariuan/snake/internal/snakey"
	"github.com/irisariuan/snake/internal/sniproxy"
	"github.com/irisariuan/snake/internal/system"
	"github.com/irisariuan/snake/internal/webrtc"
	"github.com/irisariuan/snake/internal/wireguard"
)

// Version is set at build time.
var Version = "dev"

// ReleaseMark is the version as text that can be found in the file without
// running it ("snake-release:vX.Y.Z:end", set at build time): an uploaded
// file is run only after its checksum was compared (internal/update/upload.go).
var ReleaseMark = ""

// Paths are the on-router file locations.
type Paths struct {
	Base      string
	Config    string
	DNSMasq   string
	IPSetSave string
	ASNDir    string
	Learnings string
	// Sessions holds the permanent (ttl=-1) device sessions.
	Sessions string
	// Overrides holds the tunnels chosen by hand (override.go).
	Overrides string
	Socket    string
	PID       string
	// Disabled is the emergency-disable flag file; present = disabled.
	Disabled string
	// Guard is the folder of the kill switch that works without snake
	// (guard.go); "" when snake is in flash and does not need it.
	Guard string
}

// DefaultPaths returns the standard /jffs layout.
func DefaultPaths(base string) Paths {
	return Paths{
		Base:      base,
		Config:    filepath.Join(base, "config.json"),
		DNSMasq:   filepath.Join(base, "dnsmasq.conf"),
		IPSetSave: filepath.Join(base, "ipsets.save"),
		ASNDir:    filepath.Join(base, "asn"),
		Learnings: filepath.Join(base, "learnings.json"),
		Sessions:  filepath.Join(base, "sessions.json"),
		Overrides: filepath.Join(base, "overrides.json"),
		Socket:    "/var/run/snake.sock",
		PID:       "/var/run/snake.pid",
		Disabled:  filepath.Join(base, "disabled"),
	}
}

// Caps are detected router capabilities.
type Caps struct {
	IPv6      bool `json:"ipv6"`
	IPv6NAT   bool `json:"ipv6_nat"`
	NFQueue   bool `json:"nfqueue"`
	Conntrack bool `json:"conntrack_tool"`
	Procfs    bool `json:"conntrack_procfs"`
	// IPSetNetlink: set entries are added and tested over netlink instead
	// of by running the ipset tool.
	IPSetNetlink bool `json:"ipset_netlink"`
	// AdaptiveQoS: Adaptive QoS (bwdpi) is on and marks packets with
	// config.AdaptiveQoSMask.
	AdaptiveQoS bool `json:"adaptive_qos"`
	// Raw and Raw6: iptables / ip6tables have the raw table, where QUIC
	// packets are queued before conntrack.
	Raw  bool `json:"raw"`
	Raw6 bool `json:"raw6"`
}

// Event is a notable state change.
type Event struct {
	Time   time.Time `json:"time"`
	Policy string    `json:"policy,omitempty"`
	Kind   string    `json:"kind"`
	Msg    string    `json:"msg"`
}

// Engine owns the running state.
type Engine struct {
	followed followed // follow.go
	// mitmLooks and listRT (tests): mitmlists.go.
	mitmLooks mitmLooks
	listRT    http.RoundTripper
	P         Paths
	R         system.Runner
	DryRun    bool
	// Loaded, when set, is called by Run and ApplyOnce once the settings are read, before
	// the first apply.
	Loaded func()
	// AppKey, when set, is the public key the apps save this router by ("":
	// none now). Set before Run.
	AppKey func() string

	mu       sync.Mutex
	applyMu  sync.Mutex     // serialises kernel updates
	clock    routerClock    // for rules that ask for the time
	cuts     openCuts       // ends open connections that a rule blocks
	known    known          // and the addresses of their sites
	knownFor *config.Config // what the sets were filled for last (applyMu)
	again    atomic.Pointer[takeAgain]
	settled  struct { // see settleShift, the clock's loop only
		at *takeAgain
		n  int
	}
	manage      manage         // devices that manage the router (manage.go)
	devSync     syncHome       // devices that sync through it (synchome.go)
	cfgMu       sync.Mutex     // serialises read-modify-write config updates
	pair        pairing        // pairing by matching icons (snakey_pair.go)
	cfg         *config.Config // as stored (rule lists referenced by name)
	rt          *config.Config // runtime copy: rule lists merged into policies
	caps        Caps
	mon         *health.Monitor
	rtc         *webrtc.Tracker
	nl          *netfilter.NL
	compiled    map[int]compiledRules // domain rules of compiledFor, by policy id
	compiledFor *config.Config
	learn       *learn.Store
	learnMu     sync.Mutex   // serialises learning-set syncs
	learnRoute  atomic.Value // map[string]int: server -> policy (0 = WAN), as installed
	dns         *dnsinspect.Inspector
	dnsBlock    *dnsinspect.Blocker
	leaders     map[int]*leader        // of the policies with redirect: rules (mu)
	leadTo      map[leadFor]netip.Addr // where those lead that start from an address (mu)
	leadAsked   map[leadFor]time.Time  // when they were last looked up (mu)
	leadKick    chan struct{}
	leadIn      leadsApplied     // applyMu
	leadLeft    []leadLeft       // applyMu
	moves       moves            // what goes to another port (moves.go)
	led         ledPairs         // what the KindLed sets hold (led.go)
	ledNote     string           // why nothing goes there (last logged; applyMu)
	reverse     reversedns.Queue // matchreversedns=1 (reversedns.go)
	dnsOn       bool
	fwd         dnsfwd.Manager           // DoT/DoH forwarders for resolve-via-tunnel
	sni         *sniproxy.Proxy          // transparent SNI proxy (sniff_sni)
	sink        *sink.Sink               // holds blocked connections (drop mode "pretend")
	mitm        *mitm.Proxy              // the mitm experiment, behind the SNI proxy
	portal      *portal.Server           // the mitm experiment's join page
	ifaces      func() []fwnet.Iface     // test hook for fwnet.Live
	wg          *wireguard.Manager       // snake's own WireGuard tunnels (wgx1...)
	ovpn        *openvpn.Manager         // snake's own OpenVPN clients (ovx1...)
	sk          *snakey.Manager          // snake's outbound snakey tunnels (skx1...)
	sks         *snakey.Server           // the inbound snakey server (sks1)
	wanSeen     atomic.Pointer[[]string] // see noteWAN
	// quicRefuse4/6: the family's rules refuse the QUIC flows in the
	// refused QUIC set (see refuseQUIC).
	quicRefuse4, quicRefuse6 atomic.Bool
	// skHost is the name devices reach the inbound server at, as of
	// the last syncSnakey (its invite names it).
	skHost atomic.Value
	sess   sessionStore // device sessions (session: rules, WebRTC peers)
	room   roomMaker    // for new addresses in full sets
	idle   idleState    // tunnels disconnected while their policies are idle
	// ifaceTx reads an interface's sent bytes (tests replace it).
	ifaceTx func(iface string) (uint64, bool)
	// sniStats reads the SNI proxy's counters (tests replace it).
	sniStats    func() sniproxy.Stats
	sessWriteMu sync.Mutex // serialises writeSessionChains
	cond        condStore  // addresses of route: rules' if: atoms
	vars        varStore   // lookups that rules with variables are about
	rem         rememberStore
	// conntrackPath is the kernel's connection table (tests replace it).
	conntrackPath string
	sniErr        string // why the SNI proxy is not running
	quicNote      string // why QUIC is not read (last logged)
	localNets     localNets
	reverseKey    string               // the devices it reads, at the last apply
	reverseNote   string               // why matchreversedns=1 does nothing ("": it works)
	dnsBlockNote  string               // why blockdns=1 does nothing ("": it works)
	dnsBlockNo6   bool                 // blockdns=1 does nothing for lookups sent over IPv6
	clientFlows   bool                 // the client connection sets exist (see client.go)
	passFails     map[string]time.Time // failed pass requests last logged (client.go)
	directWhy     map[int]string       // per policy: may apps go straight to the server (client.go)
	clientNote    string               // why connections cannot be registered (last logged)
	sniBeatFailed bool                 // the SNI heartbeat sets could not be refreshed (logged once)
	portalOnce    sync.Once
	// Networks that require the certificate (guarded by mu): their names
	// and prefixes as of the last apply, and the addresses this process
	// let through the firewall, with the MAC address they were let
	// through for.
	strictKey    string
	strictNames  []string
	strictNets   []netip.Prefix
	strictPassed map[netip.Addr]string
	neighbors    func() ([]sniproxy.Neighbor, error) // tests replace it
	leases       func() []Client                     // tests replace it
	devices      deviceTable
	helper       helperState
	helperHealth func(context.Context, helper.Key, string) (helper.Health, error) // tests replace it
	routerBench  float64                                                          // this router's interception throughput, MB/s (guarded by mu)
	asnCache     *asn.Cache
	asnSeen      map[int][]string // prefixes last read, see netEntriesOf
	compare      compare.Comparer // the compare experiment
	decider      decide.Decider   // the decide experiment
	decides      bool             // it is on (held under applyMu)
	decidesUDP   atomic.Bool      // UDP too
	comparing    comparing
	extOnce      sync.Once
	ext          atomic.Pointer[keep.Keeper] // see Extensions
	asks         ask.Kept                    // their answers
	active       map[int]string
	cands        map[int][]Candidate
	activeSince  map[int]time.Time // when the active tunnel was chosen
	overrides    map[int]Override  // tunnels chosen by hand (override.go); nil: not loaded
	sync         map[int]time.Time // policies kept on a snakey tunnel, until when (sync.go)
	flowsKept    time.Time         // keepFlowsNow (the daemon loop only)
	reconsider   map[int]bool      // policies to choose anew at the next health check
	overrideMu   sync.Mutex        // serialises writing overrides; taken before mu
	events       []Event
	plan         netfilter.Plan
	lastApply    time.Time
	lastError    string
	retry        applyRetry // after an apply that had errors
	dnsmasqOwed  bool       // a restart that failed, for the next apply (applyMu)
	rtcErr       string     // why a WebRTC queue did not open (applyMu)
	asnErrors    map[int]string
	netHashes    map[string]string
	netsNow      map[string][]string // ranges by set, of policies that ask for the time
	rtcKey       string
	started      time.Time
	applyCount   int
	linkKey      string
	kick         chan struct{}
	sharedKick   chan struct{} // see keepSettings
	daemon       bool
	disabled     atomic.Bool // emergency disable: see disable.go
	stopping     atomic.Bool // the daemon ends: extensions ask no site any more
}

// New creates an engine.
func New(p Paths, r system.Runner) *Engine {
	mp := mitm.New(p.Base, nil)
	e := &Engine{
		dnsBlock:    dnsinspect.NewBlocker(),
		leadKick:    make(chan struct{}, 1),
		P:           p,
		mitm:        mp,
		portal:      &portal.Server{Dir: p.Base, CA: mp.CA, MAC: sniproxy.MAC},
		R:           r,
		mon:         health.NewMonitor(r),
		rtc:         webrtc.NewTracker(netfilter.IPSet{R: r}, 0),
		dns:         &dnsinspect.Inspector{},
		sni:         &sniproxy.Proxy{MITM: mp},
		sink:        &sink.Sink{},
		wg:          NewWireGuard(r),
		ovpn:        NewOpenVPN(r),
		sk:          &snakey.Manager{R: r, Log: newSnakeyLogger("")},
		sks:         &snakey.Server{R: r, Log: newSnakeyLogger("snakey server: ")},
		active:      map[int]string{},
		cands:       map[int][]Candidate{},
		activeSince: map[int]time.Time{},
		asnErrors:   map[int]string{},
		netHashes:   map[string]string{},
		started:     time.Now(),
		kick:        make(chan struct{}, 1),
		sharedKick:  make(chan struct{}, 1),
	}
	e.room.Covers, e.room.Keep = siteSet, staysFor
	e.dns.IPSet, e.sni.Sets = e.ipset(), e.ipset()
	// Devices ask again: their answers need not wait for the room that another makes.
	e.dns.IPSet.MakeRoom = func(set string) bool { return e.makeRoom(set, false) }
	e.sni.MayReach = e.mayLeadTo
	e.dns.SetAnswered(e.cuts.looked)
	e.dns.Blocked = e.cutLater
	mp.Sessions().Cut = e.noteCut
	mp.SetClock(func() (time.Time, bool) { c := e.clock.now(r); return c.Now, c.Set })
	e.sks.Host = e.snakeyHost
	e.sks.Next = e.snakeyOnward
	e.sk.OnInvite = e.saveSnakeyInvite
	if p.Disabled != "" {
		if _, err := os.Stat(p.Disabled); err == nil {
			e.disabled.Store(true)
		}
	}
	e.mon.Snakey = e.sk.Up
	e.sk.DialVia = func(tunnel string) func(ctx context.Context, network, addr string) (net.Conn, error) {
		d := dnsfwd.Dialer(e.runtime().Settings.ProbeMark(tunnel), config.TunnelInterface(tunnel), 8*time.Second)
		return d.DialContext
	}
	e.sk.PassStillOK = e.passStillOK
	e.sk.OnChange = func(name string, up bool) {
		if up {
			e.event("", "tunnel", "snakey tunnel %s connected", name)
		} else {
			e.event("", "tunnel", "snakey tunnel %s lost its connection", name)
		}
		e.Kick() // check its health now, not at the next interval
	}
	e.sni.Decided = e.compare.Proxied
	e.sni.Decider, e.reverse.Decider = &e.decider, &e.decider
	e.sni.Claimed, e.sni.Leads = e.ledClaimed, e.ledTo
	e.sni.Moved, e.sni.LeadPort = e.moves.port, func(policy int, to string) uint16 { return leadPort(e.runtime(), policy, to) }
	e.rtc.Conntrack = e.conntrackTable // the conntrack tool where procfs has no table
	e.rtc.ServerRoute = e.serverRoute
	e.rtc.OnServer = e.onServer
	e.rtc.OnScan = e.onScan
	e.rtc.OnPeer = func(policy int, client string, peers []string) error {
		return e.AddSessions(policy, client, peers, SessionWebRTC, "", "", match.Opts{})
	}
	return e
}

// Load reads configuration from disk.
func (e *Engine) Load() error {
	if e.P.Guard != "" {
		// On a USB drive they were copied there, so a missing file is not a
		// new installation. Default settings would be without policies.
		if site.Lost(e.P.Base) {
			return site.ErrMissing
		}
		if _, err := os.Stat(e.P.Config); err != nil {
			return fmt.Errorf("the settings on the USB drive cannot be read: %w", err)
		}
	}
	c, err := config.Load(e.P.Config)
	if err != nil {
		return err
	}
	was := e.runtime() // no policies at the first load
	c.NormalizeAfter(e.Config())
	if err := c.ValidateSaved(); err != nil {
		return fmt.Errorf("invalid config: %w", err)
	}
	if old := c.MigratedMarkMask(); old != 0 {
		e.migrateMarks(c, old)
	}
	c = e.readSettings(c)
	rt := c.RuntimeAt(e.clock.now(e.R))
	e.applyMu.Lock() // as in setConfig
	e.mu.Lock()
	e.cfg, e.rt = c, rt
	e.rtc.SetMasks(c.Settings.MarkMask, c.Settings.ConnMarkMask)
	e.asnCache = &asn.Cache{Dir: e.P.ASNDir, MaxAge: time.Duration(c.Settings.ASNRefresh) * time.Hour}
	e.mu.Unlock()
	e.movePicks(was)
	e.applyMu.Unlock()
	e.followExtensions()
	e.loadPermanent()
	e.loadOverrides()
	e.pruneOverrides(c, nil)
	e.settingsChanged()
	return e.openLearnings()
}

// Reload reads the configuration from disk again, like Load, but waits
// for a configuration change in progress (UpdateConfig) so that neither
// overwrites the other.
func (e *Engine) Reload() error {
	e.cfgMu.Lock()
	defer e.cfgMu.Unlock()
	return e.Load()
}

// Config returns a deep copy of the current configuration.
func (e *Engine) Config() *config.Config {
	e.mu.Lock()
	defer e.mu.Unlock()
	return cloneConfig(e.cfg)
}

// GroupNames are the names of the device groups, without the copy that
// Config makes.
func (e *Engine) GroupNames() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cfg == nil {
		return nil
	}
	var out []string
	for _, g := range e.cfg.Groups {
		out = append(out, g.Name)
	}
	return out
}

func cloneConfig(c *config.Config) *config.Config {
	if c == nil {
		return config.Default()
	}
	// Round-trip through JSON: a true deep copy that keeps empty lists as []
	// (not null) for API clients.
	b, err := json.Marshal(c)
	if err != nil {
		return config.Default()
	}
	var cp config.Config
	if err := json.Unmarshal(b, &cp); err != nil {
		return config.Default()
	}
	return &cp
}

// ApplyError is a failure to apply a configuration that was saved and is
// the current one.
type ApplyError struct{ Err error }

func (a *ApplyError) Error() string { return a.Err.Error() }
func (a *ApplyError) Unwrap() error { return a.Err }

// SetConfig validates, persists and applies a new configuration. Writers
// take turns: two at once could leave one configuration on disk and the
// other one running.
func (e *Engine) SetConfig(c *config.Config) error {
	e.cfgMu.Lock()
	defer e.cfgMu.Unlock()
	return e.setConfig(c)
}

// setConfig is SetConfig for callers holding cfgMu.
func (e *Engine) setConfig(c *config.Config) error {
	c.ApplyDefaults()
	old := map[int]bool{} // policies that had an id before this save
	for _, p := range c.Policies {
		old[p.ID] = true
	}
	c.NormalizeAfter(e.Config())
	if err := c.ValidateAfter(e.Config()); err != nil {
		return err
	}
	added := map[int]bool{}
	for _, p := range c.Policies {
		if !old[p.ID] {
			added[p.ID] = true
		}
	}
	if !e.DryRun {
		if err := config.Save(e.P.Config, c); err != nil {
			return err
		}
	}
	var dropped []int
	// No apply of the new configuration before movePicks: it removes the
	// sets the connections are moved from.
	rt := c.RuntimeAt(e.clock.now(e.R))
	e.applyMu.Lock()
	e.mu.Lock()
	was := e.rt
	e.cfg, e.rt = c, rt
	e.rtc.SetMasks(c.Settings.MarkMask, c.Settings.ConnMarkMask)
	e.asnCache = &asn.Cache{Dir: e.P.ASNDir, MaxAge: time.Duration(c.Settings.ASNRefresh) * time.Hour}
	for _, p := range e.rt.Policies {
		if e.active[p.ID] != "" && e.activeTunnel(p) == "" {
			delete(e.active, p.ID)
			dropped = append(dropped, p.ID)
		}
	}
	e.mu.Unlock()
	e.movePicks(was)
	e.applyMu.Unlock()
	e.followExtensions()
	e.event("", "config", "configuration saved")
	e.pruneOverrides(c, added)
	e.settingsChanged()
	err := e.Apply("config change")
	if err != nil {
		err = &ApplyError{err}
	}
	for _, id := range dropped {
		e.flushConntrack(id)
	}
	e.flushLeads(was, e.runtime())
	if e.isDaemon() {
		e.Kick()
	}
	go e.refreshASNs(false)
	go e.PreResolve()
	return err
}

// DetectCaps probes router capabilities.
func (e *Engine) DetectCaps() {
	nv := system.NVRAM{R: e.R}
	c := Caps{}
	svc := nv.Get("ipv6_service")
	_, kerr := os.Stat("/proc/net/if_inet6")
	c.IPv6 = svc != "" && svc != "disabled" && system.Exists("ip6tables-restore") && kerr == nil
	if c.IPv6 {
		_, err := e.R.Run("ip6tables", "-t", "nat", "-S", "POSTROUTING")
		c.IPv6NAT = err == nil
	}
	c.AdaptiveQoS = nv.Get("qos_enable") == "1" && nv.Get("qos_type") == "1"
	_, _ = e.R.Run("modprobe", "-q", "iptable_raw")
	_, err := e.R.Run("iptables", "-t", "raw", "-S", "PREROUTING")
	c.Raw = err == nil
	if c.IPv6 {
		_, _ = e.R.Run("modprobe", "-q", "ip6table_raw")
		_, err := e.R.Run("ip6tables", "-t", "raw", "-S", "PREROUTING")
		c.Raw6 = err == nil
	}
	c.NFQueue = webrtc.Supported(e.R)
	c.Conntrack = system.Exists("conntrack")
	_, err = os.Stat("/proc/net/nf_conntrack")
	c.Procfs = err == nil
	if !e.DryRun {
		e.mu.Lock()
		have := e.nl != nil
		e.mu.Unlock()
		if !have {
			if nl, err := netfilter.OpenNL(); err == nil {
				e.mu.Lock()
				e.nl = nl
				e.mu.Unlock()
				e.dns.IPSet.NL = nl
				e.sni.Sets = e.ipset()
				e.rtc.IPSet.NL = nl
			} else {
				logx.Infof("ipset over netlink unavailable, using the ipset tool: %v", err)
			}
		}
		c.IPSetNetlink = e.ipset().NL.Usable()
	}
	e.mu.Lock()
	e.caps = c
	e.mu.Unlock()
	logx.Infof("capabilities: ipv6=%v ipv6nat=%v nfqueue=%v raw=%v/%v conntrack=%v ipset-netlink=%v adaptive-qos=%v", c.IPv6, c.IPv6NAT, c.NFQueue, c.Raw, c.Raw6, c.Conntrack, c.IPSetNetlink, c.AdaptiveQoS)
}

func (e *Engine) event(policy, kind, format string, a ...any) {
	ev := Event{Time: time.Now(), Policy: policy, Kind: kind, Msg: fmt.Sprintf(format, a...)}
	logx.Infof("[%s] %s %s", kind, policy, ev.Msg)
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.events) >= 200 {
		e.events = e.events[1:]
	}
	e.events = append(e.events, ev)
}

// ipset returns the set manager, with netlink when available.
func (e *Engine) ipset() netfilter.IPSet {
	e.mu.Lock()
	defer e.mu.Unlock()
	return netfilter.IPSet{R: e.R, NL: e.nl, Room: &e.room.Room, MakeRoom: func(set string) bool { return e.makeRoom(set, true) }}
}

// usedTunnels lists tunnels referenced by enabled policies: they are
// monitored, and snake's own among them are running.
func usedTunnels(c *config.Config) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range c.Policies {
		if !p.Enabled {
			continue
		}
		for _, t := range p.Tunnels {
			if !seen[t] {
				seen[t] = true
				out = append(out, t)
			}
		}
	}
	sort.Strings(out)
	return out
}

// speedTunnels are the tunnels of enabled policies that select by
// throughput: only those are speed tested.
func speedTunnels(c *config.Config) map[string]bool {
	out := map[string]bool{}
	for _, p := range c.Policies {
		if p.Enabled && p.WantsSpeed() {
			for _, t := range p.Tunnels {
				out[t] = true
			}
		}
	}
	return out
}

// decide runs failover for every policy; returns the ids whose active tunnel changed.
func (e *Engine) decide() []int { return e.decideFresh(nil) }

// decideFresh is decide; the policies in fresh choose without the waits
// that keep them on a working tunnel.
func (e *Engine) decideFresh(fresh map[int]bool) []int {
	var changed []int
	type change struct {
		name, from, to string
		why            string // why it left a working tunnel, when that was not a failover
	}
	var changes []change
	// Before the lock: a renewal of passes asks passStillOK, which takes
	// e.mu, while it holds theirs.
	held, left := e.sk.PassPolicies()
	// The health results are read under the lock too: a second decision
	// running now must not go by older ones and undo this one.
	e.mu.Lock()
	cfg, snap, now := e.rt, e.mon.Snapshot(), time.Now()
	// Temporary choices that are over: their policies choose anew, or one
	// with auto fail-back off would stay on the tunnel for good.
	ended := map[int]bool{}
	for id, o := range e.overrides {
		if o.over(now) {
			delete(e.overrides, id)
			ended[id] = true
		}
	}
	ids := map[int]bool{}
	for _, p := range cfg.Policies {
		if !p.Enabled {
			continue
		}
		ids[p.ID] = true
		cur := e.active[p.ID]
		pin := e.overrides[p.ID].Tunnel
		if p.ChoiceOf != 0 {
			pin = p.Choice
		}
		synced, syncEnded := e.syncLocked(p, held[p.ID], left[p.ID], now)
		anew := fresh[p.ID] || ended[p.ID] || fresh[p.ChoiceOf] || syncEnded
		next, cands := chooseTunnel(p, cur, pin, anew, e.activeSince[p.ID], snap, cfg.Settings, now)
		if p.ChoiceOf != 0 && next != pin {
			// Runtime lists it after its policy, which has decided.
			next = e.active[p.ChoiceOf]
		}
		if synced && (pin == "" || next != pin) {
			if t := syncChoose(cfg, p, cur, anew, e.activeSince[p.ID], snap, now); t != "" {
				next = t
			}
		}
		e.cands[p.ID] = cands
		if next != cur {
			e.active[p.ID] = next
			e.activeSince[p.ID] = now
			changed = append(changed, p.ID)
			c := change{name: p.Name, from: cur, to: next}
			switch {
			case cur == "" || next == "":
			case p.ChoiceOf != 0:
			case next == pin:
				c.why = "chosen by hand"
			case ended[p.ID]:
				c.why = "the manual choice ended"
			case synced:
				c.why = "same tunnel as the connected devices"
			case syncEnded:
				c.why = "no device is connected any more"
			}
			if c.why == "" && p.ChoiceOf == 0 && p.AutoSelect() && cur != "" && next != "" {
				var from, to Candidate
				for _, cd := range cands {
					switch cd.Tunnel {
					case cur:
						from = cd
					case next:
						to = cd
					}
				}
				if from.OK && from.Score > 0 && to.Score > 0 {
					c.why = fmt.Sprintf("better %s: score %.2f vs %.2f", p.Selection, to.Score, from.Score)
				}
			}
			changes = append(changes, c)
		}
	}
	for id := range e.active {
		if !ids[id] {
			delete(e.active, id)
			delete(e.cands, id)
			delete(e.activeSince, id)
			delete(e.sync, id)
		}
	}
	e.mu.Unlock()
	if len(ended) > 0 {
		e.saveOverrides()
	}
	for _, c := range changes {
		switch {
		case c.to == "":
			e.event(c.name, "failover", "no usable tunnel (was %s)", orNone(c.from))
		case c.from == "":
			e.event(c.name, "failover", "active tunnel %s", c.to)
		case c.why != "":
			e.event(c.name, "failover", "switched %s -> %s (%s)", c.from, c.to, c.why)
		default:
			e.event(c.name, "failover", "switched %s -> %s", c.from, c.to)
		}
	}
	return changed
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// activeTunnel is the policy's active tunnel, "" when the policy no longer
// lists it (its tunnels changed since the last health check). e.mu is held.
func (e *Engine) activeTunnel(p config.Policy) string {
	cur := e.active[p.ID]
	for _, t := range p.Tunnels {
		if t == cur {
			return cur
		}
	}
	return ""
}

// states computes the runtime state for each enabled policy.
func (e *Engine) states(cfg *config.Config, caps Caps) []netfilter.PolicyState {
	snap := e.mon.Snapshot()
	active := map[int]string{}
	e.mu.Lock()
	for _, p := range cfg.Policies {
		active[p.ID] = e.activeTunnel(p)
	}
	e.mu.Unlock()
	_, mitmOn := mitmScope(cfg)
	var out []netfilter.PolicyState
	for _, p := range cfg.Policies {
		if !p.Enabled {
			continue
		}
		st := netfilter.PolicyState{Policy: p, Clients: cfg.ResolveDevices(p), Excluded: cfg.ResolveExcluded(p), ActiveTunnel: active[p.ID]}
		switch {
		case !caps.IPv6 || p.Leak.IPv6 == config.IPv6Off:
			st.IPv6Mode = netfilter.V6Off
		case p.Leak.IPv6 == config.IPv6Block:
			st.IPv6Mode = netfilter.V6Block
		case st.ActiveTunnel == "":
			if p.KillSwitch {
				st.IPv6Mode = netfilter.V6Block
			} else {
				st.IPv6Mode = netfilter.V6Off
			}
		case snap[st.ActiveTunnel].IPv6Usable() && caps.IPv6NAT:
			st.IPv6Mode = netfilter.V6Route
		default:
			st.IPv6Mode = netfilter.V6Block
		}
		rs := e.domainSet(p)
		st.Drops, st.Holds = rs.DropKinds(p.Pretends())
		st.KeepsOpen, st.Cuts = p.KeepsOpen, p.Ends()
		st.BlockDNS = rs.BlocksDNS()
		st.Redirects = slices.ContainsFunc(rs.Redirects, func(r match.Pattern) bool { return r.Kind != match.CIDR })
		st.Led = mitmOn && st.Redirects && p.ChoiceOf == 0 && !p.TagOnly()
		st.Leads = e.leadsOf(cfg, p)
		st.Moves = p.ChoiceOf == 0 && hasMoves(p, rs)
		st.ReverseDNS = rs.ReverseDNS()
		st.WebRTCMode = netfilter.RTCOff
		if p.Leak.WebRTC == config.WebRTCTrack && p.HasDestinations() {
			if caps.NFQueue {
				st.WebRTCMode = netfilter.RTCQueue
			} else {
				st.WebRTCMode = netfilter.RTCPorts
			}
		}
		// session: rules, and WebRTC peers learned from STUN, are sessions.
		st.Sessions = p.HasSessions() || st.WebRTCMode == netfilter.RTCQueue
		st.DropSessions = rs.HasDropSessions()
		st.HoldSessions = st.DropSessions && rs.SessionsPretend(p.Pretends())
		if ever := e.known.set(p.ID); ever != nil { // those with for: outlast the time of their rule
			st.Sessions = st.Sessions || config.Policy{Domains: p.Timely.Ever}.HasSessions()
			st.DropSessions = st.DropSessions || ever.HasDropSessions()
			st.HoldSessions = st.HoldSessions || ever.HasDropSessions() && ever.SessionsPretend(p.Pretends())
		}
		out = append(out, st)
	}
	return out
}

func setSpecs(cfg *config.Config, states []netfilter.PolicyState, v6 bool) []netfilter.SetSpec {
	var specs []netfilter.SetSpec
	s := cfg.Settings
	anyDoH := false
	fams := []bool{false}
	if v6 {
		fams = append(fams, true)
	}
	for _, st := range states {
		p := st.Policy
		if cfg.Settings.DoHBlocked(p) {
			anyDoH = true
		}
		for _, f := range fams {
			if p.HasDomains() {
				specs = append(specs, netfilter.SetSpec{Name: netfilter.SetName(p.ID, netfilter.KindDomain, f), Type: "hash:net", V6: f, Timeout: s.DomainSetTimeout, MaxElem: siteSetMax})
			}
			if len(p.ASNs)+len(p.CIDRs) > 0 {
				specs = append(specs, netfilter.SetSpec{Name: netfilter.SetName(p.ID, netfilter.KindNet, f), Type: "hash:net", V6: f, MaxElem: 262144})
			}
			if st.WebRTCMode != netfilter.RTCOff {
				specs = append(specs,
					netfilter.SetSpec{Name: netfilter.SetName(p.ID, netfilter.KindSession, f), Type: "hash:ip", V6: f, Timeout: s.SessionTimeout},
				)
			}
			for _, k := range dropKinds(st) {
				specs = append(specs,
					netfilter.SetSpec{Name: netfilter.SetName(p.ID, k[0], f), Type: "hash:net", V6: f, Timeout: s.DomainSetTimeout, MaxElem: siteSetMax},
					netfilter.SetSpec{Name: netfilter.SetName(p.ID, k[1], f), Type: "hash:net", V6: f, MaxElem: 262144})
			}
			if st.WebRTCMode != netfilter.RTCOff {
				// Filled from the learning groups routed via this policy;
				// expiry is managed by the learning store, not the kernel.
				specs = append(specs, netfilter.SetSpec{Name: netfilter.SetName(p.ID, netfilter.KindServer, f), Type: "hash:ip", V6: f, MaxElem: 65536})
			}
		}
	}
	// SNI proxy heartbeat sets: the redirect to the proxy matches them.
	// Needed when a policy sniffs, or the mitm experiment redirects whole
	// networks to the proxy or takes sites that redirect: rules lead elsewhere.
	sc, mitmOn := mitmScope(cfg)
	sniff := mitmOn && len(sc.Networks) > 0
	for _, st := range states {
		sniff = sniff || st.Policy.Sniffs() || st.Led || takenScope(cfg, st.Policy)
	}
	if sniff {
		specs = append(specs, netfilter.SetSpec{Name: netfilter.SNIAliveSet4, Type: "hash:net", Timeout: netfilter.SNIAliveTimeout})
		if v6 {
			specs = append(specs, netfilter.SetSpec{Name: netfilter.SNIAliveSet6, Type: "hash:net", V6: true, Timeout: netfilter.SNIAliveTimeout})
		}
	}
	// The helper's heartbeat: its forwarding rule matches it.
	if mitmOn && len(sc.Networks) > 0 && cfg.MITM.Helper.On() {
		specs = append(specs, netfilter.SetSpec{Name: netfilter.HelperAliveSet, Type: "hash:net", Timeout: netfilter.SNIAliveTimeout})
	}
	// Join page: the addresses whose plain HTTP is not redirected to it.
	if mitmOn && len(sc.Networks) > 0 && !cfg.MITM.PortalOff {
		specs = append(specs, netfilter.SetSpec{Name: netfilter.PortalSet4, Type: "hash:ip", Timeout: netfilter.PortalSetTimeout, MaxElem: 65536})
		if v6 {
			specs = append(specs, netfilter.SetSpec{Name: netfilter.PortalSet6, Type: "hash:ip", V6: true, Timeout: netfilter.PortalSetTimeout, MaxElem: 65536})
		}
	}
	// DoH sets always exist (cheap) so dnsmasq never logs missing-set errors.
	_ = anyDoH
	specs = append(specs, netfilter.SetSpec{Name: netfilter.DoHSet4, Type: "hash:net"})
	if v6 {
		specs = append(specs, netfilter.SetSpec{Name: netfilter.DoHSet6, Type: "hash:net", V6: true})
	}
	return specs
}

// Apply pushes the full desired state into the kernel.
func (e *Engine) Apply(reason string) error {
	e.applyMu.Lock()
	defer e.applyMu.Unlock()
	if cfg := e.runtime(); cfg != nil {
		e.configureManage(cfg) // also while snake is disabled
		e.configureSync(cfg)
	}
	if e.Disabled() {
		e.knownFor = nil
		logx.Infof("apply (%s) skipped: snake is disabled", reason)
		return nil
	}
	e.mu.Lock()
	cfg := e.rt
	caps := e.caps
	e.mu.Unlock()
	if cfg == nil {
		return fmt.Errorf("no configuration loaded")
	}
	again := e.retryDue(time.Now())
	s := cfg.Settings
	ips := e.ipset()
	nf := netfilter.Applier{R: e.R}
	rt := routing.Manager{R: e.R}
	var errs []string

	// 0. snake's own tunnels that policies use: the routes below point at them.
	if !e.DryRun {
		errs = append(errs, e.syncSnakeTunnels(cfg)...)
		for _, t := range usedTunnels(cfg) {
			if _, ok := e.mon.Get(t); !ok {
				e.mon.Seed(s, t)
			}
		}
	}
	e.learnKnown(cfg, e.known.configure(cfg))
	states := e.states(cfg, caps)
	keptFlows(states, ips)

	e.compare.Pause() // both until configureCompare
	e.decider.Pause()

	// 1. ipsets
	setErrs := len(errs)
	specs := setSpecs(cfg, states, caps.IPv6)
	want := map[string]bool{}
	for _, sp := range specs {
		want[sp.Name] = true
	}
	for _, err := range ips.EnsureAll(specs) {
		errs = append(errs, err.Error())
	}
	// Sizes of the sets as they are now, for replaceIfChanged: one
	// listing, not one per set.
	counts := ips.Counts()
	// QUIC flow sets, if QUIC can be read. A kernel without the
	// hash:ip,port,ip set type cannot: QUIC is then rejected as before.
	quicOK := e.quicPossible(cfg, states, caps)
	_, quicRefuse := mitmScope(cfg)
	if quicOK {
		for _, sp := range quicSetSpecs(caps, quicRefuse) {
			if err := ips.Ensure(sp); err != nil {
				e.noteQUIC(fmt.Sprintf("QUIC flow set: %v", err))
				quicOK = false
				break
			}
			want[sp.Name] = true
		}
	}
	// Sets of connections registered by client apps, for policies with a
	// client tag. A kernel without the set type keeps the packet tag only.
	flowsOK := false
	for _, sp := range clientFlowSpecs(states, caps.IPv6) {
		if err := ips.Ensure(sp); err != nil {
			e.noteClientFlows(err.Error())
			flowsOK = false
			break
		}
		want[sp.Name] = true
		flowsOK = true
	}
	e.ensureLed(ips, states, caps.IPv6, want)
	cutsOK := e.ensureCut(ips, states, caps.IPv6, want)
	e.mu.Lock()
	e.clientFlows = flowsOK
	e.mu.Unlock()
	v4, v6 := netfilter.SplitFamilies(config.Active(cfg.Settings.DoHAddresses))
	// Replace, not add: the DoH sets hold exactly the dedicated resolver
	// addresses. (Older versions also added DNS answers for DoH hostnames,
	// which included shared Google front-end addresses.)
	e.replaceIfChanged(ips, counts, netfilter.SetSpec{Name: netfilter.DoHSet4, Type: "hash:net"}, v4, &errs)
	if caps.IPv6 {
		e.replaceIfChanged(ips, counts, netfilter.SetSpec{Name: netfilter.DoHSet6, Type: "hash:net", V6: true}, v6, &errs)
	}
	nets := e.newNets(states)
	for _, st := range states {
		p := st.Policy
		for _, k := range dropKinds(st) {
			// The ranges of the rules that refuse, then of those that pretend.
			asns, cidrs := e.domainSet(p).DropNets(k[1] == netfilter.KindHoldNet, p.Pretends())
			d4, d6 := netfilter.SplitFamilies(e.netEntriesOf(asns, cidrs))
			nets.put(ips, counts, netfilter.SetSpec{Name: netfilter.SetName(p.ID, k[1], false), Type: "hash:net", MaxElem: 262144}, d4, &errs)
			if caps.IPv6 {
				nets.put(ips, counts, netfilter.SetSpec{Name: netfilter.SetName(p.ID, k[1], true), Type: "hash:net", V6: true, MaxElem: 262144}, d6, &errs)
			}
		}
		if len(p.ASNs)+len(p.CIDRs) == 0 {
			continue
		}
		n4, n6 := netfilter.SplitFamilies(e.netEntries(p))
		nets.put(ips, counts, netfilter.SetSpec{Name: netfilter.SetName(p.ID, netfilter.KindNet, false), Type: "hash:net", MaxElem: 262144}, n4, &errs)
		if caps.IPv6 {
			nets.put(ips, counts, netfilter.SetSpec{Name: netfilter.SetName(p.ID, netfilter.KindNet, true), Type: "hash:net", V6: true, MaxElem: 262144}, n6, &errs)
		}
	}

	setsOK := len(errs) == setErrs

	// 2. routing
	snap := e.mon.Snapshot()
	var routes []routing.PolicyRoute
	for _, st := range states {
		r := routing.PolicyRoute{
			ID:      st.Policy.ID,
			Iface:   "",
			Kill:    st.Policy.KillSwitch,
			V6:      st.IPv6Mode != netfilter.V6Off,
			V6Route: st.IPv6Mode == netfilter.V6Route,
		}
		if st.ActiveTunnel != "" {
			r.Iface = config.TunnelInterface(st.ActiveTunnel)
		}
		if st.Policy.Leak.DNSViaTunnel && !st.Policy.Leak.Encrypted() && st.Policy.HasDomains() {
			r.DNSServer = st.Policy.Leak.DNSServer
			r.DNSTunnel = st.ActiveTunnel
		}
		routes = append(routes, r)
	}
	var probes []routing.ProbeRoute
	for _, t := range usedTunnels(cfg) {
		ls := snap[t]
		probes = append(probes, routing.ProbeRoute{Tunnel: t, Iface: config.TunnelInterface(t), Up: ls.Exists && ls.Up})
		if ls.Exists && !e.DryRun {
			routing.LooseRPFilter(config.TunnelInterface(t))
		}
	}
	if err := rt.Sync(s, routes, probes, caps.IPv6); err != nil {
		errs = append(errs, err.Error())
	}

	// 3. netfilter
	existing := nf.ExistingChains(false)
	if caps.IPv6 {
		for k, v := range nf.ExistingChains(true) {
			existing[k] = v
		}
	}
	// DNS inspector: on whenever a policy has domain rules and the kernel
	// has NFQUEUE (needed for wildcards/regexes/exclusions and CNAME chains).
	dnsRules := e.dnsRules(states, caps)
	dnsOn := caps.NFQueue && len(dnsRules) > 0
	dnsQueue := 0
	if dnsOn {
		dnsQueue = s.QueueBase
	}
	// SNI proxy: started before the rules redirect to it. If it cannot
	// listen, no redirect is installed (HTTPS would otherwise break).
	sniPort, quicQueue, sniIfaces := e.configureSNI(cfg, states, caps, quicOK, &errs)
	portalPort, portalIfaces := e.configurePortal(cfg, sniPort, sniIfaces)
	strictIfaces := e.configureStrict(cfg, portalIfaces, caps)
	sniIfaces = wholeIfaces(cfg, sniIfaces)
	rest, restSniffed := plainRest(cfg)
	helperAddr, helperPort, helperIfaces := e.configureHelper(cfg, sniPort, sniIfaces, states)
	sinkPort := e.configureSink(cfg, states, caps, &errs)
	if dnsOn && !e.DryRun && e.isDaemon() {
		// Before the lookups are answered for redirect: rules, which fills
		// the same sets.
		ttl := 10 * time.Minute
		if s.DomainSetTimeout > 0 {
			ttl = time.Duration(s.DomainSetTimeout/2) * time.Second
		}
		e.dns.SetCacheTTL(ttl)
		e.dns.SetRules(dnsRules)
	}
	e.moves.configure(states) // before lookups are answered by the new rules
	dnsBlockQueue := e.configureDNSBlock(cfg, states, caps, &errs)
	reverseQueue, reverseUDP := e.configureReverseDNS(cfg, states, caps, sniPort > 0, ips, want, &errs)
	decideQueue, decideUDP := e.configureDecide(cfg, states, caps, ips, want, &errs)
	sessActive := map[int]sessionChains{}
	var sessIDs []int
	for _, st := range states {
		if !st.Sessions && !st.DropSessions {
			continue
		}
		ch := sessionChains{Excluded: st.Excluded, KeepsOpen: st.KeepsOpen}
		if st.Sessions {
			ch.Route = [2]bool{true, caps.IPv6 && st.IPv6Mode != netfilter.V6Off}
		}
		if st.DropSessions {
			ch.Drop = [2]bool{true, caps.IPv6}
			ch.Kept = [2]bool{netfilter.NeedsKept(states, rest, false, false), caps.IPv6 && netfilter.NeedsKept(states, rest, true, caps.IPv6NAT)}
			if st.HoldSessions && sinkPort > 0 {
				ch.Sink[0] = sinkPort
				if caps.IPv6 && caps.IPv6NAT {
					ch.Sink[1] = sinkPort
				}
			}
		}
		sessActive[st.Policy.ID] = ch
		sessIDs = append(sessIDs, st.Policy.ID)
	}
	e.setSessionChains(sessActive)
	used := usedTunnels(cfg)
	refuses := quicRefuse && sniPort > 0 && quicQueue > 0
	refuses6 := refuses && caps.IPv6 && caps.IPv6NAT && caps.Raw6
	// QUIC is queued again before the rules that refuse it are back (raw
	// is written before filter): until then, if they are gone, the
	// policies' own rules apply to it.
	if e.quicRefuse4.Load() && (!refuses || !nf.RefusesQUIC(false)) {
		e.quicRefuse4.Store(false)
	}
	if e.quicRefuse6.Load() && (!refuses6 || !nf.RefusesQUIC(true)) {
		e.quicRefuse6.Store(false)
	}
	wan := e.noteWAN(e.wanAddrs())
	moved := e.startShift(cfg)
	e.moves.hold() // from here on lookups that need it wait, until the kernel has what they note
	plan := netfilter.Build(s, states, netfilter.Options{IPv6: caps.IPv6, IPv6NAT: caps.IPv6NAT, Cuts: cutsOK, DNSQueue: dnsQueue, Existing: existing,
		TunnelAddrs: tunnelAddrs(used), TunnelMTUs: e.tunnelMTUs(used), WANAddrs: wan, SNIPort: sniPort, SNIIfaces: sniIfaces, PlainRest: rest, PlainSniffed: restSniffed, PortalPort: portalPort, PortalIfaces: portalIfaces, StrictIfaces: strictIfaces, HelperAddr: helperAddr, HelperPort: helperPort, HelperIfaces: helperIfaces, SinkPort: sinkPort, LANAddr: e.lanAddr(),
		Raw: caps.Raw, Raw6: caps.IPv6 && caps.Raw6, QUICQueue: quicQueue, QUICRefuse: quicRefuse, DNSBlockQueue: dnsBlockQueue, ReverseDNSQueue: reverseQueue, ReverseDNSUDP: reverseUDP, DecideQueue: decideQueue, DecideUDP: decideUDP,
		Moves: e.moves.rules, SessionPairs: e.sessionPairs, DropPairs: e.dropPairs, ClientFlows: flowsOK, Snakey: e.snakeyFirewall(cfg)})
	applied := true
	if err := nf.Apply(plan); err != nil {
		applied = false
		errs = append(errs, err.Error())
		e.leadIn = leadsApplied{}
		e.quicRefuse4.Store(false)
		e.quicRefuse6.Store(false)
		e.moves.release()
	} else {
		e.quicRefuse4.Store(refuses)
		e.quicRefuse6.Store(refuses6)
		e.leadIn = leadsIn(plan, states)
		// What devices were led to while the plan was being applied.
		e.moves.applied()
		if err := errors.Join(e.putMoves(false), e.putMoves(true)); err != nil {
			errs = append(errs, err.Error())
		}
		e.moves.release()
		if len(sessIDs) > 0 {
			// Sessions that started while the plan was being applied.
			_ = e.writeSessionChains(sessIDs...)
		}
	}

	// 4. stale sets (now unreferenced)
	// A "_t" set is the scratch copy of a set being replaced: keep those
	// of wanted sets (a replace may be running), drop the leftovers.
	wantTmp := map[string]bool{}
	for n := range want {
		wantTmp[netfilter.TempName(n)] = true
	}
	for _, n := range ips.Names() {
		if !want[n] && !wantTmp[n] {
			_ = ips.Destroy(n)
		}
	}

	if applied {
		e.led.settled()
		e.sni.Settled()
	}
	if applied { // else what the kernel goes by is still in its sets
		nets.end(ips, counts, &errs)
		e.endShift(cfg, moved)
		e.cutFor(states)
	}

	// 5. dnsmasq
	if !e.DryRun && e.isDaemon() {
		if dnsOn {
			if err := e.dns.Start(uint16(s.QueueBase)); err != nil {
				errs = append(errs, err.Error())
			}
		} else {
			e.dns.Stop()
		}
		// Before dnsmasq is pointed at them.
		if err := e.fwd.Configure(forwarders(cfg, states)); err != nil {
			errs = append(errs, err.Error())
		}
	}
	e.mu.Lock()
	e.dnsOn = dnsOn
	e.mu.Unlock()

	_, mitmUsed := mitmScope(cfg)
	frag := dnsmasq.GenerateWith(cfg, dnsOn, dnsmasq.Options{NoPrivateRelay: mitmUsed && !cfg.MITM.KeepPrivateRelay}, dnsUpstreams(states, e.fwd.Endpoints()))
	if !e.DryRun {
		changed, err := system.WriteIfChanged(e.P.DNSMasq, []byte(frag), 0o644)
		if err != nil {
			errs = append(errs, err.Error())
		} else if changed || e.dnsmasqOwed {
			logx.Infof("dnsmasq fragment changed, restarting dnsmasq")
			_, err := e.R.Run("service", "restart_dnsmasq")
			if err != nil {
				errs = append(errs, err.Error())
			}
			e.dnsmasqOwed = err != nil
		}
	}

	// 6. WebRTC tracker
	var tracks []webrtc.PolicyTrack
	for _, st := range states {
		if st.WebRTCMode == netfilter.RTCOff {
			continue
		}
		tracks = append(tracks, webrtc.PolicyTrack{ID: st.Policy.ID, Queue: uint16(s.QueueBase + st.Policy.ID), Mark: s.PolicyMark(st.Policy.ID)})
	}
	key := fmt.Sprintf("%v%v%x%x", tracks, caps.NFQueue, s.MarkMask, s.ConnMarkMask)
	e.mu.Lock()
	rtcChanged := key != e.rtcKey
	e.rtcKey = key
	e.mu.Unlock()
	if !e.DryRun && e.isDaemon() {
		// Queues that did not open are tried again with the retries only:
		// it restarts the ones that work too.
		if rtcChanged || e.rtcErr != "" && again {
			e.rtcErr = ""
			if err := e.rtc.Configure(tracks, caps.NFQueue); err != nil {
				e.rtcErr = err.Error()
			}
		}
		if e.rtcErr != "" {
			errs = append(errs, e.rtcErr)
		}
	}

	// 7. learning groups -> per-policy server sets
	if err := e.syncLearnings(cfg); err != nil {
		errs = append(errs, err.Error())
	}

	e.mu.Lock()
	e.plan = plan
	e.lastApply = time.Now()
	e.applyCount++
	e.lastError = strings.Join(errs, " | ")
	e.retry.note(e.lastError, e.lastApply)
	e.mu.Unlock()
	if err := e.writeGuard(cfg, caps); err != nil {
		logx.Errorf("kill switch for a missing USB drive: %v", err)
	}
	e.kickLeads() // the policies' DNS is ready
	// Last, as compiling its rules takes a while.
	e.configureCompare(cfg, states, wan, applied, setsOK)
	e.ext.Load().Apply(cfg.Extensions, e.codes)
	e.carryErrands(cfg)
	if len(errs) > 0 {
		logx.Errorf("apply (%s): %s", reason, strings.Join(errs, " | "))
		return fmt.Errorf("%s", strings.Join(errs, " | "))
	}
	logx.Infof("applied (%s): %d policies", reason, len(states))
	return nil
}

// wanAddrs includes both WAN units so existing flows retain their exit on
// dual-WAN routers. Reject unset/disconnected NVRAM values.
func (e *Engine) wanAddrs() []string {
	nv := system.NVRAM{R: e.R}
	var out []string
	for _, key := range []string{"wan0_ipaddr", "wan1_ipaddr"} {
		ip := net.ParseIP(nv.Get(key))
		if ip == nil || ip.To4() == nil || ip.IsUnspecified() || ip.IsLoopback() {
			continue
		}
		addr := ip.String()
		if len(out) == 0 || out[0] != addr {
			out = append(out, addr)
		}
	}
	sort.Strings(out)
	return out
}

// noteWAN keeps the WAN addresses for snakeyOnward, which any device can
// make run. While WAN is down the last ones stay.
func (e *Engine) noteWAN(addrs []string) []string {
	if len(addrs) > 0 {
		e.wanSeen.Store(&addrs)
	}
	return addrs
}

// lanAddr is the router's LAN IPv4 address ("" if unknown).
func (e *Engine) lanAddr() string {
	ip := net.ParseIP(system.NVRAM{R: e.R}.Get("lan_ipaddr"))
	if ip == nil || ip.To4() == nil || ip.IsUnspecified() {
		return ""
	}
	return ip.String()
}

// tunnelAddrs returns the global addresses of each tunnel interface.
func tunnelAddrs(tunnels []string) map[string][]string {
	out := map[string][]string{}
	for _, t := range tunnels {
		ifc := config.TunnelInterface(t)
		ni, err := net.InterfaceByName(ifc)
		if err != nil {
			continue
		}
		addrs, err := ni.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.IsLinkLocalUnicast() || ipn.IP.IsLoopback() {
				continue
			}
			out[ifc] = append(out[ifc], ipn.IP.String())
		}
		sort.Strings(out[ifc])
	}
	return out
}

// wgOverhead is what WireGuard adds to a packet over an IPv6 underlay
// (80 bytes; 60 over IPv4). The larger one is assumed: the endpoint's
// family can change with a roam.
const wgOverhead = 80

// tunnelMTUs returns the usable MTU of each tunnel interface: its link
// MTU, lowered for WireGuard to what fits through WAN. A tunnel left at
// 1420 over a PPPoE WAN (1492) carries 1412 at most.
func (e *Engine) tunnelMTUs(tunnels []string) map[string]int {
	out := map[string]int{}
	wan := e.wanMTU()
	for _, t := range tunnels {
		ifc := config.TunnelInterface(t)
		ni, err := net.InterfaceByName(ifc)
		if err != nil || ni.MTU <= 0 {
			continue
		}
		mtu := ni.MTU
		if config.IsWireGuard(t) && wan > wgOverhead && wan-wgOverhead < mtu {
			mtu = wan - wgOverhead
		}
		out[ifc] = mtu
	}
	return out
}

// wanMTU is the smallest link MTU of the connected WAN interfaces (0 if
// unknown).
func (e *Engine) wanMTU() int {
	nv := system.NVRAM{R: e.R}
	min := 0
	for _, unit := range []string{"wan0", "wan1"} {
		if ip := net.ParseIP(nv.Get(unit + "_ipaddr")); ip == nil || ip.IsUnspecified() {
			continue
		}
		for _, key := range []string{"_gw_ifname", "_pppoe_ifname", "_ifname"} {
			ni, err := net.InterfaceByName(nv.Get(unit + key))
			if err != nil || ni.MTU <= 0 {
				continue
			}
			if min == 0 || ni.MTU < min {
				min = ni.MTU
			}
			break
		}
	}
	return min
}

// forwarders lists the DoT/DoH forwarders of policies resolving through
// the tunnel.
func forwarders(cfg *config.Config, states []netfilter.PolicyState) []dnsfwd.Spec {
	var out []dnsfwd.Spec
	for _, st := range states {
		p := st.Policy
		if !p.Leak.Encrypted() || !p.HasDomains() {
			continue
		}
		var mark uint32
		var iface string
		if st.ActiveTunnel != "" {
			mark = cfg.Settings.ProbeMark(st.ActiveTunnel)
			iface = config.TunnelInterface(st.ActiveTunnel)
		}
		out = append(out, dnsfwd.Spec{
			ID:     p.ID,
			Listen: net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.Settings.DNSForwardPort+p.ID)),
			Up: dnsfwd.Upstream{Proto: p.Leak.DNSProtocol, IP: p.Leak.DNSServer, TLSName: p.Leak.DNSTLSName, Path: p.Leak.DNSDoHPath,
				Mark: mark, Iface: iface, Disabled: st.ActiveTunnel == ""},
		})
	}
	return out
}

func dnsUpstreams(states []netfilter.PolicyState, ready map[int]string) map[int]string {
	out := map[int]string{}
	for _, st := range states {
		p := st.Policy
		if !p.Enabled || !p.Leak.DNSViaTunnel || !p.HasDomains() {
			continue
		}
		switch {
		case p.Leak.Encrypted():
			// A running disabled forwarder returns SERVFAIL when no tunnel
			// is healthy. A failed bind leaves no endpoint, so dnsmasq
			// handles the domain locally instead of sending to a dead port.
			out[p.ID] = ready[p.ID]
		case st.ActiveTunnel != "":
			out[p.ID] = p.Leak.DNSServer + "@" + config.TunnelInterface(st.ActiveTunnel)
		default:
			out[p.ID] = ""
		}
	}
	return out
}

// dropKinds lists the kinds of the drop sets a policy has: [domain set
// kind, range set kind] for the rules that refuse, and for those that
// pretend.
func dropKinds(st netfilter.PolicyState) [][2]string {
	var out [][2]string
	if st.Drops {
		out = append(out, [2]string{netfilter.KindDrop, netfilter.KindDropNet})
	}
	if st.Holds {
		out = append(out, [2]string{netfilter.KindHold, netfilter.KindHoldNet})
	}
	return out
}

// configureSink starts or stops the drop sink, which holds the blocked
// connections of drop rules that pretend (type=pretend, or the drop mode
// of their policy), and returns the
// port the rules may redirect them to (0: none; they are then discarded
// unanswered).
func (e *Engine) configureSink(cfg *config.Config, states []netfilter.PolicyState, caps Caps, errs *[]string) int {
	want := false
	for _, st := range states {
		want = want || (st.Policy.Enabled && (st.Holds || st.HoldSessions))
	}
	port := cfg.Settings.SinkPort()
	if e.DryRun {
		if !want {
			return 0
		}
		return port // show the rules in plans
	}
	if !e.isDaemon() {
		// One-shot applies (firewall hooks) have no sink to redirect to;
		// the daemon re-applies within 30 seconds.
		return 0
	}
	if !want {
		e.sink.Stop()
		return 0
	}
	if err := e.sink.Listen(port, caps.IPv6 && caps.IPv6NAT); err != nil {
		*errs = append(*errs, err.Error())
		return 0
	}
	return port
}

// configureDNSBlock starts, updates or stops what refuses the lookups of
// drop: rules with blockdns=1, and returns the queue the rules may send the
// devices' DNS queries to (0: none).
func (e *Engine) configureDNSBlock(cfg *config.Config, states []netfilter.PolicyState, caps Caps, errs *[]string) int {
	var pols []dnsinspect.BlockPolicy
	last := -1 // of the policies with redirect: rules; those before it count too
	for i, st := range states {
		if st.Redirects && !st.Policy.TagOnly() {
			last = i
		}
	}
	leaders := map[int]*leader{}
	for _, st := range states {
		if st.Policy.ChoiceOf == 0 && (st.Redirects || len(st.Leads) > 0) {
			leaders[st.Policy.ID] = e.newLeader(cfg, st)
		}
	}
	for i, st := range states {
		p := st.Policy
		if !st.BlockDNS && i > last || p.TagOnly() {
			continue
		}
		id, covers := p.ID, forDevices(st)
		bp := dnsinspect.BlockPolicy{ID: id, Name: p.Name, Set: e.domainSet(p), Holds: func(client, name string, r *match.Route) bool {
			return e.condHolds(id, r, client, name)
		}, Refused: func(client, rule, name string) {
			if err := e.refusedLookup(id, client, rule, name); err != nil {
				logx.Warnf("refused lookup of a blockdns name: %v", err)
			}
			e.deviceLookedUp(id, client, []string{name}, covers)
		}}
		bp.All = len(st.Clients) > 0 && !p.HasDestinations()
		if st.Redirects {
			bp.Lead = leaders[id].lead
		}
		bp.MACs, bp.Nets = splitClients(st.Clients)
		bp.ExcludeMACs, bp.ExcludeNets = splitClients(st.Excluded)
		if len(st.Clients) > 0 && len(bp.MACs)+len(bp.Nets) == 0 {
			continue // no usable device entry: the policy applies to no one here
		}
		pols = append(pols, bp)
	}
	e.mu.Lock()
	e.leaders = leaders
	e.mu.Unlock()
	no6 := len(pols) > 0 && caps.IPv6 && !caps.Raw6
	note := func(why string) {
		e.mu.Lock()
		same, same6 := e.dnsBlockNote == why, e.dnsBlockNo6 == no6
		e.dnsBlockNote, e.dnsBlockNo6 = why, no6
		e.mu.Unlock()
		if no6 && why == "" && !same6 {
			logx.Warnf("blockdns=1 and redirect: work for lookups sent over IPv4 only: this router's kernel has no raw table for IPv6")
		}
		if why != "" && !same {
			logx.Warnf("blockdns=1 and redirect: do nothing, the names are still looked up: %s", why)
		}
	}
	daemon := !e.DryRun && e.isDaemon()
	if len(pols) == 0 {
		note("")
		if daemon {
			e.dnsBlock.Stop()
			e.dnsBlock.SetPolicies(nil)
			e.sni.RecheckLeads()
		}
		return 0
	}
	if daemon {
		e.dnsBlock.SetPolicies(pols)
		e.sni.RecheckLeads()
	}
	if !caps.NFQueue || !caps.Raw {
		note("this router's kernel cannot queue packets before connection tracking (NFQUEUE, raw table)")
		return 0
	}
	queue := cfg.Settings.DNSBlockQueue()
	if daemon {
		if err := e.dnsBlock.Start(uint16(queue)); err != nil {
			*errs = append(*errs, err.Error())
			note(err.Error())
			return 0
		}
	}
	note("")
	// Also for one-shot applies (firewall hooks): the daemon's queue is
	// open, and without a daemon the packets go on by themselves.
	return queue
}

// sniPolicies is the SNI proxy's view of the sniffing policies.
func (e *Engine) sniPolicies(cfg *config.Config, states []netfilter.PolicyState, caps Caps) []sniproxy.Policy {
	s := cfg.Settings
	var out []sniproxy.Policy
	for _, st := range states {
		p := st.Policy
		if !p.Sniffs() {
			continue
		}
		sp := sniproxy.Policy{ID: p.ID, Name: p.Name, Set: e.domainSet(p), Mark: s.PolicyMark(p.ID), DropHold: p.Pretends(),
			Set4: netfilter.SetName(p.ID, netfilter.KindDomain, false), ECH: p.Leak.ECH,
			DNSServer: p.Leak.DNSServer}
		switch st.IPv6Mode {
		case netfilter.V6Block:
			sp.V6Block = true
		case netfilter.V6Off:
			sp.V6Off = true
		}
		if p.Leak.Encrypted() {
			id := p.ID
			sp.DNSForwarder = func() string { return e.fwd.Endpoint(id) }
		}
		if caps.IPv6 && st.IPv6Mode != netfilter.V6Off {
			sp.Set6 = netfilter.SetName(p.ID, netfilter.KindDomain, true)
		}
		if st.Drops {
			sp.DropSet4 = netfilter.SetName(p.ID, netfilter.KindDrop, false)
			if caps.IPv6 {
				sp.DropSet6 = netfilter.SetName(p.ID, netfilter.KindDrop, true)
			}
		}
		if st.Holds {
			sp.HoldSet4 = netfilter.SetName(p.ID, netfilter.KindHold, false)
			if caps.IPv6 {
				sp.HoldSet6 = netfilter.SetName(p.ID, netfilter.KindHold, true)
			}
		}
		if p.Timely.Depends() {
			sp.Seen = func(name string, dst netip.Addr) { e.known.note(p.ID, "", []string{name}, dst) }
		}
		if st.DropSessions {
			id := p.ID
			sp.SessionHold = func(client, dst netip.Addr) bool {
				return e.sessionPretends(id, client.Unmap().String(), dst.Unmap().String())
			}
		}
		if st.WebRTCMode != netfilter.RTCOff {
			sp.Session4 = netfilter.SetName(p.ID, netfilter.KindSession, false)
			if caps.IPv6 {
				sp.Session6 = netfilter.SetName(p.ID, netfilter.KindSession, true)
			}
		}
		if st.Sessions {
			id := p.ID
			sp.Session = func(client, dst netip.Addr, rule, name string, opts match.Opts) error {
				return e.AddSessions(id, client.Unmap().String(), []string{dst.Unmap().String()}, SessionRule, rule, name, opts)
			}
			sp.Cond = func(dst netip.Addr, hits []match.CondHit) {
				e.recordCond(id, []string{dst.Unmap().String()}, hits)
			}
		}
		if st.Sessions || st.DropSessions {
			id := p.ID
			sp.Route = func(client, dst netip.Addr, rule, name string) (string, error) {
				return e.RouteAction(id, client.Unmap().String(), []string{dst.Unmap().String()}, rule, name, name)
			}
			sp.Acts = func(client, dst netip.Addr, name string) bool {
				return e.acts(id, client.Unmap().String(), dst.Unmap().String(), name)
			}
		}
		sp.MACs, sp.Nets = splitClients(st.Clients)
		sp.ExcludeMACs, sp.ExcludeNets = splitClients(st.Excluded)
		if len(st.Clients) > 0 && len(sp.MACs)+len(sp.Nets) == 0 {
			continue // no usable device entry: the policy applies to no one here
		}
		out = append(out, sp)
	}
	return out
}

// splitClients separates device entries into MAC addresses and networks.
func splitClients(clients []string) (map[string]bool, []netip.Prefix) {
	var macs map[string]bool
	var nets []netip.Prefix
	for _, c := range clients {
		if config.ClientMAC(c) {
			if macs == nil {
				macs = map[string]bool{}
			}
			macs[c] = true
		} else if pf, err := netip.ParsePrefix(c); err == nil {
			nets = append(nets, pf)
		} else if a, err := netip.ParseAddr(c); err == nil {
			nets = append(nets, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return macs, nets
}

// configureSNI starts, updates or stops the SNI proxy and its QUIC queue
// (when quic) and returns the port the rules may redirect to and the queue
// they may send QUIC to (0: none). The states lose their Led where nothing can
// be intercepted, and get their TakenPort.
//
// ifaces are the networks whose HTTPS is redirected to the proxy as a
// whole, for the mitm experiment (nil: none, or the experiment cannot
// intercept, in which case their traffic is left alone).
func (e *Engine) configureSNI(cfg *config.Config, states []netfilter.PolicyState, caps Caps, quic bool, errs *[]string) (port, queue int, ifaces []string) {
	pols := e.sniPolicies(cfg, states, caps)
	live := e.liveIfaces()
	ifaces = mitmIfaces(cfg, live)
	s := cfg.Settings
	port = s.SNIProxyPort
	led := e.ledPolicies(cfg, states)
	taken := e.takenPolicies(cfg, states, ifaces, errs)
	if quic {
		queue = s.QUICQueue()
	}
	if e.DryRun {
		if len(pols) == 0 && len(ifaces) == 0 && len(led) == 0 && len(taken) == 0 {
			return 0, 0, nil
		}
		return port, queue, ifaces // show the rules in plans
	}
	if !e.isDaemon() {
		// One-shot applies (firewall hooks) have no proxy to redirect to;
		// the daemon re-applies within 30 seconds.
		for i := range states {
			states[i].TakenPort = 0
		}
		return 0, 0, nil
	}
	if !e.configureMITM(cfg, live) {
		ifaces, led = nil, nil // nothing would be intercepted: do not redirect whole networks for it
		noLed(states)
		taken = nil
		for i := range states {
			states[i].TakenPort = 0
		}
	}
	if err := e.syncLed(led, states); err != nil {
		*errs = append(*errs, err.Error())
	}
	err := e.sni.Configure(sniproxy.Config{Port: port, IPv6: caps.IPv6 && caps.IPv6NAT, Policies: pols,
		QUICQueue: uint16(queue), MarkMask: s.MarkMask, KeepRunning: len(ifaces) > 0 || len(led) > 0 || len(taken) > 0, Taken: taken, Hold: e.sink.Hold,
		Content: e.contentPolicies(cfg, states, caps), RefuseQUIC: e.refuseQUIC, Kernel: e.kernelPolicies(cfg, states)})
	e.mu.Lock()
	e.sniErr = ""
	if err != nil {
		e.sniErr = err.Error()
	}
	e.mu.Unlock()
	if err != nil {
		*errs = append(*errs, err.Error())
	}
	ports := e.sni.TakenPorts()
	for i := range states {
		if !ports[states[i].TakenPort] || !e.sni.Running() {
			states[i].TakenPort = 0
		}
	}
	if len(pols) == 0 && len(ifaces) == 0 && len(led) == 0 && len(taken) == 0 {
		return 0, 0, nil
	}
	if !e.sni.Running() {
		port = 0
	}
	if !e.sni.QUICRunning() {
		queue = 0
	}
	if port > 0 {
		e.sniHeartbeat(caps) // before the rules redirect to the proxy
	}
	return port, queue, ifaces
}

// sniHeartbeatEvery is how often the daemon refreshes the SNI proxy's
// heartbeat sets (well inside netfilter.SNIAliveTimeout).
const sniHeartbeatEvery = 4 * time.Second

// sniHeartbeat fills the heartbeat sets for another SNIAliveTimeout while
// the proxy is listening. The redirect to the proxy only applies while
// they are filled.
func (e *Engine) sniHeartbeat(caps Caps) {
	if e.DryRun || !e.sni.Running() {
		return
	}
	ips := e.ipset()
	fams := []bool{false}
	// IPv6 without NAT has no redirect to keep alive, but a network that
	// requires the certificate filters IPv6 by the same sets.
	if caps.IPv6 && (caps.IPv6NAT || e.strictOn()) {
		fams = append(fams, true)
	}
	for _, v6 := range fams {
		if err := ips.Refresh(netfilter.SNIAliveSet(v6), netfilter.SNIAliveEntries(v6)); err != nil {
			e.mu.Lock()
			first := !e.sniBeatFailed
			e.sniBeatFailed = true
			e.mu.Unlock()
			if first {
				logx.Warnf("sni proxy heartbeat: %v (HTTPS is not sent to the proxy meanwhile)", err)
			}
			return
		}
	}
	e.mu.Lock()
	e.sniBeatFailed = false
	e.mu.Unlock()
}

// sniHeartbeatLoop keeps the heartbeat sets filled until ctx ends.
func (e *Engine) sniHeartbeatLoop(ctx context.Context) {
	t := time.NewTicker(sniHeartbeatEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if !e.Disabled() {
				e.sniHeartbeat(e.Caps())
				e.strictSync()
			}
		}
	}
}

// quicPossible reports whether QUIC can be read for the sniffing policies:
// the kernel queues packets (NFQUEUE) from the raw table, and this is the
// daemon (or a dry run showing its rules).
func (e *Engine) quicPossible(cfg *config.Config, states []netfilter.PolicyState, caps Caps) bool {
	if !caps.NFQueue || !caps.Raw || (!e.DryRun && !e.isDaemon()) {
		return false
	}
	for _, st := range states {
		if st.Policy.Sniffs() {
			return true
		}
	}
	// Networks redirected for the mitm experiment: their QUIC is read too.
	sc, on := mitmScope(cfg)
	return on && len(sc.Networks) > 0
}

// quicSetSpecs are the QUIC flow sets of the families QUIC is read in, and
// the refused QUIC sets if the mitm experiment is on (refuse).
func quicSetSpecs(caps Caps, refuse bool) []netfilter.SetSpec {
	specs := []netfilter.SetSpec{{Name: netfilter.QUICFlowSet4, Type: "hash:ip,port,ip", Timeout: netfilter.QUICFlowTimeout, MaxElem: 65536}}
	if caps.IPv6 && caps.Raw6 {
		specs = append(specs, netfilter.SetSpec{Name: netfilter.QUICFlowSet6, Type: "hash:ip,port,ip", V6: true, Timeout: netfilter.QUICFlowTimeout, MaxElem: 65536})
	}
	if refuse {
		for _, sp := range specs {
			sp.Name, sp.Timeout = netfilter.QUICRefuseSet(sp.V6), netfilter.QUICRefuseTimeout
			specs = append(specs, sp)
		}
	}
	return specs
}

// refuseQUIC is sniproxy.Config.RefuseQUIC.
func (e *Engine) refuseQUIC(client netip.AddrPort, dst netip.Addr) (bool, error) {
	v6 := dst.Unmap().Is6()
	if !v6 && !e.quicRefuse4.Load() || v6 && !e.quicRefuse6.Load() {
		return false, nil
	}
	err := e.ipset().AddFlow(netfilter.QUICRefuseSet(v6), client.Addr(), "udp", int(client.Port()), dst, netfilter.QUICRefuseTimeout)
	return err == nil, err
}

// noteQUIC logs why QUIC is not read (once per reason).
func (e *Engine) noteQUIC(msg string) {
	e.mu.Lock()
	same := e.quicNote == msg
	e.quicNote = msg
	e.mu.Unlock()
	if !same {
		logx.Warnf("QUIC server names not read, QUIC is rejected instead: %s", msg)
	}
}

// stopSNI removes the redirect to the proxy before it stops, so HTTPS
// keeps working while the daemon is down.
func (e *Engine) stopSNI() {
	e.quicRefuse4.Store(false)
	e.quicRefuse6.Store(false)
	if e.DryRun || !e.sni.Running() {
		e.sni.Stop()
		return
	}
	nf := netfilter.Applier{R: e.R}
	for _, v6 := range []bool{false, true} {
		b := "iptables"
		if v6 {
			b = "ip6tables"
		}
		_, _ = nf.R.Run(b, "-t", "nat", "-F", netfilter.ChainSNI)
	}
	for _, set := range []string{netfilter.SNIAliveSet4, netfilter.SNIAliveSet6, netfilter.HelperAliveSet, netfilter.QUICRefuseSet4, netfilter.QUICRefuseSet6} {
		_ = e.ipset().Flush(set)
	}
	e.sni.Stop()
}

// dnsRules compiles the domain rules of enabled policies in policy order.
func (e *Engine) dnsRules(states []netfilter.PolicyState, caps Caps) []dnsinspect.Rules {
	var out []dnsinspect.Rules
	for _, st := range states {
		p := st.Policy
		if !p.HasDomains() && !p.HasDrops() && p.Vars == nil {
			continue
		}
		covers := forDevices(st)
		r := dnsinspect.Rules{ID: p.ID, Name: p.Name, Set: e.domainSet(p), FollowCNAME: !p.IgnoreCNAME, DropPretend: p.Pretends()}
		if p.HasDomains() {
			r.Set4 = netfilter.SetName(p.ID, netfilter.KindDomain, false)
			if caps.IPv6 {
				r.Set6 = netfilter.SetName(p.ID, netfilter.KindDomain, true)
			}
		}
		if st.Drops {
			r.DropSet4 = netfilter.SetName(p.ID, netfilter.KindDrop, false)
			if caps.IPv6 {
				r.DropSet6 = netfilter.SetName(p.ID, netfilter.KindDrop, true)
			}
		}
		if st.Holds {
			r.HoldSet4 = netfilter.SetName(p.ID, netfilter.KindHold, false)
			if caps.IPv6 {
				r.HoldSet6 = netfilter.SetName(p.ID, netfilter.KindHold, true)
			}
		}
		if p.Timely.Depends() {
			r.Seen = func(led string, names []string, addrs []net.IP) {
				var list []netip.Addr
				for _, a := range addrs {
					if a, ok := netip.AddrFromSlice(a); ok {
						list = append(list, a.Unmap())
					}
				}
				e.known.note(p.ID, led, names, list...)
			}
		}
		if st.Sessions {
			id := p.ID
			r.Session = func(client string, addrs []string, rule, name string, opts match.Opts, taken dnsinspect.Taken) (bool, error) {
				return e.lookSessions(id, client, addrs, covers, taken, rule, name, opts)
			}
			r.Cond = func(addrs []string, hits []match.CondHit) { e.recordCond(id, addrs, hits) }
		}
		if st.Sessions || st.DropSessions {
			id := p.ID
			r.Route = func(client string, addrs []string, rule, name, matched string, all []string, taken dnsinspect.Taken) (string, error) {
				return e.routeLook(id, client, addrs, covers, taken, name, matched, all...)
			}
		}
		if covers != nil {
			r.For = func(client net.IP, addrs []net.IP) bool { return e.coversLook(covers, client, addrs) }
		}
		if takes := devicesOf(st); takes != nil {
			r.Takes = func(client net.IP, addrs []net.IP) bool { return e.coversLook(takes, client, addrs) }
		}
		if p.Vars != nil {
			id := p.ID
			r.LookedUp = func(client string, names []string) { e.deviceLookedUp(id, client, names, covers) }
		}
		out = append(out, r)
	}
	return out
}

// forDevices tells whether a policy is for a device, so that what it remembers of
// devices is not about others. nil: it is for every one, or what one of them does
// counts for those that share a session with it (share=). A device that is not
// known (its MAC address is "") counts as one of them.
func forDevices(st netfilter.PolicyState) coversFunc {
	if slices.ContainsFunc(st.Policy.Domains, func(d string) bool { return strings.Contains(d, "share=") }) {
		return nil
	}
	return devicesOf(st)
}

// devicesOf is forDevices without what devices share.
func devicesOf(st netfilter.PolicyState) coversFunc {
	if len(st.Clients)+len(st.Excluded) == 0 {
		return nil
	}
	var d dnsinspect.Devices
	d.MACs, d.Nets = splitClients(st.Clients)
	d.ExcludeMACs, d.ExcludeNets = splitClients(st.Excluded)
	nobody := len(st.Clients) > 0 && len(d.MACs)+len(d.Nets) == 0 // no usable entry
	return func(a netip.Addr, mac string) bool {
		if nobody {
			return false
		}
		if mac == "" && len(d.MACs)+len(d.ExcludeMACs) > 0 {
			return true
		}
		return d.Covers(a, mac)
	}
}

func (e *Engine) isDaemon() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.daemon
}

// setCount is the number of entries of a set (-1 if missing), from a
// listing of all sets when there is one (nil: the set is asked for).
func setCount(ips netfilter.IPSet, counts map[string]int, name string) int {
	if counts == nil {
		return ips.Count(name)
	}
	if n, ok := counts[name]; ok {
		return n
	}
	return -1
}

func (e *Engine) replaceIfChanged(ips netfilter.IPSet, counts map[string]int, spec netfilter.SetSpec, entries []string, errs *[]string) {
	h := sha256.Sum256([]byte(strings.Join(entries, ",")))
	hs := fmt.Sprintf("%x", h[:8])
	e.mu.Lock()
	same := e.netHashes[spec.Name] == hs
	e.mu.Unlock()
	if same && setCount(ips, counts, spec.Name) == len(entries) {
		return
	}
	if err := ips.Replace(spec, entries); err != nil {
		*errs = append(*errs, err.Error())
		return
	}
	e.mu.Lock()
	e.netHashes[spec.Name] = hs
	e.mu.Unlock()
}

// netsMove are the sets of address ranges while rules change. Of a policy whose rules ask
// for the time both the former ranges and the new ones are in them until the kernel has the
// new rules, so that no range is without a rule meanwhile.
type netsMove struct {
	e     *Engine
	timed map[string]bool // the names of these policies' sets
	now   map[string][]string
	later []netfilter.SetSpec
}

func (e *Engine) newNets(states []netfilter.PolicyState) *netsMove {
	m := &netsMove{e: e, timed: map[string]bool{}, now: map[string][]string{}}
	for _, st := range states {
		if st.Policy.Timely.Depends() {
			for _, k := range []string{netfilter.KindNet, netfilter.KindDropNet, netfilter.KindHoldNet} {
				m.timed[netfilter.SetName(st.Policy.ID, k, false)] = true
				m.timed[netfilter.SetName(st.Policy.ID, k, true)] = true
			}
		}
	}
	return m
}

func (m *netsMove) put(ips netfilter.IPSet, counts map[string]int, spec netfilter.SetSpec, entries []string, errs *[]string) {
	if m.timed[spec.Name] {
		m.now[spec.Name] = entries
		if was := m.e.netsNow[spec.Name]; len(was) > 0 {
			in := make(map[string]bool, len(entries))
			for _, x := range entries {
				in[x] = true
			}
			both := slices.Clone(entries)
			for _, x := range was {
				if !in[x] {
					both = append(both, x)
				}
			}
			if len(both) > len(entries) && len(both) <= spec.MaxElem {
				m.later = append(m.later, spec)
				entries = both
			}
		}
	}
	m.e.replaceIfChanged(ips, counts, spec, entries, errs)
}

// end leaves only the new ones in the sets. The kernel has the new rules.
func (m *netsMove) end(ips netfilter.IPSet, counts map[string]int, errs *[]string) {
	for _, spec := range m.later {
		m.e.replaceIfChanged(ips, counts, spec, m.now[spec.Name], errs)
	}
	m.e.netsNow = m.now
}

// netEntries returns static CIDRs plus cached ASN prefixes for a policy.
func (e *Engine) netEntries(p config.Policy) []string { return e.netEntriesOf(p.ASNs, p.CIDRs) }

// netEntriesOf returns CIDRs plus the cached prefixes of ASNs.
func (e *Engine) netEntriesOf(asns []int, cidrs []string) []string {
	out := append([]string(nil), cidrs...)
	e.mu.Lock()
	cache := e.asnCache
	e.mu.Unlock()
	for _, n := range asns {
		if cache == nil {
			break
		}
		// Cache only: network fetches happen in refreshASNs. (An ASN not
		// fetched yet must not be fetched here: Apply holds its lock, and
		// with the WAN down at boot each one waited a minute.)
		got := cache.Cached(n)
		e.mu.Lock()
		if len(got) == 0 {
			// The USB drive with the lists was pulled out: the policy
			// keeps its networks, or their traffic would leave by WAN.
			got = e.asnSeen[n]
		} else {
			if e.asnSeen == nil {
				e.asnSeen = map[int][]string{}
			}
			e.asnSeen[n] = got
		}
		e.mu.Unlock()
		out = append(out, got...)
	}
	return out
}

// refreshASNs fetches stale ASN prefix lists and re-applies if anything changed.
func (e *Engine) refreshASNs(force bool) {
	e.mu.Lock()
	cfg, cache := e.rt, e.asnCache
	e.mu.Unlock()
	if cfg == nil || cache == nil || e.DryRun || site.Lost(e.P.Base) {
		return
	}
	fetched := false
	for _, p := range cfg.Policies {
		if !p.Enabled {
			continue
		}
		asns := append(append([]int(nil), p.ASNs...), e.domainSet(p).DropASNs...)
		for _, n := range asns {
			if !force && !cache.Stale(n) {
				continue
			}
			_, err := cache.Prefixes(n, true)
			e.mu.Lock()
			if err != nil {
				e.asnErrors[n] = err.Error()
			} else {
				delete(e.asnErrors, n)
			}
			e.mu.Unlock()
			if err != nil {
				logx.Warnf("asn: %v", err)
			} else {
				fetched = true
			}
		}
	}
	if fetched {
		_ = e.Apply("ASN refresh")
	}
}

// PreResolve queries every policy domain through dnsmasq so the ipsets are
// warm before clients use cached answers.
func (e *Engine) PreResolve() {
	e.mu.Lock()
	cfg := e.rt
	e.mu.Unlock()
	if cfg == nil || !cfg.Settings.PreResolve || e.DryRun {
		return
	}
	r := LocalResolver()
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, h := range e.preResolveNames(cfg) {
		wg.Add(1)
		sem <- struct{}{}
		go func(h string) {
			defer wg.Done()
			defer func() { <-sem }()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, _ = r.LookupIPAddr(ctx, h)
		}(h)
	}
	wg.Wait()
}

// preResolveNames are the names PreResolve asks for: not those whose lookup
// the policy itself refuses, or a policy for every device does (blockdns=1).
func (e *Engine) preResolveNames(cfg *config.Config) []string {
	never := func(*match.Route) bool { return false }
	var everyone []*match.Set
	for _, p := range cfg.Policies {
		if s := e.domainSet(p); p.Enabled && !p.TagOnly() && len(p.Devices) == 0 && s.BlocksDNS() {
			everyone = append(everyone, s)
		}
	}
	var out []string
	for _, p := range cfg.Policies {
		if !p.Enabled {
			continue
		}
		set := e.domainSet(p)
		for _, d := range set.Bases() {
			for _, h := range []string{d, "www." + d} {
				_, no := set.BlocksLookup(h, never)
				if _, led := set.Redirect(h, netip.Addr{}); led {
					no = true // devices do not go there
				}
				for _, s := range everyone {
					if !no {
						_, no = s.BlocksLookup(h, never)
					}
				}
				if !no {
					out = append(out, h)
				}
			}
		}
	}
	return out
}

// LocalResolver queries the router's dnsmasq.
func LocalResolver() *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			return d.DialContext(ctx, "udp", "127.0.0.1:53")
		},
	}
}

// migrateMarks saves the new connection-mask layout without interrupting
// normal WAN sessions. Only the withdrawn Broadcom-unsafe layout needs
// its old connections removed.
func (e *Engine) migrateMarks(c *config.Config, old uint32) {
	e.event("", "config", "connection policy marks now use isolated mask 0x%08x; retired mark mask 0x%08x", c.Settings.ConnMarkMask, old)
	if e.DryRun {
		return
	}
	if err := config.Save(e.P.Config, c); err != nil {
		logx.Warnf("save migrated config: %v", err)
	}
	// Old packet bits are also firmware classification bits. Do not
	// delete those WAN sessions on upgrade. Existing tunnel sessions are
	// adopted by their NAT address and receive the new connection mark.
	if old != config.BadMarkMask {
		return
	}
	if !system.Exists("conntrack") {
		return
	}
	legacy := c.Settings
	legacy.MarkMask = old
	marks := map[uint32]bool{}
	for _, p := range c.Policies {
		marks[legacy.PolicyMark(p.ID)] = true
	}
	for _, t := range config.TunnelNames {
		marks[legacy.ProbeMark(t)] = true
	}
	for m := range marks {
		arg := fmt.Sprintf("0x%x/0x%x", m, old)
		_, _ = e.R.Run("conntrack", "-D", "-f", "ipv4", "--mark", arg)
		_, _ = e.R.Run("conntrack", "-D", "-f", "ipv6", "--mark", arg)
	}
}

// Warnings are configuration problems detected against the router.
func (e *Engine) Warnings() []string {
	cfg := e.runtime()
	caps := e.Caps()
	var w []string
	if caps.AdaptiveQoS && cfg.Settings.ConnMarkMask&config.AdaptiveQoSMask != 0 {
		w = append(w, "connection policy marks overlap Adaptive QoS; use the default connection mark mask")
	}
	if site.Lost(e.P.Base) {
		w = append(w, "the USB drive that Snake is on is not connected: Snake goes on from memory, but changes cannot be saved. When the router restarts without the drive, policies with a kill switch are blocked and the others use the normal connection")
	}
	for _, p := range cfg.Policies {
		if p.ForNobody && !e.Disabled() {
			w = append(w, fmt.Sprintf("policy %q does nothing now, because its device groups are empty. Add a device to a group, or remove the groups from the policy if you mean every device", p.Name))
		}
	}
	w = append(w, e.timeWarnings(cfg)...)
	w = append(w, e.varWarnings(cfg)...)
	for _, p := range cfg.Policies {
		if p.RulesMistake != "" && p.Enabled {
			w = append(w, fmt.Sprintf("policy %q blocks the whole internet for its devices, because its rules have a mistake: %s", p.Name, p.RulesMistake))
		}
		if p.TabMistake != "" && p.Enabled {
			w = append(w, fmt.Sprintf("the MITM rules of policy %q open no site, because they have a mistake: %s", p.Name, p.TabMistake))
		}
	}
	if ts := usedTunnels(cfg); len(ts) > 0 && !e.DryRun {
		var ifaces []string
		for _, t := range ts {
			ifaces = append(ifaces, config.TunnelInterface(t))
		}
		if routes, err := e.R.Run("ip", "-4", "route", "show"); err == nil {
			w = append(w, routeClashes(routes, ifaces, cfg.Settings.ClientInterfaces())...)
		}
	}
	return w
}

// flushConntrack drops conntrack entries of a policy so flows re-route after
// a failover instead of sticking to the dead tunnel's NAT binding.
func (e *Engine) flushConntrack(id int) {
	e.mu.Lock()
	cfg, caps := e.rt, e.caps
	e.mu.Unlock()
	if cfg == nil || !cfg.Settings.FlushConntrack || !caps.Conntrack || e.DryRun {
		return
	}
	e.rememberFlows(id)
	e.dropConntrack(id)
}

// dropConntrack is flushConntrack whatever the settings say.
func (e *Engine) dropConntrack(id int) {
	cfg, caps := e.runtime(), e.Caps()
	m := fmt.Sprintf("0x%x/0x%x", cfg.Settings.ConnMark(id), cfg.Settings.ConnMarkMask)
	_, _ = e.R.Run("conntrack", "-D", "-f", "ipv4", "--mark", m)
	if caps.IPv6 {
		_, _ = e.R.Run("conntrack", "-D", "-f", "ipv6", "--mark", m)
	}
}

// SeedHealth fills link-level health for all used tunnels (no network probes).
func (e *Engine) SeedHealth() {
	e.mu.Lock()
	cfg := e.rt
	e.mu.Unlock()
	for _, t := range usedTunnels(cfg) {
		e.mon.Seed(cfg.Settings, t)
	}
}

// ApplyOnce is used by hooks when the daemon is not running.
func (e *Engine) ApplyOnce(reason string) error {
	if err := e.Load(); err != nil {
		return err
	}
	if e.Loaded != nil {
		e.Loaded()
	}
	e.DetectCaps()
	e.SeedHealth()
	e.decide()
	return e.Apply(reason)
}

// Plan returns the last generated netfilter plan.
func (e *Engine) Plan() netfilter.Plan {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.plan
}

// Kick schedules an immediate health check + apply in the daemon loop.
func (e *Engine) Kick() {
	select {
	case e.kick <- struct{}{}:
	default:
	}
}

// RecheckSpeed speed tests again, now, every tunnel of the policies that
// select by speed or balanced, and returns how many there are.
func (e *Engine) RecheckSpeed() int {
	var ts []string
	for t := range speedTunnels(e.runtime()) {
		ts = append(ts, t)
	}
	if len(ts) > 0 {
		e.mon.RecheckSpeed(ts)
		e.Kick()
	}
	return len(ts)
}

// Settings returns the current settings (a cheap read: Config copies the
// whole configuration).
func (e *Engine) Settings() config.Settings { return e.runtime().Settings }

// Monitor exposes the health monitor.
func (e *Engine) Monitor() *health.Monitor { return e.mon }

// Decide runs failover selection now (exported for tools and tests).
func (e *Engine) Decide() []int { return e.decide() }

// Caps returns the detected capabilities.
func (e *Engine) Caps() Caps {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.caps
}

// runtime returns the expanded configuration used for routing decisions.
// It is shared and read-only: configuration changes replace it, they never
// modify it (deep copies of large rule lists cost real CPU on a router).
func (e *Engine) runtime() *config.Config {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.rt == nil {
		return config.Default()
	}
	return e.rt
}

// domainSet returns a policy's compiled domain rules. They are cached by
// policy id together with the rules they were compiled from: a caller may
// still hold a policy of the previous configuration (an apply that was
// running when the configuration changed), and its rules must not be
// handed to callers with the new one.
func (e *Engine) domainSet(p config.Policy) *match.Set {
	e.mu.Lock()
	defer e.mu.Unlock()
	if c, ok := e.compiled[p.ID]; ok && sameRules(c.domains, p.Domains) {
		return c.set
	}
	if e.compiled == nil || e.compiledFor != e.rt {
		e.compiled, e.compiledFor = map[int]compiledRules{}, e.rt
	}
	s := p.DomainRules()
	e.compiled[p.ID] = compiledRules{domains: p.Domains, set: s}
	return s
}

// compiledRules is a policy's compiled domain rules and their source.
type compiledRules struct {
	domains []string
	set     *match.Set
}

// sameRules reports whether two rule lists are equal; lists sharing their
// storage (copies of one policy) are equal without comparing the rules.
func sameRules(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	if len(a) == 0 || &a[0] == &b[0] {
		return true
	}
	return slices.Equal(a, b)
}

// UpdateConfig applies fn to a copy of the configuration, then validates,
// saves and applies it.
func (e *Engine) UpdateConfig(fn func(c *config.Config) error) (*config.Config, error) {
	e.cfgMu.Lock()
	defer e.cfgMu.Unlock()
	c := e.Config()
	if err := fn(c); err != nil {
		return nil, err
	}
	if err := e.setConfig(c); err != nil {
		var apply *ApplyError
		if errors.As(err, &apply) {
			return e.Config(), err
		}
		return nil, err
	}
	return e.Config(), nil
}
