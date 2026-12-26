package engine

import (
	"hash/maphash"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake-core/shared/ruleset"
	"github.com/irisariuan/snake/internal/compare"
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/decide"
	"github.com/irisariuan/snake/internal/dnsinspect"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/packet"
	"github.com/irisariuan/snake/internal/settings"
	"github.com/irisariuan/snake/internal/sniproxy"
)

// comparing is what the compare and decide experiments keep between applies
// (held under applyMu): compiling long rule lists takes a while on a router.
type comparing struct {
	rules map[int]comparedRules
	asns  map[int]comparedASN
}

type comparedRules struct {
	domains, cidrs []string
	asns           []int
	ranges         []*ruleset.Prefixes // of the network numbers when compiled
	rules          *ruleset.Rules
	scripts        *ruleset.Rules // the extension: rules and what is left out; nil: not made yet
}

type comparedASN struct {
	hash     uint64
	prefixes *ruleset.Prefixes // nil: not fetched yet
}

var compareSeed = maphash.MakeSeed()

// configureCompare gives the compare and decide experiments what this apply put
// in force, or turns them off. It runs after the firewall rules are in, or
// failed to go in (ok false): then nothing is compared or decided, as it is not
// known which are in force. Without all their sets (setsOK false) the rules do
// less than they say, so nothing is decided by what they say. Connections that
// a script may be asked about are decided all the same: nobody else asks.
func (e *Engine) configureCompare(cfg *config.Config, states []netfilter.PolicyState, wan []string, ok, setsOK bool) {
	if e.DryRun || !e.isDaemon() {
		return
	}
	compares, decides := cfg.Experiment(config.FlagCompare, Experimental()).Router, e.decides
	if !compares {
		e.compare.Configure(nil)
	}
	if !decides {
		e.decider.Stop()
	}
	e.configureRemember(decides)
	if !compares && !decides {
		e.dns.SetNote(nil)
		e.comparing = comparing{}
		return
	}
	asks := decides && slices.ContainsFunc(states, func(st netfilter.PolicyState) bool { return st.Policy.AsksExtensions() })
	if decides && !asks {
		e.decider.AsksNobody()
	}
	if !ok && !asks {
		return // still paused
	}
	c := &compare.Config{Mask: cfg.Settings.ConnMarkMask, Shift: cfg.Settings.ConnMarkShift(), MAC: sniproxy.MACTable()}
	for _, w := range wan {
		if a, err := netip.ParseAddr(w); err == nil {
			c.WAN = append(c.WAN, a.Unmap())
		}
	}
	c.Own = slices.Clone(c.WAN)
	for _, i := range e.liveIfaces() {
		c.Own = append(c.Own, i.Addrs...)
		if clientInterface(cfg.Settings.ClientInterfaces(), i.Name) {
			c.Clients = append(append(c.Clients, i.Prefixes...), i.Prefixes6...)
		}
	}
	was := e.comparing
	e.comparing = comparing{rules: map[int]comparedRules{}, asns: map[int]comparedASN{}}
	dc := &decide.Config{Mask: cfg.Settings.RouteMask(),
		// Half, as the inspector renews an entry of a set only that often.
		Life: time.Duration(cfg.Settings.DomainSetTimeout) * time.Second / 2,
		Ask:  e.asks.Says, Device: e.deviceName}
	pols := make([]config.Policy, len(states))
	for i := range states {
		pols[i] = states[i].Policy
	}
	covers := settings.Covers(cfg, pols)
	rulesOf := map[int]*ruleset.Rules{} // of those that decide by rules
	for i, st := range states {
		p := st.Policy
		cp := compare.Policy{ID: p.ID, Name: p.Name, Whole: len(st.Clients) > 0, QuestionOnly: p.IgnoreCNAME,
			NoIPv6: st.IPv6Mode == netfilter.V6Off, Sniffs: p.Sniffs(), Calls: st.WebRTCMode != netfilter.RTCOff,
			Names: p.HasDomains() || p.HasDrops(), DropNames: len(e.domainSet(p).Drop) > 0, Remembers: p.HasSessions() || st.DropSessions,
			ECH: p.Leak.ECH != "" && p.Leak.ECH != config.ECHRelay, Apps: p.Offered(), Tunnel: st.ActiveTunnel != ""}
		d := dnsinspect.Devices{}
		d.MACs, d.Nets = splitClients(st.Clients)
		d.ExcludeMACs, d.ExcludeNets = splitClients(st.Excluded)
		cp.Devices = d
		// Without a usable device entry the policy applies to no one here.
		if !p.TagOnly() && (len(st.Clients) == 0 || len(d.MACs)+len(d.Nets) > 0) {
			cp.Rules = e.comparedRules(was, p)
			rulesOf[p.ID] = cp.Rules
			cp.Covers = covers[i]
		}
		ordered := cp.Remembers
		if cp.Rules != nil && len(cp.Rules.Extensions()) > 0 {
			cp.Remembers = true // nor can it be told afterwards what a script said
		}
		c.Policies = append(c.Policies, cp)
		var scripts *ruleset.Rules
		if p.AsksExtensions() && cp.Rules != nil {
			r := e.comparing.rules[p.ID]
			if r.scripts == nil {
				r.scripts = scriptsOf(p)
				e.comparing.rules[p.ID] = r
			}
			scripts = r.scripts
		}
		dc.Policies = append(dc.Policies, decide.Policy{ID: p.ID, Rules: cp.Rules, Scripts: scripts, Whole: len(st.Clients) > 0 && !p.HasDestinations(),
			QuestionOnly: p.IgnoreCNAME, NoIPv6: cp.NoIPv6, Remembers: ordered || st.ReverseDNS || e.sharesSessions(p.ID), Mark: cfg.Settings.PolicyMark(p.ID), Holds: e.holds(st), Guard: guardOf(st)})
	}
	candidates := settings.Candidates(cfg, pols, func(id int) *ruleset.Rules { return rulesOf[id] })
	if compares && ok {
		c.Candidates = candidates
		e.compare.Configure(c)
	}
	if decides && (setsOK || asks) {
		dc.Candidates = candidates
		dc.Not, dc.Only = e.notDecided(states, c.WAN), !ok || !setsOK
		e.decider.Configure(dc)
	}
	e.dns.SetNote(func(client netip.Addr, names []string, addrs []net.IP) {
		if compares {
			e.compare.Answer(client, names, addrs)
		}
		if decides {
			e.decider.Answer(names, addrs)
		}
	})
}

// scriptsOf are the extension: rules of a policy, and what it leaves out.
func scriptsOf(p config.Policy) *ruleset.Rules {
	return ruleset.Compile("", slices.DeleteFunc(slices.Clone(p.Domains), func(r string) bool { return !match.IsExtension(r) && !strings.HasPrefix(strings.TrimSpace(r), "!") }), nil, nil, nil)
}

// guardOf says how well a policy protects what it takes.
func guardOf(st netfilter.PolicyState) decide.Guard {
	switch {
	case st.Policy.KillSwitch:
		return decide.KeptBack
	case st.ActiveTunnel != "":
		return decide.Tunnel
	}
	return decide.Open
}

// canDecide: the kernel has what the decide experiment needs. (Without netlink
// each question to a set would start a program while connections wait.)
func (c Caps) canDecide() bool { return c.NFQueue && c.Raw && c.IPSetNetlink }

// configureDecide opens the decide experiment's queue, before the firewall
// rules send connections to it. It returns the queue (0: none), and whether UDP
// too. Sets it needs are added to want.
func (e *Engine) configureDecide(cfg *config.Config, states []netfilter.PolicyState, caps Caps, ips netfilter.IPSet, want map[string]bool, errs *[]string) (queue int, udp bool) {
	e.decides = false
	if len(states) == 0 || !cfg.Experiment(config.FlagDecide, Experimental()).Router {
		return 0, false
	}
	if !caps.canDecide() {
		return 0, false // the page says so
	}
	udp = true
	for _, v6 := range []bool{false, true} {
		if v6 && !(caps.IPv6 && caps.Raw6) {
			continue
		}
		for _, sp := range []netfilter.SetSpec{{Name: netfilter.DecideFlowSet(v6), Timeout: netfilter.QUICFlowTimeout}, {Name: netfilter.AgainSet(v6), Timeout: netfilter.AgainTimeout}} {
			sp.Type, sp.V6, sp.MaxElem = "hash:ip,port,ip", v6, 65536
			if err := ips.Ensure(sp); err != nil {
				logx.Debugf("the decide experiment reads TCP only: %v", err) // a kernel without this set type
				udp = false
				break
			}
			want[sp.Name] = true
		}
	}
	queue = cfg.Settings.DecideQueue()
	if !e.DryRun && e.isDaemon() {
		if err := e.decider.Start(uint16(queue)); err != nil {
			*errs = append(*errs, err.Error())
			return 0, false
		}
	}
	e.decides = true
	e.decidesUDP.Store(udp)
	// Also for one-shot applies (firewall hooks), as for blockdns=1.
	return queue, udp
}

// holds is decide.Policy.Holds: what the firewall gives the policy besides its
// rules: sessions and servers learned from calls, and what is in its sets. They
// may hold addresses learned before the experiment was turned on, and those a
// rule such as !203.0.113.1 leaves out for snake-core only.
func (e *Engine) holds(st netfilter.PolicyState) func(client netip.Addr, mac string, dst netip.Addr, udp bool) bool {
	id := st.Policy.ID
	return func(client netip.Addr, mac string, dst netip.Addr, udp bool) bool {
		addr := dst.String()
		if e.sharedSession(id, client, mac, dst) {
			return true
		}
		if st.WebRTCMode != netfilter.RTCOff || st.Sessions || st.DropSessions {
			if udp && st.WebRTCMode == netfilter.RTCPorts || e.sessionState(id, client.String(), []string{addr}) != "" {
				return true
			}
			if p, ok := e.serverRoute(addr); ok && p == id && udp {
				return true
			}
		}
		p := st.Policy
		return p.HasDomains() && e.ipset().Test(netfilter.SetName(id, netfilter.KindDomain, dst.Is6()), addr) ||
			len(p.ASNs)+len(p.CIDRs) > 0 && e.ipset().Test(netfilter.SetName(id, netfilter.KindNet, dst.Is6()), addr)
	}
}

// sharedSession: the policy has a session of another device for the address that
// counts for this one too.
func (e *Engine) sharedSession(id int, client netip.Addr, mac string, dst netip.Addr) bool {
	var shares []string
	s := &e.sess
	s.mu.Lock()
	for k, se := range s.m {
		if k.Policy == id && len(se.Share) > 0 && k.Addr == dst.String() {
			shares = append(shares, se.Share...)
		}
	}
	s.mu.Unlock()
	return slices.ContainsFunc(shares, func(v string) bool {
		if v == match.ShareGlobal || e.sharedWith(v, client.String()) {
			return true
		}
		is := func(s string) bool { m, err := config.NormalizeMAC(s); return err == nil && m == mac }
		return is(v) || slices.ContainsFunc(e.runtime().Groups, func(g config.Group) bool { return g.Name == v && slices.ContainsFunc(g.MACs, is) })
	})
}

// notDecided is decide.Config.Not: what the chain before the decider's queue
// leaves out (netfilter.Build).
func (e *Engine) notDecided(states []netfilter.PolicyState, wan []netip.Addr) func(client, dst netip.Addr, raw []byte) bool {
	var private []netip.Prefix
	for _, s := range slices.Concat(netfilter.PrivateV4, netfilter.PrivateV6) {
		if p, err := netip.ParsePrefix(s); err == nil {
			private = append(private, p)
		}
	}
	tags := map[int]bool{}
	var flows []int
	for _, st := range states {
		if st.Policy.Enabled && (st.Policy.Offered() || st.KeptFlows) {
			flows = append(flows, st.Policy.ID)
			if t := st.Policy.ClientTag; t != 0 {
				tags[t] = true
			}
		}
	}
	return func(client, dst netip.Addr, raw []byte) bool {
		if slices.Contains(wan, dst) || slices.ContainsFunc(private, func(p netip.Prefix) bool { return p.Contains(dst) }) || tags[packet.DSCP(raw)] {
			return true
		}
		e.mu.Lock()
		on := e.clientFlows
		e.mu.Unlock()
		pk, ok := packet.Parse(raw)
		if !on || !ok {
			return false
		}
		proto := "tcp"
		if pk.UDP {
			proto = "udp"
		}
		return slices.ContainsFunc(flows, func(id int) bool {
			return e.ipset().TestFlow(netfilter.SetName(id, netfilter.KindFlow, dst.Is6()), client, proto, int(pk.SrcPort), dst)
		})
	}
}

// sharesSessions: the policy has sessions for more than the device that caused
// them. They can outlast their rule.
func (e *Engine) sharesSessions(id int) bool {
	s := &e.sess
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, se := range s.m {
		if k.Policy == id && len(se.Share) > 0 {
			return true
		}
	}
	return false
}

// stopCompare turns both experiments off and forgets what they counted.
func (e *Engine) stopCompare() {
	e.dns.SetNote(nil)
	e.compare.Configure(nil)
	e.decider.Stop()
	e.configureRemember(false)
	e.comparing = comparing{}
}

// comparedRules compiles a policy's rules with snake-core's code, or takes
// them from the last apply when they and the ranges of their network numbers
// are the same.
func (e *Engine) comparedRules(was comparing, p config.Policy) *ruleset.Rules {
	prefixes := func(n int) *ruleset.Prefixes {
		if a, ok := e.comparing.asns[n]; ok {
			return a.prefixes
		}
		list := e.netEntriesOf([]int{n}, nil)
		a := comparedASN{hash: maphash.String(compareSeed, strings.Join(list, ","))}
		if old, ok := was.asns[n]; ok && old.hash == a.hash {
			a = old
		} else if len(list) > 0 {
			var all []netip.Prefix
			for _, s := range list {
				if x, err := netip.ParsePrefix(s); err == nil {
					all = append(all, x)
				}
			}
			a.prefixes = ruleset.NewPrefixes(all)
		}
		e.comparing.asns[n] = a
		return a.prefixes
	}
	var ranges []*ruleset.Prefixes
	for _, n := range slices.Concat(p.ASNs, e.domainSet(p).DropASNs) {
		ranges = append(ranges, prefixes(n))
	}
	r := was.rules[p.ID]
	if r.rules == nil || !sameRules(r.domains, p.Domains) || !slices.Equal(r.cidrs, p.CIDRs) || !slices.Equal(r.asns, p.ASNs) || !slices.Equal(r.ranges, ranges) {
		r = comparedRules{domains: p.Domains, cidrs: p.CIDRs, asns: p.ASNs, ranges: ranges, rules: ruleset.Compile("", p.Domains, p.ASNs, p.CIDRs, prefixes)}
	}
	e.comparing.rules[p.ID] = r
	return r.rules
}

// clientInterface: one of the iptables -i patterns names the interface.
func clientInterface(patterns []string, name string) bool {
	return slices.ContainsFunc(patterns, func(p string) bool {
		if s, any := strings.CutSuffix(p, "+"); any {
			return strings.HasPrefix(name, s)
		}
		return p == name
	})
}

// compareNow compares the connections that are new in the kernel's table.
func (e *Engine) compareNow() {
	if !e.compare.On() {
		return
	}
	if f, ok := e.conntrackTable(); ok {
		defer f.Close()
		e.compare.Scan(f)
	}
}
