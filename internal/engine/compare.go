package engine

import (
	"hash/maphash"
	"net/netip"
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/shared/ruleset"
	"github.com/irisariuan/snake/internal/compare"
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/dnsinspect"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/sniproxy"
)

// comparing is what the compare experiment keeps between applies (held under
// applyMu): compiling long rule lists takes a while on a router.
type comparing struct {
	rules map[int]comparedRules
	asns  map[int]comparedASN
}

type comparedRules struct {
	domains, cidrs []string
	asns           []int
	ranges         []*ruleset.Prefixes // of the network numbers when compiled
	rules          *ruleset.Rules
}

type comparedASN struct {
	hash     uint64
	prefixes *ruleset.Prefixes // nil: not fetched yet
}

var compareSeed = maphash.MakeSeed()

// configureCompare gives the compare experiment what this apply put in force,
// or turns it off. It runs after the firewall rules are in, or failed to go in
// (ok false): then nothing is compared, as it is not known which are in force.
func (e *Engine) configureCompare(cfg *config.Config, states []netfilter.PolicyState, wan []string, ok bool) {
	if e.DryRun || !e.isDaemon() {
		return
	}
	if !cfg.Experiment(config.FlagCompare, Experimental()).Router {
		e.stopCompare()
		return
	}
	if !ok {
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
	for _, st := range states {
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
		}
		c.Policies = append(c.Policies, cp)
	}
	e.compare.Configure(c)
	e.dns.SetNote(e.compare.Answer)
}

// stopCompare turns the comparison off and forgets what it counted.
func (e *Engine) stopCompare() {
	e.dns.SetNote(nil)
	e.compare.Configure(nil)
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
