package engine

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	shared "github.com/irisariuan/snake-core/shared/config"

	"github.com/irisariuan/snake-hiss/sitelist"
	"github.com/irisariuan/snake/internal/compare"
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/decide"
	"github.com/irisariuan/snake/internal/fwnet"
	"github.com/irisariuan/snake/internal/inspect"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/mitm"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/portal"
	"github.com/irisariuan/snake/internal/sniproxy"
	"github.com/irisariuan/snake/internal/system"
)

// Experimental reports whether this build runs experiments (a build from
// the experiment branch, or a development build).
func Experimental() bool { return config.ExperimentalVersion(Version) }

// Available reports whether this build runs an experiment: every one in
// an experimental build, the released ones in a release.
func Available(flag string) bool { return config.FlagAvailable(flag, Experimental()) }

// ExperimentsInfo is what the UI needs to show the Experiments section.
type ExperimentsInfo struct {
	// Available: this build runs the mitm experiment (an experimental
	// build, or a release since the experiment was released).
	Available bool `json:"available"`
	// Experimental: an experimental build, which also runs experiments
	// that are not released yet. A release lists those but ignores how
	// they are set.
	Experimental bool              `json:"experimental"`
	Version      string            `json:"version"`
	Flags        []config.Flag     `json:"flags"`
	Networks     []fwnet.Network   `json:"networks"`
	MITM         *mitm.Stats       `json:"mitm,omitempty"`
	Portal       *PortalInfo       `json:"portal,omitempty"`
	Helper       *HelperInfo       `json:"helper,omitempty"`
	Content      *inspect.Counters `json:"content,omitempty"`
	Compare      *compare.Stats    `json:"compare,omitempty"` // while it is on
	Decide       *decide.Stats     `json:"decide,omitempty"`  // while it is on
	// CanDecide: this router's kernel has what the decide experiment needs.
	CanDecide bool        `json:"can_decide"`
	Manage    *ManageInfo `json:"manage,omitempty"` // while it is on
	Sync      *SyncInfo   `json:"sync,omitempty"`   // while it is on
}

// Networks lists the router's client networks.
func (e *Engine) Networks() []fwnet.Network {
	nv := system.NVRAM{R: e.R}
	return fwnet.List(nv.Get, e.liveIfaces())
}

// Experiments returns the experiments' state.
func (e *Engine) Experiments() ExperimentsInfo {
	in := ExperimentsInfo{Available: Available(config.FlagMITM), Experimental: Experimental(), Version: Version, Flags: e.shownFlags(), Networks: e.Networks()}
	if in.Available {
		e.mitm.LoadExisting()
		st := e.mitm.Stats()
		in.MITM = &st
		in.Portal = e.portalInfo()
		in.Helper = e.helperInfo()
		cs := inspect.Stats(e.Hub())
		in.Content = &cs
	}
	in.Compare = e.compare.Stats()
	in.Decide = e.decider.Stats()
	in.Manage = e.Manage()
	in.Sync = e.Sync()
	e.mu.Lock()
	in.CanDecide = e.caps.canDecide()
	e.mu.Unlock()
	return in
}

// MITM returns the mitm experiment's proxy.
func (e *Engine) MITM() *mitm.Proxy { return e.mitm }

// mitmScope returns the mitm experiment's flag if it is in use: on
// somewhere, with sites to intercept.
func mitmScope(cfg *config.Config) (config.FlagScope, bool) {
	sc := cfg.Experiment(config.FlagMITM, Experimental())
	return sc, sc.Any() && cfg.Intercepts()
}

// mitmIfaces are the networks whose HTTPS must reach the SNI proxy for
// the mitm experiment although no policy sniffs there: the networks the
// flag names (every client network when it is on for the whole router
// is NOT implied: "whole router" means every client the proxy already
// sees). Only bridges that are up are returned.
func mitmIfaces(cfg *config.Config, live []fwnet.Iface) []string {
	sc, on := mitmScope(cfg)
	if !on {
		return nil
	}
	var out []string
	for _, n := range sc.Networks {
		for _, i := range live {
			if i.Name == n {
				out = append(out, n)
				break
			}
		}
	}
	return out
}

// wholeIfaces are those of the experiment's networks whose whole HTTPS goes to the
// proxy: none when policies only open sites by themselves (config.LedLines), which
// have rules of their own.
func wholeIfaces(cfg *config.Config, ifaces []string) []string {
	if !cfg.HasSites() {
		return nil
	}
	return ifaces
}

// plainRest reports whether the list for no policy counts for http:// pages,
// and whether for more than whole networks.
func plainRest(cfg *config.Config) (on, sniffed bool) {
	sc, on := mitmScope(cfg)
	on = on && len(cfg.MITM.Domains)+len(cfg.MITM.SiteRules) > 0
	return on, on && (sc.Router || len(sc.Policies) > 0)
}

// takenScope reports whether the HTTPS connections that a policy claims go to the
// SNI proxy: the experiment is on for it or for some networks, and its list has
// sites. A policy that an app's pick of a tunnel makes has no list.
func takenScope(cfg *config.Config, p config.Policy) bool {
	if !cfg.InterceptsFor(p) {
		return false
	}
	sc, on := mitmScope(cfg)
	return on && (sc.ForPolicy(p.ID) || len(sc.Networks) > 0)
}

// takenPolicies returns these policies for the proxy, and notes the port and the
// networks in the states. ifaces: the experiment's networks that are up.
func (e *Engine) takenPolicies(cfg *config.Config, states []netfilter.PolicyState, ifaces []string, errs *[]string) []sniproxy.Taken {
	sc, _ := mitmScope(cfg)
	var out []sniproxy.Taken
	for i := range states {
		st := &states[i]
		all := sc.ForPolicy(st.Policy.ID)
		if !takenScope(cfg, st.Policy) || !all && len(ifaces) == 0 {
			continue
		}
		port := cfg.Settings.InterceptPort(st.Policy.ID)
		if what := cfg.UsesPort(port); what != "" { // never in the way of it
			*errs = append(*errs, fmt.Sprintf("policy %s: sites are not intercepted: port %d is used by %s", st.Policy.Name, port, what))
			continue
		}
		if st.TakenPort = port; !all {
			st.TakenIfaces = ifaces
		}
		sp := e.wayOf(cfg, *st)
		sp.MACs, sp.Nets = splitClients(st.Clients)
		sp.ExcludeMACs, sp.ExcludeNets = splitClients(st.Excluded)
		out = append(out, sniproxy.Taken{Policy: sp, Port: st.TakenPort})
	}
	return out
}

// configureMITM applies the mitm experiment's flag and settings. It runs
// with every apply, before the SNI proxy is configured, and reports
// whether the experiment can intercept (it is on and has its authority).
func (e *Engine) configureMITM(cfg *config.Config, live []fwnet.Iface) bool {
	sc, on := mitmScope(cfg)
	c := mitm.Config{Enabled: on}
	for _, p := range cfg.Policies {
		if p.Enabled && p.Vars != nil {
			if c.Vars == nil {
				c.Vars = map[int]bool{}
			}
			c.Vars[p.ID] = true
		}
	}
	if c.Enabled {
		c.Sites = cfg.MITM.SiteLines()
		c.Lists, c.Named, c.Hiss = map[int][]string{}, map[int][]string{}, map[int]mitm.Tab{}
		for _, p := range cfg.Policies {
			if !p.Enabled {
				continue
			}
			if texts := cfg.TabTexts(p); len(texts) > 0 {
				tab := mitm.Tab{Text: texts, Rules: p.StarTexts, Auto: cfg.LedLines(p) != nil}
				if slices.ContainsFunc(texts, func(t string) bool { return strings.Contains(t, "use") }) {
					tab.Extensions = slices.Clone(cfg.Extensions)
				}
				c.Hiss[p.ID] = tab
				continue
			}
			lines := cfg.SiteLines(p)
			if len(lines) > 0 {
				c.Lists[p.ID] = lines
			}
			if sitelist.HasNamed(lines) {
				c.Named[p.ID] = cfg.NamedSites(p)
			}
			if lines := cfg.LedLines(p); lines != nil {
				c.Lists[shared.Led(p.ID)] = lines
			}
		}
		c.MaxConns = cfg.MITM.Max()
		c.Plain, c.AsSent = !cfg.MITM.ECHOnly, cfg.MITM.ECHAsSent
		c.BlockRefused = cfg.MITM.BlockRefused
		c.Router = sc.Router
		c.Policies = map[int]bool{}
		for _, id := range sc.Policies {
			c.Policies[id] = true
		}
		c.Nets = fwnet.Prefixes(sc.Networks, live)
		for _, p := range cfg.Policies {
			if rs := e.redirectsOf(p); p.Enabled && len(rs) > 0 {
				c.Redirects = append(c.Redirects, fmt.Sprintf("%d %q", p.ID, rs))
			}
		}
	}
	// An error (no authority could be created) is kept in the proxy's
	// stats; nothing is intercepted then.
	return e.mitm.Configure(c) == nil && on
}

// liveIfaces returns the system's interfaces (a test hook replaces it).
func (e *Engine) liveIfaces() []fwnet.Iface {
	if e.ifaces != nil {
		return e.ifaces()
	}
	return fwnet.Live()
}

// PortalInfo is the join page's state for the UI.
type PortalInfo struct {
	portal.Stats
	// URLs are the page's addresses, one per network it is shown on.
	URLs []PortalURL `json:"urls,omitempty"`
}

// PortalURL is the join page's address on one network.
type PortalURL struct {
	Network string `json:"network"`
	URL     string `json:"url"`
}

// Portal returns the mitm experiment's join page.
func (e *Engine) Portal() *portal.Server { return e.portal }

func (e *Engine) portalInfo() *PortalInfo {
	in := &PortalInfo{Stats: e.portal.Stats()}
	cfg := e.runtime()
	port := cfg.Settings.PortalPort()
	live := e.liveIfaces()
	for _, n := range mitmIfaces(cfg, live) {
		for _, i := range live {
			if i.Name != n || len(i.Addrs) == 0 {
				continue
			}
			in.URLs = append(in.URLs, PortalURL{Network: n, URL: "http://" + netip.AddrPortFrom(i.Addrs[0], uint16(port)).String() + "/"})
		}
	}
	return in
}

// configurePortal starts or stops the join page and returns what the
// firewall needs: the page's port and the networks whose plain HTTP goes
// there. It is shown on the networks the mitm experiment redirects to the
// proxy (sniIfaces: empty unless the experiment can intercept), unless
// it is turned off.
func (e *Engine) configurePortal(cfg *config.Config, sniPort int, sniIfaces []string) (int, []string) {
	port := cfg.Settings.PortalPort()
	want := sniPort > 0 && len(sniIfaces) > 0 && !cfg.MITM.PortalOff
	if e.DryRun {
		if !want {
			return 0, nil
		}
		return port, sniIfaces // show the rules in plans
	}
	if !e.isDaemon() {
		return 0, nil
	}
	if !want {
		e.portal.Stop()
		return 0, nil
	}
	e.portalOnce.Do(func() {
		e.portal.Pass = e.portalPass
		e.portal.Reset = e.portalReset
		e.portal.Strict = e.portalStrict
		// A device seen using an intercepted connection trusts the
		// authority: no window for it.
		e.mitm.OnTrust(func(ip netip.Addr) {
			if e.portal.Running() {
				e.portal.Trusted(ip)
			}
		})
	})
	if err := e.portal.Start(port); err != nil {
		// Without the page nothing may be redirected to it.
		logx.Warnf("join page: %v (devices are not shown it)", err)
		return 0, nil
	}
	return port, sniIfaces
}

// portalPass lets a client address past the join page's redirect (and,
// on a network that requires the certificate, onto the internet).
func (e *Engine) portalPass(ip netip.Addr, ttl time.Duration) error {
	secs := int((ttl + time.Second - 1) / time.Second)
	if secs < 0 {
		secs = 0
	}
	if err := e.ipset().AddTimeout(netfilter.PortalSet(ip.Is6()), ip.String(), secs); err != nil {
		return err
	}
	if e.portalStrict(ip) {
		mac := strings.ToLower(sniproxy.MAC(ip))
		e.mu.Lock()
		if e.strictPassed == nil {
			e.strictPassed = map[netip.Addr]string{}
		}
		e.strictPassed[ip] = mac
		e.mu.Unlock()
	}
	return nil
}

// portalReset empties the join page's firewall sets.
func (e *Engine) portalReset() error {
	e.mu.Lock()
	e.strictPassed = nil
	e.mu.Unlock()
	ips := e.ipset()
	_ = ips.Flush(netfilter.PortalSet6)
	return ips.Flush(netfilter.PortalSet4)
}

// strictOn reports whether a network requires the certificate.
func (e *Engine) strictOn() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.strictNames) > 0
}

// portalStrict reports whether a client address is on a network that
// requires the certificate.
func (e *Engine) portalStrict(ip netip.Addr) bool {
	ip = ip.Unmap()
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, p := range e.strictNets {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// configureStrict works out the networks that require the certificate:
// those of the join page's networks listed in mitm.strict_networks. The
// firewall's set is emptied when the list changes (and when the daemon
// starts), so an address let through under other rules, a "Not now" for
// example, does not stay through.
func (e *Engine) configureStrict(cfg *config.Config, portalIfaces []string, caps Caps) []string {
	var names []string
	for _, n := range portalIfaces {
		if cfg.MITM.Strict(n) {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	if e.DryRun {
		return names
	}
	var nets []netip.Prefix
	for _, i := range e.liveIfaces() {
		for _, n := range names {
			if i.Name == n {
				nets = append(nets, i.Prefixes...)
				nets = append(nets, i.Prefixes6...)
			}
		}
	}
	key := strings.Join(names, ",")
	e.mu.Lock()
	changed := e.strictKey != "set:"+key
	e.strictKey = "set:" + key
	e.strictNames, e.strictNets = names, nets
	e.mu.Unlock()
	if changed && len(portalIfaces) > 0 {
		_ = e.portalReset()
	}
	if len(names) > 0 {
		e.sniHeartbeat(caps) // the IPv6 heartbeat set too, before the rules
		e.strictSync()
	}
	return names
}

// strictSync keeps the firewall's set in step with the devices on the
// networks that require the certificate: every address (IPv4 and IPv6) of
// a device that trusts the authority is let through, and an address this
// process let through is taken out again when another device has it. The
// join page itself only ever sees the one address a device talks to it
// from. It runs with the heartbeat.
func (e *Engine) strictSync() {
	e.mu.Lock()
	names := e.strictNames
	e.mu.Unlock()
	if len(names) == 0 || e.DryRun || !e.portal.Running() {
		return
	}
	idx := map[int]bool{}
	for _, n := range names {
		if i, err := net.InterfaceByName(n); err == nil {
			idx[i.Index] = true
		}
	}
	neigh := e.neighbors
	if neigh == nil {
		neigh = sniproxy.Neighbors
	}
	list, err := neigh()
	if err != nil {
		return
	}
	var add, del []netip.Addr
	e.mu.Lock()
	if e.strictPassed == nil {
		e.strictPassed = map[netip.Addr]string{}
	}
	for _, n := range list {
		if !idx[n.Ifindex] || n.Stale || n.IP.IsLinkLocalUnicast() || n.IP.IsMulticast() {
			continue
		}
		mac := strings.ToLower(n.MAC)
		had, in := e.strictPassed[n.IP]
		switch {
		case e.portal.EnrolledMAC(mac):
			if !in || had != mac {
				add = append(add, n.IP)
				e.strictPassed[n.IP] = mac
			}
		case in:
			del = append(del, n.IP)
			delete(e.strictPassed, n.IP)
		}
	}
	e.mu.Unlock()
	ips := e.ipset()
	for _, ip := range del {
		_ = ips.Del(netfilter.PortalSet(ip.Is6()), []string{ip.String()})
	}
	for _, ip := range add {
		if err := ips.AddTimeout(netfilter.PortalSet(ip.Is6()), ip.String(), 0); err != nil {
			e.mu.Lock()
			delete(e.strictPassed, ip)
			e.mu.Unlock()
		}
	}
}

// Hub returns the live viewer's event hub.
func (e *Engine) Hub() *inspect.Hub { return e.mitm.Hub() }

// TookRequest is mitm.Proxy.Took.
func (e *Engine) TookRequest(id uint64) (policy, content int, ok bool) {
	return e.mitm.Took(id, e.sni.ContentPolicy)
}

// contentPolicies returns the policies with content rules, in policy
// order, with the clients they apply to: what the SNI proxy resolves a
// device's content rules from, the same way as its domain rules. Content
// rules act on connections the mitm experiment intercepts, so there are
// none unless it is in use.
func (e *Engine) contentPolicies(cfg *config.Config, states []netfilter.PolicyState, caps Caps) []sniproxy.Policy {
	if _, on := mitmScope(cfg); !on {
		return nil
	}
	var out []sniproxy.Policy
	for _, st := range states {
		p := st.Policy
		if !p.Enabled || !p.HasContent() {
			continue
		}
		set := inspect.Compile(p.ID, p.Name, p.Content)
		if set == nil {
			continue
		}
		sp := sniproxy.Policy{ID: p.ID, Name: p.Name, Content: set}
		sp.MACs, sp.Nets = splitClients(st.Clients)
		sp.ExcludeMACs, sp.ExcludeNets = splitClients(st.Excluded)
		if len(st.Clients) > 0 && len(sp.MACs)+len(sp.Nets) == 0 {
			continue // no usable device entry: the policy applies to no one here
		}
		// "route": the site's address joins the policy's domain sets, as
		// when one of its domain rules matches a server name.
		if len(p.Tunnels) > 0 {
			set4 := netfilter.SetName(p.ID, netfilter.KindDomain, false)
			set6 := ""
			if caps.IPv6 && st.IPv6Mode != netfilter.V6Off {
				set6 = netfilter.SetName(p.ID, netfilter.KindDomain, true)
			}
			set.Learn = func(dst netip.Addr) {
				dst = dst.Unmap()
				name := set4
				if dst.Is6() {
					name = set6
				}
				if name == "" {
					return
				}
				if err := e.ipset().AddMany(name, []string{dst.String()}); err != nil {
					logx.Debugf("content rule: add %s to %s: %v", dst, name, err)
				}
			}
		}
		out = append(out, sp)
	}
	return out
}

// shownFlags are the flags for the page: one that is not ready only where it
// was turned on in the settings file.
func (e *Engine) shownFlags() []config.Flag {
	cfg := e.runtime()
	return slices.DeleteFunc(slices.Clone(config.Flags), func(f config.Flag) bool {
		return f.Hidden && (cfg == nil || !cfg.Experiment(f.Name, Experimental()).Any())
	})
}
