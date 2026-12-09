package engine

import (
	"net/netip"
	"time"

	"github.com/irisariuan/snake/internal/config"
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

// ExperimentsInfo is what the UI needs to show the Experiments section.
type ExperimentsInfo struct {
	// Available: this build runs experiments. A stable build lists the
	// flags it knows but ignores how they are set.
	Available bool              `json:"available"`
	Version   string            `json:"version"`
	Flags     []config.Flag     `json:"flags"`
	Networks  []fwnet.Network   `json:"networks"`
	MITM      *mitm.Stats       `json:"mitm,omitempty"`
	Portal    *PortalInfo       `json:"portal,omitempty"`
	Content   *inspect.Counters `json:"content,omitempty"`
}

// Networks lists the router's client networks.
func (e *Engine) Networks() []fwnet.Network {
	nv := system.NVRAM{R: e.R}
	return fwnet.List(nv.Get, e.liveIfaces())
}

// Experiments returns the experiments' state.
func (e *Engine) Experiments() ExperimentsInfo {
	in := ExperimentsInfo{Available: Experimental(), Version: Version, Flags: config.Flags, Networks: e.Networks()}
	if in.Available {
		e.mitm.LoadExisting()
		st := e.mitm.Stats()
		in.MITM = &st
		in.Portal = e.portalInfo()
		cs := e.Hub().Stats()
		in.Content = &cs
	}
	return in
}

// MITM returns the mitm experiment's proxy.
func (e *Engine) MITM() *mitm.Proxy { return e.mitm }

// mitmScope returns the mitm experiment's flag if it is in use: on
// somewhere, with domains to intercept.
func mitmScope(cfg *config.Config) (config.FlagScope, bool) {
	sc := cfg.Experiment(config.FlagMITM, Experimental())
	return sc, sc.Any() && config.MITMIncludes(cfg.MITM.Domains)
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

// configureMITM applies the mitm experiment's flag and settings. It runs
// with every apply, before the SNI proxy is configured, and reports
// whether the experiment can intercept (it is on and has its authority).
func (e *Engine) configureMITM(cfg *config.Config, live []fwnet.Iface) bool {
	sc, on := mitmScope(cfg)
	c := mitm.Config{Enabled: on}
	if c.Enabled {
		c.Domains = append([]string(nil), cfg.MITM.Domains...)
		c.MaxConns = cfg.MITM.Max()
		c.Plain = !cfg.MITM.ECHOnly
		c.Router = sc.Router
		c.Policies = map[int]bool{}
		for _, id := range sc.Policies {
			c.Policies[id] = true
		}
		c.Nets = fwnet.Prefixes(sc.Networks, live)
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
	cfg := e.Config()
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
		e.portal.Reset = func() error {
			ips := e.ipset()
			_ = ips.Flush(netfilter.PortalSet6)
			return ips.Flush(netfilter.PortalSet4)
		}
		// A device seen using an intercepted connection trusts the
		// authority: no window for it.
		e.mitm.OnTrust = func(ip netip.Addr) {
			if e.portal.Running() {
				e.portal.Trusted(ip)
			}
		}
	})
	if err := e.portal.Start(port); err != nil {
		// Without the page nothing may be redirected to it.
		logx.Warnf("join page: %v (devices are not shown it)", err)
		return 0, nil
	}
	return port, sniIfaces
}

// portalPass lets a client address past the join page's redirect.
func (e *Engine) portalPass(ip netip.Addr, ttl time.Duration) error {
	secs := int((ttl + time.Second - 1) / time.Second)
	if secs < 0 {
		secs = 0
	}
	return e.ipset().AddTimeout(netfilter.PortalSet(ip.Is6()), ip.String(), secs)
}

// Hub returns the live viewer's event hub.
func (e *Engine) Hub() *inspect.Hub { return e.mitm.Hub }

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
