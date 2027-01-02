package engine

import (
	"errors"
	"net/netip"

	"github.com/irisariuan/snake-hiss/ruleset"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/inspect"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/sniproxy"
)

// SendAgain sends a request that a person wrote in the name of the device
// that made the one it came from, the way the device's own would go now.
func (e *Engine) SendAgain(d inspect.Draft) (uint64, error) { return e.mitm.Send(d, e.sni.Again) }

var (
	errDoHServer  = errors.New("this is a DNS server that Snake blocks (DoH)")
	errSetUnknown = errors.New("it cannot be told now which policy this site goes by: try again")
)

// kernelPolicies are the policies that connections go by, in their order
// (netfilter.Build), for the requests that a person sends again and those of
// extensions.
func (e *Engine) kernelPolicies(cfg *config.Config, states []netfilter.PolicyState) []sniproxy.Policy {
	if _, on := mitmScope(cfg); !on && len(cfg.Extensions) == 0 {
		return nil
	}
	decides := cfg.Experiment(config.FlagDecide, Experimental()).Router
	out := []sniproxy.Policy{} // not nil: they are in force, also when there are none
	if cfg.Settings.BlockDoH == config.BlockAlways {
		out = append(out, sniproxy.Policy{Claims: func(_, dst netip.Addr) (_, _ bool, err error) { return false, false, e.dohServer(dst) }})
	}
	for _, st := range states {
		p := st.Policy
		if !p.Enabled || p.TagOnly() {
			continue
		}
		sp := sniproxy.Policy{ID: p.ID, Name: p.Name, Mark: cfg.Settings.PolicyMark(p.ID), Set: e.domainSet(p), DNSServer: p.Leak.DNSServer,
			V6Block: st.IPv6Mode == netfilter.V6Block, V6Off: st.IPv6Mode == netfilter.V6Off}
		if p.Leak.Encrypted() {
			id := p.ID
			sp.DNSForwarder = func() string { return e.fwd.Endpoint(id) }
		}
		if st.Sessions || st.DropSessions {
			id := p.ID
			sp.Route = func(client, dst netip.Addr, rule, name string) (string, error) {
				return e.RouteAction(id, client.String(), []string{dst.String()}, rule, name, name)
			}
			sp.Acts = func(client, dst netip.Addr, name string) bool {
				return e.acts(id, client.Unmap().String(), dst.Unmap().String(), name)
			}
		}
		for _, l := range st.Leads {
			sp.Leads = append(sp.Leads, l.From)
		}
		sp.MACs, sp.Nets = splitClients(st.Clients)
		sp.ExcludeMACs, sp.ExcludeNets = splitClients(st.Excluded)
		if len(st.Clients) > 0 && len(sp.MACs)+len(sp.Nets) == 0 {
			continue // no usable device entry: the policy applies to no one here
		}
		sp.Whole, sp.Guard = len(st.Clients) > 0 && !p.HasDestinations(), int(guardOf(st))
		if decides && p.AsksExtensions() {
			rules := scriptsOf(p)
			sp.Script = func(name string, dst netip.Addr) (perhaps, blocks bool) {
				a := ruleset.Match(p.ID, []*ruleset.Rules{rules}, ruleset.Flow{Names: []string{name}, Dst: dst})
				return a.Unsure != "" || a.What == ruleset.Route, a.What == ruleset.Drop
			}
		}
		noDoH := cfg.Settings.DoHBlocked(p)
		sp.Claims = func(client, dst netip.Addr) (takes, blocks bool, err error) {
			if noDoH {
				if err := e.dohServer(dst); err != nil {
					return false, false, err
				}
			}
			takes = sp.Whole
			var route, drop []string
			if p.HasDomains() {
				route = append(route, netfilter.KindDomain)
			}
			if len(p.ASNs)+len(p.CIDRs) > 0 {
				route = append(route, netfilter.KindNet)
			}
			if st.Drops {
				drop = append(drop, netfilter.KindDrop, netfilter.KindDropNet)
			}
			if st.Holds {
				drop = append(drop, netfilter.KindHold, netfilter.KindHoldNet)
			}
			v6, addr := dst.Is6(), dst.String()
			in := func(kinds []string) bool {
				for _, k := range kinds {
					yes, failed := e.ipset().In(netfilter.SetName(p.ID, k, v6), addr)
					if failed != nil {
						err = errSetUnknown
					}
					if yes {
						return true
					}
				}
				return false
			}
			blocks = in(drop)
			if !(v6 && sp.V6Off) { // that one leaves IPv6 alone
				takes = in(route) || takes
			}
			for _, s := range e.Sessions(p.ID) {
				// Also one that is shared, whoever it is shared with: rather
				// through the tunnel than past it.
				// And all of them for an extension, which is no device.
				if s.Addr != addr || s.Client != client.String() && len(s.Share) == 0 && client.IsValid() {
					continue
				}
				if s.Source == SessionDrop {
					blocks = true
				} else {
					takes = true
				}
			}
			return takes, blocks, err
		}
		out = append(out, sp)
	}
	return out
}

// dohServer says so when dst is one of the DNS servers that are blocked.
func (e *Engine) dohServer(dst netip.Addr) error {
	set := netfilter.DoHSet4
	if dst.Is6() {
		set = netfilter.DoHSet6
	}
	switch yes, err := e.ipset().In(set, dst.String()); {
	case err != nil:
		return errSetUnknown
	case yes:
		return errDoHServer
	}
	return nil
}
