package engine

import (
	"net/netip"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/inspect"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/sniproxy"
)

// SendAgain sends a request that a person wrote in the name of the device
// that made the one it came from, the way the device's own would go now.
func (e *Engine) SendAgain(d inspect.Draft) (uint64, error) { return e.mitm.Send(d, e.sni.Again) }

// kernelPolicies are the policies by which the kernel routes and blocks, in
// their order (netfilter.Build), for the requests that a person sends again.
func (e *Engine) kernelPolicies(cfg *config.Config, states []netfilter.PolicyState) []sniproxy.Policy {
	if _, on := mitmScope(cfg); !on {
		return nil
	}
	var out []sniproxy.Policy
	for _, st := range states {
		p := st.Policy
		if !p.Enabled || p.TagOnly() {
			continue
		}
		sp := sniproxy.Policy{ID: p.ID, Name: p.Name, Mark: cfg.Settings.PolicyMark(p.ID), DNSServer: p.Leak.DNSServer,
			V6Block: st.IPv6Mode == netfilter.V6Block, V6Off: st.IPv6Mode == netfilter.V6Off}
		if p.Leak.Encrypted() {
			id := p.ID
			sp.DNSForwarder = func() string { return e.fwd.Endpoint(id) }
		}
		sp.MACs, sp.Nets = splitClients(st.Clients)
		sp.ExcludeMACs, sp.ExcludeNets = splitClients(st.Excluded)
		if len(st.Clients) > 0 && len(sp.MACs)+len(sp.Nets) == 0 {
			continue // no usable device entry: the policy applies to no one here
		}
		whole := !p.HasDestinations() && len(p.Devices) > 0
		sp.Claims = func(client, dst netip.Addr) (takes, blocks bool) {
			v6, addr := dst.Is6(), dst.String()
			in := func(kinds ...string) bool {
				for _, k := range kinds {
					if e.ipset().Test(netfilter.SetName(p.ID, k, v6), addr) {
						return true
					}
				}
				return false
			}
			blocks = st.Drops && in(netfilter.KindDrop, netfilter.KindDropNet) || st.Holds && in(netfilter.KindHold, netfilter.KindHoldNet)
			takes = whole || in(netfilter.KindDomain, netfilter.KindNet)
			for _, s := range e.Sessions(p.ID) {
				// Also one that is shared, whoever it is shared with: rather
				// through the tunnel than past it.
				if s.Addr != addr || s.Client != client.String() && len(s.Share) == 0 {
					continue
				}
				if s.Source == SessionDrop {
					blocks = true
				} else {
					takes = true
				}
			}
			// What leaves IPv6 alone does not route it.
			return takes && !(v6 && sp.V6Off), blocks
		}
		out = append(out, sp)
	}
	return out
}
