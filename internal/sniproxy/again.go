package sniproxy

import (
	"context"
	"fmt"
	"net"
	"net/netip"

	"github.com/irisariuan/snake-core/shared/match"

	"github.com/irisariuan/snake/internal/mitm"
)

// Again is the way that a new connection of a device to a site at dst goes,
// for a request that a person sends in its name. mac is what the device had
// when it made the request ("": not known): it may have gone since. An error
// says why the connection is not to be made.
//
// A device looks the name up first, which puts the site's address in the sets
// of all policies with a rule for the name, and the kernel goes by those. Here
// nothing is looked up, so the rules are asked for the name as well. Nothing
// is learned from it. (A rule that only the name's CNAME matches counts while
// the address is in its set.)
func (p *Proxy) Again(client netip.Addr, mac string, dst netip.AddrPort, name string) (mitm.Route, error) {
	client = client.Unmap()
	dst = netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
	v6 := dst.Addr().Is6()
	var by Policy // the first that takes it
	routed, asked, named := false, false, false
	for _, pol := range p.applicableTo(p.kernel.Load(), client, mac) {
		led := false
		takes, blocks, err := pol.Claims(client, dst.Addr())
		if err != nil {
			return mitm.Route{}, err
		}
		if pol.Set != nil {
			res := pol.Set.MatchAny(name)
			// As the DNS inspector: the first policy with a rule for the name
			// says whether a lookup leads elsewhere. Also where an if: rule
			// might keep it from that: rather not sent than to the old place.
			if res.Matched && !named {
				named = true
				_, led = pol.Set.Redirect(name, netip.Addr{})
			}
			switch {
			case !res.Matched:
			case res.Drop:
				blocks = true
			case !res.Route:
				takes = true
			case !asked && pol.Route != nil: // as the DNS inspector: the first policy's
				asked = true
				act, err := pol.Route(client, dst.Addr(), res.Rule, name)
				if err != nil {
					return mitm.Route{}, err
				}
				takes, blocks = takes || act == match.ActRoute, blocks || act == match.ActDrop
			}
		}
		if blocks {
			return mitm.Route{}, fmt.Errorf("the policy %q blocks this site", pol.Name)
		}
		if led {
			return mitm.Route{}, fmt.Errorf("the policy %q redirects this address", pol.Name)
		}
		// What leaves IPv6 alone does not route it.
		if takes && !routed && !(v6 && pol.V6Off) {
			by, routed = pol, true
		}
	}
	for _, from := range by.Leads {
		if from.Contains(dst.Addr()) {
			return mitm.Route{}, fmt.Errorf("the policy %q redirects this address", by.Name)
		}
	}
	d := decision{pol: by, routed: routed}
	r := mitm.Route{Policy: by.ID, DNS: p.mitmDNS(by, routed), Done: func() {},
		Dial: func(ctx context.Context) (net.Conn, error) { return p.dialSite(ctx, d, name, dst) }}
	if routed {
		p.open(by.ID, 1)
		r.Done = func() { p.open(by.ID, -1) }
	}
	return r, nil
}
