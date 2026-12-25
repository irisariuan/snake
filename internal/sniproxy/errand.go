package sniproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/irisariuan/snake-core/shared/match"
)

// Errand opens a connection to port 443 of a site for an extension, which is
// no device. It goes by all policies that name what they take, whichever
// devices they are for: rather through a tunnel that some device needs for the
// site than past it. Policies that take all of a device say nothing about
// sites, so they do not count. may refuses addresses.
func (p *Proxy) Errand(ctx context.Context, site string, may func(netip.Addr) error) (net.Conn, error) {
	kernel := p.kernel.Load()
	if kernel == nil {
		return nil, errors.New("nothing is routed at the moment")
	}
	var pols []Policy
	for _, pol := range *kernel {
		if pol.Whole {
			continue
		}
		pol.MACs, pol.Nets, pol.ExcludeMACs, pol.ExcludeNets = nil, nil, nil, nil
		if pol.Route != nil { // by what a device did before
			pol.Route = func(_, _ netip.Addr, _, _ string) (string, error) { return match.ActRoute, nil }
		}
		pols = append(pols, pol)
	}
	// The site's address is looked up as its policy says.
	var by Policy
	for _, pol := range pols {
		if pol.Set != nil {
			if res := pol.Set.MatchAny(site); res.Matched && !res.Drop {
				by = pol
				break
			}
		}
	}
	lookup := p.lookupV4
	if lookup == nil {
		lookup = p.resolveV4
	}
	addrs, err := lookup(ctx, by, site)
	if err != nil {
		return nil, err
	}
	for i, a := range addrs {
		if i == 3 {
			break
		}
		var c net.Conn
		if c, err = p.errand(ctx, pols, site, a, may); err == nil || ctx.Err() != nil {
			return c, err
		}
	}
	return nil, err
}

func (p *Proxy) errand(ctx context.Context, pols []Policy, site string, a netip.Addr, may func(netip.Addr) error) (net.Conn, error) {
	if err := may(a); err != nil {
		return nil, err
	}
	dst := netip.AddrPortFrom(a, 443)
	r, d, err := p.again(pols, netip.Addr{}, dst, site, false)
	if err != nil {
		return nil, err
	}
	r.Done()
	// No extension is asked about what one does. It counts as one that
	// failed: of the policies that could take the connection the one that
	// protects best has it.
	var maybe *Policy
	for i, pol := range pols {
		if pol.Script == nil {
			continue
		}
		perhaps, blocks := pol.Script(site, a)
		if blocks {
			return nil, fmt.Errorf("the policy %q blocks this site", pol.Name)
		}
		if perhaps && (maybe == nil || pol.Guard > maybe.Guard) {
			maybe = &pols[i]
		}
	}
	if maybe != nil && (!d.routed || maybe.Guard > d.pol.Guard) {
		d = decision{pol: *maybe, routed: true}
	}
	// Without the name, which would be looked up again.
	return p.dialSite(ctx, d, "", dst)
}
