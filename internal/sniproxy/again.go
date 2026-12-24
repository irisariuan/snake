package sniproxy

import (
	"context"
	"fmt"
	"net"
	"net/netip"

	"github.com/irisariuan/snake-core/shared/sni"

	"github.com/irisariuan/snake/internal/mitm"
)

// Again is the way that a new connection of a device to a site at dst goes,
// for a request that a person sends in its name. A connection of the device
// itself reaches this proxy only when the kernel has no policy for it; one of
// the router's does not pass there, so those policies are asked first. An
// error says why the connection is not to be made.
func (p *Proxy) Again(client netip.Addr, dst netip.AddrPort, name string) (mitm.Route, error) {
	client = client.Unmap()
	dst = netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
	hello := sni.Hello{ServerName: name}
	var claimed *Policy
	for _, pol := range p.applicableIn(p.kernel.Load(), client) {
		takes, blocks := pol.Claims(client, dst.Addr())
		if blocks {
			return mitm.Route{}, blockedBy(pol)
		}
		if takes && claimed == nil {
			claimed = &pol
		}
	}
	d := p.decide(client, dst, hello, "sent again", true)
	if d.reset {
		return mitm.Route{}, blockedBy(d.pol)
	}
	if claimed != nil {
		d = decision{pol: *claimed, routed: true, echAll: true} // echAll: nothing is learned
	}
	routed := d.routed && !(dst.Addr().Is6() && d.pol.V6Off)
	r := mitm.Route{DNS: p.mitmDNS(d.pol, routed), Done: func() {},
		Dial: func(ctx context.Context) (net.Conn, error) { return p.dialSite(ctx, d, name, dst) }}
	if routed {
		p.open(d.pol.ID, 1)
		r.Done = func() { p.open(d.pol.ID, -1) }
	}
	return r, nil
}

func blockedBy(pol Policy) error { return fmt.Errorf("the policy %q blocks this site", pol.Name) }
