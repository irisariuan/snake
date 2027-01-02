package sniproxy

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"time"

	shared "github.com/irisariuan/snake-core/shared/mitm"
	"github.com/irisariuan/snake-core/shared/sni"

	"github.com/irisariuan/snake/internal/mitm"
)

// handlePlain takes over a connection to port 80, whose first request says the
// site (http://). Nothing is decided or learned from that name: the kernel has
// chosen the way, d (taken: by the port it came to, claimed: by where a
// redirect: rule leads the device). What none of the two holds for goes out by
// WAN, as without the proxy. The request only tells whether the site is on the
// list that counts.
func (p *Proxy) handlePlain(c *net.TCPConn, client netip.Addr, dst netip.AddrPort, d decision, claimed, taken bool, ended uint64) {
	if dst.Addr().Is6() && p.MayReach != nil && p.MayReach(dst.Addr()) != nil {
		// Of the router or another of its networks, which the firewall's rules
		// tell by address only for IPv4. The device may be kept away from it.
		p.refused.Add(1)
		reset(c)
		return
	}
	if d.routed && !(dst.Addr().Is6() && d.pol.V6Off) {
		p.open(d.pol.ID, 1)
		defer p.open(d.pol.ID, -1)
	}
	o, over := p.opened(c, client, dst.Addr(), "")
	defer over()
	// Before anything is read: the site may be the one that speaks first.
	var from net.Conn = c
	v4 := taken && dst.Addr().Is6() // possible, see dialSite
	wait := dialTimeout
	if v4 {
		wait /= 3
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	site := p.moved(d, client, dst)
	up, err := p.dialSite(ctx, d, "", site)
	cancel()
	if err != nil && v4 {
		var req sni.Request
		// A client that says nothing is not kept.
		_ = c.SetReadDeadline(time.Now().Add(dialTimeout))
		if req, _, from, _ = shared.SniffPlain(c, nil); req.Host != "" {
			ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
			up, err = p.dialV4(ctx, p.dialer(), d, req.Host, site.Port())
			cancel()
		}
	}
	if err != nil {
		p.fail("%s: %v", dst, err)
		reset(c)
		return
	}
	if !o.to(up) {
		_ = up.Close()
		return
	}
	if p.MITM == nil {
		relay(c, from, up)
		return
	}
	req, ok, in, out := shared.SniffPlain(from, up)
	name := req.Host
	o.called(name)
	if !ok || name == "" {
		relay(c, in, out)
		return
	}
	mac := p.neigh.mac(client)
	if !claimed && !taken && slices.ContainsFunc(p.applicableTo(p.kernel.Load(), client, mac), func(pol Policy) bool { return pol.Set != nil && pol.Set.MatchAny(name).Matched }) {
		relay(c, in, out) // the list for no policy is not for a policy's sites
		return
	}
	to, led := "", false
	if claimed && p.Leads != nil {
		d.leader, to, _, led = p.Leads(client, mac, name)
		d.to = to
	}
	ids := p.policiesFor(client, d)
	list, want := 0, false
	for _, l := range d.lists() {
		if want = p.MITM.WantsPlain(client, ids, l, name); want {
			list = l
			break
		}
	}
	if !want || req.Absolute && !led { // that one asks a proxy
		relay(c, in, out)
		return
	}
	r := mitm.Request{Client: in, ClientAddr: client, MAC: mac, Name: name, Policy: list, Ended: ended, Up: out,
		Content: p.contentFor(client, name), Dst: dst.Addr(), Elsewhere: d.leader != 0, To: to, Other: p.otherWay(client, mac, dst, name, d),
		Later: func() (mitm.Route, error) { return p.Again(client, mac, dst, name) }}
	if d.routed {
		r.Taker = d.taker()
	}
	if led {
		l := &ledConn{lead: p.leadOf(client, mac, name, to, d.leader), sites: []net.Conn{up}}
		p.track(c, l)
		defer func() { p.track(c, nil); l.end() }()
		r.Ours = l.ended
		r.Later = func() (mitm.Route, error) { return p.ledAgain(l, dst, true) }
		// See handle: RecheckLeads did not know this connection yet.
		if _, now, _, still := p.Leads(client, mac, name); !still || now != to {
			_ = up.Close()
			reset(c)
			return
		}
	}
	done, err := p.MITM.InterceptPlain(r)
	switch {
	case err != nil:
		p.fail("%s (%s): %v", dst, name, err)
		reset(c)
	case !done:
		relay(c, in, out)
	}
}
