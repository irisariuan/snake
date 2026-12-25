package sniproxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"

	"github.com/irisariuan/snake-core/shared/match"

	"github.com/irisariuan/snake/internal/decide"
	"github.com/irisariuan/snake/internal/mitm"
)

// other is the way of requests on an intercepted connection that a rewrite:
// line leads to another site. The policy that takes the connection takes them
// too, with its tunnel and its resolver, when it has a tunnel or a kill switch.
// Otherwise the policies decide as for the device's own connection to that
// site, and also when that site's own policy has a kill switch and this one
// has none: the firewall lets this one's connections out as soon as its tunnel
// is gone. What a policy blocks for the device stays blocked.
type other struct {
	p      *Proxy
	client netip.Addr
	mac    string
	dst    netip.AddrPort // of the connection
	name   string         // the site that it is for
	taker  int            // the policy that has the connection (0: none)
}

// otherWay is mitm.Request.Other: nil where requests go to no other site.
func (p *Proxy) otherWay(client netip.Addr, mac string, dst netip.AddrPort, name string, d decision) func(string) mitm.Other {
	if p.MayReach == nil {
		return nil
	}
	o := other{p, client.Unmap(), mac, dst, name, 0}
	if d.routed && !(dst.Addr().Unmap().Is6() && d.pol.V6Off) {
		o.taker = d.pol.ID
	}
	return func(site string) mitm.Other {
		return mitm.Other{Dial: func(ctx context.Context) (net.Conn, error) { return o.dial(ctx, site) },
			DNS: func() (mitm.DNS, error) {
				_, _, by, err := o.byName(site)
				return p.mitmDNS(by.pol, by.routed), err
			}}
	}
}

// ways are what the connection itself goes by, and the policies that count for
// the device. The policy that has it need not be one that its site and address
// tell: a session, an app of the device or a set that has forgotten the address
// may have chosen it.
func (o other) ways() (kernel *[]Policy, pols []Policy, own decision, err error) {
	if kernel = o.p.errands.pols.Load(); kernel == nil {
		return nil, nil, own, errNotRouted
	}
	pols = o.p.applicableTo(kernel, o.client, o.mac)
	if o.taker != 0 {
		i := slices.IndexFunc(*kernel, func(pol Policy) bool { return pol.ID == o.taker })
		if i < 0 {
			return nil, nil, own, errTakerGone
		}
		return kernel, pols, decision{pol: (*kernel)[i], routed: true}, nil
	}
	r, own, err := o.p.again(pols, o.client, o.dst, o.name, true)
	if err != nil {
		return nil, nil, own, err
	}
	r.Done()
	own, err = scripts(pols, o.name, o.dst.Addr(), own)
	return kernel, pols, own, err
}

// guarded picks between the policy of the connection and that of the other
// site. first: it is the connection's.
func guarded(own, there decision) (d decision, first bool) {
	const none, kept = int(decide.Open), int(decide.KeptBack)
	switch {
	case !own.routed || own.pol.Guard == none:
		return there, false
	case there.routed && there.pol.Guard >= kept && own.pol.Guard < kept:
		return there, false
	}
	return own, true
}

// likely is the policy that takes a site by its names: the first with a rule for
// one, or that takes is true for. Whether some take it cannot be told here: one
// whose rule is only for some conditions, a session: rule after such a one (only
// the first acts), and one with rules for what the first name is another word for
// (its settings say whether those count). Of those before the first sure one, and
// that one, the one that protects best counts.
func likely(pols []Policy, names []string, takes func(Policy) bool) (best Policy, ok bool) {
	acted := false // an earlier one has rules that act per device
	for _, pol := range pols {
		may := takes(pol)
		sure := may
		if pol.Set != nil {
			own := pol.Set.MatchAny(names[0])
			perDevice := own.Route || own.Session
			if own.Matched && !own.Drop {
				may = true
				sure = sure || !own.Route && !(own.Session && acted)
			}
			for _, name := range names[1:] {
				res := pol.Set.MatchAny(name)
				may = may || res.Matched && !res.Drop && own.Excluded == ""
				sure = sure && res.Excluded == "" && !res.Drop && !res.Route && !res.Session
				perDevice = perDevice || res.Route || res.Session
			}
			acted = acted || perDevice
		}
		if !may {
			continue
		}
		if !ok || pol.Guard > best.Guard {
			best, ok = pol, true
		}
		if sure {
			break
		}
	}
	return best, ok
}

// hidesName reports whether a rule of the policy refuses the lookup of a site,
// or could.
func hidesName(pol Policy, site string) bool {
	if _, no := pol.Set.BlocksLookup(site, func(*match.Route) bool { return false }); no {
		return true
	}
	if pol.Set == nil || pol.Set.Excludes(site) {
		return false
	}
	return slices.ContainsFunc(pol.Set.Routes, func(r *match.Route) bool {
		return r.MatchName(site) && slices.ContainsFunc(r.Branches(), func(a *match.Action) bool { return a.Kind == match.ActDrop && a.Opts.BlockDNS && a.Match(site) })
	})
}

// byName is what is known before the site is looked up: whom to ask.
func (o other) byName(site string) (kernel *[]Policy, pols []Policy, by decision, err error) {
	kernel, pols, own, err := o.ways()
	if err != nil {
		return nil, nil, by, err
	}
	led, named := false, false // as in again: the first policy with a rule for the name says it
	for _, pol := range pols {
		if pol.Set != nil && pol.Set.MatchAny(site).Drop || hidesName(pol, site) {
			return nil, nil, by, blockedBy(pol)
		}
		if !named && pol.Set != nil && pol.Set.MatchAny(site).Matched {
			named = true
			_, led = pol.Set.Redirect(site, netip.Addr{})
		}
	}
	there := decision{}
	// One that takes all of the device takes its lookups too.
	there.pol, there.routed = likely(pols, []string{site}, func(pol Policy) bool { return pol.Whole })
	if there, err = scripts(pols, site, netip.Addr{}, there); err != nil {
		return nil, nil, by, err
	}
	by, first := guarded(own, there)
	if led && !first {
		return nil, nil, by, errOtherLed
	}
	return kernel, pols, by, nil
}

var (
	errOtherLed  = errors.New("a redirect: rule leads this site elsewhere: name that place in the rewrite: line")
	errTakerGone = errors.New("this connection has a policy that is gone or that only an app can choose: a rewrite: line cannot lead to another site from here")
)

// dial connects to the site, by the policies of now.
func (o other) dial(ctx context.Context, site string) (c net.Conn, err error) {
	for range 3 {
		if c, err = o.try(ctx, site); err == nil || ctx.Err() != nil || !errors.Is(err, errNewRules) {
			break
		}
	}
	return c, err
}

func (o other) try(ctx context.Context, site string) (net.Conn, error) {
	kernel, pols, by, err := o.byName(site)
	if err != nil {
		return nil, err
	}
	var addrs []netip.Addr
	names := []string{site}
	if a, perr := netip.ParseAddr(site); perr == nil {
		addrs = []netip.Addr{a.Unmap()}
	} else {
		lookup := o.p.lookupV4
		if lookup == nil {
			lookup = o.p.resolveV4
		}
		if addrs, err = lookup(ctx, by.pol, site); err != nil {
			return nil, err
		}
		// Rules also match the names that this one is another word for.
		names = append(names, o.p.aliasesV4(by.pol, site)...)
	}
	for _, pol := range pols {
		if pol.Set == nil || pol.Set.Excludes(names...) {
			continue
		}
		if slices.ContainsFunc(names[1:], func(n string) bool { return blocksName(pol, n) }) {
			return nil, blockedBy(pol)
		}
	}
	for i, a := range addrs {
		if i == 3 {
			break
		}
		var c net.Conn
		actx, cancel := ctx, context.CancelFunc(func() {})
		if i+1 < len(addrs) {
			actx, cancel = context.WithTimeout(ctx, dialTimeout/2)
		}
		c, err = o.to(actx, kernel, pols, names, a)
		cancel()
		if err == nil || ctx.Err() != nil || errors.Is(err, errNewRules) {
			return c, err
		}
	}
	return nil, err
}

// to connects to one address of the site.
func (o other) to(ctx context.Context, kernel *[]Policy, pols []Policy, names []string, a netip.Addr) (net.Conn, error) {
	if err := o.p.MayReach(a); err != nil {
		return nil, err
	}
	_, _, own, err := o.ways() // the lookup took its time
	if err != nil {
		return nil, err
	}
	dst := netip.AddrPortFrom(a, 443)
	r, there, err := o.p.again(pols, o.client, dst, names[0], true)
	if err != nil {
		return nil, err
	}
	r.Done()
	// What the site is another word for may put its address with a policy that
	// comes earlier, and a session: rule acts only if no earlier policy has one.
	if len(names) > 1 || there.routed && there.pol.Set != nil && there.pol.Set.MatchAny(names[0]).Session {
		pol, ok := likely(pols, names, func(pol Policy) bool {
			byAddr, _, _ := pol.Claims(o.client, a) // again has seen the errors
			return byAddr || pol.Whole
		})
		if ok && (!there.routed || pol.Guard >= there.pol.Guard) {
			there = decision{pol: pol, routed: true}
		}
	}
	scripted := pols
	if a.Is6() {
		scripted = slices.DeleteFunc(slices.Clone(pols), func(pol Policy) bool { return pol.V6Off })
	}
	if there, err = scripts(scripted, names[0], a, there); err != nil {
		return nil, err
	}
	by, first := guarded(own, there)
	if first && a.Is6() && by.pol.V6Off {
		by, _ = guarded(decision{}, there) // that one leaves IPv6 alone
	}
	if o.p.errands.pols.Load() != kernel {
		return nil, errNewRules
	}
	done := func() {}
	if by.routed {
		o.p.open(by.pol.ID, 1)
		done = sync.OnceFunc(func() { o.p.open(by.pol.ID, -1) })
	}
	// Without the name, which would be looked up again.
	c, err := o.p.dialSite(ctx, by, "", dst)
	if err == nil && o.p.errands.pols.Load() != kernel {
		_ = c.Close()
		err = errNewRules
	}
	if err != nil {
		done()
		return nil, err
	}
	return &otherConn{c, done}, nil
}

// otherConn counts for its policy until it is closed.
type otherConn struct {
	net.Conn
	done func()
}

func (c *otherConn) Close() error {
	defer c.done()
	return c.Conn.Close()
}
