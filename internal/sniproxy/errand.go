package sniproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"

	"github.com/irisariuan/snake-hiss/match"
)

var (
	errNotRouted = errors.New("nothing is routed at the moment")
	errNewRules  = errors.New("the settings are changing: try it again")
)

// Errand opens a connection to port 443 of a site for an extension, which is
// no device. It goes by all policies that name what they take, whichever
// devices they are for: rather through a tunnel that some device needs for the
// site than past it, and to no site that some device may not reach. What a
// policy takes because it takes all of a device says nothing about sites, so
// that does not count. may refuses addresses.
func (p *Proxy) Errand(ctx context.Context, site string, may func(netip.Addr) error) (net.Conn, error) {
	// First its life, then the policies: EndErrands goes the other way.
	life := p.errandLife()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(life, cancel)()
	var err error
	for range 3 {
		kernel := p.errands.pols.Load()
		if kernel == nil {
			return nil, errNotRouted
		}
		var c net.Conn
		if c, err = p.errandBy(ctx, kernel, site, may); err == nil {
			ec := &errandConn{Conn: c}
			ec.stay = context.AfterFunc(life, func() { _ = c.Close() })
			return ec, nil
		}
		if life.Err() != nil {
			return nil, errNotRouted
		}
		if !errors.Is(err, errNewRules) {
			break
		}
	}
	return nil, err
}

// EndErrands ends all that extensions ask for, before the rules that hold it
// in its tunnel go. More comes with the next configuration only.
func (p *Proxy) EndErrands() {
	p.errands.pols.Store(nil)
	p.errands.Lock()
	defer p.errands.Unlock()
	if p.errands.end != nil {
		p.errands.end()
		p.errands.end = nil
	}
}

func (p *Proxy) errandLife() context.Context {
	p.errands.Lock()
	defer p.errands.Unlock()
	if p.errands.end == nil {
		p.errands.life, p.errands.end = context.WithCancel(context.Background())
	}
	return p.errands.life
}

type errandConn struct {
	net.Conn
	stay func() bool
}

func (c *errandConn) Close() error {
	c.stay()
	return c.Conn.Close()
}

// forErrands are the policies as they count for no device.
func forErrands(kernel []Policy) []Policy {
	var pols []Policy
	for _, pol := range kernel {
		pol.MACs, pol.Nets, pol.ExcludeMACs, pol.ExcludeNets = nil, nil, nil, nil
		if pol.Route != nil { // by what a device did before; blocksName has the rest
			pol.Route = func(_, _ netip.Addr, _, _ string) (string, error) { return match.ActRoute, nil }
			pol.Acts = nil
		}
		if pol.Whole {
			claims, script := pol.Claims, pol.Script
			pol.Claims = func(client, dst netip.Addr) (bool, bool, error) {
				_, blocks, err := claims(client, dst)
				return false, blocks, err
			}
			if script != nil {
				pol.Script = func(name string, dst netip.Addr) (bool, bool) {
					_, blocks := script(name, dst)
					return false, blocks
				}
			}
		}
		pols = append(pols, pol)
	}
	return pols
}

// blocksName reports whether a rule of the policy blocks a site for some
// device, or could: a drop: with options, or in a branch of an if: rule.
func blocksName(pol Policy, site string) bool {
	if pol.Set == nil || pol.Set.Excludes(site) {
		return false
	}
	if pol.Set.MatchAny(site).Drop {
		return true
	}
	for _, st := range pol.Set.StepsFor(site) {
		if st.Drop != nil {
			return true
		}
		for _, a := range st.Route.Branches() {
			if a.Kind == match.ActDrop && a.Match(site) {
				return true
			}
		}
	}
	return false
}

// scripts asks what the extension: rules of the policies could mean for a
// site. No extension is asked about what one does. It counts as one that
// failed: of the policies that could take the connection the one that protects
// best has it, unless d already protects as well.
func scripts(pols []Policy, site string, a netip.Addr, d decision) (decision, error) {
	for _, pol := range pols {
		if pol.Script == nil {
			continue
		}
		perhaps, blocks := pol.Script(site, a)
		if blocks {
			return d, blockedBy(pol)
		}
		if perhaps && (!d.routed || pol.Guard > d.pol.Guard) {
			d = decision{pol: pol, routed: true}
		}
	}
	return d, nil
}

func blockedBy(pol Policy) error { return fmt.Errorf("the policy %q blocks this site", pol.Name) }

// errandBy goes by the policies in kernel, and gives errNewRules when they are
// replaced meanwhile.
func (p *Proxy) errandBy(ctx context.Context, kernel *[]Policy, site string, may func(netip.Addr) error) (net.Conn, error) {
	pols := forErrands(*kernel)
	// What the name alone decides comes first: it is not even looked up then.
	for _, pol := range pols {
		if blocksName(pol, site) {
			return nil, blockedBy(pol)
		}
	}
	var by decision
	for _, pol := range pols {
		if pol.Set == nil || !pol.Set.MatchAny(site).Matched {
			continue
		}
		if _, led := pol.Set.Redirect(site, netip.Addr{}); led {
			return nil, fmt.Errorf("the policy %q redirects this address", pol.Name)
		}
		by = decision{pol: pol, routed: true}
		break
	}
	by, err := scripts(pols, site, netip.Addr{}, by)
	if err != nil {
		return nil, err
	}
	// The site's address is looked up as its policy says.
	lookup := p.lookupV4
	if lookup == nil {
		lookup = p.resolveV4
	}
	addrs, err := lookup(ctx, by.pol, site)
	if err != nil {
		return nil, err
	}
	// Rules also match the names that this one is another word for.
	names := append([]string{site}, p.aliasesV4(by.pol, site)...)
	for _, pol := range pols {
		if pol.Set != nil && pol.Set.Excludes(names...) {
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
		if c, err = p.errandTo(ctx, kernel, pols, names, a, may); err == nil || ctx.Err() != nil || errors.Is(err, errNewRules) {
			return c, err
		}
	}
	return nil, err
}

func (p *Proxy) errandTo(ctx context.Context, kernel *[]Policy, pols []Policy, names []string, a netip.Addr, may func(netip.Addr) error) (net.Conn, error) {
	if err := may(a); err != nil {
		return nil, err
	}
	dst := netip.AddrPortFrom(a, 443)
	r, d, err := p.again(pols, netip.Addr{}, dst, names[0], false)
	if err != nil {
		return nil, err
	}
	r.Done()
	for _, pol := range pols {
		if !d.routed && len(names) > 1 && pol.Set != nil && pol.Set.MatchAny(names...).Matched {
			d = decision{pol: pol, routed: true}
		}
	}
	if d, err = scripts(pols, names[0], a, d); err != nil {
		return nil, err
	}
	// The lookup and the sets took their time, and so does the dial.
	if p.errands.pols.Load() != kernel {
		return nil, errNewRules
	}
	// Without the name, which would be looked up again.
	c, err := p.dialSite(ctx, d, "", dst)
	if err == nil && p.errands.pols.Load() != kernel {
		c.Close()
		return nil, errNewRules
	}
	return c, err
}
