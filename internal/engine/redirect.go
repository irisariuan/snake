package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/dnslookup"
	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/dnsfwd"
	"github.com/irisariuan/snake/internal/dnsinspect"
	"github.com/irisariuan/snake/internal/netfilter"
)

// Redirect: rules on the router: a device that looks up the site in front gets
// the addresses of where the rule leads (dnsinspect/lead.go), and these join
// the policy's set first, so the connection takes the policy's tunnel, or
// stops at its kill switch. The other site is asked for the way the policy's
// own names are.

const (
	leadTimeout = 4 * time.Second // devices ask again after about 5 s
	leadLife    = time.Minute
	leadMax     = 256
)

// As for the policy's own names: never past the tunnel, kill switch or not.
var errLeadDown = errors.New("no healthy tunnel for DNS")

// leader looks up where the redirect: rules of one policy lead, for one state
// of its tunnels: a new one is made each time the rules are applied.
type leader struct {
	e  *Engine
	st netfilter.PolicyState
	// mark and iface keep a lookup in the policy's tunnel.
	mark  uint32
	iface string
	dial  func(ctx context.Context, network string) (net.Conn, error) // for tests

	ledKey string // see Engine.ledKey (st.Led)

	mu sync.Mutex
	m  map[leadKey]*lead
}

type leadKey struct {
	to string
	v6 bool
}

type lead struct {
	done chan struct{}
	ans  dnsinspect.Answer
	exp  time.Time
	err  error
}

func (e *Engine) newLeader(cfg *config.Config, st netfilter.PolicyState) *leader {
	l := &leader{e: e, st: st, m: map[leadKey]*lead{}}
	if st.Led {
		l.ledKey = e.ledKey(st)
	}
	if st.ActiveTunnel != "" {
		l.mark, l.iface = cfg.Settings.ProbeMark(st.ActiveTunnel), config.TunnelInterface(st.ActiveTunnel)
	}
	return l
}

// resolver is how the policy asks for the names of its sites.
func (l *leader) resolver() (*net.Dialer, string, error) {
	p, local := l.st.Policy, "127.0.0.1:53"
	plain := &net.Dialer{Timeout: leadTimeout}
	if !p.Leak.DNSViaTunnel {
		return plain, local, nil
	}
	if l.st.ActiveTunnel == "" {
		return nil, "", errLeadDown
	}
	if p.Leak.Encrypted() {
		ep := l.e.fwd.Endpoint(p.ID)
		if ep == "" {
			return nil, "", errors.New("the policy's encrypted DNS is not running")
		}
		return plain, ep, nil
	}
	server := "1.1.1.1:53"
	if ap, err := dnslookup.Server(p.Leak.DNSServer); err == nil {
		server = ap.String()
	}
	return dnsfwd.Dialer(l.mark, l.iface, leadTimeout), server, nil
}

// carries reports whether the policy has a way for IPv6 connections.
func (l *leader) carries(v6 bool) bool { return !v6 || l.st.IPv6Mode == netfilter.V6Route }

// find looks up the addresses of to of one family.
func (l *leader) find(to string, v6 bool) (dnsinspect.Answer, time.Duration, error) {
	ans := dnsinspect.Answer{Question: to}
	if !l.carries(v6) {
		return ans, leadLife, nil
	}
	if a, err := netip.ParseAddr(to); err == nil {
		if a.Is6() == v6 {
			ans.IPs = []net.IP{a.AsSlice()}
		}
		return ans, leadLife, nil
	}
	k, now := leadKey{to, v6}, time.Now()
	l.mu.Lock()
	r := l.m[k]
	if r != nil {
		select {
		case <-r.done:
			if !now.Before(r.exp) {
				r = nil
			}
		default: // another device just asked
		}
	}
	if r == nil {
		if len(l.m) >= leadMax {
			clear(l.m)
		}
		r = &lead{done: make(chan struct{})}
		l.m[k] = r
		go l.ask(r, to, v6)
	}
	l.mu.Unlock()
	<-r.done // ask ends by itself
	return r.ans, time.Until(r.exp), r.err
}

func (l *leader) ask(r *lead, to string, v6 bool) {
	defer close(r.done)
	defer func() {
		if r.err != nil {
			r.exp = time.Now().Add(5 * time.Second)
		}
	}()
	r.ans = dnsinspect.Answer{Question: to}
	dial := l.dial
	if dial == nil {
		d, server, err := l.resolver()
		if err != nil {
			r.err = err
			return
		}
		dial = func(ctx context.Context, network string) (net.Conn, error) {
			return d.DialContext(ctx, network, server)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), leadTimeout)
	defer cancel()
	typ := "A"
	if v6 {
		typ = "AAAA"
	}
	res := dnslookup.Lookup(ctx, dnslookup.Over(dial), to, typ)
	if res.Error != "" {
		r.err = errors.New(res.Error)
		return
	}
	if res.Rcode != "NOERROR" && res.Rcode != "NXDOMAIN" {
		r.err = fmt.Errorf("%s: %s", to, res.Rcode)
		return
	}
	ttl := leadLife
	for _, rec := range res.Records {
		if rec.Section != "answer" {
			continue
		}
		ttl = min(ttl, time.Duration(rec.TTL)*time.Second)
		switch rec.Type {
		case "CNAME":
			r.ans.Chain = append(r.ans.Chain, match.Normalize(rec.Data))
		case typ:
			if a, err := netip.ParseAddr(rec.Data); err == nil && match.CanLeadTo(a) {
				r.ans.IPs = append(r.ans.IPs, a.Unmap().AsSlice())
			}
		}
	}
	r.exp = time.Now().Add(max(ttl, 5*time.Second))
}

// lead is dnsinspect.BlockPolicy.Lead.
func (l *leader) lead(client, mac, rule, name, to string, v6 bool) ([]netip.Addr, time.Duration, error) {
	ans, ttl, err := l.find(to, v6)
	if err != nil || len(ans.IPs) == 0 {
		return nil, ttl, err
	}
	from, _ := netip.ParseAddr(client)
	from = from.Unmap().WithZone("")
	wanted := l.e.ledWants(l.st, from, name, to)
	if wanted && v6 && len(l.e.ledSources(from, false)) > 0 {
		// Intercepted by the device's address. It has one for IPv4 that stays,
		// and several for IPv6 that change: IPv4 alone, if the site has it.
		if o, _, err := l.find(to, false); err == nil && len(o.IPs) > 0 {
			return nil, ttl, nil
		}
	}
	port := l.st.Policy.Ports[to]
	if port > 0 && v6 {
		if !l.e.Caps().IPv6NAT {
			return nil, ttl, nil // the port cannot be changed
		}
		// The device's IPv6 addresses change: IPv4 alone, if the site has it.
		if o, _, err := l.find(to, false); err == nil && len(o.IPs) > 0 {
			return nil, ttl, nil
		}
	}
	if err := l.e.dns.Led(l.st.Policy.ID, rule, name, net.ParseIP(client), ans); err != nil {
		return nil, 0, err
	}
	var out []netip.Addr
	for _, ip := range ans.IPs {
		if a, ok := netip.AddrFromSlice(ip); ok && !(port > 0 && config.Private(a.Unmap())) {
			out = append(out, a.Unmap())
		}
	}
	if len(out) == 0 {
		return nil, 0, fmt.Errorf("%s is in a private network: %s", to, config.ErrPrivatePort)
	}
	out = out[:min(len(out), dnsinspect.LeadAddrs)] // more are not given
	if err := l.noteMoves(from, mac, to, v6, out); err != nil {
		return nil, 0, err
	}
	if wanted {
		l.noteLed(l.e.ledSources(from, v6), out)
	}
	return out, ttl, nil
}

// ownWAN reports whether an address is the router's own on the Internet, where
// connections keep their port (netfilter.ChainPorts).
func (e *Engine) ownWAN(a netip.Addr) bool {
	own := e.wanSeen.Load()
	return own != nil && slices.Contains(*own, a.String())
}

// testRedirect is TestDomain for a site that a redirect: rule leads elsewhere.
func (e *Engine) testRedirect(cfg *config.Config, name string, res *DomainTest) bool {
	for _, p := range cfg.Policies {
		if !p.Enabled || p.TagOnly() {
			continue
		}
		set := e.domainSet(p)
		if !set.MatchAny(name).Matched {
			continue
		}
		r, ok := dnsinspect.Leads(set, name, func(*match.Route) bool { return false })
		if !ok {
			return false
		}
		e.mu.Lock()
		l, why, no6 := e.leaders[p.ID], e.dnsBlockNote, e.dnsBlockNo6
		e.mu.Unlock()
		if l == nil || why != "" {
			return false // TestDomain says why
		}
		res.Policy, res.PolicyID, res.Matched, res.Via, res.Tunnel = p.Name, p.ID, r.Raw, name, l.st.ActiveTunnel
		res.Notes = append(res.Notes, fmt.Sprintf("redirect: rule: the policy's devices connect to %s instead, and nobody is asked for this name", r.To))
		for _, s := range set.StepsFor(name) { // an if: may block it for a device
			if s.Route != nil && s.Route.If != nil {
				res.Notes = append(res.Notes, stepNotes(s, e.sessionTTL(), p.Vars.Show, name)...)
			}
		}
		// What the policy itself, or one for every device, says of the other site.
		about := func(f func(o config.Policy, set *match.Set) bool) bool {
			return slices.ContainsFunc(cfg.Policies, func(o config.Policy) bool {
				return o.Enabled && !o.TagOnly() && (o.ID == p.ID || len(o.Devices) == 0) && f(o, e.domainSet(o))
			})
		}
		if about(func(_ config.Policy, set *match.Set) bool {
			_, ok := set.BlocksLookup(r.To, func(*match.Route) bool { return false })
			return ok
		}) {
			res.Blocked, res.Addrs = true, []AddrResult{}
			res.Notes = append(res.Notes, "blocked by a drop: rule with blockdns=1: the policy's devices are told that there is no such name, and no resolver is asked (not by this test either)")
			return true
		}
		names := []string{r.To}
		var ips []net.IP
		for _, v6 := range []bool{false, true} {
			a, _, err := l.find(r.To, v6)
			if err != nil {
				res.Error = err.Error()
			}
			names = append(names, a.Chain...)
			for _, ip := range a.IPs {
				if !slices.ContainsFunc(ips, ip.Equal) {
					ips = append(ips, ip)
				}
			}
		}
		if port := p.Ports[r.To]; port > 0 {
			is := func(f func(netip.Addr) bool) func(net.IP) bool {
				return func(ip net.IP) bool { a, _ := netip.AddrFromSlice(ip); return f(a.Unmap()) }
			}
			had := len(ips)
			ips = slices.DeleteFunc(ips, is(config.Private))
			switch {
			case had > 0 && len(ips) == 0:
				res.Error = config.ErrPrivatePort
			case !slices.ContainsFunc(ips, is(e.ownWAN)):
				res.port = port
				res.Notes = append(res.Notes, fmt.Sprintf("redirect: rule: they get port %d there, whichever port they ask for", port))
			}
		}
		res.Addrs = e.addrResults(cfg, ips, res, true)
		if res.Addrs == nil {
			res.Addrs = []AddrResult{}
		}
		if st, ok := e.mon.Get(res.Tunnel); ok {
			res.Country = st.Country
		}
		pretends := false
		if about(func(o config.Policy, set *match.Set) bool {
			ns := names
			if o.IgnoreCNAME {
				ns = names[:1]
			}
			mr := set.MatchAny(ns...)
			pretends = match.Pretends(mr.DropType, o.Pretends())
			if mr.Route {
				for _, s := range set.StepsOf(mr.Names, mr.Name, r.To) {
					res.Notes = append(res.Notes, stepNotes(s, e.sessionTTL(), o.Vars.Show, mr.Name, r.To)...)
				}
			}
			return mr.Drop
		}) {
			res.Blocked = true
			if pretends {
				res.Notes = append(res.Notes, "blocked by a drop: rule that pretends: connections to these addresses open and are never answered for the policy's devices")
			} else {
				res.Notes = append(res.Notes, "blocked by a drop: rule: connections to these addresses are rejected for the policy's devices")
			}
		}
		switch {
		case res.Tunnel != "" || res.Error == errLeadDown.Error():
		case p.KillSwitch:
			res.Notes = append(res.Notes, "no healthy tunnel: kill switch is blocking this traffic")
		default:
			res.Notes = append(res.Notes, "no healthy tunnel: traffic currently goes via WAN")
		}
		if no6 {
			res.Notes = append(res.Notes, "redirect: works for lookups sent over IPv4 only on this router: over IPv6 the name itself is looked up")
		}
		if len(p.Devices) > 0 {
			res.Notes = append(res.Notes, "policy is limited to selected devices")
		}
		return true
	}
	return false
}
