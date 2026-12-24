package engine

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/mitm"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/sniproxy"
)

// Interception of the sites that a redirect: rule leads elsewhere. The server
// there has no certificate for the old name, which the device goes on asking
// for: with interception on for that name, the device gets the router's own.
//
// The new site's address is in the policy's set, so the kernel would send the
// connection past the proxy. What a device is led to is therefore also noted
// as a pair of device and address, in the policy's KindLed set: the rules send
// these connections to the proxy (netfilter.ChainLed), and Claimed tells the
// proxy whose tunnel they belong in.

// ledPairs are the pairs in the KindLed sets, as the daemon put them there.
type ledPairs struct {
	mu sync.Mutex
	// pols are the policies with such a set, in policy order.
	pols    []sniproxy.Policy
	m       map[ledPair]map[int]time.Time // policy: until when
	swept   time.Time
	flushed bool // what an earlier daemon left is gone
}

type ledPair struct{ client, dst netip.Addr }

// ledLife outlives the entry in the set.
const ledLife = (netfilter.LedTimeout + 60) * time.Second

// set replaces the policies and forgets what others had.
func (l *ledPairs) set(pols []sniproxy.Policy) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pols = pols
	has := map[int]bool{}
	for _, p := range pols {
		has[p.ID] = true
	}
	for k, by := range l.m {
		for id := range by {
			if !has[id] {
				delete(by, id)
			}
		}
		if len(by) == 0 {
			delete(l.m, k)
		}
	}
}

func (l *ledPairs) add(id int, k ledPair, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.swept) > time.Hour {
		l.swept = now
		for k, by := range l.m {
			for id, until := range by {
				if !now.Before(until) {
					delete(by, id)
				}
			}
			if len(by) == 0 {
				delete(l.m, k)
			}
		}
	}
	if l.m == nil {
		l.m = map[ledPair]map[int]time.Time{}
	}
	if l.m[k] == nil {
		l.m[k] = map[int]time.Time{}
	}
	l.m[k][id] = now.Add(ledLife)
}

// find returns the policy whose connection it is: the first one, as in the
// kernel.
func (l *ledPairs) find(k ledPair, now time.Time) (sniproxy.Policy, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	by := l.m[k]
	for _, p := range l.pols {
		if now.Before(by[p.ID]) {
			return p, true
		}
	}
	return sniproxy.Policy{}, false
}

// ledSpecs are the sets of the policies with st.Led.
func ledSpecs(states []netfilter.PolicyState, v6 bool) []netfilter.SetSpec {
	var specs []netfilter.SetSpec
	for _, st := range states {
		if !st.Led {
			continue
		}
		sp := netfilter.SetSpec{Name: netfilter.SetName(st.Policy.ID, netfilter.KindLed, false), Type: "hash:ip,port,ip", Timeout: netfilter.LedTimeout, MaxElem: 65536}
		specs = append(specs, sp)
		if v6 {
			sp.Name, sp.V6 = netfilter.SetName(st.Policy.ID, netfilter.KindLed, true), true
			specs = append(specs, sp)
		}
	}
	return specs
}

// ensureLed makes the KindLed sets. Without them (a kernel without the set
// type) such connections are left alone.
func (e *Engine) ensureLed(ips netfilter.IPSet, states []netfilter.PolicyState, v6 bool, want map[string]bool) {
	specs := ledSpecs(states, v6)
	flush := !e.DryRun && e.isDaemon() && !e.led.flushed
	why := ""
	for _, sp := range specs {
		err := ips.Ensure(sp)
		if err == nil && flush {
			// Whose they are, only the daemon that put them there knows.
			err = ips.Flush(sp.Name)
		}
		if err != nil {
			why = err.Error()
			noLed(states)
			break
		}
		want[sp.Name] = true
	}
	if flush && why == "" {
		e.led.flushed = true // sets made from now on are empty
	}
	if why != "" && why != e.ledNote {
		logx.Warnf("sites that a redirect: rule leads elsewhere are not intercepted: %s", why)
	}
	e.ledNote = why
}

func noLed(states []netfilter.PolicyState) {
	for i := range states {
		states[i].Led = false
	}
}

// ledPolicies is how the proxy connects for the policies with st.Led.
func (e *Engine) ledPolicies(cfg *config.Config, states []netfilter.PolicyState) []sniproxy.Policy {
	var out []sniproxy.Policy
	for _, st := range states {
		if st.Led {
			p := st.Policy
			sp := sniproxy.Policy{ID: p.ID, Name: p.Name, Mark: cfg.Settings.PolicyMark(p.ID), DNSServer: p.Leak.DNSServer}
			if p.Leak.Encrypted() {
				sp.DNSForwarder = func() string { return e.fwd.Endpoint(p.ID) }
			}
			out = append(out, sp)
		}
	}
	return out
}

// ledWants reports whether the connections of a device to name, which the
// policy leads elsewhere, are to be intercepted, and gives its address.
func (e *Engine) ledWants(st netfilter.PolicyState, client, name string) (netip.Addr, bool) {
	from, err := netip.ParseAddr(client)
	if err != nil || !st.Led || !e.isDaemon() {
		return from, false
	}
	from = from.Unmap().WithZone("")
	if h := e.Config().MITM.Helper; h.On() && from.String() == h.Addr {
		return from, false // it opens the sites itself
	}
	return from, e.mitm.Wants(from, append(e.sni.PoliciesOf(from), st.Policy.ID), name)
}

// noteLed has a device's connections to the addresses that a redirect: rule of
// the policy gave it for name go to the proxy.
func (e *Engine) noteLed(id int, from netip.Addr, name string, addrs []netip.Addr) {
	for _, a := range addrs {
		srcs := []netip.Addr{from}
		if a.Is4() != from.Is4() {
			srcs = e.otherAddrs(from)
		}
		set := netfilter.SetName(id, netfilter.KindLed, a.Is6())
		for _, src := range srcs {
			// First known here: the kernel may send the connection at once.
			e.led.add(id, ledPair{src, a}, time.Now())
			for _, proto := range []string{"tcp", "udp"} {
				if err := e.ipset().AddFlow(set, src, proto, 443, a, 0); err != nil {
					logx.Debugf("%s for %s: %v", name, src, err)
				}
			}
		}
	}
}

// otherAddrs returns a device's addresses of the other family, as far as the
// router knows them now.
func (e *Engine) otherAddrs(from netip.Addr) []netip.Addr {
	table := e.neighbors
	if table == nil {
		table = sniproxy.Neighbors
	}
	list, err := table()
	if err != nil {
		return nil
	}
	i := slices.IndexFunc(list, func(n sniproxy.Neighbor) bool { return n.IP.Unmap() == from })
	if i < 0 {
		return nil
	}
	var out []netip.Addr
	for _, n := range list {
		if a := n.IP.Unmap(); n.MAC == list[i].MAC && a.Is4() != from.Is4() && !a.IsLinkLocalUnicast() {
			out = append(out, a.WithZone(""))
		}
	}
	return out
}

// ledClaimed is sniproxy.Proxy.Claimed.
func (e *Engine) ledClaimed(client, dst netip.Addr) (sniproxy.Policy, bool) {
	return e.led.find(ledPair{client.Unmap(), dst.Unmap()}, time.Now())
}

// ledTo is sniproxy.Proxy.Leads.
func (e *Engine) ledTo(client netip.Addr, mac, name string) (string, mitm.DNS, bool) {
	p, r, ok := e.dnsBlock.Redirect(client, mac, match.Normalize(name))
	if !ok {
		return "", mitm.DNS{}, false
	}
	e.mu.Lock()
	l := e.leaders[p.ID]
	e.mu.Unlock()
	if l == nil {
		return "", mitm.DNS{}, false
	}
	d, server, err := l.resolver()
	if err != nil {
		return r.To, mitm.DNS{Dial: func(context.Context, string, string) (net.Conn, error) { return nil, err }}, true
	}
	return r.To, mitm.DNS{Dial: d.DialContext, Server: server}, true
}

// redirectsOf lists the redirect: rules of the policies: a change starts what
// was noted about the sites anew.
func (e *Engine) redirectsOf(cfg *config.Config) []string {
	var out []string
	for _, p := range cfg.Policies {
		if !p.Enabled {
			continue
		}
		for _, r := range e.domainSet(p).Redirects {
			if r.Kind != match.CIDR {
				out = append(out, fmt.Sprintf("%d %s", p.ID, r.Raw))
			}
		}
	}
	return out
}
