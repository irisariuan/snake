package engine

import (
	"context"
	"errors"
	"fmt"
	"maps"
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
	// write is held while the sets and m change together; taken before mu.
	write   sync.Mutex
	flushed bool // what an earlier daemon left is gone (applyMu)

	mu    sync.Mutex
	pols  []ledPolicy                   // in policy order, then those that are gone
	m     map[ledPair]map[int]time.Time // policy: until when
	swept time.Time
}

type ledPair struct{ client, dst netip.Addr }

// ledPolicy is a policy with a KindLed set, or one that had it until now.
type ledPolicy struct {
	sniproxy.Policy
	key  string // what its pairs depend on
	gone bool
}

const (
	// ledLife outlives the entry in the set.
	ledLife = (netfilter.LedTimeout + 60) * time.Second
	// ledGrace is how long a pair counts for connections that the kernel sent
	// before its entry was taken out.
	ledGrace = 2 * time.Second
	// ledMax is how many pairs there are at most (a device can make up
	// addresses), as in the sets.
	ledMax = 65536
)

// sync replaces the policies. The pairs of one that is gone, or whose devices or
// rules changed, end: first in the kernel, whose rules may stay for longer
// than this (an apply that fails), so that no connection comes to the proxy
// that it has no policy for.
func (l *ledPairs) sync(pols []ledPolicy, flush func(id int) error) {
	l.write.Lock()
	defer l.write.Unlock()
	l.mu.Lock()
	old := l.pols
	l.mu.Unlock()
	var end []int
	for _, o := range old {
		i := slices.IndexFunc(pols, func(p ledPolicy) bool { return p.ID == o.ID })
		if i >= 0 && pols[i].key == o.key && !o.gone {
			continue
		}
		if i < 0 {
			o.gone = true
			pols = append(pols, o)
		}
		if err := flush(o.ID); err != nil {
			logx.Debugf("redirected sites of policy %d: %v", o.ID, err)
			continue // its pairs count for as long as the kernel has them
		}
		end = append(end, o.ID)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pols = pols
	until := time.Now().Add(ledGrace)
	for _, by := range l.m {
		for _, id := range end {
			if t, ok := by[id]; ok && t.After(until) {
				by[id] = until
			}
		}
	}
}

// settled forgets the policies that are gone: the kernel has neither their
// rules nor their sets any more.
func (l *ledPairs) settled() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pols = slices.DeleteFunc(slices.Clone(l.pols), func(p ledPolicy) bool { return p.gone })
	for k, by := range l.m {
		maps.DeleteFunc(by, func(id int, _ time.Time) bool {
			return !slices.ContainsFunc(l.pols, func(p ledPolicy) bool { return p.ID == id })
		})
		if len(by) == 0 {
			delete(l.m, k)
		}
	}
}

// add notes a pair, unless the policy is not what it was (key) any more, or
// there are too many.
func (l *ledPairs) add(id int, key string, k ledPair, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !slices.ContainsFunc(l.pols, func(p ledPolicy) bool { return p.ID == id && p.key == key && !p.gone }) {
		return false
	}
	if wait := time.Hour; now.Sub(l.swept) > wait || len(l.m) >= ledMax && now.Sub(l.swept) > time.Minute {
		l.swept = now
		for k, by := range l.m {
			maps.DeleteFunc(by, func(_ int, until time.Time) bool { return !now.Before(until) })
			if len(by) == 0 {
				delete(l.m, k)
			}
		}
	}
	by := l.m[k]
	if by == nil {
		if len(l.m) >= ledMax {
			return false
		}
		if l.m == nil {
			l.m = map[ledPair]map[int]time.Time{}
		}
		by = map[int]time.Time{}
		l.m[k] = by
	}
	by[id] = now.Add(ledLife)
	return true
}

// find returns the policy whose connection it is: the first one, as in the
// kernel.
func (l *ledPairs) find(k ledPair, now time.Time) (sniproxy.Policy, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	by := l.m[k]
	for _, p := range l.pols {
		if now.Before(by[p.ID]) {
			return p.Policy, true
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
func (e *Engine) ledPolicies(cfg *config.Config, states []netfilter.PolicyState) []ledPolicy {
	var out []ledPolicy
	for _, st := range states {
		if !st.Led {
			continue
		}
		p := st.Policy
		sp := sniproxy.Policy{ID: p.ID, Name: p.Name, Mark: cfg.Settings.PolicyMark(p.ID), DNSServer: p.Leak.DNSServer}
		if p.Leak.Encrypted() {
			sp.DNSForwarder = func() string { return e.fwd.Endpoint(p.ID) }
		}
		out = append(out, ledPolicy{Policy: sp, key: e.ledKey(st)})
	}
	return out
}

// ledKey is what the pairs of a policy depend on: its devices and rules.
func (e *Engine) ledKey(st netfilter.PolicyState) string {
	return fmt.Sprintf("%q %q %q", st.Clients, st.Excluded, e.redirectsOf(st.Policy))
}

// syncLed has the pairs follow the policies.
func (e *Engine) syncLed(pols []ledPolicy) {
	e.led.sync(pols, func(id int) error {
		err := e.ipset().Flush(netfilter.SetName(id, netfilter.KindLed, false))
		if e.Caps().IPv6 {
			err = errors.Join(err, e.ipset().Flush(netfilter.SetName(id, netfilter.KindLed, true)))
		}
		return err
	})
}

// ledSources returns the addresses that a device which asked from an address
// connects from, for one family.
func (e *Engine) ledSources(from netip.Addr, v6 bool) []netip.Addr {
	var out []netip.Addr
	if from.Is6() == v6 && !from.IsLinkLocalUnicast() {
		out = append(out, from)
		if !v6 {
			return out
		}
	}
	// The others that the router knows now: a device has several IPv6
	// addresses, and may ask from one that it uses for nothing else.
	table := e.neighbors
	if table == nil {
		table = sniproxy.Neighbors
	}
	list, err := table()
	if err != nil {
		return out
	}
	i := slices.IndexFunc(list, func(n sniproxy.Neighbor) bool { return n.IP.Unmap().WithZone("") == from })
	if i < 0 {
		return out
	}
	for _, n := range list {
		if a := n.IP.Unmap().WithZone(""); n.MAC == list[i].MAC && a.Is6() == v6 && !a.IsLinkLocalUnicast() && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

// ledWants reports whether the connections of a device to name, which the
// policy leads elsewhere, are to be intercepted.
func (e *Engine) ledWants(st netfilter.PolicyState, from netip.Addr, name string) bool {
	if !st.Led || !from.IsValid() || !e.isDaemon() || !e.mitm.Wants(from, append(e.sni.PoliciesOf(from), st.Policy.ID), name) {
		return false
	}
	h := e.runtime().MITM.Helper
	return !h.On() || from.String() != h.Addr // that opens the sites itself
}

// noteLed has a device's connections to the addresses that a redirect: rule of
// the policy gave it go to the proxy.
func (l *leader) noteLed(srcs, addrs []netip.Addr) {
	e, id := l.e, l.st.Policy.ID
	e.led.write.Lock()
	defer e.led.write.Unlock()
	for _, a := range addrs {
		set := netfilter.SetName(id, netfilter.KindLed, a.Is6())
		for _, src := range srcs {
			// One that is blocked for the device stays with the kernel, whose
			// rules refuse it and count that.
			k := ledPair{src, a}
			if src.Is6() != a.Is6() || e.dropsFor(k) || !e.led.add(id, l.ledKey, k, time.Now()) {
				continue
			}
			for _, proto := range []string{"tcp", "udp"} {
				if err := e.ipset().AddFlow(set, src, proto, 443, a, 0); err != nil {
					logx.Debugf("policy %d: %s to %s: %v", id, src, a, err)
				}
			}
		}
	}
}

// dropsFor reports whether a drop session may block a pair.
func (e *Engine) dropsFor(k ledPair) bool {
	client, addr := k.client.String(), k.dst.String()
	s := &e.sess
	s.mu.Lock()
	defer s.mu.Unlock()
	for sk, se := range s.m {
		if sk.Addr == addr && se.Source == SessionDrop && (sk.Client == client || len(se.Share) > 0) {
			return true
		}
	}
	return false
}

// unlead takes out the pairs that a drop session blocks now.
func (e *Engine) unlead() {
	l := &e.led
	l.write.Lock()
	defer l.write.Unlock()
	l.mu.Lock()
	pairs := slices.Collect(maps.Keys(l.m))
	l.mu.Unlock()
	if len(pairs) == 0 {
		return
	}
	drops := map[string]bool{} // the addresses with a drop session
	e.sess.mu.Lock()
	for k, se := range e.sess.m {
		if se.Source == SessionDrop {
			drops[k.Addr] = true
		}
	}
	e.sess.mu.Unlock()
	if len(drops) == 0 {
		return
	}
	until := time.Now().Add(ledGrace)
	for _, k := range pairs {
		if !drops[k.dst.String()] || !e.dropsFor(k) {
			continue
		}
		var sets []string
		l.mu.Lock()
		for id, t := range l.m[k] {
			if t.After(until) {
				l.m[k][id] = until
				sets = append(sets, netfilter.SetName(id, netfilter.KindLed, k.dst.Is6()))
			}
		}
		l.mu.Unlock()
		if len(sets) > 0 {
			e.ipset().DelFlow(sets, k.client, "tcp", 443, k.dst)
			e.ipset().DelFlow(sets, k.client, "udp", 443, k.dst)
		}
	}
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

// redirectsOf lists the redirect: rules of a policy that start from a name.
func (e *Engine) redirectsOf(p config.Policy) []string {
	var out []string
	for _, r := range e.domainSet(p).Redirects {
		if r.Kind != match.CIDR {
			out = append(out, r.Raw)
		}
	}
	return out
}
