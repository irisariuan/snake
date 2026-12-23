package dnsinspect

import (
	"net/netip"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake/internal/logx"
)

// Redirect: rules: the device's lookup of the site in front is answered with
// the addresses of where the rule leads, so it connects to there and still
// says the old name. Nobody is asked for the old one, which may not exist.

const (
	// leadsMax is how many of these lookups run at once. The queue does not
	// wait for them.
	leadsMax = 64
	// leadLife bounds how long a device keeps such an answer: the rule may be
	// taken back.
	leadLife = time.Minute
	// leadAddrs is how many addresses an answer has at most.
	leadAddrs = 8

	typeSVCB  = dnsmessage.Type(64)
	typeHTTPS = dnsmessage.Type(65)
)

// Led is the number of lookups answered for redirect: rules.
func (b *Blocker) Led() uint64 { return b.led.Load() }

// Redirect returns the rule that leads a device's connections to name
// elsewhere, and its policy: the first one that has a rule for the name.
func (b *Blocker) Redirect(client netip.Addr, mac, name string) (*BlockPolicy, match.Pattern, bool) {
	pols := b.pol.Load()
	if pols == nil {
		return nil, match.Pattern{}, false
	}
	client = client.Unmap()
	for i := range *pols {
		p := &(*pols)[i]
		if !p.Covers(client, mac) {
			continue
		}
		if r := p.Set.MatchAny(name); r.Matched {
			if q, ok := p.Set.Redirect(name, netip.Addr{}); ok && !r.Drop && p.Lead != nil {
				return p, q, true
			}
			break
		}
		if p.All {
			break
		}
	}
	return nil, match.Pattern{}, false
}

// lead returns what answers a device's question for a site that is led
// elsewhere, nil for any other.
func (b *Blocker) lead(client netip.Addr, mac string, h dnsmessage.Header, q dnsmessage.Question) func() []byte {
	switch q.Type {
	case dnsmessage.TypeA, dnsmessage.TypeAAAA, typeSVCB, typeHTTPS:
	default: // not about where to connect
		return nil
	}
	name := clean(q.Name.String())
	p, r, ok := b.Redirect(client, mac, name)
	if !ok {
		return nil
	}
	b.led.Add(1)
	return func() []byte {
		m := dnsmessage.Message{Header: dnsmessage.Header{ID: h.ID, Response: true, RecursionDesired: h.RecursionDesired, RecursionAvailable: true},
			Questions: []dnsmessage.Question{q}}
		// Of the others (HTTPS records) the old site's would lead back there.
		if v6 := q.Type == dnsmessage.TypeAAAA; v6 || q.Type == dnsmessage.TypeA {
			addrs, ttl, err := p.Lead(client.Unmap().String(), r.Raw, name, r.To, v6)
			if err != nil {
				logx.Debugf("dns: %s, which %q leads elsewhere for %s: %v", name, r.Raw, client.Unmap(), err)
				m.RCode = dnsmessage.RCodeServerFailure
			}
			rh := dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, Type: q.Type, TTL: uint32(max(min(ttl, leadLife), time.Second) / time.Second)}
			for _, a := range addrs[:min(len(addrs), leadAddrs)] {
				if v6 {
					m.Answers = append(m.Answers, dnsmessage.Resource{Header: rh, Body: &dnsmessage.AAAAResource{AAAA: a.As16()}})
				} else {
					m.Answers = append(m.Answers, dnsmessage.Resource{Header: rh, Body: &dnsmessage.AResource{A: a.As4()}})
				}
			}
		}
		out, err := m.Pack()
		if err != nil {
			return nil
		}
		return out
	}
}
