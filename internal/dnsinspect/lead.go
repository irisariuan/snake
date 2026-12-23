package dnsinspect

import (
	"net/netip"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake-core/shared/sendon"
	"github.com/irisariuan/snake/internal/logx"
)

// Redirect: rules: the device's lookup of the site in front is answered with
// the addresses of where the rule leads, so it connects to there and still
// says the old name. Nobody is asked for the old one, which may not exist.

const (
	// leadsMax is how many of these lookups run at once. The queue does not
	// wait for them.
	leadsMax = 128
	// leadsEach is how many of them one device has at most: a tunnel that
	// does not answer holds each for some seconds.
	leadsEach = 16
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

// Leads returns the redirect: rule of a policy's set for name. Exclusions and
// what blocks the name come first; of the drop[...], route: and if: rules the
// last one that acts counts, as for the connections. holds evaluates an if:.
func Leads(set *match.Set, name string, holds func(*match.Route) bool) (match.Pattern, bool) {
	q, ok := set.Redirect(name, netip.Addr{})
	if !ok {
		return q, false
	}
	if r := set.MatchAny(name); !r.Matched || r.Drop {
		return q, false
	}
	blocked := false
	for _, st := range set.StepsFor(name) {
		kind, opts := match.ActDrop, match.Opts{}
		if st.Route == nil {
			opts = st.Drop.Opts
		} else if a := st.Route.Pick(st.Route.If == nil || holds(st.Route), name); a != nil {
			kind, opts = a.Kind, a.Opts
		} else {
			continue
		}
		blocked = kind == match.ActDrop && opts.SetMode() != match.SetOff // that only ends a block
	}
	return q, !blocked
}

// leadSlots bounds the lookups under way, in all and for each device.
type leadSlots struct {
	mu  sync.Mutex
	n   int
	dev map[string]int
}

func (s *leadSlots) take(device string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.n >= leadsMax || s.dev[device] >= leadsEach {
		return false
	}
	if s.dev == nil {
		s.dev = map[string]int{}
	}
	s.n++
	s.dev[device]++
	return true
}

func (s *leadSlots) free(device string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n--
	if s.dev[device]--; s.dev[device] <= 0 {
		delete(s.dev, device)
	}
}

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
			q, ok := Leads(p.Set, name, func(r *match.Route) bool { return p.Holds != nil && p.Holds(client.String(), r) })
			if ok && p.Lead != nil {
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

// SendTo returns where a policy sends the browser of a device on to that asked
// for a page of name at the address dst.
func (b *Blocker) SendTo(client netip.Addr, mac, name string, dst netip.Addr) (string, bool) {
	if dst == sendon.Addr {
		_, r, ok := b.Redirect(client, mac, name)
		return r.To, ok && r.Browser
	}
	pols := b.pol.Load()
	if pols == nil {
		return "", false
	}
	for i := range *pols {
		p := &(*pols)[i]
		if !p.Covers(client.Unmap(), mac) {
			continue
		}
		// By the address: names are led elsewhere when they are looked up.
		if r, ok := p.Set.Redirect("", dst); ok {
			return r.To, r.Browser && r.To != name
		}
		if p.All {
			break
		}
	}
	return "", false
}

// sendOn answers a question for a site that browsers are sent away from: with
// where Snake answers for it (internal/sender).
func sendOn(h dnsmessage.Header, q dnsmessage.Question, works bool) []byte {
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: h.ID, Response: true, RecursionDesired: h.RecursionDesired, RecursionAvailable: true},
		Questions: []dnsmessage.Question{q}}
	if !works {
		m.RCode = dnsmessage.RCodeServerFailure
	} else if q.Type == dnsmessage.TypeA {
		m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, Type: q.Type, TTL: uint32(leadLife / time.Second)},
			Body: &dnsmessage.AResource{A: sendon.Addr.As4()}}}
	}
	out, _ := m.Pack()
	return out
}

// lead returns what answers a device's question for a site that is led
// elsewhere, nil for any other. slow: it may take a lookup.
func (b *Blocker) lead(client netip.Addr, mac string, h dnsmessage.Header, q dnsmessage.Question) (answer func() []byte, slow bool) {
	switch q.Type {
	case dnsmessage.TypeA, dnsmessage.TypeAAAA, typeSVCB, typeHTTPS:
	default: // not about where to connect
		return nil, false
	}
	name := clean(q.Name.String())
	p, r, ok := b.Redirect(client, mac, name)
	if !ok {
		return nil, false
	}
	if r.Browser {
		b.led.Add(1)
		return func() []byte { return sendOn(h, q, p.SendsOn) }, false
	}
	// Nobody is asked for the other site either if its lookup is refused.
	if pol, rule, ok := b.blocks(client, mac, r.To); ok {
		return func() []byte {
			b.refuseLookup(pol, client, rule, r.To)
			out, _ := noSuchName(h, q)
			return out
		}, false
	}
	b.led.Add(1)
	slow = q.Type == dnsmessage.TypeA || q.Type == dnsmessage.TypeAAAA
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
	}, slow
}
