package sniproxy

// Real and made-up ECH.
//
// Chrome and Firefox put a made-up Encrypted Client Hello extension into
// every ClientHello for a site they have no ECH configuration for. The
// name next to it is the site's own, and the connection has to be treated
// like any other. mitm.HidesName asks the site which of the two it is.
// That takes a connection to the site, so it is done only where the answer
// makes a difference, and the answer is kept.

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/mitm"
)

// Tunables (variables so tests can shorten them).
var (
	// echAskTimeout bounds asking one site, waiting for its turn
	// included. The device waits for it.
	echAskTimeout = 5 * time.Second
	// echAnswerTTL is how long a site's answer is kept, echFailTTL how
	// long it is not asked again after it gave none.
	echAnswerTTL = time.Hour
	echFailTTL   = time.Minute
)

const (
	echMaxAnswers   = 4096
	echMaxAsking    = 64 // sites asked at once
	echMaxPerClient = 16 // of those, for one device; its others wait
)

// echAnswer is what is known about the name in a ClientHello with the ECH
// extension.
type echAnswer int

const (
	echUnknown echAnswer = iota // not asked yet, or no valid answer
	echOpen                     // the extension is made up: the name is the site's own
	echHides                    // the name may stand for a hidden one
)

// echSite is a server name at an address.
type echSite struct {
	name string
	dst  netip.AddrPort
}

// echAsker is who asks a site, and by which way. Only valid answers are
// shared: no device gets the failures of another, or of another tunnel.
type echAsker struct {
	echSite
	client netip.Addr
	mark   uint32
}

type echKept struct {
	answer echAnswer
	exp    time.Time
}

// echQuestion is a site being asked, or one that gave no answer.
type echQuestion struct {
	done   chan struct{} // closed when the fields below are set
	answer echAnswer
	exp    time.Time
}

func (q *echQuestion) ready() bool {
	select {
	case <-q.done:
		return true
	default:
		return false
	}
}

// echAnswers are the sites' answers and the open questions.
type echAnswers struct {
	mu        sync.Mutex
	kept      map[echSite]echKept
	questions map[echAsker]*echQuestion
	asking    int
	perClient map[netip.Addr]int
	freed     chan struct{} // closed when a question has ended
}

func (e *echAnswers) get(s echSite, now time.Time) echAnswer {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.getLocked(s, now)
}

func (e *echAnswers) getLocked(s echSite, now time.Time) echAnswer {
	if k, ok := e.kept[s]; ok && now.Before(k.exp) {
		return k.answer
	}
	return echUnknown
}

// question returns the asker's question about a site, and whether the
// caller has to ask it and then call end. nil: the answer is known.
func (e *echAnswers) question(s echAsker, now time.Time) (a echAnswer, q *echQuestion, ask bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if a := e.getLocked(s.echSite, now); a != echUnknown {
		return a, nil, false
	}
	if q := e.questions[s]; q != nil && (!q.ready() || now.Before(q.exp)) {
		return echUnknown, q, false
	}
	if len(e.questions) >= echMaxAnswers {
		for k, q := range e.questions {
			if q.ready() {
				delete(e.questions, k)
			}
		}
	}
	if e.questions == nil {
		e.questions = map[echAsker]*echQuestion{}
	}
	q = &echQuestion{done: make(chan struct{})}
	e.questions[s] = q
	return echUnknown, q, true
}

// end keeps what a question brought. retry: it was not really asked, so
// the next connection may try at once.
func (e *echAnswers) end(s echAsker, q *echQuestion, a echAnswer, retry bool) {
	now := time.Now()
	q.answer = a
	e.mu.Lock()
	switch {
	case a != echUnknown:
		delete(e.questions, s)
		if len(e.kept) >= echMaxAnswers {
			for k, v := range e.kept {
				if !now.Before(v.exp) {
					delete(e.kept, k)
				}
			}
			if len(e.kept) >= echMaxAnswers {
				e.kept = nil
			}
		}
		if e.kept == nil {
			e.kept = map[echSite]echKept{}
		}
		e.kept[s.echSite] = echKept{a, now.Add(echAnswerTTL)}
	case retry:
		delete(e.questions, s)
	default:
		q.exp = now.Add(echFailTTL)
	}
	e.mu.Unlock()
	close(q.done)
}

// start waits until the client may ask another site; false: not in time.
func (e *echAnswers) start(ctx context.Context, client netip.Addr) bool {
	for {
		e.mu.Lock()
		if e.asking < echMaxAsking && e.perClient[client] < echMaxPerClient {
			if e.perClient == nil {
				e.perClient = map[netip.Addr]int{}
			}
			e.asking++
			e.perClient[client]++
			e.mu.Unlock()
			return true
		}
		if e.freed == nil {
			e.freed = make(chan struct{})
		}
		freed := e.freed
		e.mu.Unlock()
		select {
		case <-freed:
		case <-ctx.Done():
			return false
		}
	}
}

func (e *echAnswers) stop(client netip.Addr) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.asking--
	if e.perClient[client]--; e.perClient[client] <= 0 {
		delete(e.perClient, client)
	}
	if e.freed != nil {
		close(e.freed)
		e.freed = nil
	}
}

// echKnown returns what is known about a name without asking.
func (p *Proxy) echKnown(name string, dst netip.AddrPort) echAnswer {
	if name == "" {
		return echHides
	}
	return p.echAnswers.get(echSite{name, dst}, time.Now())
}

// askECH returns what the site says about its name, asking it if that is
// not known. dial opens a connection to the site the way the client's
// connection may go; mark is that way's. list, if not nil, gives the ECH
// configuration that the connection to the site will hide the name with: then
// asking does not show the name either.
func (p *Proxy) askECH(client netip.Addr, name string, dst netip.AddrPort, mark uint32, list func(context.Context) []byte, dial func(context.Context) (net.Conn, error)) echAnswer {
	if name == "" {
		return echHides
	}
	s := echAsker{echSite{name, dst}, client, mark}
	a, q, ask := p.echAnswers.question(s, time.Now())
	if q == nil {
		return a
	}
	if ask {
		p.ask(s, q, list, dial)
	}
	<-q.done
	return q.answer
}

// ask asks a site and ends the question.
func (p *Proxy) ask(s echAsker, q *echQuestion, list func(context.Context) []byte, dial func(context.Context) (net.Conn, error)) {
	answer, retry := echUnknown, false
	defer func() { p.echAnswers.end(s, q, answer, retry) }() // also on a panic
	ctx, cancel := context.WithTimeout(context.Background(), echAskTimeout)
	defer cancel()
	if !p.echAnswers.start(ctx, s.client) {
		retry = true
		return
	}
	defer p.echAnswers.stop(s.client)
	askSite := p.askSite
	if askSite == nil {
		askSite = mitm.HidesName
	}
	var cfg []byte
	if list != nil {
		cfg = list(ctx)
	}
	hides, err := askSite(ctx, dial, s.name, cfg, p.Roots)
	switch {
	case err != nil:
		logx.Debugf("sni proxy: %s (%s): asking about Encrypted Client Hello: %v", s.dst, s.name, err)
	case hides:
		answer = echHides
	default:
		answer = echOpen
	}
}

// askVia is how a site is asked for the connection that the policy taker
// takes as an ECH connection and plain, if any, by its visible name: never
// by a way that neither of the two would use.
func askVia(taker Policy, plain *Policy, outcome int) decision {
	d := decision{pol: taker, routed: true, echAll: true} // echAll: nothing is learned
	if plain != nil && outcome != echRouteAll {
		d.pol = *plain
	}
	return d
}

// dialSite connects to a connection's destination the way d says. On IPv6,
// a policy that cannot carry it is asked for the name's IPv4 address.
func (p *Proxy) dialSite(ctx context.Context, d decision, name string, dst netip.AddrPort) (net.Conn, error) {
	dial := p.dialer()
	v6 := dst.Addr().Is6()
	switch {
	case !d.routed || v6 && d.pol.V6Off:
		return dial(ctx, 0, dst.String()) // via WAN unmarked
	case v6 && d.pol.V6Block:
		return p.dialV4(ctx, dial, d, name, dst.Port())
	case v6 && name != "":
		// Through a tunnel that should carry IPv6. If it does not (an
		// IPv6 address configured for a provider that routes IPv4 only),
		// the client cannot fall back by itself any more: its connection
		// to the proxy is already open. Try IPv4 by name instead.
		c6, cancel6 := context.WithTimeout(ctx, dialTimeout/3)
		up, err := dial(c6, d.pol.Mark, dst.String())
		cancel6()
		if err == nil {
			return up, nil
		}
		up4, err4 := p.dialV4(ctx, dial, d, name, dst.Port())
		if err4 != nil {
			return nil, err
		}
		logx.Debugf("sni proxy: %s (%s) via policy %s: IPv6 failed (%v), connected over IPv4", dst, name, d.pol.Name, err)
		return up4, nil
	}
	return dial(ctx, d.pol.Mark, dst.String())
}

func (p *Proxy) dialer() func(ctx context.Context, mark uint32, addr string) (net.Conn, error) {
	if p.dial != nil {
		return p.dial
	}
	return func(ctx context.Context, mark uint32, addr string) (net.Conn, error) {
		return markedDialer(mark, dialTimeout).DialContext(ctx, "tcp", addr)
	}
}
