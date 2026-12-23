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
	// echAskTimeout bounds asking one site. The device waits for it.
	echAskTimeout = 5 * time.Second
	// echAnswerTTL is how long a site's answer is kept, echFailTTL how
	// long it is not asked again after it gave none.
	echAnswerTTL = time.Hour
	echFailTTL   = time.Minute
)

const (
	echMaxAnswers = 4096
	echMaxAsking  = 64 // sites asked at once
)

// echSite is a server name at an address.
type echSite struct {
	name string
	dst  netip.AddrPort
}

type echAnswer struct {
	done  chan struct{} // closed when the fields below are set
	hides bool          // the name may stand for a hidden one
	exp   time.Time
}

func (a *echAnswer) ready() bool {
	select {
	case <-a.done:
		return true
	default:
		return false
	}
}

// echAnswers are the sites' answers.
type echAnswers struct {
	mu     sync.Mutex
	m      map[echSite]*echAnswer
	asking int
}

// get returns the entry for a site, and whether the caller has to ask the
// site and then call set. nil: too many are being asked.
func (e *echAnswers) get(s echSite, now time.Time) (a *echAnswer, ask bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if a := e.m[s]; a != nil && (!a.ready() || now.Before(a.exp)) {
		return a, false
	}
	if e.asking >= echMaxAsking {
		return nil, false
	}
	if len(e.m) >= echMaxAnswers {
		for k, a := range e.m {
			if a.ready() && !now.Before(a.exp) {
				delete(e.m, k)
			}
		}
		if len(e.m) >= echMaxAnswers {
			e.m = nil // those being asked are still held by who waits for them
		}
	}
	if e.m == nil {
		e.m = map[echSite]*echAnswer{}
	}
	a = &echAnswer{done: make(chan struct{})}
	e.m[s] = a
	e.asking++
	return a, true
}

func (e *echAnswers) set(a *echAnswer, hides bool, ttl time.Duration) {
	e.mu.Lock()
	e.asking--
	e.mu.Unlock()
	a.hides, a.exp = hides, time.Now().Add(ttl)
	close(a.done)
}

// hidesName reports whether the name of a ClientHello with the ECH extension
// may stand for a hidden one. When the site cannot be asked, it may. dial
// opens a connection to the site, the way its answer may be asked for.
//
// Without wait it does not block: known is false while the site is still
// being asked, and hides is then true.
func (p *Proxy) hidesName(name string, dst netip.AddrPort, dial func(context.Context) (net.Conn, error), wait bool) (hides, known bool) {
	if name == "" {
		return true, true
	}
	a, ask := p.echAnswers.get(echSite{name, dst}, time.Now())
	if a == nil {
		return true, true
	}
	if ask {
		go func() {
			hides, ttl := true, echFailTTL
			defer func() {
				if r := recover(); r != nil {
					logx.Errorf("sni proxy: ech panic: %v", r)
					hides, ttl = true, echFailTTL
				}
				p.echAnswers.set(a, hides, ttl)
			}()
			ctx, cancel := context.WithTimeout(context.Background(), echAskTimeout)
			defer cancel()
			askSite := p.askSite
			if askSite == nil {
				askSite = mitm.HidesName
			}
			h, err := askSite(ctx, dial, name, p.Roots)
			if err != nil {
				logx.Debugf("sni proxy: %s (%s): asking about Encrypted Client Hello: %v", dst, name, err)
				return
			}
			hides, ttl = h, echAnswerTTL
		}()
	}
	if !wait && !a.ready() {
		return true, false
	}
	<-a.done
	return a.hides, true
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
