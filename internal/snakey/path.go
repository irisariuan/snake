package snakey

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/hop"
	"github.com/irisariuan/snakey-protocol/snakey/pass"
)

// Several hops. The server of an outbound tunnel may pass traffic on to a
// server after it, which may do the same:
//
//	app ──▶ this router ──▶ server B ──▶ server C
//
// A pass can be for a server further on than B (PassRequest.Hops); Path
// tells which servers there are and why the way for passes ends. For the
// devices of the inbound server this router is itself such a hop: Onward.

// pathFresh is how long an answer about a path is used again: any device on
// the network may ask.
const pathFresh = 5 * time.Second

// maxOnward is how many passes for servers further on one device of the
// inbound server may hold. It may be a router with devices of its own, but
// it must not use up what the next server gives this one
// (pass.DefaultMaxPerIssuer).
const maxOnward = pass.DefaultMaxPerIssuer / 2

type pathSeen struct {
	mu   sync.Mutex
	at   time.Time
	path []pass.PathHop
	why  pass.Why
}

// errClash: the far server's tunnel address is this router's own too.
var errClash = errors.New("the tunnel's server has an address that is this router's own")

// gateway returns where a connected tunnel's server runs its pass service.
func (m *Manager) gateway(tunnelName string) (netip.Addr, *Conf, error) {
	p, conf, ok := m.session(tunnelName)
	if !ok || m.DialVia == nil {
		return netip.Addr{}, nil, pass.WhyDown
	}
	err := error(pass.WhyUnknown)
	for _, gw := range pass.Gateways(p) {
		if !m.isLocal(gw) {
			return gw, conf, nil
		}
		err = errClash
	}
	return netip.Addr{}, nil, err
}

// WhyClash is Path's reason when the server cannot be asked because its
// tunnel address is also one of this router's own (see IssuePass).
const WhyClash pass.Why = "clash"

// Path returns the servers a tunnel's traffic goes through, from the
// tunnel's own on, as they tell it themselves. The reason says why there is
// no answer, "" if there is one.
func (m *Manager) Path(ctx context.Context, tunnelName string) ([]pass.PathHop, pass.Why) {
	gw, _, err := m.gateway(tunnelName)
	if err != nil {
		var w pass.Why
		if errors.As(err, &w) {
			return nil, w
		}
		return nil, WhyClash
	}
	m.mu.Lock()
	if m.paths == nil {
		m.paths = map[string]*pathSeen{}
	}
	s := m.paths[tunnelName]
	if s == nil {
		s = &pathSeen{}
		m.paths[tunnelName] = s
	}
	m.mu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Since(s.at) < pathFresh {
		return s.path, s.why
	}
	// Others wait for the answer too, so it does not end with this caller.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second)
	defer cancel()
	s.path, err = m.passClient(tunnelName, gw).Path(ctx, pass.MaxHops)
	s.why = ""
	if err != nil || len(s.path) == 0 {
		s.path, s.why = nil, pass.WhyUnknown // an older one, most likely
	}
	s.at = time.Now()
	return s.path, s.why
}

// Onward is the way on through an outbound tunnel for the devices of the
// inbound server (pass.Service.Next): own are the networks that never go
// there.
func (m *Manager) Onward(tunnelName string, own []netip.Prefix) (*pass.Onward, error) {
	gw, conf, err := m.gateway(tunnelName)
	if err != nil {
		if err == errClash {
			err = pass.WhyUnknown
		}
		return nil, err
	}
	return &pass.Onward{Name: tunnelName, Client: m.passClient(tunnelName, gw), Token: tokenFor(conf, pass.Issued{}), Rule: hop.Rule{Own: own}}, nil
}
