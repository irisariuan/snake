package snakey

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/pass"
)

// Passes let a snake app on a device connect straight to the snakey
// server behind one of this router's outbound tunnels, instead of
// through the router. The app asks the router, the router asks the server
// over its own tunnel for a pass for the app's keys (snakey-protocol
// package pass) and hands the token back. The app then keeps a heartbeat
// to the router; the router renews the pass while heartbeats arrive and
// cancels it when they stop. The server ends the pass by itself when the
// app's session ends.
const (
	// HeartbeatEvery is how often an app sends its heartbeat.
	HeartbeatEvery = 20 * time.Second
	// HeartbeatTimeout is how long the router keeps a pass without one.
	HeartbeatTimeout = 2 * time.Minute
	// renewEvery is how often the router renews live passes at their
	// servers (the server's lease is pass.DefaultLease, 2 minutes).
	renewEvery = 30 * time.Second
)

// PassRequest is what an app sends to get a pass: its own public keys.
type PassRequest struct {
	Name     string `json:"name"`
	Pin      string `json:"pin"`
	MambaKey string `json:"mamba_key,omitempty"`
}

// PassAnswer is what the app gets back.
type PassAnswer struct {
	Token string `json:"token"`
	ID    string `json:"id"`
	// Tunnel is the router's tunnel whose server the token is for.
	Tunnel string `json:"tunnel"`
	// HeartbeatSeconds and TimeoutSeconds tell the app how often to
	// send heartbeats and how long the router waits for one.
	HeartbeatSeconds int `json:"heartbeat_seconds"`
	TimeoutSeconds   int `json:"timeout_seconds"`
}

// heldPass is a pass the router renews.
type heldPass struct {
	id     string
	tunnel string
	gw     netip.Addr
	beat   time.Time
}

// passDesk keeps the router's passes.
type passDesk struct {
	mu     sync.Mutex
	passes map[string]*heldPass
	stop   chan struct{}
}

// DialVia returns a dial function that reaches addresses through one
// outbound tunnel (the engine binds the socket to the tunnel's interface
// and gives it the tunnel's probe mark). Set by the engine; nil means
// passes are off.
type DialVia func(tunnelName string) func(ctx context.Context, network, addr string) (net.Conn, error)

func (m *Manager) desk() *passDesk {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.passes == nil {
		m.passes = &passDesk{passes: map[string]*heldPass{}, stop: make(chan struct{})}
		go m.renewLoop(m.passes)
	}
	return m.passes
}

func (m *Manager) passClient(tunnelName string, gw netip.Addr) *pass.Client {
	hc := &http.Client{Timeout: 8 * time.Second}
	if m.DialVia != nil {
		hc.Transport = &http.Transport{DialContext: m.DialVia(tunnelName), DisableKeepAlives: true}
	}
	return &pass.Client{Gateway: gw, HTTP: hc}
}

// IssuePass asks the server of an outbound tunnel for a pass for an
// app's keys and returns the token for the app.
func (m *Manager) IssuePass(ctx context.Context, tunnelName string, req PassRequest) (PassAnswer, error) {
	if m.DialVia == nil {
		return PassAnswer{}, errors.New("passes are not available on this router")
	}
	p, conf, ok := m.session(tunnelName)
	if !ok {
		return PassAnswer{}, fmt.Errorf("snakey tunnel %s is not connected", tunnelName)
	}
	var lastErr error
	for _, gw := range pass.Gateways(p) {
		cl := m.passClient(tunnelName, gw)
		is, err := cl.Issue(ctx, pass.Request{Name: req.Name, Pin: req.Pin, MambaKey: req.MambaKey})
		if err != nil {
			lastErr = err
			if isRefusal(err) {
				break // the service answered: no point asking elsewhere
			}
			continue
		}
		d := m.desk()
		d.mu.Lock()
		d.passes[is.ID] = &heldPass{id: is.ID, tunnel: tunnelName, gw: gw, beat: time.Now()}
		d.mu.Unlock()
		return PassAnswer{
			Token:            tokenFor(conf, is).String(),
			ID:               is.ID,
			Tunnel:           tunnelName,
			HeartbeatSeconds: int(HeartbeatEvery / time.Second),
			TimeoutSeconds:   int(HeartbeatTimeout / time.Second),
		}, nil
	}
	if lastErr == nil {
		lastErr = errors.New("the tunnel's server announced no address to ask")
	}
	return PassAnswer{}, fmt.Errorf("the snakey server did not give a pass (it must allow this router to hand out passes: snakey device passes NAME on): %w", lastErr)
}

func isRefusal(err error) bool {
	return err != nil && strings.Contains(err.Error(), "server refused")
}

// tokenFor builds the app's token from how this router reaches the server.
func tokenFor(c *Conf, is pass.Issued) pass.Token {
	t := pass.Token{Version: 1, ID: is.ID, Issuer: c.Name, ServerPin: c.ServerPin, UseBy: is.UseBy.Unix()}
	if c.QUIC != nil {
		t.QUICAddr, t.QUICServerName, t.KnockKey = c.QUIC.Addr, c.QUIC.ServerName, c.QUIC.KnockKey
	}
	if c.Mamba != nil {
		t.MambaAddr, t.MambaKey = c.Mamba.Addr, c.Mamba.ServerKey
	}
	if c.WS != nil {
		t.WSURL, t.PinOuter = c.WS.URL, c.WS.PinOuter
	}
	for _, n := range c.Transports {
		t.Order = append(t.Order, configName(n))
	}
	return t
}

func configName(s string) string {
	switch s {
	case "viper", "Viper":
		return "quic"
	case "boa", "Boa":
		return "ws"
	}
	return s
}

// Heartbeat notes a heartbeat for each pass id and returns the ids the
// router still holds (the others ended: the app's session closed, the
// pass was cancelled, or it was never given).
func (m *Manager) Heartbeat(ids []string) []string {
	d := m.desk()
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	alive := []string{}
	for _, id := range ids {
		if h, ok := d.passes[id]; ok {
			h.beat = now
			alive = append(alive, id)
		}
	}
	return alive
}

// CancelPass ends a pass now.
func (m *Manager) CancelPass(id string) {
	d := m.desk()
	d.mu.Lock()
	h, ok := d.passes[id]
	delete(d.passes, id)
	d.mu.Unlock()
	if ok {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		_ = m.passClient(h.tunnel, h.gw).Cancel(ctx, id)
	}
}

// PassCount returns how many passes the router holds.
func (m *Manager) PassCount() int {
	d := m.desk()
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.passes)
}

// renewLoop renews passes whose app still sends heartbeats and cancels
// the others.
func (m *Manager) renewLoop(d *passDesk) {
	t := time.NewTicker(renewEvery)
	defer t.Stop()
	for {
		select {
		case <-d.stop:
			return
		case <-t.C:
			m.renewOnce(d, time.Now())
		}
	}
}

// renewOnce is one round of renewLoop.
func (m *Manager) renewOnce(d *passDesk, now time.Time) {
	type key struct {
		tunnel string
		gw     netip.Addr
	}
	renew := map[key][]string{}
	var cancel []*heldPass
	d.mu.Lock()
	for id, h := range d.passes {
		if now.Sub(h.beat) > HeartbeatTimeout {
			cancel = append(cancel, h)
			delete(d.passes, id)
			continue
		}
		k := key{h.tunnel, h.gw}
		renew[k] = append(renew[k], id)
	}
	d.mu.Unlock()
	for _, h := range cancel {
		m.log().Info("snakey pass: no heartbeat, cancelling", "tunnel", h.tunnel, "id", h.id[:8])
		ctx, c := context.WithTimeout(context.Background(), 8*time.Second)
		_ = m.passClient(h.tunnel, h.gw).Cancel(ctx, h.id)
		c()
	}
	for k, ids := range renew {
		ctx, c := context.WithTimeout(context.Background(), 8*time.Second)
		alive, err := m.passClient(k.tunnel, k.gw).Renew(ctx, ids)
		c()
		if err != nil {
			// The tunnel may be reconnecting; the server's lease
			// covers a missed round or three.
			continue
		}
		keep := map[string]bool{}
		for _, id := range alive {
			keep[id] = true
		}
		d.mu.Lock()
		for _, id := range ids {
			if !keep[id] {
				delete(d.passes, id) // ended at the server
			}
		}
		d.mu.Unlock()
	}
}
