package snakey

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/snakeyconf"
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
	// maxPerSource is how many passes one address on the network may
	// hold at once, so one device cannot use up the server's limit for
	// this router (pass.DefaultMaxPerIssuer).
	maxPerSource = 4
)

// PassRequest is what an app sends to get a pass: its own public keys.
type PassRequest struct {
	Name     string `json:"name"`
	Pin      string `json:"pin"`
	MambaKey string `json:"mamba_key,omitempty"`
	// Hops is how many servers further on than the tunnel's own the pass
	// may be for (pass.Request.Hops). An app that does not know tokens for
	// those leaves it out.
	Hops int `json:"hops,omitempty"`
	// Policy is the router policy the pass is for and From the address
	// that asked; set by the router, not sent by the app.
	Policy int        `json:"-"`
	From   netip.Addr `json:"-"`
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
	// End is why the token is for no server further on, if Hops was set.
	End pass.Why `json:"end,omitempty"`
}

// heldPass is a pass the router renews.
type heldPass struct {
	id      string
	tunnel  string
	gw      netip.Addr
	policy  int
	from    netip.Addr
	beat    time.Time // last heartbeat
	renewed time.Time // last renewal the server confirmed
}

// drop takes a pass out. d.mu is held.
func (d *passDesk) drop(id string, now time.Time) *heldPass {
	h := d.passes[id]
	if h == nil {
		return nil
	}
	delete(d.passes, id)
	if d.left == nil {
		d.left = map[int]time.Time{}
	}
	d.left[h.policy] = now
	return h
}

// passDesk keeps the router's passes.
type passDesk struct {
	mu      sync.Mutex
	passes  map[string]*heldPass
	left    map[int]time.Time // by policy: when a pass last ended
	stop    chan struct{}
	running bool
}

// PassStillOK says whether a pass for a policy through a tunnel may still
// be held: the conditions for giving it (snake on, the policy offered to
// every device, its active tunnel this connected snakey tunnel) are
// checked again at each renewal. Set by the engine; nil keeps passes
// until their heartbeats stop.
type PassStillOK func(policy int, tunnel string) bool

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
	}
	return m.passes
}

// startRenewing starts the renew loop once, when the first pass is held.
func (m *Manager) startRenewing(d *passDesk) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.running {
		d.running = true
		go m.renewLoop(d, d.stop)
	}
}

// StopPasses cancels every pass the router holds and stops renewing.
func (m *Manager) StopPasses() {
	d := m.desk()
	d.mu.Lock()
	held := d.passes
	d.passes = map[string]*heldPass{}
	if d.running {
		close(d.stop)
		d.running = false
		d.stop = make(chan struct{})
	}
	d.mu.Unlock()
	for _, h := range held {
		m.cancelAtServer(h)
	}
}

func (m *Manager) cancelAtServer(h *heldPass) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	_ = m.passClient(h.tunnel, h.gw).Cancel(ctx, h.id)
}

// shortID is the start of a pass id, for logs.
func shortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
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
	if req.Hops <= 0 && !tokenCanSay(conf) {
		return PassAnswer{}, errOnlyKrait
	}
	d := m.desk()
	if req.From.IsValid() {
		n := 0
		d.mu.Lock()
		for _, h := range d.passes {
			if h.from == req.From {
				n++
			}
		}
		d.mu.Unlock()
		if n >= maxPerSource {
			return PassAnswer{}, fmt.Errorf("this device already holds %d passes; end one first", n)
		}
	}
	var lastErr error
	for _, gw := range pass.Gateways(p) {
		if m.isLocal(gw) {
			// The kernel delivers a packet for one of the router's own
			// addresses to the router: the request would never enter
			// the tunnel, and time out.
			lastErr = fmt.Errorf("the server's address in the tunnel, %s, is also one of this router's own addresses, so the router cannot reach it: "+
				"the tunnel's server and this router (its own Snakey server, most likely) use the same network; change the network of one of them", gw)
			continue
		}
		cl := m.passClient(tunnelName, gw)
		is, err := cl.Issue(ctx, pass.Request{Name: req.Name, Pin: req.Pin, MambaKey: req.MambaKey, Hops: min(max(req.Hops, 0), pass.MaxHops)})
		if err != nil {
			lastErr = err
			if isRefusal(err) {
				break // the service answered: no point asking elsewhere
			}
			continue
		}
		if len(is.ID) < 16 {
			return PassAnswer{}, fmt.Errorf("the snakey server answered a malformed pass id %q", is.ID)
		}
		token := is.Token // made by the server before the one it is for
		if token == "" && !tokenCanSay(conf) {
			m.cancelAtServer(&heldPass{id: is.ID, tunnel: tunnelName, gw: gw})
			return PassAnswer{}, errOnlyKrait
		}
		if token == "" {
			token = tokenFor(conf, is).String()
		} else if t, err := pass.ParseToken(token); err != nil || t.ID != is.ID {
			m.cancelAtServer(&heldPass{id: is.ID, tunnel: tunnelName, gw: gw})
			return PassAnswer{}, errors.New("the snakey server answered a token that is not for this pass")
		}
		now := time.Now()
		d.mu.Lock()
		d.passes[is.ID] = &heldPass{id: is.ID, tunnel: tunnelName, gw: gw, policy: req.Policy, from: req.From, beat: now, renewed: now}
		d.mu.Unlock()
		m.startRenewing(d)
		return PassAnswer{
			Token:            token,
			End:              is.End,
			ID:               is.ID,
			Tunnel:           tunnelName,
			HeartbeatSeconds: int(HeartbeatEvery / time.Second),
			TimeoutSeconds:   int(HeartbeatTimeout / time.Second),
		}, nil
	}
	if lastErr == nil {
		lastErr = errors.New("the tunnel's server announced no address to ask")
	}
	if isRefusal(lastErr) {
		return PassAnswer{}, fmt.Errorf("the snakey server did not give a pass (it must allow this router to hand out passes: snakey device passes NAME on): %w", lastErr)
	}
	return PassAnswer{}, fmt.Errorf("the snakey server gave no pass: %w", lastErr)
}

// isLocal reports whether an address is one of the router's own.
func (m *Manager) isLocal(a netip.Addr) bool {
	if m.IsLocal != nil {
		return m.IsLocal(a)
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, ia := range addrs {
		if n, ok := ia.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok && ip.Unmap() == a.Unmap() {
				return true
			}
		}
	}
	return false
}

func isRefusal(err error) bool {
	return err != nil && strings.Contains(err.Error(), "server refused")
}

// errOnlyKrait: a token has no place for Krait's meeting point.
var errOnlyKrait = errors.New("this tunnel reaches its server only through Krait, and passes do not work with Krait: apps use the tunnel through the router")

// tokenCanSay reports whether a token can name a way to the tunnel's server.
func tokenCanSay(c *Conf) bool {
	t := tokenFor(c, pass.Issued{})
	return t.QUICAddr != "" || t.MambaAddr != "" || t.CobraAddr != "" || t.WSURL != ""
}

// tokenFor builds the app's token from how this router reaches the server.
func tokenFor(c *Conf, is pass.Issued) pass.Token {
	t := pass.Token{Version: 1, ID: is.ID, Issuer: c.Name, ServerPin: c.ServerPin, UseBy: is.UseBy.Unix(), Grace: is.GraceSeconds}
	if c.QUIC != nil {
		t.QUICAddr, t.QUICServerName, t.KnockKey = c.QUIC.Addr, c.QUIC.ServerName, c.QUIC.KnockKey
	}
	if c.Mamba != nil {
		t.MambaAddr, t.MambaKey = c.Mamba.Addr, c.Mamba.ServerKey
	}
	if c.Cobra != nil {
		// Cobra uses the server's Mamba key: from the mamba block, or the
		// cobra block's own copy when the server offers no Mamba.
		if c.Cobra.ServerKey != "" {
			t.MambaKey = c.Cobra.ServerKey
		}
		if t.MambaKey != "" {
			t.CobraAddr = c.Cobra.Addr
		}
	}
	if c.WS != nil {
		t.WSURL, t.PinOuter = c.WS.URL, c.WS.PinOuter
	}
	for _, n := range c.Transports {
		if n = snakeyconf.TransportName(n); n != KraitUDP && (n != CobraTCP || t.CobraAddr != "") {
			t.Order = append(t.Order, n)
		}
	}
	if len(c.Transports) > 0 && len(t.Order) == 0 {
		// The tunnel is held to Krait: no order would mean every other
		// protocol, which is not what the person chose.
		t.QUICAddr, t.MambaAddr, t.CobraAddr, t.WSURL = "", "", "", ""
	}
	return t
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
	h := d.drop(id, time.Now())
	d.mu.Unlock()
	if h != nil {
		m.cancelAtServer(h)
	}
}

// PassCount returns how many passes the router holds.
func (m *Manager) PassCount() int {
	d := m.desk()
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.passes)
}

// PassPolicies returns the policies the router holds passes of, and when a
// pass of a policy last ended.
func (m *Manager) PassPolicies() (held map[int]bool, left map[int]time.Time) {
	d := m.desk()
	d.mu.Lock()
	defer d.mu.Unlock()
	held = map[int]bool{}
	for _, h := range d.passes {
		held[h.policy] = true
	}
	return held, maps.Clone(d.left)
}

// renewLoop renews passes whose app still sends heartbeats and cancels
// the others.
func (m *Manager) renewLoop(d *passDesk, stop <-chan struct{}) {
	t := time.NewTicker(renewEvery)
	defer t.Stop()
	for {
		select {
		case <-stop:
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
	var why []string
	ok := m.PassStillOK
	d.mu.Lock()
	for id, h := range d.passes {
		switch {
		case now.Sub(h.beat) > HeartbeatTimeout:
			why = append(why, "no heartbeat")
		case ok != nil && !ok(h.policy, h.tunnel):
			why = append(why, "the policy no longer allows it")
		case now.Sub(h.renewed) > pass.DefaultLease:
			// Renewals failed for a whole lease: the server has
			// ended it already.
			why = append(why, "not renewed in time")
		default:
			k := key{h.tunnel, h.gw}
			renew[k] = append(renew[k], id)
			continue
		}
		cancel = append(cancel, h)
		d.drop(id, now)
	}
	d.mu.Unlock()
	for i, h := range cancel {
		m.log().Info("snakey pass: cancelling", "why", why[i], "tunnel", h.tunnel, "id", shortID(h.id))
		m.cancelAtServer(h)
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
				d.drop(id, now) // ended at the server
			} else if h := d.passes[id]; h != nil {
				h.renewed = now
			}
		}
		d.mu.Unlock()
	}
}
