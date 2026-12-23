package snakey

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/transport"
	"github.com/irisariuan/snakey-protocol/snakey/tun"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"

	"github.com/irisariuan/snake/internal/system"
)

// Tunnel is an outbound tunnel to run.
type Tunnel struct {
	Name string // interface name (skx1...)
	Conf *Conf
}

// ClientStatus is the state of one outbound tunnel.
type ClientStatus struct {
	Up        bool      `json:"up"`
	Transport string    `json:"transport,omitempty"` // "quic" or "ws" while up
	Server    string    `json:"server,omitempty"`
	Since     time.Time `json:"since,omitzero"` // connected, or last failure
	Addresses []string  `json:"addresses,omitempty"`
	Error     string    `json:"error,omitempty"` // why it is not connected
}

// Manager runs snake's outbound snakey tunnels. Each one has a TUN
// interface that carries no routes of its own: snake's policy tables
// route into it, like its WireGuard interfaces.
type Manager struct {
	R system.Runner
	// OnChange is called (from another goroutine) when a tunnel connects
	// or loses its connection.
	OnChange func(name string, up bool)
	Log      *slog.Logger
	// DialVia reaches addresses through an outbound tunnel; it is what
	// the router asks a tunnel's server for passes with. nil turns
	// passes off.
	DialVia DialVia
	// IsLocal reports whether an address is one of the router's own
	// (nil: the interfaces are asked). A pass service at such an address
	// cannot be reached through a tunnel.
	IsLocal func(netip.Addr) bool
	// PassStillOK is checked for each held pass at each renewal.
	PassStillOK PassStillOK
	// OnInvite, if set, is called (from another goroutine) with a
	// tunnel's configuration after it took its server's new invite
	// (other addresses, ports, protocols or keys), so it can be saved.
	// The running tunnel uses it already; Sync with it changes nothing.
	OnInvite func(name string, conf *Conf)

	mu     sync.Mutex
	run    map[string]*client
	passes *passDesk
	paths  map[string]*pathSeen // by tunnel
}

type client struct {
	name   string
	hash   string
	cancel context.CancelFunc
	done   chan struct{}
	redial chan struct{}

	mu sync.Mutex
	st ClientStatus
	// params of the current session, while up (gateway candidates for
	// the server's pass service).
	params tunnel.Params
	conf   *Conf
}

func (c *client) status() ClientStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.st
	st.Addresses = append([]string(nil), c.st.Addresses...)
	return st
}

func (c *client) set(fn func(*ClientStatus)) {
	c.mu.Lock()
	fn(&c.st)
	c.mu.Unlock()
}

func confHash(c *Conf) string {
	sum := sha256.Sum256([]byte(c.Text()))
	return hex.EncodeToString(sum[:])
}

// Sync runs the wanted tunnels and stops the others. It returns the
// tunnels it started (new ones and those whose configuration changed).
func (m *Manager) Sync(want []Tunnel) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.run == nil {
		m.run = map[string]*client{}
	}
	keep := map[string]bool{}
	var started []string
	var stopping []*client
	for _, t := range want {
		keep[t.Name] = true
		h := confHash(t.Conf)
		if c := m.run[t.Name]; c != nil {
			if c.hash == h {
				continue
			}
			c.cancel()
			stopping = append(stopping, c)
		}
		m.run[t.Name] = m.start(t, h, stopping)
		stopping = nil
		started = append(started, t.Name)
	}
	for n, c := range m.run {
		if !keep[n] {
			c.cancel()
			delete(m.run, n)
		}
	}
	sort.Strings(started)
	return started
}

// start runs a tunnel once the given earlier runs (of the same interface)
// have gone.
func (m *Manager) start(t Tunnel, hash string, after []*client) *client {
	ctx, cancel := context.WithCancel(context.Background())
	c := &client{name: t.Name, hash: hash, cancel: cancel, done: make(chan struct{}), redial: make(chan struct{}, 1)}
	c.st.Server = t.Conf.Server()
	c.conf = t.Conf
	c.st.Error = "connecting"
	go func() {
		defer close(c.done)
		for _, old := range after {
			<-old.done
		}
		m.loop(ctx, c, t.Conf)
	}()
	return c
}

// Stop ends the named tunnels; the next Sync starts them again.
func (m *Manager) Stop(names ...string) {
	m.mu.Lock()
	var stopped []*client
	for _, n := range names {
		if c := m.run[n]; c != nil {
			c.cancel()
			stopped = append(stopped, c)
			delete(m.run, n)
		}
	}
	m.mu.Unlock()
	for _, c := range stopped {
		<-c.done
	}
}

// StopAll ends every tunnel and waits until their interfaces are gone.
func (m *Manager) StopAll() {
	m.mu.Lock()
	var names []string
	for n := range m.run {
		names = append(names, n)
	}
	m.mu.Unlock()
	m.Stop(names...)
}

// Reconnect drops the named tunnels' sessions and dials again at once.
// The interfaces stay.
func (m *Manager) Reconnect(names ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, n := range names {
		if c := m.run[n]; c != nil {
			select {
			case c.redial <- struct{}{}:
			default:
			}
		}
	}
}

// Status returns the state of each running tunnel, by name.
func (m *Manager) Status() map[string]ClientStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]ClientStatus, len(m.run))
	for n, c := range m.run {
		out[n] = c.status()
	}
	return out
}

// session returns a connected tunnel's session parameters and config.
func (m *Manager) session(name string) (tunnel.Params, *Conf, bool) {
	m.mu.Lock()
	c := m.run[name]
	m.mu.Unlock()
	if c == nil {
		return tunnel.Params{}, nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.st.Up {
		return tunnel.Params{}, nil, false
	}
	return c.params, c.conf, true
}

// Up reports whether a tunnel is connected, and if not, why.
func (m *Manager) Up(name string) (bool, string) {
	m.mu.Lock()
	c := m.run[name]
	m.mu.Unlock()
	if c == nil {
		return false, "snakey tunnel not running"
	}
	st := c.status()
	if st.Up {
		return true, ""
	}
	if st.Error == "" {
		return false, "snakey not connected"
	}
	return false, "snakey: " + st.Error
}

func (m *Manager) log() *slog.Logger {
	if m.Log != nil {
		return m.Log
	}
	return slog.Default()
}

func (m *Manager) changed(name string, up bool) {
	if m.OnChange != nil {
		go m.OnChange(name, up)
	}
}

// openTUN creates the interface. The firmware builds TUN as a module and
// loads it only when one of its own VPN programs starts, so it is loaded
// here first.
func openTUN(r system.Runner, name string, mtu int) (*tun.Device, error) {
	if _, err := os.Stat("/dev/net/tun"); err != nil && r != nil {
		_, _ = r.Run("modprobe", "tun")
		for i := 0; i < 20; i++ {
			if _, err := os.Stat("/dev/net/tun"); err == nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	return tun.Open(name, mtu)
}

const (
	minBackoff = time.Second
	maxBackoff = 30 * time.Second
)

// loop keeps one tunnel: the interface for as long as the tunnel is
// wanted, and a session on it whenever the server can be reached.
func (m *Manager) loop(ctx context.Context, c *client, conf *Conf) {
	log := m.log().With("tunnel", c.name)
	dialer, targets, err := conf.build()
	if err != nil { // rejected by Validate; never reached with a loaded config
		c.set(func(st *ClientStatus) { st.Error = err.Error() })
		return
	}
	dialer.Log = log
	mtu, _ := CheckMTU(conf.MTU)
	built := conf

	wait := func(d time.Duration) bool {
		select {
		case <-ctx.Done():
			return false
		case <-c.redial:
			return true
		case <-time.After(d):
			return true
		}
	}

	var dev *tun.Device
	backoff := minBackoff
	for dev == nil {
		if dev, err = openTUN(m.R, c.name, mtu); err != nil {
			dev = nil
			log.Warn("snakey: creating the interface failed", "err", err)
			c.set(func(st *ClientStatus) { st.Error = "interface: " + err.Error(); st.Since = time.Now() })
			if !wait(backoff) {
				return
			}
			backoff = min(backoff*2, maxBackoff)
		}
	}
	defer dev.Close()
	held := hold(dev)
	// Mamba carries the newest waiting packet in its first message, so
	// it arrives a round trip sooner.
	dialer.Early = held.newest

	backoff = minBackoff
	for ctx.Err() == nil {
		// A new invite from the server may have changed the configuration.
		c.mu.Lock()
		cur := c.conf
		c.mu.Unlock()
		if cur != built {
			if d, t, err := cur.build(); err == nil {
				d.Log, d.Early = log, held.newest
				dialer, targets, built = d, t, cur
			}
		}
		start := time.Now()
		s, err := transport.Dial(ctx, targets, dialer, 0)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			msg := dialError(err)
			c.set(func(st *ClientStatus) { st.Up = false; st.Error = msg; st.Since = time.Now() })
			if !wait(backoff) {
				return
			}
			backoff = min(backoff*2, maxBackoff)
			continue
		}
		p := s.Params()
		if err := dev.Configure(tun.Settings{MTU: p.MTU, Addresses: p.Addresses}); err != nil {
			s.Close()
			log.Warn("snakey: configuring the interface failed", "err", err)
			c.set(func(st *ClientStatus) { st.Up = false; st.Error = "interface: " + err.Error(); st.Since = time.Now() })
			if !wait(backoff) {
				return
			}
			backoff = min(backoff*2, maxBackoff)
			continue
		}
		err = m.serve(ctx, c, held, s, log)
		if ctx.Err() != nil {
			return
		}
		msg := "connection lost"
		if err != nil {
			msg = "connection lost: " + err.Error()
		}
		c.set(func(st *ClientStatus) { st.Up = false; st.Transport = ""; st.Error = msg; st.Since = time.Now() })
		c.mu.Lock()
		c.params = tunnel.Params{}
		c.mu.Unlock()
		log.Info("snakey tunnel down", "reason", err)
		m.changed(c.name, false)
		if time.Since(start) > time.Minute {
			backoff = minBackoff
		}
		if err == nil {
			continue // asked to reconnect
		}
		if !wait(backoff) {
			return
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

// serve runs one established session until it ends, and returns why it
// ended (nil: ctx ended, or the tunnel was asked to connect again). The
// session's view of the interface is taken before the tunnel is announced
// as up: taking it discards what queued up while there was no session, and
// packets sent in answer to the announcement must not be among those.
func (m *Manager) serve(ctx context.Context, c *client, held *heldDevice, s tunnel.Session, log *slog.Logger) error {
	p := s.Params()
	var v4, v6 bool
	addrs := make([]string, 0, len(p.Addresses))
	for _, a := range p.Addresses {
		v4 = v4 || a.Addr().Is4()
		v6 = v6 || a.Addr().Is6()
		addrs = append(addrs, a.String())
	}
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	view := held.view(sctx, v4, v6)

	c.mu.Lock()
	c.params = p
	c.mu.Unlock()
	c.set(func(st *ClientStatus) {
		*st = ClientStatus{Up: true, Transport: s.Transport(), Server: s.Peer(), Since: time.Now(), Addresses: addrs}
	})
	log.Info("snakey tunnel up", "transport", s.Transport(), "server", s.Peer(), "addresses", addrs, "mtu", p.MTU)
	m.changed(c.name, true)
	m.takeInvite(c, p.Invite, log)

	go func() {
		select {
		case <-c.redial:
			cancel()
		case <-sctx.Done():
		}
	}()
	if w, ok := s.(tunnel.Watchable); ok {
		go m.follow(sctx, c, s, w, log)
	}
	return tunnel.Pump(sctx, view, s)
}

// follow keeps a tunnel's session parameters current while the server
// changes them (routes, DNS, its invite).
func (m *Manager) follow(ctx context.Context, c *client, s tunnel.Session, w tunnel.Watchable, log *slog.Logger) {
	for {
		ch := w.Changed()
		select {
		case <-ctx.Done():
			return
		case <-ch:
		}
		p := s.Params()
		c.mu.Lock()
		old := c.params.Invite
		if c.st.Up {
			c.params = p
		}
		c.mu.Unlock()
		if p.Invite != old {
			m.takeInvite(c, p.Invite, log)
		}
	}
}

// takeInvite brings a tunnel's configuration up to its server's invite and
// hands it to OnInvite to be saved. The running session stays; the next
// connection uses the new configuration.
func (m *Manager) takeInvite(c *client, line string, log *slog.Logger) {
	if line == "" {
		return
	}
	inv, err := ParseInvite(line)
	if err != nil {
		log.Warn("snakey: the server sent an invite snake cannot read", "err", err)
		return
	}
	c.mu.Lock()
	cur := c.conf
	c.mu.Unlock()
	next, err := Parse(cur.Text())
	if err != nil || !next.ApplyInvite(inv) {
		return
	}
	if _, _, err := next.build(); err != nil {
		log.Warn("snakey: the server's new invite leaves this router no way in; keeping the configuration", "err", err)
		return
	}
	m.mu.Lock()
	c.hash = confHash(next)
	m.mu.Unlock()
	c.mu.Lock()
	c.conf = next
	c.st.Server = next.Server()
	c.mu.Unlock()
	log.Info("snakey: took the server's new invite; the next connection uses it")
	if m.OnInvite != nil {
		go m.OnInvite(c.name, next)
	}
}

// dialError shortens a failed dial for the status page. A server that
// does not know this router's key stays silent on the fast path, so the
// usual failure is a timeout.
func dialError(err error) string {
	s := err.Error()
	if strings.Contains(s, "context deadline exceeded") || strings.Contains(s, "timeout") {
		return fmt.Sprintf("no answer from the server (is this router's pin allowed there, and the server reachable?): %s", s)
	}
	return s
}
