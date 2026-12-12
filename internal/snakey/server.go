package snakey

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/cdn"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
	"github.com/irisariuan/snakey-protocol/snakey/transport"
	"github.com/irisariuan/snakey-protocol/snakey/tun"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"

	"github.com/irisariuan/snake/internal/system"
)

// ServerDevice is a device allowed to connect to the server.
type ServerDevice struct {
	Name    string
	Pin     string
	Address netip.Addr // its tunnel address
}

// ServerConf is everything the inbound server runs with.
type ServerConf struct {
	Iface string // interface name (sks1)
	// Cert and Key are the server's key pair (PEM); KnockKey is the fast
	// path's knock secret.
	Cert, Key string
	KnockKey  string
	// Port is the UDP port of the fast path and, with WS, the TCP port of
	// the WebSocket transport (served over TLS with the server's key).
	Port   int
	WS     bool
	WSPath string
	// Address is the server's own tunnel address with the tunnel
	// network's prefix length, e.g. 10.99.0.1/24.
	Address netip.Prefix
	// Routes are the networks devices reach through the tunnel.
	Routes []netip.Prefix
	DNS    []netip.Addr
	MTU    int
	// Congestion is the congestion control for what the server sends on
	// the fast path: "" or "none" (the default), or "bbr".
	Congestion string
	Devices    []ServerDevice
}

// NewIdentity makes a key pair (PEM) and returns its pin.
func NewIdentity(name string) (cert, key, pin string, err error) {
	c, k, pin, err := auth.GenerateIdentity(name)
	return string(c), string(k), pin, err
}

// NewKnockKey makes a knock key for the fast path.
func NewKnockKey() (string, error) {
	k, err := auth.NewKnockKey()
	if err != nil {
		return "", err
	}
	return k.String(), nil
}

// NewWSPath makes a long random path for the WebSocket transport.
func NewWSPath() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "/" + base64.RawURLEncoding.EncodeToString(b), nil
}

// ValidPin reports whether s is a well-formed key pin.
func ValidPin(s string) bool { return auth.ValidPin(s) }

// PinOf returns the pin of a PEM key pair.
func PinOf(cert, key string) (string, error) {
	id, err := tls.X509KeyPair([]byte(cert), []byte(key))
	if err != nil {
		return "", err
	}
	return auth.IdentityPin(id)
}

// Check validates the configuration without starting anything.
func (c *ServerConf) Check() error {
	_, err := c.build()
	return err
}

type built struct {
	id     tls.Certificate
	knock  auth.KnockKey
	mtu    int
	cc     transport.Congestion
	allow  *auth.AllowList
	params map[string]tunnel.Params // by pin
}

func (c *ServerConf) build() (*built, error) {
	b := &built{params: map[string]tunnel.Params{}}
	var err error
	if b.id, err = tls.X509KeyPair([]byte(c.Cert), []byte(c.Key)); err != nil {
		return nil, fmt.Errorf("the server's key: %w", err)
	}
	if b.knock, err = auth.ParseKnockKey(c.KnockKey); err != nil {
		return nil, errors.New("no valid knock key")
	}
	if b.mtu, err = CheckMTU(c.MTU); err != nil {
		return nil, err
	}
	if b.cc, err = transport.ParseCongestion(c.Congestion); err != nil {
		return nil, err
	}
	if c.Port < 1 || c.Port > 65535 {
		return nil, fmt.Errorf("port %d is outside 1..65535", c.Port)
	}
	if c.WS && (len(c.WSPath) < 2 || c.WSPath[0] != '/') {
		return nil, errors.New("the WebSocket transport has no path")
	}
	if !c.Address.IsValid() || !c.Address.Addr().Is4() || c.Address.Bits() < 16 || c.Address.Bits() > 30 {
		return nil, errors.New("the tunnel network must be an IPv4 address with a prefix length of 16 to 30, like 10.99.0.1/24")
	}
	network := c.Address.Masked()
	routes := c.Routes
	if len(routes) == 0 {
		routes = []netip.Prefix{network}
	}
	used := map[netip.Addr]string{c.Address.Addr(): "the router"}
	var devs []auth.Device
	names := map[string]bool{}
	for _, d := range c.Devices {
		if d.Name == "" {
			return nil, errors.New("a device has no name")
		}
		if names[d.Name] {
			return nil, fmt.Errorf("two devices are named %q", d.Name)
		}
		names[d.Name] = true
		if !auth.ValidPin(d.Pin) {
			return nil, fmt.Errorf("device %q: the pin is not valid (copy it as the device shows it)", d.Name)
		}
		if _, dup := b.params[d.Pin]; dup {
			return nil, fmt.Errorf("device %q repeats the pin of another device", d.Name)
		}
		if who, dup := used[d.Address]; dup {
			return nil, fmt.Errorf("device %q: address %s is already used by %s", d.Name, d.Address, who)
		}
		if !network.Contains(d.Address) || d.Address == network.Addr() {
			return nil, fmt.Errorf("device %q: address %s is outside the tunnel network %s", d.Name, d.Address, network)
		}
		used[d.Address] = "device " + d.Name
		devs = append(devs, auth.Device{Name: d.Name, Pin: d.Pin})
		b.params[d.Pin] = tunnel.Params{
			Addresses: []netip.Prefix{netip.PrefixFrom(d.Address, d.Address.BitLen())},
			Routes:    routes,
			DNS:       c.DNS,
		}
	}
	if b.allow, err = auth.NewAllowList(devs); err != nil {
		return nil, err
	}
	return b, nil
}

// NextAddress returns the lowest free device address in the tunnel
// network of gateway.
func NextAddress(gateway netip.Prefix, used []netip.Addr) (netip.Addr, error) {
	taken := map[netip.Addr]bool{gateway.Addr(): true}
	for _, a := range used {
		taken[a] = true
	}
	network := gateway.Masked()
	last := lastAddr(network)
	for a := network.Addr().Next(); a.IsValid() && network.Contains(a) && a != last; a = a.Next() {
		if !taken[a] {
			return a, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("the tunnel network %s has no free address", network)
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// Invite returns the invite line for devices: host is the name or address
// they dial.
func (c *ServerConf) Invite(host string) (string, error) {
	pin, err := PinOf(c.Cert, c.Key)
	if err != nil {
		return "", err
	}
	if host == "" {
		return "", errors.New("no host name: enter the name or address devices reach this router at")
	}
	hp := net.JoinHostPort(host, strconv.Itoa(c.Port))
	inv := Invite{Version: 1, ServerPin: pin, KnockKey: c.KnockKey}
	inv.Endpoints.QUICAddr = hp
	inv.Endpoints.Order = []string{"quic"}
	if c.WS {
		inv.Endpoints.WSURL = "wss://" + hp + c.WSPath
		inv.Endpoints.PinOuter = true
		inv.Endpoints.Order = append(inv.Endpoints.Order, "ws")
	}
	return inv.String(), nil
}

// Session is one connected device.
type Session struct {
	Device    string    `json:"device"`
	Transport string    `json:"transport"`
	From      string    `json:"from,omitempty"`
	Since     time.Time `json:"since"`
}

// ServerStatus is the state of the inbound server.
type ServerStatus struct {
	Running  bool      `json:"running"`
	Iface    string    `json:"iface,omitempty"`
	Port     int       `json:"port,omitempty"`
	WS       bool      `json:"ws,omitempty"`
	Error    string    `json:"error,omitempty"`
	Sessions []Session `json:"sessions"`
}

// Server runs the inbound snakey server.
type Server struct {
	R   system.Runner
	Log *slog.Logger

	mu       sync.Mutex
	hash     string
	stop     func()
	err      string
	conf     *ServerConf
	sessions map[tunnel.Session]Session
}

func (s *Server) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

// Apply brings the server to the configuration: nil stops it. A changed
// configuration restarts it, and connected devices connect again. It
// reports whether the server was started or restarted.
func (s *Server) Apply(c *ServerConf) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c == nil {
		s.halt()
		s.hash, s.err, s.conf = "", "", nil
		return false, nil
	}
	raw, _ := json.Marshal(c)
	sum := sha256.Sum256(raw)
	h := hex.EncodeToString(sum[:])
	if s.stop != nil && s.hash == h {
		return false, nil
	}
	s.halt()
	s.hash, s.conf = h, c
	stop, err := s.start(c)
	if err != nil {
		// Tried again at the next apply (the hash only matches a
		// running server).
		s.err = err.Error()
		return false, fmt.Errorf("snakey server: %w", err)
	}
	s.stop, s.err = stop, ""
	return true, nil
}

// halt stops the running server. s.mu is held.
func (s *Server) halt() {
	if s.stop != nil {
		stop := s.stop
		s.stop = nil
		// Session handlers take s.mu to unregister.
		s.mu.Unlock()
		stop()
		s.mu.Lock()
	}
	s.sessions = nil
}

// Stop ends the server.
func (s *Server) Stop() { _, _ = s.Apply(nil) }

func (s *Server) start(c *ServerConf) (func(), error) {
	b, err := c.build()
	if err != nil {
		return nil, err
	}
	log := s.log()
	dev, err := openTUN(s.R, c.Iface, b.mtu)
	if err != nil {
		return nil, err
	}
	if err := dev.Configure(tun.Settings{MTU: b.mtu, Addresses: []netip.Prefix{c.Address}}); err != nil {
		dev.Close()
		return nil, err
	}
	router := tunnel.NewRouter(dev, log)
	ep := &tunnel.Endpoint{
		Identity: b.id,
		Allow:    b.allow,
		Lookup: func(d auth.Device) (tunnel.Params, bool) {
			p, ok := b.params[d.Pin]
			return p, ok
		},
		Gateways: []netip.Addr{c.Address.Addr()},
		MTU:      b.mtu,
		Shape:    shape.Default,
		Log:      log,
	}
	ep.Serve = func(ts tunnel.Session) error {
		s.mu.Lock()
		if s.sessions == nil {
			s.sessions = map[tunnel.Session]Session{}
		}
		from := ""
		if u := ts.Underlay(); u.IsValid() {
			from = u.String()
		}
		s.sessions[ts] = Session{Device: ts.Peer(), Transport: ts.Transport(), From: from, Since: time.Now()}
		s.mu.Unlock()
		defer func() {
			s.mu.Lock()
			delete(s.sessions, ts)
			s.mu.Unlock()
		}()
		return router.Serve(ts)
	}
	go router.Run()

	addr := ":" + strconv.Itoa(c.Port)
	fast, err := transport.ListenFast(addr, b.knock, ep, b.cc)
	if err != nil {
		dev.Close()
		return nil, fmt.Errorf("UDP port %d: %w", c.Port, err)
	}
	var hs *http.Server
	if c.WS {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			fast.Close()
			dev.Close()
			return nil, fmt.Errorf("TCP port %d: %w", c.Port, err)
		}
		// Outer TLS with the server's own key and no client
		// certificate; the device proves itself in the inner session.
		ln = tls.NewListener(ln, &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{b.id},
			NextProtos:   []string{"http/1.1"},
		})
		hs = &http.Server{
			Handler:           cdn.Handler(c.WSPath, ep),
			ReadHeaderTimeout: 10 * time.Second,
			ErrorLog:          slog.NewLogLogger(slog.DiscardHandler, slog.LevelError),
		}
		go hs.Serve(ln)
	}
	log.Info("snakey server listening", "iface", dev.Name(), "port", c.Port, "ws", c.WS, "devices", len(c.Devices))
	return func() {
		if hs != nil {
			hs.Close()
		}
		fast.Close()
		// Sessions end when their transport closes; close what is left
		// (hijacked WebSocket connections outlive http.Server.Close).
		s.mu.Lock()
		var left []tunnel.Session
		for ts := range s.sessions {
			left = append(left, ts)
		}
		s.mu.Unlock()
		for _, ts := range left {
			ts.Close()
		}
		dev.Close()
	}, nil
}

// Status returns the server's state.
func (s *Server) Status() ServerStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := ServerStatus{Running: s.stop != nil, Error: s.err, Sessions: []Session{}}
	if s.conf != nil {
		st.Iface, st.Port, st.WS = s.conf.Iface, s.conf.Port, s.conf.WS
	}
	for _, se := range s.sessions {
		st.Sessions = append(st.Sessions, se)
	}
	sort.Slice(st.Sessions, func(i, j int) bool { return st.Sessions[i].Device < st.Sessions[j].Device })
	return st
}
