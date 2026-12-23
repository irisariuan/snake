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
	"os"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/irisariuan/snake-core/shared/snakeyconf"
	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/cdn"
	"github.com/irisariuan/snakey-protocol/snakey/cobra"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/pass"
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
	// MambaKey is the device's Mamba public key; empty keeps the device
	// off Mamba.
	MambaKey string
	// MayIssue lets the device hand out passes: short-lived access to
	// this server for another device (snakey-protocol package pass).
	// Off by default.
	MayIssue bool
}

// ServerConf is everything the inbound server runs with.
type ServerConf struct {
	Iface string // interface name (sks1)
	// Cert and Key are the server's key pair (PEM); KnockKey is the fast
	// path's knock secret.
	Cert, Key string
	KnockKey  string
	// Port is the UDP port of Viper (the HTTP/3 path) and, with WS, the
	// TCP port of Boa (the WebSocket, served over TLS with the server's
	// key). NoViper leaves Viper off.
	Port    int
	NoViper bool
	WS      bool
	WSPath  string
	// MambaPort is Mamba's UDP port; 0 leaves Mamba off. MambaKey is the
	// server's Mamba private key.
	MambaPort int
	MambaKey  string
	// MambaNoOffload turns off UDP offload (GSO and GRO) on Mamba.
	MambaNoOffload bool
	// CobraPort is Cobra's TCP port (Noise over plain TCP, several
	// connections per device); 0 leaves Cobra off. Cobra uses MambaKey.
	CobraPort int
	// Passthrough makes Mamba and Cobra encrypt only the headers of
	// packets whose payload is already encrypted (TLS, QUIC). Off by
	// default.
	Passthrough bool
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

// NewMambaKey makes a Mamba private key.
func NewMambaKey() (string, error) {
	priv, _, err := mamba.GenerateKey()
	if err != nil {
		return "", err
	}
	return priv.String(), nil
}

// ValidMambaKey reports whether s is a Mamba key as devices show it.
func ValidMambaKey(s string) bool {
	_, err := mamba.ParseKey(s)
	return err == nil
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
	mkey   mamba.Key
	mdevs  map[mamba.Key]auth.Device
	devs   []auth.Device
	// byName is each device as configured, with its session parameters,
	// to tell which devices a change of the list touches.
	byName map[string]deviceEntry
}

type deviceEntry struct {
	dev    ServerDevice
	params tunnel.Params
}

func (c *ServerConf) build() (*built, error) {
	b := &built{params: map[string]tunnel.Params{}, byName: map[string]deviceEntry{}}
	var err error
	if b.id, err = tls.X509KeyPair([]byte(c.Cert), []byte(c.Key)); err != nil {
		return nil, fmt.Errorf("the server's key: %w", err)
	}
	if b.knock, err = auth.ParseKnockKey(c.KnockKey); err != nil {
		return nil, errors.New("no valid knock key")
	}
	if b.mtu, err = snakeyconf.CheckMTU(c.MTU); err != nil {
		return nil, err
	}
	if b.cc, err = transport.ParseCongestion(c.Congestion); err != nil {
		return nil, err
	}
	if c.Port < 1 || c.Port > 65535 {
		return nil, fmt.Errorf("port %d is outside 1..65535", c.Port)
	}
	if c.NoViper && !c.WS && c.MambaPort == 0 && c.CobraPort == 0 {
		return nil, errors.New("turn on at least one protocol: Viper, Boa, Mamba or Cobra")
	}
	if c.CobraPort != 0 {
		if c.CobraPort < 1 || c.CobraPort > 65535 {
			return nil, fmt.Errorf("Cobra port %d is outside 1..65535", c.CobraPort)
		}
		if c.WS && c.CobraPort == c.Port {
			return nil, fmt.Errorf("Boa already uses TCP port %d: give Cobra another port", c.Port)
		}
		if b.mkey, err = mamba.ParseKey(c.MambaKey); err != nil {
			return nil, errors.New("no valid Mamba key for the server (Cobra uses it)")
		}
	}
	if c.MambaPort != 0 {
		if c.MambaPort < 1 || c.MambaPort > 65535 {
			return nil, fmt.Errorf("Mamba port %d is outside 1..65535", c.MambaPort)
		}
		if !c.NoViper && c.MambaPort == c.Port {
			return nil, fmt.Errorf("Viper already uses UDP port %d: give Mamba another port", c.Port)
		}
		if b.mkey, err = mamba.ParseKey(c.MambaKey); err != nil {
			return nil, errors.New("no valid Mamba key for the server")
		}
	}
	b.mdevs = map[mamba.Key]auth.Device{}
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
		if d.MambaKey != "" {
			k, err := mamba.ParseKey(d.MambaKey)
			if err != nil {
				return nil, fmt.Errorf("device %q: the Mamba key is not valid (copy it as the device shows it)", d.Name)
			}
			if other, dup := b.mdevs[k]; dup {
				return nil, fmt.Errorf("devices %q and %q have the same Mamba key", other.Name, d.Name)
			}
			b.mdevs[k] = auth.Device{Name: d.Name, Pin: d.Pin}
		}
		b.params[d.Pin] = tunnel.Params{
			Addresses: []netip.Prefix{netip.PrefixFrom(d.Address, d.Address.BitLen())},
			Routes:    routes,
			DNS:       c.DNS,
		}
		b.byName[d.Name] = deviceEntry{dev: d, params: b.params[d.Pin]}
	}
	b.devs = devs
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
	inv := snakeyconf.Invite{Version: 1, ServerPin: pin}
	inv.Endpoints.Order = []string{}
	if c.MambaPort != 0 {
		k, err := mamba.ParseKey(c.MambaKey)
		if err != nil {
			return "", errors.New("no valid Mamba key for the server")
		}
		pub, err := mamba.PublicKey(k)
		if err != nil {
			return "", err
		}
		inv.MambaKey = pub.String()
		inv.Endpoints.MambaAddr = net.JoinHostPort(host, strconv.Itoa(c.MambaPort))
		inv.Endpoints.Order = append(inv.Endpoints.Order, MambaUDP)
	}
	if c.CobraPort != 0 {
		k, err := mamba.ParseKey(c.MambaKey)
		if err != nil {
			return "", errors.New("no valid Mamba key for the server")
		}
		pub, err := mamba.PublicKey(k)
		if err != nil {
			return "", err
		}
		inv.MambaKey = pub.String()
		inv.Endpoints.CobraAddr = net.JoinHostPort(host, strconv.Itoa(c.CobraPort))
		inv.Endpoints.Order = append(inv.Endpoints.Order, CobraTCP)
	}
	if !c.NoViper {
		inv.KnockKey = c.KnockKey
		inv.Endpoints.QUICAddr = hp
		inv.Endpoints.Order = append(inv.Endpoints.Order, Viper)
	}
	if c.WS {
		inv.Endpoints.WSURL = "wss://" + hp + c.WSPath
		inv.Endpoints.PinOuter = true
		inv.Endpoints.Order = append(inv.Endpoints.Order, Boa)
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
	Running bool   `json:"running"`
	Iface   string `json:"iface,omitempty"`
	Port    int    `json:"port,omitempty"`
	Viper   bool   `json:"viper,omitempty"`
	WS      bool   `json:"ws,omitempty"`
	Mamba   int    `json:"mamba_port,omitempty"`
	Cobra   int    `json:"cobra_port,omitempty"`
	// GSO and GRO say whether Mamba's UDP offload is working.
	GSO      bool      `json:"gso,omitempty"`
	GRO      bool      `json:"gro,omitempty"`
	Error    string    `json:"error,omitempty"`
	Sessions []Session `json:"sessions"`
}

// Server runs the inbound snakey server.
type Server struct {
	R   system.Runner
	Log *slog.Logger
	// Host, if set, returns the name or address devices reach this
	// router at (as in the invite). The server tells connected devices
	// its current invite, so they follow changes of it.
	Host func() string
	// Next, if set, is the way on for all that a device sends through this
	// router, for passes to servers further on (pass.Service.Next).
	Next func(device netip.Addr) (*pass.Onward, error)

	// book holds the running server's passes.
	book *pass.Book
	// endPass closes a pass's session (tunnel.Router.Kick).
	endPass func(pass.Grant)

	mu       sync.Mutex
	hash     string
	base     string // hash of what needs a restart to change (not the devices)
	live     atomic.Pointer[built]
	allow    *auth.AllowList // the running server's, changed in place
	offload  [2]bool         // Mamba's GSO and GRO, as the kernel took them
	stop     func()
	err      string
	conf     *ServerConf
	sessions map[tunnel.Session]Session
	ep       *tunnel.Endpoint // the running server's
	invite   atomic.Value     // string: the invite devices are told
}

// inviteFor is the invite of c for the router's current host name, or ""
// when there is none to give.
func (s *Server) inviteFor(c *ServerConf) string {
	if c == nil || s.Host == nil {
		return ""
	}
	inv, err := c.Invite(s.Host())
	if err != nil {
		return ""
	}
	return inv
}

// told returns the invite devices are told now.
func (s *Server) told() string {
	v, _ := s.invite.Load().(string)
	return v
}

// refresh hands connected devices what changed (devices, routes, DNS,
// invite): in their session where they can take it, by reconnecting
// otherwise. s.mu is held; it is let go meanwhile, since session handlers
// take it.
func (s *Server) refresh() {
	ep := s.ep
	if ep == nil {
		return
	}
	s.mu.Unlock()
	up, cut := ep.Refresh()
	s.mu.Lock()
	if up+cut > 0 {
		s.log().Info("snakey server: devices told of the change", "updated", up, "reconnecting", cut)
	}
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
		s.hash, s.base, s.err, s.conf = "", "", "", nil
		return false, nil
	}
	h, base := serverHash(c, false), serverHash(c, true)
	inv := s.inviteFor(c)
	if s.stop != nil && s.hash == h {
		if inv != s.told() {
			// Only the host name changed: the same server, another
			// invite.
			s.invite.Store(inv)
			s.refresh()
		}
		return false, nil
	}
	if s.stop != nil && s.base == base {
		// Only the devices, their routes or DNS changed: the server keeps
		// running, and connected devices get the change in their session
		// (or connect again, where it cannot be applied in place). A
		// restart would cut every device off for a few seconds.
		return false, s.update(c, h, inv)
	}
	if s.stop != nil && inv != "" && inv != s.told() && len(s.sessions) > 0 {
		// The server restarts with other ports, protocols or keys:
		// connected devices are told the new invite first, so they find
		// the new server (a regenerated key would otherwise lock every
		// router and app out until its owner pasted the new invite).
		s.invite.Store(inv)
		s.refresh()
		s.mu.Unlock()
		time.Sleep(announceWait)
		s.mu.Lock()
	}
	s.halt()
	s.hash, s.base, s.conf = h, base, c
	s.invite.Store(inv)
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

// announceWait is how long a restarting server gives connected devices to
// take its new invite (Mamba confirms an update within a round trip).
var announceWait = time.Second

// serverHash is a hash of the configuration; without the devices, their
// routes and DNS when base.
func serverHash(c *ServerConf, base bool) string {
	cc := *c
	if base {
		cc.Devices, cc.Routes, cc.DNS = nil, nil, nil
	}
	raw, _ := json.Marshal(cc)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// update changes the device list of the running server. s.mu is held.
func (s *Server) update(c *ServerConf, h, inv string) error {
	nb, err := c.build()
	if err != nil {
		// The running server keeps its devices.
		s.err = err.Error()
		return fmt.Errorf("snakey server: %w", err)
	}
	old := s.live.Load()
	if err := s.allow.Replace(nb.devs); err != nil {
		s.err = err.Error()
		return fmt.Errorf("snakey server: %w", err)
	}
	s.live.Store(nb)
	s.invite.Store(inv)
	s.hash, s.conf, s.err = h, c, ""
	// Passes: those of a device that is gone or may no longer issue end,
	// and so do unused ones whose address a device now has. Guests'
	// sessions are not cut by a change of the device list otherwise: a
	// pass serves one session, and cutting it would end the pass.
	var endGrants []pass.Grant
	if s.book != nil {
		taken := map[netip.Addr]bool{}
		for _, e := range nb.byName {
			taken[e.dev.Address] = true
		}
		for _, g := range s.book.List("") {
			e, ok := nb.byName[g.Issuer]
			clash := false
			for _, a := range g.Addresses {
				clash = clash || taken[a.Addr()]
			}
			if !ok || !e.dev.MayIssue || clash {
				if c, ok := s.book.Cancel(g.Issuer, g.ID); ok {
					endGrants = append(endGrants, c)
				}
			}
		}
	}
	if len(endGrants) > 0 {
		end := s.endPass
		s.mu.Unlock()
		for _, g := range endGrants {
			if end != nil {
				end(g)
			}
		}
		s.mu.Lock()
	}
	// A device whose Mamba key changed must handshake again with it.
	var rekeyed []tunnel.Session
	for ts, se := range s.sessions {
		was, ok1 := old.byName[se.Device]
		now, ok2 := nb.byName[se.Device]
		if ok1 && ok2 && was.dev.MambaKey != now.dev.MambaKey {
			rekeyed = append(rekeyed, ts)
		}
	}
	if len(rekeyed) > 0 {
		s.mu.Unlock()
		for _, ts := range rekeyed {
			ts.Close()
		}
		s.mu.Lock()
	}
	// Devices that are gone are cut off; the others get their new routes
	// or DNS in their session, or connect again where that cannot be done
	// in place (a new address, an app or router that predates updates).
	// Guests keep their sessions: their parameters come from their pass.
	s.refresh()
	s.log().Info("snakey server: devices changed", "devices", len(c.Devices))
	return nil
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
	s.ep = nil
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
	s.live.Store(b)
	s.allow = b.allow
	// Passes: guests get free addresses of the tunnel network and never
	// a configured device's keys; the lists are read live, so a device
	// added later is respected.
	book := pass.NewBook(pass.Config{
		Networks: []netip.Prefix{c.Address},
		Taken: func(a netip.Addr) bool {
			for _, e := range s.live.Load().byName {
				if e.dev.Address == a {
					return true
				}
			}
			return false
		},
		KeyTaken: func(pin string, k mamba.Key) bool {
			lb := s.live.Load()
			_, p := lb.params[pin]
			_, m := lb.mdevs[k]
			return p || (k != mamba.Key{} && m)
		},
	})
	s.book = book
	b.allow.SetExtra(book.Device)
	ended := func(g pass.Grant) {
		log.Info("snakey server: pass ended", "guest", g.Name, "issuer", g.Issuer)
		router.Kick(g.Addresses)
	}
	s.endPass = ended
	ep := &tunnel.Endpoint{
		Identity: b.id,
		Allow:    b.allow,
		Lookup: func(d auth.Device) (tunnel.Params, bool) {
			if p, ok := s.live.Load().params[d.Pin]; ok {
				return p, true
			}
			return book.Params(d)
		},
		Gateways: []netip.Addr{c.Address.Addr()},
		MTU:      b.mtu,
		Shape:    shape.Default,
		Log:      log,
		// Configured devices are told the invite; guests (passes) are not.
		Invite: func(d auth.Device) string {
			if _, ok := s.live.Load().params[d.Pin]; ok {
				return s.told()
			}
			return ""
		},
	}
	s.ep = ep
	// A guest's pass ends with its session.
	serve := book.Serve(router.Serve, ended)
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
		return serve(ts)
	}
	go router.Run()
	stopBook := make(chan struct{})
	go book.Run(stopBook, ended)
	caller := func(src netip.Addr) (auth.Device, tunnel.Params, bool, bool) {
		lb := s.live.Load()
		for _, e := range lb.byName {
			if e.dev.Address == src {
				return auth.Device{Name: e.dev.Name, Pin: e.dev.Pin}, e.params, e.dev.MayIssue, true
			}
		}
		return auth.Device{}, tunnel.Params{}, false, false
	}

	var closers []func()
	closeAll := func() {
		for i := len(closers) - 1; i >= 0; i-- {
			closers[i]()
		}
	}
	name, _ := os.Hostname()
	svc := &pass.Service{Book: book, Who: caller, Ended: ended, Name: name, Kind: "router", MaxOnward: maxOnward}
	if s.Next != nil {
		svc.Next = func(d auth.Device) (*pass.Onward, error) {
			e, ok := s.live.Load().byName[d.Name]
			if !ok {
				return nil, pass.WhyLast
			}
			return s.Next(e.dev.Address)
		}
	}
	ps, err := pass.Listen([]netip.Addr{c.Address.Addr()}, pass.DefaultPort, svc.Handler())
	if err != nil {
		close(stopBook)
		dev.Close()
		return nil, fmt.Errorf("pass service: %w", err)
	}
	closers = append(closers, func() { ps.Close(); close(stopBook) })
	addr := ":" + strconv.Itoa(c.Port)
	if !c.NoViper {
		fast, err := transport.ListenFast(addr, b.knock, ep, b.cc)
		if err != nil {
			closeAll()
			dev.Close()
			return nil, fmt.Errorf("UDP port %d (Viper): %w", c.Port, err)
		}
		closers = append(closers, func() { fast.Close() })
	}
	if c.MambaPort != 0 {
		ms, err := mamba.Listen(":"+strconv.Itoa(c.MambaPort), mamba.Config{Key: b.mkey, NoOffload: c.MambaNoOffload, Passthrough: c.Passthrough, Device: func(pub mamba.Key) (auth.Device, bool) {
			if d, ok := s.live.Load().mdevs[pub]; ok {
				return d, true
			}
			return book.MambaDevice(pub)
		}}, ep)
		if err != nil {
			closeAll()
			dev.Close()
			return nil, fmt.Errorf("UDP port %d (Mamba): %w", c.MambaPort, err)
		}
		closers = append(closers, func() { ms.Close() })
		gso, gro := ms.Offload()
		s.offload = [2]bool{gso, gro}
		log.Info("snakey server: Mamba listening", "port", c.MambaPort, "gso", gso, "gro", gro)
	}
	if c.CobraPort != 0 {
		cs, err := cobra.Listen(":"+strconv.Itoa(c.CobraPort), cobra.Config{Key: b.mkey, Passthrough: c.Passthrough, Device: func(pub mamba.Key) (auth.Device, bool) {
			if d, ok := s.live.Load().mdevs[pub]; ok {
				return d, true
			}
			return book.MambaDevice(pub)
		}}, ep)
		if err != nil {
			closeAll()
			dev.Close()
			return nil, fmt.Errorf("TCP port %d (Cobra): %w", c.CobraPort, err)
		}
		closers = append(closers, func() { cs.Close() })
		log.Info("snakey server: Cobra listening", "port", c.CobraPort)
	}
	var hs *http.Server
	if c.WS {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			closeAll()
			dev.Close()
			return nil, fmt.Errorf("TCP port %d (Boa): %w", c.Port, err)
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
			IdleTimeout:       2 * time.Minute, // the port is open to the internet
			ErrorLog:          slog.NewLogLogger(slog.DiscardHandler, slog.LevelError),
		}
		go hs.Serve(ln)
	}
	log.Info("snakey server listening", "iface", dev.Name(), "port", c.Port, "viper", !c.NoViper, "boa", c.WS, "mamba_port", c.MambaPort, "cobra_port", c.CobraPort, "passthrough", c.Passthrough, "devices", len(c.Devices))
	return func() {
		if hs != nil {
			hs.Close()
		}
		closeAll()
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

// Passes returns the running server's passes (devices let in by another
// device, for one session).
func (s *Server) Passes() []pass.Grant {
	s.mu.Lock()
	b := s.book
	running := s.stop != nil
	s.mu.Unlock()
	if b == nil || !running {
		return nil
	}
	return b.List("")
}

// Status returns the server's state.
func (s *Server) Status() ServerStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := ServerStatus{Running: s.stop != nil, Error: s.err, Sessions: []Session{}}
	if s.conf != nil {
		st.Iface, st.Port, st.WS = s.conf.Iface, s.conf.Port, s.conf.WS
		st.Viper, st.Mamba, st.Cobra = !s.conf.NoViper, s.conf.MambaPort, s.conf.CobraPort
		if s.stop != nil && s.conf.MambaPort != 0 {
			st.GSO, st.GRO = s.offload[0], s.offload[1]
		}
	}
	for _, se := range s.sessions {
		st.Sessions = append(st.Sessions, se)
	}
	sort.Slice(st.Sessions, func(i, j int) bool { return st.Sessions[i].Device < st.Sessions[j].Device })
	return st
}
