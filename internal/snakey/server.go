package snakey

import (
	"log/slog"
	"net/netip"
	"os"
	"sync"

	"github.com/irisariuan/snake-core/shared/snakeyserve"
	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/pass"
	"github.com/irisariuan/snakey-protocol/snakey/tun"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"

	"github.com/irisariuan/snake/internal/system"
)

// The inbound server is snake-core's shared/snakeyserve, which computers run
// too. Here its devices' packets go to an interface of the kernel.
type (
	// ServerConf is everything the inbound server runs with.
	ServerConf = snakeyserve.Conf
	// ServerDevice is a device allowed to connect to the server.
	ServerDevice = snakeyserve.Device
	// Session is one connected device.
	Session = snakeyserve.Session
)

// NewIdentity makes a key pair (PEM) and returns its pin.
func NewIdentity(name string) (cert, key, pin string, err error) {
	return snakeyserve.NewIdentity(name)
}

// NewKnockKey makes a knock key for the fast path.
func NewKnockKey() (string, error) { return snakeyserve.NewKnockKey() }

// NewMambaKey makes a Mamba private key.
func NewMambaKey() (string, error) { return snakeyserve.NewMambaKey() }

// ValidMambaKey reports whether s is a Mamba key as devices show it.
func ValidMambaKey(s string) bool { return snakeyserve.ValidMambaKey(s) }

// NewWSPath makes a long random path for the WebSocket transport.
func NewWSPath() (string, error) { return snakeyserve.NewWSPath() }

// ValidPin reports whether s is a well-formed key pin.
func ValidPin(s string) bool { return auth.ValidPin(s) }

// PinOf returns the pin of a PEM key pair.
func PinOf(cert, key string) (string, error) { return snakeyserve.PinOf(cert, key) }

// NextAddress returns the lowest free device address in the tunnel
// network of gateway.
func NextAddress(gateway netip.Prefix, used []netip.Addr) (netip.Addr, error) {
	return snakeyserve.NextAddress(gateway, used)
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

// Server runs the inbound snakey server. Its fields are set before the
// first call.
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

	once sync.Once
	s    *snakeyserve.Server
}

func (s *Server) server() *snakeyserve.Server {
	s.once.Do(func() {
		log := s.Log
		if log == nil {
			log = slog.Default()
		}
		name, _ := os.Hostname()
		s.s = snakeyserve.New(snakeyserve.Options{
			Open:   s.open,
			Passes: &snakeyserve.Passes{Name: name, Kind: "router", MaxOnward: maxOnward, Next: s.Next},
			Log:    log,
		})
	})
	return s.s
}

// open makes the server's interface, with its address: the pass service
// listens there.
func (s *Server) open(c *ServerConf, mtu int) (tunnel.Device, error) {
	dev, err := openTUN(s.R, c.Iface, mtu)
	if err != nil {
		return nil, err
	}
	if err := dev.Configure(tun.Settings{MTU: mtu, Addresses: []netip.Prefix{c.Address}}); err != nil {
		dev.Close()
		return nil, err
	}
	return dev, nil
}

// Apply brings the server to the configuration: nil stops it. It reports
// whether the server was started or restarted; other devices, routes or DNS
// change it while it runs.
func (s *Server) Apply(c *ServerConf) (bool, error) {
	inv := ""
	if c != nil && s.Host != nil {
		inv, _ = c.Invite(s.Host()) // "": there is none to give
	}
	return s.server().Apply(c, inv)
}

// Stop ends the server.
func (s *Server) Stop() { _, _ = s.Apply(nil) }

// Passes returns the running server's passes (devices let in by another
// device, for one session).
func (s *Server) Passes() []pass.Grant { return s.server().Passes() }

// Status returns the server's state.
func (s *Server) Status() ServerStatus {
	in := s.server().Status()
	st := ServerStatus{Running: in.Running, GSO: in.GSO, GRO: in.GRO, Error: in.Error, Sessions: in.Sessions}
	if c := in.Conf; c != nil {
		st.Iface, st.Port, st.WS = c.Iface, c.Port, c.WS
		st.Viper, st.Mamba, st.Cobra = !c.NoViper, c.MambaPort, c.CobraPort
	}
	return st
}
