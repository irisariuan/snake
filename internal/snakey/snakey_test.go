package snakey

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/snakeyconf"
)

func testServer(t *testing.T) *ServerConf {
	t.Helper()
	cert, key, _, err := NewIdentity("router")
	if err != nil {
		t.Fatal(err)
	}
	knock, err := NewKnockKey()
	if err != nil {
		t.Fatal(err)
	}
	path, err := NewWSPath()
	if err != nil {
		t.Fatal(err)
	}
	return &ServerConf{Iface: "sks1", Cert: cert, Key: key, KnockKey: knock, Port: 4443, WS: true, WSPath: path,
		Address: netip.MustParsePrefix("10.99.0.1/24")}
}

// A router's invite must be what another router (or the snakey program)
// imports: server pin, both transports in order, the outer TLS pinned.
func TestInviteRoundTrip(t *testing.T) {
	sc := testServer(t)
	line, err := sc.Invite("home.example.net")
	if err != nil {
		t.Fatal(err)
	}
	if !IsInvite(line) {
		t.Fatalf("not an invite: %q", line)
	}
	c, err := Import("  "+line+"\n", "branch office")
	if err != nil {
		t.Fatal(err)
	}
	pin, _ := PinOf(sc.Cert, sc.Key)
	if c.ServerPin != pin {
		t.Fatalf("server pin %q, want %q", c.ServerPin, pin)
	}
	if c.QUIC == nil || c.QUIC.Addr != "home.example.net:4443" || c.QUIC.KnockKey != sc.KnockKey {
		t.Fatalf("quic: %+v", c.QUIC)
	}
	if c.WS == nil || c.WS.URL != "wss://home.example.net:4443"+sc.WSPath || !c.WS.PinOuter {
		t.Fatalf("ws: %+v", c.WS)
	}
	if strings.Join(c.Transports, ",") != "quic,ws" {
		t.Fatalf("transports: %v", c.Transports)
	}
	if !ValidPin(c.Pin) || c.Pin == pin {
		t.Fatalf("the router's own pin: %q", c.Pin)
	}
	if got, _ := PinOf(c.Cert, c.Key); got != c.Pin {
		t.Fatalf("pin %q does not belong to the key (%q)", c.Pin, got)
	}
	// What is saved must load again, and name the same key.
	again, err := Parse(c.Text())
	if err != nil {
		t.Fatal(err)
	}
	if again.Pin != c.Pin || again.Server() != "home.example.net:4443" {
		t.Fatalf("after a round trip: %+v", again)
	}
	// Two imports of one invite are two devices.
	other, err := Import(line, "")
	if err != nil {
		t.Fatal(err)
	}
	if other.Pin == c.Pin || other.Name != "router" {
		t.Fatalf("second import: pin %q name %q", other.Pin, other.Name)
	}
}

func TestInviteWithoutFallback(t *testing.T) {
	sc := testServer(t)
	sc.WS = false
	line, err := sc.Invite("203.0.113.7")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Import(line, "r")
	if err != nil {
		t.Fatal(err)
	}
	if c.WS != nil || c.QUIC.Addr != "203.0.113.7:4443" {
		t.Fatalf("%+v", c)
	}
	if _, err := sc.Invite(""); err == nil {
		t.Fatal("an invite without a host name was made")
	}
	// IPv6 hosts need brackets in host:port.
	line, _ = sc.Invite("2001:db8::1")
	if c, err = Import(line, "r"); err != nil || c.QUIC.Addr != "[2001:db8::1]:4443" {
		t.Fatalf("%v %+v", err, c)
	}
}

func TestParseRefusesBadInput(t *testing.T) {
	for _, in := range []string{
		"", "hello", "snakey-invite:%%%", "snakey-invite:e30", // {} = version 0
		`{"name":"r","pin":"x","server_pin":"nope"}`,
	} {
		if _, err := Parse(in); err == nil {
			t.Errorf("Parse(%q) accepted", in)
		}
		if IsInvite(in) {
			if _, err := Import(in, "r"); err == nil {
				t.Errorf("Import(%q) accepted", in)
			}
		}
	}
	// A valid invite that was never turned into a configuration is not
	// one: it has no key.
	line, _ := testServer(t).Invite("h.example")
	if _, err := Parse(line); err == nil {
		t.Error("Parse accepted a bare invite")
	}
	// An MTU outside the protocol's bounds.
	c, _ := Import(line, "r")
	c.MTU = 1500
	if _, err := Parse(c.Text()); err == nil {
		t.Error("mtu 1500 accepted")
	}
}

func TestServerConfCheck(t *testing.T) {
	dev := func(name, addr string) ServerDevice {
		_, _, pin, err := NewIdentity(name)
		if err != nil {
			t.Fatal(err)
		}
		return ServerDevice{Name: name, Pin: pin, Address: netip.MustParseAddr(addr)}
	}
	ok := testServer(t)
	ok.Devices = []ServerDevice{dev("phone", "10.99.0.2"), dev("laptop", "10.99.0.3")}
	if err := ok.Check(); err != nil {
		t.Fatal(err)
	}
	bad := map[string]func(c *ServerConf){
		"address of the router": func(c *ServerConf) { c.Devices[0].Address = netip.MustParseAddr("10.99.0.1") },
		"address twice":         func(c *ServerConf) { c.Devices[1].Address = c.Devices[0].Address },
		"address outside":       func(c *ServerConf) { c.Devices[0].Address = netip.MustParseAddr("10.98.0.2") },
		"network address":       func(c *ServerConf) { c.Devices[0].Address = netip.MustParseAddr("10.99.0.0") },
		"pin twice":             func(c *ServerConf) { c.Devices[1].Pin = c.Devices[0].Pin },
		"bad pin":               func(c *ServerConf) { c.Devices[0].Pin = "abc" },
		"name twice":            func(c *ServerConf) { c.Devices[1].Name = "phone" },
		"no name":               func(c *ServerConf) { c.Devices[0].Name = "" },
		"port":                  func(c *ServerConf) { c.Port = 0 },
		"ipv6 network":          func(c *ServerConf) { c.Address = netip.MustParsePrefix("fd00::1/64") },
		"host network":          func(c *ServerConf) { c.Address = netip.MustParsePrefix("10.99.0.1/32") },
		"knock key":             func(c *ServerConf) { c.KnockKey = "x" },
		"key":                   func(c *ServerConf) { c.Key = "" },
		"mtu":                   func(c *ServerConf) { c.MTU = 9000 },
		"ws path":               func(c *ServerConf) { c.WSPath = "" },
	}
	for name, breakIt := range bad {
		c := *ok
		c.Devices = append([]ServerDevice(nil), ok.Devices...)
		breakIt(&c)
		if err := c.Check(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestNextAddress(t *testing.T) {
	gw := netip.MustParsePrefix("10.99.0.1/30") // .1 router, .2 the only device, .3 broadcast
	a, err := NextAddress(gw, nil)
	if err != nil || a.String() != "10.99.0.2" {
		t.Fatalf("%v %v", a, err)
	}
	if a, err := NextAddress(gw, []netip.Addr{a}); err == nil {
		t.Fatalf("a full network gave %v", a)
	}
	gw = netip.MustParsePrefix("10.99.0.5/24")
	a, _ = NextAddress(gw, []netip.Addr{netip.MustParseAddr("10.99.0.1"), netip.MustParseAddr("10.99.0.2")})
	if a.String() != "10.99.0.3" {
		t.Fatalf("got %v", a)
	}
}

// Without a daemon nothing runs: the health check must say so instead of
// calling the tunnel up.
func TestManagerUpWithoutTunnel(t *testing.T) {
	var m Manager
	if up, reason := m.Up("skx1"); up || reason == "" {
		t.Fatalf("up=%v reason=%q", up, reason)
	}
	if len(m.Status()) != 0 {
		t.Fatal("status of nothing")
	}
	m.Reconnect("skx1")
	m.Stop("skx1")
	m.StopAll()
}

// Mamba in an invite: the router makes its own Mamba key pair, the order
// starts with Mamba, and a server can offer Mamba alone.
func TestInviteWithMamba(t *testing.T) {
	sc := testServer(t)
	sc.MambaPort = 7443
	var err error
	if sc.MambaKey, err = NewMambaKey(); err != nil {
		t.Fatal(err)
	}
	line, err := sc.Invite("home.example.net")
	if err != nil {
		t.Fatal(err)
	}
	inv, _ := snakeyconf.ParseInvite(line)
	if inv.Endpoints.MambaAddr != "home.example.net:7443" || !ValidMambaKey(inv.MambaKey) || strings.Join(inv.Endpoints.Order, ",") != "mamba,quic,ws" {
		t.Fatalf("invite: %+v", inv)
	}
	c, err := Import(line, "")
	if err != nil {
		t.Fatal(err)
	}
	if c.Mamba == nil || c.Mamba.ServerKey != inv.MambaKey || c.MambaPub() == "" || c.Mamba.Pub != c.MambaPub() || c.MambaPub() == inv.MambaKey {
		t.Fatalf("mamba: %+v", c.Mamba)
	}
	if got := strings.Join(c.Offered(), ","); got != "mamba,quic,ws" {
		t.Fatalf("available: %s", got)
	}
	// Snake names work as well as config names; an unknown one does not.
	for names, want := range map[string]string{"Viper": "quic", "boa": "ws", "MAMBA": "mamba"} {
		c.Transports = []string{names}
		if _, targets, err := c.Dialer(); err != nil || len(targets) != 1 || targets[0].Name() != want {
			t.Errorf("%s: %v %v", names, targets, err)
		}
	}
	c.Transports = []string{"anaconda"}
	if _, err := Parse(c.Text()); err == nil {
		t.Error("an unknown protocol was accepted")
	}
	// A Mamba key that does not match its public half is refused.
	c.Transports = nil
	c.Mamba.Pub = inv.MambaKey
	if _, err := Parse(c.Text()); err == nil {
		t.Error("a wrong Mamba public key was accepted")
	}

	// Mamba alone: no Viper, no Boa.
	sc.NoViper, sc.WS = true, false
	line, err = sc.Invite("home.example.net")
	if err != nil {
		t.Fatal(err)
	}
	inv, _ = snakeyconf.ParseInvite(line)
	if inv.Endpoints.QUICAddr != "" || inv.KnockKey != "" || inv.Endpoints.WSURL != "" || strings.Join(inv.Endpoints.Order, ",") != "mamba" {
		t.Fatalf("Mamba-only invite: %+v", inv)
	}
	if c, err := Import(line, ""); err != nil || c.QUIC != nil || c.Server() != "home.example.net:7443" {
		t.Fatalf("Mamba-only import: %+v %v", c, err)
	}
}

func TestServerConfMamba(t *testing.T) {
	sc := testServer(t)
	mk, _ := NewMambaKey()
	devKey, _ := NewMambaKey()
	_, _, pin, _ := NewIdentity("phone")
	sc.Devices = []ServerDevice{{Name: "phone", Pin: pin, Address: netip.MustParseAddr("10.99.0.2"), MambaKey: devKey}}
	sc.MambaPort, sc.MambaKey = 7443, mk
	if err := sc.Check(); err != nil {
		t.Fatal(err)
	}
	for name, breakIt := range map[string]func(c *ServerConf){
		"no protocol":   func(c *ServerConf) { c.NoViper, c.WS, c.MambaPort = true, false, 0 },
		"same UDP port": func(c *ServerConf) { c.MambaPort = c.Port },
		"server key":    func(c *ServerConf) { c.MambaKey = "short" },
		"device key":    func(c *ServerConf) { c.Devices[0].MambaKey = "short" },
		"Mamba port":    func(c *ServerConf) { c.MambaPort = 70000 },
		"same device key": func(c *ServerConf) {
			c.Devices = append(c.Devices, ServerDevice{Name: "tv", Pin: pin2(t), Address: netip.MustParseAddr("10.99.0.3"), MambaKey: devKey})
		},
	} {
		bad := *sc
		bad.Devices = append([]ServerDevice(nil), sc.Devices...)
		breakIt(&bad)
		if err := bad.Check(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Viper off frees its UDP port for Mamba.
	ok := *sc
	ok.NoViper, ok.MambaPort = true, sc.Port
	if err := ok.Check(); err != nil {
		t.Errorf("Mamba on Viper's port with Viper off: %v", err)
	}
}

func pin2(t *testing.T) string {
	_, _, pin, err := NewIdentity("tv")
	if err != nil {
		t.Fatal(err)
	}
	return pin
}

// Cobra in an invite: it shares the Mamba key, comes after Mamba, works
// alone, and needs its own TCP port and the Mamba key on the server.
func TestInviteWithCobra(t *testing.T) {
	sc := testServer(t)
	sc.MambaPort, sc.CobraPort = 7443, 7443
	var err error
	if sc.MambaKey, err = NewMambaKey(); err != nil {
		t.Fatal(err)
	}
	if err := sc.Check(); err != nil {
		t.Fatal(err)
	}
	line, err := sc.Invite("home.example.net")
	if err != nil {
		t.Fatal(err)
	}
	inv, _ := snakeyconf.ParseInvite(line)
	if inv.Endpoints.CobraAddr != "home.example.net:7443" || strings.Join(inv.Endpoints.Order, ",") != "mamba,cobra,quic,ws" {
		t.Fatalf("invite: %+v", inv)
	}
	c, err := Import(line, "")
	if err != nil {
		t.Fatal(err)
	}
	if c.Cobra == nil || c.Cobra.Addr != "home.example.net:7443" {
		t.Fatalf("cobra: %+v", c.Cobra)
	}
	if got := strings.Join(c.Offered(), ","); got != "mamba,cobra,quic,ws" {
		t.Fatalf("available: %s", got)
	}
	c.Transports = []string{"Cobra"}
	if _, targets, err := c.Dialer(); err != nil || len(targets) != 1 || targets[0].Name() != "cobra" {
		t.Fatalf("cobra only: %v %v", targets, err)
	}

	// Cobra alone: the router still gets a Mamba key pair for it.
	sc.NoViper, sc.WS, sc.MambaPort = true, false, 0
	line, err = sc.Invite("home.example.net")
	if err != nil {
		t.Fatal(err)
	}
	inv, _ = snakeyconf.ParseInvite(line)
	if !ValidMambaKey(inv.MambaKey) || strings.Join(inv.Endpoints.Order, ",") != "cobra" {
		t.Fatalf("Cobra-only invite: %+v", inv)
	}
	c, err = Import(line, "")
	if err != nil || c.Mamba != nil || c.Cobra == nil || c.MambaPub() == "" || c.Server() != "home.example.net:7443" {
		t.Fatalf("Cobra-only import: %+v %v", c, err)
	}
	if _, err := Parse(c.Text()); err != nil {
		t.Fatal(err)
	}

	for name, breakIt := range map[string]func(c *ServerConf){
		"Boa's port": func(c *ServerConf) { c.WS, c.CobraPort = true, c.Port },
		"no key":     func(c *ServerConf) { c.MambaKey = "" },
		"port":       func(c *ServerConf) { c.CobraPort = 70000 },
	} {
		bad := *sc
		breakIt(&bad)
		if err := bad.Check(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
