package snakey

import (
	"net/netip"
	"strings"
	"testing"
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
