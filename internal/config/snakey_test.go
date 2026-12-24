package config

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/irisariuan/snake/internal/snakey"
)

// An invite pasted as a tunnel's configuration becomes a configuration
// with this router's own key when the config is normalized, once.
func TestSnakeyTunnelConfig(t *testing.T) {
	far := SnakeyServer{Enabled: true, Host: "far.example.net"}
	fc := Default()
	fc.SnakeyServer = far
	fc.Normalize()
	if err := fc.Validate(); err != nil {
		t.Fatal(err)
	}
	conf, err := fc.SnakeyServer.Conf(nil)
	if err != nil {
		t.Fatal(err)
	}
	invite, err := conf.Invite("far.example.net")
	if err != nil {
		t.Fatal(err)
	}

	c := load(t)
	c.Snakey = []Snakey{{Name: " Office ", Enabled: true, Conf: "  " + invite + "\r\n"}}
	c.Policies[0].Tunnels = []string{"skx1", "wgc1"}
	c.Normalize()
	k := c.Snakey[0]
	if k.ID != "skx1" || k.Name != "Office" {
		t.Fatalf("%+v", k)
	}
	parsed, err := snakey.Parse(k.Conf)
	if err != nil {
		t.Fatalf("saved conf: %v\n%s", err, k.Conf)
	}
	if parsed.Name != "Office" || parsed.QUIC.Addr != "far.example.net:4443" || !snakey.ValidPin(parsed.Pin) {
		t.Fatalf("%+v", parsed)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	// Normalizing again must not make a new key: the server knows the pin.
	c.Normalize()
	if again, _ := snakey.Parse(c.Snakey[0].Conf); again == nil || again.Pin != parsed.Pin {
		t.Fatal("the key changed on a second normalize")
	}
	if c.TunnelLabel("skx1") != "skx1 (Office)" || !SnakeTunnel("skx1") || SnakeTunnel("skx5") || IsWireGuard("skx1") {
		t.Fatal("naming")
	}
	if TunnelInterface("skx1") != "skx1" || L2Interface("sks1") || L2Interface("skx1") {
		t.Fatal("interfaces")
	}
	// The probe marks of all four tunnels are above every policy id.
	s := c.Settings
	for n := 1; n <= MaxSnakey; n++ {
		if v := s.probeValue(TunnelIndex(SnakeyName(n))); v <= uint32(s.MaxPolicyID()) {
			t.Fatalf("probe value %d of %s is a policy id (max %d)", v, SnakeyName(n), s.MaxPolicyID())
		}
	}

	// A damaged invite stays as typed and is reported.
	c.Snakey = append(c.Snakey, Snakey{Enabled: true, Conf: "snakey-invite:xxxx"})
	c.Normalize()
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "snakey skx2") {
		t.Fatalf("damaged invite: %v", err)
	}
	c.Snakey = c.Snakey[:1]
	// A policy cannot use a tunnel that is not set up.
	c.Policies[0].Tunnels = []string{"skx3"}
	c.Normalize()
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "skx3") {
		t.Fatalf("unknown tunnel: %v", err)
	}
	// More than the slots there are.
	c.Policies[0].Tunnels = []string{"skx1"}
	for i := 0; i < MaxSnakey; i++ {
		c.Snakey = append(c.Snakey, Snakey{Enabled: true, Conf: invite})
	}
	c.Normalize()
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "at most 4 snakey tunnels") {
		t.Fatalf("too many: %v", err)
	}
}

func TestSnakeyServerConfig(t *testing.T) {
	c := load(t)
	c.Normalize()
	if c.SnakeyServer.Cert != "" || strings.Contains(c.Settings.LANInterfaces, "sks") {
		t.Fatal("a server that is off was set up")
	}
	_, _, pin1, _ := snakey.NewIdentity("a")
	_, _, pin2, _ := snakey.NewIdentity("b")
	c.SnakeyServer = SnakeyServer{Enabled: true, Devices: []SnakeyDevice{{Name: " phone ", Pin: pin1 + " "}, {Name: "tv", Pin: pin2, Address: "10.99.0.2"}}}
	c.Normalize()
	sv := c.SnakeyServer
	if sv.Port != DefaultSnakeyPort || sv.Network != DefaultSnakeyNetwork || sv.Reach != SnakeyReachAll || sv.Cert == "" || sv.Key == "" || sv.KnockKey == "" || len(sv.WSPath) < 20 {
		t.Fatalf("defaults: %+v", sv)
	}
	// The address taken by hand is skipped for the other device.
	if sv.Devices[0].Name != "phone" || sv.Devices[0].Pin != pin1 || sv.Devices[0].Address != "10.99.0.3" || sv.Devices[1].Address != "10.99.0.2" {
		t.Fatalf("devices: %+v", sv.Devices)
	}
	if !strings.HasSuffix(c.Settings.LANInterfaces, " sks1") {
		t.Fatalf("client interfaces: %q", c.Settings.LANInterfaces)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	// Normalizing again keeps the keys and adds the interface once.
	before := sv
	c.Normalize()
	if c.SnakeyServer.Cert != before.Cert || c.SnakeyServer.KnockKey != before.KnockKey || strings.Count(c.Settings.LANInterfaces, "sks1") != 1 {
		t.Fatal("not stable")
	}
	conf, err := c.SnakeyServer.Conf(nil)
	if err != nil || len(conf.Routes) != 1 || conf.Routes[0].String() != "0.0.0.0/0" {
		t.Fatalf("%v %+v", err, conf)
	}

	// Devices use the router's DNS unless told otherwise; a list from
	// before the option existed keeps its meaning.
	if sv.DNSMode != SnakeyDNSRouter || len(conf.DNS) != 1 || conf.DNS[0].String() != "10.99.0.1" || !sv.RouterDNS() {
		t.Fatalf("DNS: %q %v", sv.DNSMode, conf.DNS)
	}
	old := SnakeyServer{Enabled: true, DNS: []string{"9.9.9.9"}}
	oc := Config{SnakeyServer: old}
	oc.Normalize()
	if oconf, err := oc.SnakeyServer.Conf(nil); err != nil || oc.SnakeyServer.DNSMode != SnakeyDNSCustom || len(oconf.DNS) != 1 || oconf.DNS[0].String() != "9.9.9.9" || oc.SnakeyServer.RouterDNS() {
		t.Fatalf("an old list: %+v %v", oc.SnakeyServer, err)
	}
	// With only the home network in the tunnel, a DNS server outside it
	// gets its own route; one inside does not.
	oc.SnakeyServer.Reach = SnakeyReachLAN
	oc.SnakeyServer.DNS = []string{"9.9.9.9", "192.168.50.2", "10.99.0.1"}
	if oconf, err := oc.SnakeyServer.Conf([]netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")}); err != nil ||
		fmt.Sprint(oconf.Routes) != "[10.99.0.0/24 192.168.50.0/24 9.9.9.9/32]" {
		t.Fatalf("routes for DNS servers: %v %v", oconf, err)
	}
	// A new invite: the knock key and the fallback's path are made again
	// when they are cleared; the server's key and the devices stay.
	re := *c
	re.SnakeyServer.KnockKey, re.SnakeyServer.WSPath = "", ""
	re.Normalize()
	if re.SnakeyServer.KnockKey == "" || re.SnakeyServer.KnockKey == sv.KnockKey || re.SnakeyServer.WSPath == sv.WSPath ||
		re.SnakeyServer.Cert != sv.Cert || len(re.SnakeyServer.Devices) != 2 {
		t.Fatal("a new invite was not made as expected")
	}

	for name, breakIt := range map[string]func(s *SnakeyServer){
		"reach":        func(s *SnakeyServer) { s.Reach = "some" },
		"host":         func(s *SnakeyServer) { s.Host = "home.example.net:443" },
		"network":      func(s *SnakeyServer) { s.Network = "10.99.0.1" },
		"dns":          func(s *SnakeyServer) { s.DNSMode = SnakeyDNSCustom; s.DNS = []string{"resolver.example"} },
		"no dns":       func(s *SnakeyServer) { s.DNSMode = SnakeyDNSCustom },
		"dns option":   func(s *SnakeyServer) { s.DNSMode = "auto" },
		"device name":  func(s *SnakeyServer) { s.Devices[0].Name = "bad/name" },
		"device pin":   func(s *SnakeyServer) { s.Devices[0].Pin = "1234" },
		"same address": func(s *SnakeyServer) { s.Devices[0].Address = "10.99.0.2" },
		"own port":     func(s *SnakeyServer) { s.WS = true; s.Port = c.Settings.APIPort },
		"home pattern": func(s *SnakeyServer) { s.HomeNetworks = []string{"br+"} },
		"home itself":  func(s *SnakeyServer) { s.HomeNetworks = []string{"br0", SnakeyServerIface} },
		"home wan":     func(s *SnakeyServer) { s.HomeNetworks = []string{"eth0"} },
		"home lo":      func(s *SnakeyServer) { s.HomeNetworks = []string{"lo"} },
		"home vpn":     func(s *SnakeyServer) { s.HomeNetworks = []string{"wgs1"} },
		"home none+":   func(s *SnakeyServer) { s.HomeNetworks = []string{"br0", SnakeyHomeNone} },
	} {
		bad := *c
		bad.SnakeyServer.Devices = append([]SnakeyDevice(nil), c.SnakeyServer.Devices...)
		breakIt(&bad.SnakeyServer)
		if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "snakey server") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Only the home network: the tunnel network and the networks given.
	c.SnakeyServer.Reach = SnakeyReachLAN
	conf, _ = c.SnakeyServer.Conf(nil)
	if len(conf.Routes) != 1 || conf.Routes[0].String() != "10.99.0.0/24" {
		t.Fatalf("%+v", conf.Routes)
	}
}

func TestSnakeyServerMamba(t *testing.T) {
	c := load(t)
	_, _, pin, _ := snakey.NewIdentity("a")
	c.SnakeyServer = SnakeyServer{Enabled: true, Devices: []SnakeyDevice{{Name: "phone", Pin: pin, MambaKey: " not-a-key "}}}
	c.Normalize()
	if c.SnakeyServer.MambaKey != "" || c.SnakeyServer.MambaPort != DefaultMambaPort {
		t.Fatalf("Mamba off: %+v", c.SnakeyServer)
	}
	if conf, err := c.SnakeyServer.Conf(nil); err != nil || conf.MambaPort != 0 {
		t.Fatalf("Mamba off runs Mamba: %+v %v", conf, err)
	}
	c.SnakeyServer.Mamba = true
	c.Normalize()
	if !snakey.ValidMambaKey(c.SnakeyServer.MambaKey) || c.SnakeyServer.Devices[0].MambaKey != "not-a-key" {
		t.Fatalf("Mamba on: %+v", c.SnakeyServer)
	}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "snakey server") || !strings.Contains(err.Error(), "Mamba key") {
		t.Fatalf("a bad device key: %v", err)
	}
	k, _ := snakey.NewMambaKey()
	c.SnakeyServer.Devices[0].MambaKey = k
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	conf, _ := c.SnakeyServer.Conf(nil)
	if conf.MambaPort != DefaultMambaPort || conf.MambaKey != c.SnakeyServer.MambaKey || conf.Devices[0].MambaKey != k {
		t.Fatalf("conf: %+v", conf)
	}
	// The port of Viper and Boa counts only with one of them on.
	c.SnakeyServer.Port = -5
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "Viper/Boa port -5") {
		t.Fatalf("port -5: %v", err)
	}
	c.SnakeyServer.NoViper, c.SnakeyServer.WS = true, false
	c.Normalize()
	if err := c.Validate(); err != nil || c.SnakeyServer.Port != DefaultSnakeyPort {
		t.Fatalf("port -5 with Mamba alone: %v, port %d", err, c.SnakeyServer.Port)
	}
	// Nothing offered.
	c.SnakeyServer.Mamba, c.SnakeyServer.NoViper, c.SnakeyServer.WS = false, true, false
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "at least one protocol") {
		t.Fatalf("no protocol: %v", err)
	}
}

// Changing the server's network moves the devices into it, keeping their
// host numbers where free, and what names them by address follows.
func TestSnakeyServerNetworkChangeMovesDevices(t *testing.T) {
	c := load(t)
	_, _, pin1, _ := snakey.NewIdentity("a")
	_, _, pin2, _ := snakey.NewIdentity("b")
	_, _, pin3, _ := snakey.NewIdentity("c")
	c.SnakeyServer = SnakeyServer{Enabled: true, Devices: []SnakeyDevice{
		{Name: "phone", Pin: pin1, Address: "10.99.0.2"},
		{Name: "tv", Pin: pin2, Address: "10.99.0.7"},
		{Name: "odd", Pin: pin3, Address: "10.99.0.129"}, // host 129 does not fit a /25: next free
	}}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.Policies[0].Devices = []string{"10.99.0.7"}
	c.Devices = append(c.Devices, Device{Name: "TV", MAC: "10.99.0.7"})
	c.SnakeyServer.Network = "10.97.0.1/25"
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("after the network change: %v", err)
	}
	d := c.SnakeyServer.Devices
	if d[0].Address != "10.97.0.2" || d[1].Address != "10.97.0.7" || d[2].Address != "10.97.0.3" {
		t.Fatalf("devices: %+v", d)
	}
	if got := c.Policies[0].Devices; len(got) != 1 || got[0] != "10.97.0.7" {
		t.Errorf("the policy's device did not follow: %v", got)
	}
	if got := c.Devices[len(c.Devices)-1].MAC; got != "10.97.0.7" {
		t.Errorf("the device name did not follow: %v", got)
	}
	// Stable: a second pass changes nothing.
	c.Normalize()
	if d := c.SnakeyServer.Devices; d[0].Address != "10.97.0.2" || d[2].Address != "10.97.0.3" {
		t.Fatalf("not stable: %+v", d)
	}
}

// The home networks that may open connections to connected devices: the
// main network when nothing is chosen, the chosen ones, or none.
func TestSnakeyServerHomeNetworks(t *testing.T) {
	c := Default()
	c.SnakeyServer = SnakeyServer{Enabled: true, HomeNetworks: []string{" br52 ", "br0", "br52", ""}}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := c.SnakeyServer.HomeNetworks; !reflect.DeepEqual(got, []string{"br0", "br52"}) {
		t.Fatalf("normalized: %q", got)
	}
	for _, tc := range []struct {
		set  []string
		want []string
	}{
		{nil, []string{"br0"}},
		{[]string{}, []string{"br0"}},
		{[]string{"br52"}, []string{"br52"}},
		{[]string{"br0", "br52"}, []string{"br0", "br52"}},
		{[]string{SnakeyHomeNone}, nil},
	} {
		c.SnakeyServer.HomeNetworks = tc.set
		c.Normalize()
		if err := c.Validate(); err != nil {
			t.Errorf("%q: %v", tc.set, err)
		}
		if got := c.SnakeyServer.HomeIfaces("br0"); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%q: networks %q, want %q", tc.set, got, tc.want)
		}
	}
	// A bridge can be chosen although the client interfaces were narrowed
	// to leave it out; another interface only if it is a client's.
	c.Settings.LANInterfaces = "br0 eth5 wgs+"
	for n, ok := range map[string]bool{"br52": true, "eth5": true, "eth0": false, "wgs1": false} {
		c.SnakeyServer.HomeNetworks = []string{n}
		c.Normalize()
		if err := c.Validate(); (err == nil) != ok {
			t.Errorf("%s with client interfaces %q: %v", n, c.Settings.LANInterfaces, err)
		}
	}
	// Nothing chosen is not written to the file, and reads back the same.
	c.SnakeyServer.HomeNetworks = []string{}
	c.Normalize()
	b, _ := json.Marshal(c.SnakeyServer)
	if strings.Contains(string(b), "home_networks") {
		t.Errorf("an empty choice is saved: %s", b)
	}
}
