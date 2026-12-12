package fwnet

import (
	"net/netip"
	"testing"
)

func TestList(t *testing.T) {
	nv := map[string]string{
		"lan_ifname": "br0",
		// The format shared/mtlan_utils.c parses (example from the firmware's own comment in httpd/web.c).
		"subnet_rl": "<1>br51>192.168.51.1>255.255.255.0>1>192.168.51.2>192.168.51.254>86400>>,>>0>><2>br52>192.168.52.1>255.255.255.0>1>192.168.52.2>192.168.52.254>86400>>,>>0>><3>br53>192.168.53.1>255.255.255.0",
		"sdn_rl":    "<0>DEFAULT>1>0>0>0>0>0>0>0>0>0>0>0>0>0>0>0>WEB>0>0>0<1>Guest>1>1>1>1>0>0>0>0>0>0>0>0>0>0>0>0>WEB>0>0>0<2>Kids>1>2>2>2>0>0<3>IoT>1>0>0>3>0>0<4>NoSubnet>1>4>9>4>0>0<5>Empty>1>>>5>0>0",
		// Entries the firmware skips: unknown subnet index, empty indexes, and (in subnet_rl) fewer than 13 fields.,
	}
	live := []Iface{
		{Name: "br0", Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")}},
		{Name: "br52", Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.52.0/24")}},
		{Name: "eth0", Prefixes: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}},
	}
	got := List(func(k string) string { return nv[k] }, live)
	want := []Network{
		{Ifname: "br0", Name: "Main network", Subnet: "192.168.50.0/24", Main: true, Enabled: true},
		{Ifname: "br51", Name: "Guest"},
		{Ifname: "br52", Name: "Kids", Subnet: "192.168.52.0/24", Enabled: true},
		{Name: "IoT", Shared: true, Enabled: true},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("network %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
	// A firmware without the SDN variables: bridges are still listed.
	got = List(func(string) string { return "" }, append(live, Iface{Name: "br1", Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.101.0/24")}}))
	if len(got) != 3 || got[1].Ifname != "br1" || got[1].Name != "Network on br1" || got[2].Ifname != "br52" {
		t.Fatalf("without nvram: %+v", got)
	}
	if p := Prefixes([]string{"br52", "nope"}, live); len(p) != 1 || p[0].String() != "192.168.52.0/24" {
		t.Fatalf("prefixes %v", p)
	}
}
