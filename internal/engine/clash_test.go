package engine

import (
	"strings"
	"testing"
)

func TestRouteClashes(t *testing.T) {
	// From a router whose OpenVPN server clients had no Internet.
	routes := `default via 203.0.113.1 dev eth0
10.8.0.0/24 dev ovx1 proto kernel scope link src 10.8.0.2
10.8.0.0/24 dev tun21 proto kernel scope link src 10.8.0.1
10.6.0.2 dev wgs1 scope link
192.168.50.0/24 dev br0 proto kernel scope link src 192.168.50.1
203.0.113.0/24 dev eth0 proto kernel scope link src 203.0.113.7
`
	lans := []string{"br+", "wgs+", "tun2+"}
	got := routeClashes(routes, []string{"ovx1", "wgc1"}, lans)
	if len(got) != 1 || !strings.Contains(got[0], "ovx1 (10.8.0.0/24)") || !strings.Contains(got[0], "VPN server on tun21") {
		t.Fatalf("got %q", got)
	}
	// A wider tunnel network over the LAN, and a routed (via) network.
	got = routeClashes("192.168.0.0/16 via 10.9.0.1 dev ovx1\n192.168.50.0/24 dev br0 scope link\n", []string{"ovx1"}, lans)
	if len(got) != 1 || !strings.Contains(got[0], "the network on br0") {
		t.Fatalf("got %q", got)
	}
	// No overlap, tunnels that are not snake's, and the tunnel's default.
	for _, r := range []string{
		"10.9.0.0/24 dev ovx1 scope link\n10.8.0.0/24 dev tun21 scope link\n",
		"10.8.0.0/24 dev tun11 scope link\n10.8.0.0/24 dev tun21 scope link\n",
		"default dev ovx1\n10.8.0.0/24 dev tun21 scope link\n",
		"",
	} {
		if got := routeClashes(r, []string{"ovx1"}, lans); len(got) != 0 {
			t.Fatalf("%q: got %q", r, got)
		}
	}
}
