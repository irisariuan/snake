//go:build integration

package engine

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/system"
)

// realConntrack is fakeMerlin with a conntrack tool that also deletes.
type realConntrack struct{ fakeMerlin }

func (r realConntrack) Run(name string, args ...string) (string, error) {
	if name == "conntrack" {
		return system.Exec{Timeout: 5 * time.Second}.Run(name, args...)
	}
	return r.fakeMerlin.Run(name, args...)
}

// TestIntegrationClientTag: with real packets, a connection whose first
// packet carries a policy's client tag is routed by that policy, and so is
// a connection the device registered; untagged ones and tags of devices
// the policy does not list are not. The tag does not leave the router.
func TestIntegrationClientTag(t *testing.T) {
	if os.Getuid() != 0 || os.Getenv("SNAKE_INTEGRATION") == "" {
		t.Skip("set SNAKE_INTEGRATION=1 and run as root inside `unshare -n`")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 needed for the test clients/server")
	}
	t.Cleanup(func() {
		_ = exec.Command("sh", "-c", "ip netns del snakea; ip netns del snakeb; ip netns del snakesrv; ip netns del snakevpn; ip link del lanva; ip link del lanvb; ip link del wanv; ip link del br0; ip link del wgc1; ip link del wgc2; "+
			"iptables -t nat -D POSTROUTING -o wanv -j MASQUERADE; for s in $(ipset list -n | grep ^SNK_); do ipset flush $s; done").Run()
	})
	for _, ns := range []string{"snakea", "snakeb", "snakesrv", "snakevpn"} {
		if exec.Command("ip", "netns", "add", ns).Run() != nil {
			t.Skip("cannot create network namespaces")
		}
	}
	sh(t, "ip link set lo up; sysctl -qw net.ipv4.ip_forward=1")
	sh(t, "ip link add br0 type bridge; ip link set br0 up; ip addr add 192.168.77.1/24 dev br0")
	for i, ns := range []string{"snakea", "snakeb"} {
		v, c, ip := "lanv"+ns[5:], "lanc", []string{"192.168.77.2", "192.168.77.3"}[i]
		sh(t, "ip link add "+v+" type veth peer name "+c+"; ip link set "+c+" netns "+ns+"; ip link set "+v+" master br0; ip link set "+v+" up")
		sh(t, "ip netns exec "+ns+" sh -c 'ip link set lo up; ip addr add "+ip+"/24 dev lanc; ip link set lanc up; ip route add default via 192.168.77.1'")
	}
	// WAN: a server that says "wan" and the DSCP value it saw.
	sh(t, "ip link add wanv type veth peer name wans; ip link set wans netns snakesrv; ip addr add 198.18.0.1/30 dev wanv; ip link set wanv up")
	sh(t, "ip netns exec snakesrv sh -c 'ip link set lo up; ip addr add 198.18.0.2/30 dev wans; ip addr add 203.0.113.80/32 dev lo; ip link set wans up; ip route add default via 198.18.0.1'")
	sh(t, "ip route add 203.0.113.80 via 198.18.0.2; iptables -t nat -A POSTROUTING -o wanv -j MASQUERADE")
	// Two "tunnels": veth pairs to a namespace that answers for the same
	// address and says which tunnel the connection came through.
	for i, tun := range []string{"wgc1", "wgc2"} {
		n := fmt.Sprint(i + 1)
		sh(t, "ip link add "+tun+" type veth peer name vpn"+n+"; ip link set vpn"+n+" netns snakevpn; ip addr add 10.9."+n+".2/24 dev "+tun+"; ip link set "+tun+" up")
		sh(t, "ip netns exec snakevpn sh -c 'ip addr add 10.9."+n+".1/24 dev vpn"+n+"; ip link set vpn"+n+" up'")
	}
	sh(t, "ip netns exec snakevpn sh -c 'ip link set lo up; ip addr add 203.0.113.80/32 dev lo; sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.vpn1.rp_filter=0 net.ipv4.conf.vpn2.rp_filter=0'")
	server := `
import socket, sys
import threading
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("203.0.113.80", 80))
def udp():
    while True:
        _, a = u.recvfrom(100); u.sendto(("%s %s\n" % (sys.argv[1], a[0])).encode(), a)
threading.Thread(target=udp, daemon=True).start()
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("203.0.113.80", 80)); s.listen()
while True:
    c, _ = s.accept()
    c.sendall(("%s %s\n" % (sys.argv[1], c.getpeername()[0])).encode()); c.close()
`
	// Counters of packets that arrive with a DSCP value, past the router.
	for _, ns := range []string{"snakesrv", "snakevpn"} {
		sh(t, "ip netns exec "+ns+" iptables -t mangle -A PREROUTING -m dscp ! --dscp 0 -j ACCEPT")
	}
	tagged := func(ns string) string {
		out, _ := exec.Command("sh", "-c", "ip netns exec "+ns+" iptables -t mangle -L PREROUTING -v -n -x | awk '/DSCP match/ {print $1}'").Output()
		return strings.TrimSpace(string(out))
	}
	for _, ns := range []string{"snakesrv", "snakevpn"} {
		name := map[string]string{"snakesrv": "wan", "snakevpn": "vpn"}[ns]
		srv := exec.Command("ip", "netns", "exec", ns, "python3", "-c", server, name)
		if err := srv.Start(); err != nil {
			t.Fatal(err)
		}
		defer srv.Process.Kill()
	}

	dir := t.TempDir()
	c := config.Default()
	leak := config.Leak{IPv6: "off", WebRTC: "off"}
	c.Policies = []config.Policy{
		{Name: "anyone", Enabled: true, Tunnels: []string{"wgc1", "wgc2"}, KillSwitch: true, ClientTag: 27, Leak: leak,
			ClientTunnels: []config.ClientTunnel{{Tunnel: "wgc2", ID: 7}}},
		{Name: "only b", Enabled: true, Tunnels: []string{"wgc2"}, KillSwitch: true, ClientTag: 5, Devices: []string{"192.168.77.3"},
			ClientTunnels: []config.ClientTunnel{{Tunnel: "wgc2", ID: 8}},
			CIDRs:         []string{"198.51.100.0/24"}, Leak: leak},
		{Name: "second", Enabled: true, Tunnels: []string{"wgc2"}, KillSwitch: true, ClientTag: 7, Leak: leak},
	}
	c.Settings.PreResolve = false
	c.Settings.LANInterfaces = "br0"
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := config.Save(filepath.Join(dir, "config.json"), c); err != nil {
		t.Fatal(err)
	}
	e := New(DefaultPaths(dir), realConntrack{})
	if err := e.Load(); err != nil {
		t.Fatal(err)
	}
	e.DetectCaps()
	e.SeedHealth()
	e.decide()
	if err := e.Apply("client tag test"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)

	// get connects from a device with a DSCP value (0: none) and a fixed
	// source port (0: any) and returns what the server said.
	get := func(ns string, dscp, port int) string {
		out, _ := exec.Command("ip", "netns", "exec", ns, "python3", "-c", fmt.Sprintf(`
import socket
c = socket.socket(); c.settimeout(1.5)
c.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
if %d: c.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, %d << 2)
if %d: c.bind(("0.0.0.0", %d))
c.connect(("203.0.113.80", 80))
c.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, 0)
print(c.recv(100).decode().strip())
`, dscp, dscp, port, port)).CombinedOutput()
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		return lines[len(lines)-1]
	}
	expect := func(what, got, want string) {
		t.Helper()
		if !strings.HasPrefix(got, want) {
			t.Errorf("%s: got %q, want %q...", what, got, want)
		}
	}
	// The tunnels' addresses tell which one carried the connection: the
	// router masquerades to 10.9.1.2 (wgc1) or 10.9.2.2 (wgc2).
	expect("no tag", get("snakea", 0, 0), "wan 198.18.0.1")
	expect("tag of the open policy, device a", get("snakea", 27, 0), "vpn 10.9.1.2")
	expect("tag of the open policy, device b", get("snakeb", 27, 0), "vpn 10.9.1.2")
	expect("tag of b's policy, device b", get("snakeb", 5, 0), "vpn 10.9.2.2")
	expect("tag of b's policy, device a", get("snakea", 5, 0), "wan 198.18.0.1")
	expect("a value that is no policy's tag", get("snakea", 29, 0), "wan 198.18.0.1")

	// A policy's tag is cleared before the packet leaves through the
	// tunnel; a value that is nobody's tag is left as the device sent it
	// (which also shows the counters count).
	if n := tagged("snakevpn"); n != "0" {
		t.Errorf("%s tagged packets left through a tunnel, want 0", n)
	}
	if n := tagged("snakesrv"); n == "0" || n == "" {
		t.Errorf("packets with a DSCP value that is no tag: %q seen on WAN, want some", n)
	}

	// Registered connections.
	if !e.ClientInfo().Flows {
		t.Fatal("connections cannot be registered on this kernel")
	}
	dst := netip.MustParseAddr("203.0.113.80")
	if err := e.ClientFlow(1, "tcp", netip.MustParseAddr("192.168.77.2"), 40001, dst); err != nil {
		t.Fatal(err)
	}
	expect("registered connection", get("snakea", 0, 40001), "vpn 10.9.1.2")
	expect("another port of the same device", get("snakea", 0, 40002), "wan 198.18.0.1")
	expect("the registered port from another device", get("snakeb", 0, 40001), "wan 198.18.0.1")
	if err := e.ClientFlow(2, "tcp", netip.MustParseAddr("192.168.77.2"), 40003, dst); err != nil {
		t.Fatal(err)
	}
	expect("registered for a policy that does not list the device", get("snakea", 0, 40003), "wan 198.18.0.1")
	if err := e.ClientFlow(2, "tcp", netip.MustParseAddr("192.168.77.3"), 40004, dst); err != nil {
		t.Fatal(err)
	}
	expect("registered for a policy that lists the device", get("snakeb", 0, 40004), "vpn 10.9.2.2")
	// A tunnel the device picked, while the policy uses another one. The
	// devices' other traffic is not affected (checked above).
	if err := e.ClientFlow(7, "tcp", netip.MustParseAddr("192.168.77.2"), 40006, dst); err != nil {
		t.Fatal(err)
	}
	expect("registered for a picked tunnel", get("snakea", 0, 40006), "vpn 10.9.2.2")
	expect("the policy itself meanwhile", get("snakea", 27, 0), "vpn 10.9.1.2")
	expect("no tag, a device a policy with a pick lists", get("snakeb", 0, 0), "wan 198.18.0.1")
	if err := e.ClientFlow(8, "tcp", netip.MustParseAddr("192.168.77.2"), 40007, dst); err != nil {
		t.Fatal(err)
	}
	expect("a pick of a policy that does not list the device", get("snakea", 0, 40007), "wan 198.18.0.1")
	if err := e.ClientFlow(9, "tcp", netip.MustParseAddr("192.168.77.2"), 40005, dst); err == nil {
		t.Error("a policy without a tag accepted a registration")
	}

	// A registered connection stays with its policy however long it lives,
	// also when its conntrack entry goes. A UDP socket on a fixed port:
	udp := func(port int) string {
		out, _ := exec.Command("ip", "netns", "exec", "snakea", "python3", "-c", fmt.Sprintf(`
import socket
c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.settimeout(1.5); c.bind(("0.0.0.0", %d))
c.sendto(b"x", ("203.0.113.80", 80)); print(c.recv(100).decode().strip())
`, port)).CombinedOutput()
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		return lines[len(lines)-1]
	}
	left := func(set, flow string) int {
		for _, m := range e.ipset().Members(set, 0) {
			if rest, ok := strings.CutPrefix(m, flow+" timeout "); ok {
				n, _ := strconv.Atoi(rest)
				return n
			}
		}
		return -1
	}
	a, flow := netip.MustParseAddr("192.168.77.2"), "192.168.77.2,udp:40010,203.0.113.80"
	if err := e.ClientFlow(7, "udp", a, 40010, dst); err != nil {
		t.Fatal(err)
	}
	if n := left("SNK_7_c4", flow); n < 1 || n > 30 {
		t.Errorf("a connection not opened yet is kept for %d s, want at most 30", n)
	}
	expect("picked, udp", udp(40010), "vpn 10.9.2.2")
	if n := left("SNK_7_c4", flow); n < 500 {
		t.Errorf("an open connection is kept for %d s, want 10 minutes", n)
	}
	// The daemon renews it while it lives.
	sh(t, "ipset -exist add SNK_7_c4 "+flow+" timeout 100")
	e.keepFlowsNow(time.Now())
	if n := left("SNK_7_c4", flow); n < 500 {
		t.Errorf("a live connection was not renewed: %d s left", n)
	}
	sh(t, "conntrack -D -p udp >/dev/null 2>&1 || true")
	expect("idle until conntrack forgot it", udp(40010), "vpn 10.9.2.2")
	// The picked tunnel goes down: the connection follows the policy.
	st, _ := e.mon.Get("wgc2")
	st.Healthy, st.Reason = false, "down"
	e.mon.Set(st)
	if err := e.choose(nil, "test"); err != nil {
		t.Fatal(err)
	}
	if n := left("SNK_7_c4", flow); n < 3000 {
		t.Errorf("a connection that has to move is kept for %d s, want an hour", n)
	}
	expect("the picked tunnel is down", udp(40010), "vpn 10.9.1.2")
	st.Healthy, st.Reason, st.HealthySince = true, "", time.Now().Add(-time.Hour)
	e.mon.Set(st)
	if err := e.choose(nil, "test"); err != nil {
		t.Fatal(err)
	}
	expect("the picked tunnel is back", udp(40010), "vpn 10.9.2.2")
	// The device registers the same port and destination for the policy
	// itself: that counts, not what is remembered.
	if err := e.ClientFlow(1, "udp", a, 40010, dst); err != nil {
		t.Fatal(err)
	}
	sh(t, "conntrack -D -p udp >/dev/null 2>&1 || true")
	expect("registered again for the policy", udp(40010), "vpn 10.9.1.2")
	if err := e.ClientFlow(7, "udp", a, 40010, dst); err != nil {
		t.Fatal(err)
	}
	sh(t, "conntrack -D -p udp >/dev/null 2>&1 || true")
	expect("and for the pick", udp(40010), "vpn 10.9.2.2")
	change := func(f func(p *config.Policy)) {
		t.Helper()
		if _, err := e.UpdateConfig(func(c *config.Config) error { f(&c.Policies[0]); return nil }); err != nil {
			t.Fatal(err)
		}
	}
	// The owner takes the pick away: the policy carries it. Another pick
	// does not get its id.
	change(func(p *config.Policy) { p.ClientTunnels = []config.ClientTunnel{{Tunnel: "wgc1"}} })
	if id := e.Config().Policies[0].ClientTunnels[0].ID; id == 7 {
		t.Error("a pick's id went to another tunnel")
	}
	if n := left("SNK_1_c4", flow); n < 3000 {
		t.Errorf("a connection of a pick that was taken away is kept for %d s, want an hour", n)
	}
	expect("the pick was taken away", udp(40010), "vpn 10.9.1.2")
	expect("another udp port", udp(40011), "wan 198.18.0.1")
	// The same when the file is changed and read again.
	change(func(p *config.Policy) { p.ClientTunnels = []config.ClientTunnel{{Tunnel: "wgc2", ID: 7}} })
	if err := e.ClientFlow(7, "udp", a, 40012, dst); err != nil {
		t.Fatal(err)
	}
	expect("picked again", udp(40012), "vpn 10.9.2.2")
	file := e.Config()
	file.Policies[0].ClientTunnels = nil
	if err := config.Save(filepath.Join(dir, "config.json"), file); err != nil {
		t.Fatal(err)
	}
	if err := e.Reload(); err != nil {
		t.Fatal(err)
	}
	if err := e.Apply("reload"); err != nil {
		t.Fatal(err)
	}
	expect("taken away in the file", udp(40012), "vpn 10.9.1.2")
	// The policy is not offered any more: open connections stay in it,
	// new ones are refused a place.
	change(func(p *config.Policy) { p.ClientTunnels = []config.ClientTunnel{{Tunnel: "wgc2", ID: 7}} })
	if err := e.ClientFlow(7, "udp", a, 40013, dst); err != nil {
		t.Fatal(err)
	}
	expect("picked a third time", udp(40013), "vpn 10.9.2.2")
	change(func(p *config.Policy) { p.ClientTag, p.CIDRs = 0, []string{"198.51.100.0/25"} })
	expect("a pick of a policy no longer offered", udp(40013), "vpn 10.9.1.2")
	expect("a connection of a policy no longer offered", udp(40012), "vpn 10.9.1.2")
	expect("a tag of a policy no longer offered", get("snakea", 27, 0), "wan 198.18.0.1")
	if err := e.ClientFlow(1, "udp", a, 40014, dst); err == nil {
		t.Error("a policy no longer offered took a registration")
	}
	// Another policy can have the port of one it still remembers.
	if err := e.ClientFlow(3, "udp", a, 40012, dst); err != nil {
		t.Fatal(err)
	}
	sh(t, "conntrack -D -p udp >/dev/null 2>&1 || true")
	expect("registered for another policy than the one no longer offered", udp(40012), "vpn 10.9.2.2")
}
