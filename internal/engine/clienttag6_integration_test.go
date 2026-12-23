//go:build integration

package engine

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake/internal/config"
)

// TestIntegrationClientTagV6: with real packets, a tagged IPv6 connection
// of a policy that leaves IPv6 alone is refused (the program falls back to
// IPv4, which the policy's tunnel carries) instead of leaving on WAN with
// the tag on it; untagged IPv6 is left alone as the policy says.
//
//	snakea (device) -- br0 (this namespace, the router) -- wanv -- snakesrv (WAN, IPv4 + IPv6)
//	                                                    -- wgc1 -- snakevpn (the tunnel, IPv4 only)
func TestIntegrationClientTagV6(t *testing.T) {
	if os.Getuid() != 0 || os.Getenv("SNAKE_INTEGRATION") == "" {
		t.Skip("set SNAKE_INTEGRATION=1 and run as root inside `unshare -n`")
	}
	if _, err := os.Stat("/proc/sys/net/ipv6/conf/all/forwarding"); err != nil {
		t.Skip("this kernel has no IPv6")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 needed for the test clients/server")
	}
	t.Cleanup(func() {
		_ = exec.Command("sh", "-c", "ip netns del snakea; ip netns del snakesrv; ip netns del snakevpn; ip link del lanva; ip link del wanv; ip link del br0; ip link del wgc1; "+
			"iptables -t nat -D POSTROUTING -o wanv -j MASQUERADE; for s in $(ipset list -n | grep ^SNK_); do ipset flush $s; done").Run()
	})
	for _, ns := range []string{"snakea", "snakesrv", "snakevpn"} {
		if exec.Command("ip", "netns", "add", ns).Run() != nil {
			t.Skip("cannot create network namespaces")
		}
	}
	// No duplicate address detection. While an interface's link-local
	// address is still being checked (up to two seconds), the kernel does
	// not ask for the neighbours of forwarded packets, so the first
	// connection through the router could time out.
	noDAD := "sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0"
	sh(t, noDAD)
	for _, ns := range []string{"snakea", "snakesrv", "snakevpn"} {
		sh(t, "ip netns exec "+ns+" "+noDAD)
	}
	sh(t, "ip link set lo up; sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1")
	sh(t, "ip link add br0 type bridge; ip link set br0 up; ip addr add 192.168.77.1/24 dev br0; ip -6 addr add 2001:db8:77::1/64 dev br0 nodad")
	sh(t, "ip link add lanva type veth peer name lanc; ip link set lanc netns snakea; ip link set lanva master br0; ip link set lanva up")
	sh(t, "ip netns exec snakea sh -c 'ip link set lo up; ip addr add 192.168.77.2/24 dev lanc; ip -6 addr add 2001:db8:77::2/64 dev lanc nodad; ip link set lanc up; ip route add default via 192.168.77.1; ip -6 route add default via 2001:db8:77::1'")
	sh(t, "ip link add wanv type veth peer name wans; ip link set wans netns snakesrv; ip addr add 198.18.0.1/30 dev wanv; ip -6 addr add 2001:db8:18::1/64 dev wanv nodad; ip link set wanv up")
	sh(t, "ip netns exec snakesrv sh -c 'ip link set lo up; ip addr add 198.18.0.2/30 dev wans; ip -6 addr add 2001:db8:18::2/64 dev wans nodad; ip addr add 203.0.113.80/32 dev lo; ip -6 addr add 2001:db8:80::80/128 dev lo nodad; ip link set wans up; ip route add default via 198.18.0.1; ip -6 route add default via 2001:db8:18::1'")
	sh(t, "ip route add 203.0.113.80 via 198.18.0.2; ip -6 route add 2001:db8:80::80 via 2001:db8:18::2; iptables -t nat -A POSTROUTING -o wanv -j MASQUERADE")
	sh(t, "ip link add wgc1 type veth peer name vpn1; ip link set vpn1 netns snakevpn; ip addr add 10.9.1.2/24 dev wgc1; ip link set wgc1 up")
	sh(t, "ip netns exec snakevpn sh -c 'ip link set lo up; ip addr add 10.9.1.1/24 dev vpn1; ip link set vpn1 up; ip addr add 203.0.113.80/32 dev lo; sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.vpn1.rp_filter=0'")
	time.Sleep(500 * time.Millisecond)
	server := `
import socket, sys, threading
def serve(fam, addr):
    s = socket.socket(fam); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, 80)); s.listen()
    while True:
        c, _ = s.accept()
        c.sendall(("%s %s\n" % (sys.argv[1], c.getpeername()[0])).encode()); c.close()
for a in sys.argv[2:]:
    threading.Thread(target=serve, args=(socket.AF_INET6 if ":" in a else socket.AF_INET, a), daemon=True).start()
threading.Event().wait()
`
	// Tagged packets that got past the router, on WAN.
	sh(t, "ip netns exec snakesrv ip6tables -t mangle -A PREROUTING -m dscp --dscp 27 -j ACCEPT")
	for _, s := range [][]string{{"snakesrv", "wan", "203.0.113.80", "2001:db8:80::80"}, {"snakevpn", "vpn", "203.0.113.80"}} {
		srv := exec.Command("ip", append([]string{"netns", "exec", s[0], "python3", "-c", server}, s[1:]...)...)
		if err := srv.Start(); err != nil {
			t.Fatal(err)
		}
		defer srv.Process.Kill()
	}

	dir := t.TempDir()
	c := config.Default()
	c.Policies = []config.Policy{
		{Name: "anyone", Enabled: true, Tunnels: []string{"wgc1"}, KillSwitch: true, ClientTag: 27, Leak: config.Leak{IPv6: config.IPv6Off, WebRTC: "off"}},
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
	e := New(DefaultPaths(dir), fakeMerlin{})
	if err := e.Load(); err != nil {
		t.Fatal(err)
	}
	e.DetectCaps()
	e.SeedHealth()
	e.decide()
	if err := e.Apply("client tag IPv6 test"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)

	// get connects with a DSCP value (0: none) and returns what the server
	// said, or the error.
	get := func(dst string, dscp int) string {
		out, _ := exec.Command("ip", "netns", "exec", "snakea", "python3", "-c", fmt.Sprintf(`
import socket
v6 = ":" in %q
c = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET); c.settimeout(2)
if %d:
    if v6: c.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_TCLASS, %d << 2)
    else: c.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, %d << 2)
try:
    c.connect((%q, 80)); print(c.recv(100).decode().strip())
except Exception as e:
    print("ERROR", type(e).__name__)
`, dst, dscp, dscp, dscp, dst)).CombinedOutput()
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		return lines[len(lines)-1]
	}
	expect := func(what, got, want string) {
		t.Helper()
		if !strings.HasPrefix(got, want) {
			t.Errorf("%s: got %q, want %q...", what, got, want)
		}
	}
	expect("IPv6 without a tag is left alone", get("2001:db8:80::80", 0), "wan 2001:db8:77::2")
	expect("IPv4 with the tag goes through the tunnel", get("203.0.113.80", 27), "vpn 10.9.1.2")
	expect("IPv6 with the tag is refused at once", get("2001:db8:80::80", 27), "ERROR ConnectionRefusedError")
	out, _ := exec.Command("sh", "-c", "ip netns exec snakesrv ip6tables -t mangle -L PREROUTING -v -n -x | awk '/DSCP match/ {print $1}'").Output()
	if n := strings.TrimSpace(string(out)); n != "0" {
		t.Errorf("%s tagged IPv6 packets reached WAN, want 0", n)
	}
}
