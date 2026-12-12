//go:build integration

package engine

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake/internal/config"
)

// TestIntegrationInboundMSS: a LAN client whose connection is forwarded
// into a tunnel learns the tunnel's MSS from the server's SYN-ACK. The
// server here advertises 1460 (its side of the "tunnel" has MTU 1500, as a
// server on the internet has), the tunnel carries 1280: unclamped, the
// client would send segments the tunnel cannot take.
func TestIntegrationInboundMSS(t *testing.T) {
	if os.Getuid() != 0 || os.Getenv("SNAKE_INTEGRATION") == "" {
		t.Skip("set SNAKE_INTEGRATION=1 and run as root inside `unshare -n`")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 needed for the test client/server")
	}
	t.Cleanup(func() {
		_ = exec.Command("sh", "-c", "ip netns del snakelan; ip netns del snakesrv; ip link del wgc1; ip link del br0; "+
			"for s in $(ipset list -n | grep ^SNK_); do ipset flush $s; done").Run()
	})
	if exec.Command("ip", "netns", "add", "snakelan").Run() != nil || exec.Command("ip", "netns", "add", "snakesrv").Run() != nil {
		t.Skip("cannot create network namespaces")
	}
	_ = exec.Command("sh", "-c", "ip link del br0; ip link del wgc1").Run()
	sh(t, "ip link set lo up; sysctl -qw net.ipv4.ip_forward=1")
	sh(t, "ip link add br0 type veth peer name lanc; ip link set lanc netns snakelan; ip addr add 192.168.77.1/24 dev br0; ip link set br0 up")
	sh(t, "ip netns exec snakelan sh -c 'ip link set lo up; ip addr add 192.168.77.2/24 dev lanc; ip link set lanc up; ip route add default via 192.168.77.1'")
	// Only the router's end of the tunnel has the small MTU.
	sh(t, "ip link add wgc1 type veth peer name tuns; ip link set tuns netns snakesrv; ip addr add 10.66.0.2/30 dev wgc1; ip link set wgc1 mtu 1280 up")
	sh(t, "ip netns exec snakesrv sh -c 'ip link set lo up; ip addr add 10.66.0.1/30 dev tuns; ip addr add 203.0.113.80/32 dev lo; ip link set tuns up'")
	srv := exec.Command("ip", "netns", "exec", "snakesrv", "python3", "-c", `
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("203.0.113.80", 80)); s.listen()
while True:
    c, _ = s.accept(); c.close()
`)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Process.Kill()

	dir := t.TempDir()
	c := config.Default()
	c.Policies = []config.Policy{{Name: "p", Enabled: true, Tunnels: []string{"wgc1"}, KillSwitch: true, Domains: []string{"example.com"},
		Leak: config.Leak{IPv6: "off", WebRTC: "off"}}}
	c.Settings.PreResolve = false
	c.Settings.LANInterfaces = "br0"
	c.Normalize()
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
	if err := e.Apply("inbound MSS test"); err != nil {
		t.Fatal(err)
	}
	sh(t, "ipset add SNK_1_d4 203.0.113.80")

	clientMSS := func() int {
		var out []byte
		var err error
		for i := 0; i < 20; i++ { // the server may still be starting
			out, err = exec.Command("ip", "netns", "exec", "snakelan", "python3", "-c", `
import socket
c = socket.create_connection(("203.0.113.80", 80), timeout=3)
print(c.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG))
`).CombinedOutput()
			if err == nil {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
		if err != nil {
			t.Fatalf("client: %v\n%s", err, out)
		}
		n, err := strconv.Atoi(strings.TrimSpace(string(out)))
		if err != nil {
			t.Fatalf("client MSS %q", out)
		}
		return n
	}
	// 1280 - 40, less TCP options (timestamps) the kernel accounts for.
	if mss := clientMSS(); mss > 1240 || mss < 1200 {
		t.Errorf("client MSS = %d, want the tunnel's (1240 at most)\n%s", mss, sh(t, "iptables -t mangle -S SNAKE_MSS"))
	}

	// A changed tunnel MTU is picked up by the health loop.
	sh(t, "ip link set wgc1 mtu 1400")
	e.checkHealth(false)
	if save := sh(t, "iptables -t mangle -S SNAKE_MSS"); !strings.Contains(save, "-i wgc1") || !strings.Contains(save, "--set-mss 1360") {
		t.Errorf("clamp not updated after the MTU change:\n%s", save)
	}
}
