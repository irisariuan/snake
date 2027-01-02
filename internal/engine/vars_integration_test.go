//go:build integration

package engine

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake/internal/config"
)

// TestIntegrationVar: with real packets, a device's lookup sets a variable, and that blocks a
// site that the device looked up before, until another lookup sets it back.
func TestIntegrationVar(t *testing.T) {
	if os.Getuid() != 0 || os.Getenv("SNAKE_INTEGRATION") == "" {
		t.Skip("set SNAKE_INTEGRATION=1 and run as root inside `unshare -n`")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 needed for the test client")
	}
	t.Cleanup(func() {
		_ = exec.Command("sh", "-c", "ip netns del snakelan; ip link del lanv; ip link del br0; ip link del wan0; ip link del wgc1; "+
			"for s in $(ipset list -n | grep ^SNK_); do ipset flush $s; done").Run()
	})
	if exec.Command("ip", "netns", "add", "snakelan").Run() != nil {
		t.Skip("cannot create network namespaces")
	}
	sh(t, "ip link set lo up; sysctl -qw net.ipv4.ip_forward=1; ip link del br0 2>/dev/null; true")
	sh(t, "ip link add br0 type bridge; ip link set br0 up; ip addr add 192.168.77.1/24 dev br0")
	sh(t, "ip link show wgc1 >/dev/null 2>&1 || ip tuntap add mode tun dev wgc1; ip link set wgc1 up")
	sh(t, "ip link show wan0 >/dev/null 2>&1 || ip tuntap add mode tun dev wan0; ip link set wan0 up; ip route replace 203.0.113.0/24 dev wan0")
	sh(t, "ip link add lanv type veth peer name lanc; ip link set lanc netns snakelan; ip link set lanv master br0; ip link set lanv up")
	sh(t, "ip netns exec snakelan sh -c 'ip link set lo up; ip addr add 192.168.77.2/24 dev lanc; ip link set lanc up; ip route add default via 192.168.77.1'")

	addrs := map[string][4]byte{"chat.example": {203, 0, 113, 80}, "start.example": {203, 0, 113, 81}, "stop.example": {203, 0, 113, 82}}
	pc, err := net.ListenPacket("udp", "192.168.77.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 2000)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(buf[:n]) != nil || len(m.Questions) != 1 {
				continue
			}
			q := m.Questions[0]
			m.Response = true
			m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 30},
				Body: &dnsmessage.AResource{A: addrs[strings.TrimSuffix(q.Name.String(), ".")]}}}
			b, _ := m.Pack()
			_, _ = pc.WriteTo(b, from)
		}
	}()

	dir := t.TempDir()
	c := config.Default()
	c.Policies = []config.Policy{{Name: "p", Enabled: true, Tunnels: []string{"wgc1"}, Leak: config.Leak{IPv6: "off", WebRTC: "off"},
		Domains: []string{"@rules 2.1", "var work = false", "start.example -> set($work, true)", "stop.example -> set($work, false)", "chat.example and $work -> drop"}}}
	c.Settings.PreResolve = false
	c.Settings.LANInterfaces = "br0"
	c.Normalize()
	if err := config.Save(filepath.Join(dir, "config.json"), c); err != nil {
		t.Fatal(err)
	}
	e := New(DefaultPaths(dir), fakeMerlin{})
	e.daemon = true
	if err := e.Load(); err != nil {
		t.Fatal(err)
	}
	if why := e.runtime().Policies[0].RulesMistake; why != "" {
		t.Fatal(why)
	}
	e.DetectCaps()
	if !e.caps.NFQueue {
		t.Skip("kernel without NFQUEUE")
	}
	e.SeedHealth()
	e.decide()
	if err := e.Apply("variables test"); err != nil {
		t.Fatal(err)
	}
	defer e.dns.Stop()
	defer e.dnsBlock.Stop()
	time.Sleep(300 * time.Millisecond)
	for _, s := range []struct {
		look    string
		refused bool
	}{{"chat.example", false}, {"start.example", true}, {"stop.example", false}} {
		out, _ := exec.Command("ip", "netns", "exec", "snakelan", "python3", "-c", askPy, "udp", "192.168.77.1", s.look).CombinedOutput()
		if strings.TrimSpace(string(out)) != "0" {
			t.Fatalf("lookup of %s: %s", s.look, out)
		}
		out, _ = exec.Command("ip", "netns", "exec", "snakelan", "timeout", "1", "bash", "-c", "exec 3<>/dev/tcp/203.0.113.80/80").CombinedOutput()
		if got := strings.Contains(string(out), "refused"); got != s.refused {
			t.Errorf("after the lookup of %s: refused %v (%s), sessions %+v", s.look, got, out, e.Sessions(1))
		}
	}
}
