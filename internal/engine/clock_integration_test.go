//go:build integration

package engine

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/dnsinspect"
)

// TestIntegrationTime: a rule that starts and ends by the clock counts for an address that
// a device looked up before, without another lookup.
func TestIntegrationTime(t *testing.T) {
	if os.Getuid() != 0 || os.Getenv("SNAKE_INTEGRATION") == "" {
		t.Skip("set SNAKE_INTEGRATION=1 and run as root inside `unshare -n`")
	}
	t.Cleanup(func() {
		_ = exec.Command("sh", "-c", "ip link del lanv; ip link del br0; ip link del wan0; ip link del wgc1; "+
			"for s in $(ipset list -n | grep ^SNK_); do ipset flush $s; done").Run()
	})
	sh(t, "ip link set lo up")
	sh(t, "ip link show br0 >/dev/null 2>&1 || ip link add br0 type bridge; ip link set br0 up")
	sh(t, "ip link show wgc1 >/dev/null 2>&1 || ip tuntap add mode tun dev wgc1; ip link set wgc1 up")
	sh(t, "ip link show wan0 >/dev/null 2>&1 || ip tuntap add mode tun dev wan0; ip link set wan0 up; ip route replace 203.0.113.0/24 dev wan0")
	defer fakeDNS(t, map[string][]string{"game.example.com": {"203.0.113.20"}, "www.example.com": {"203.0.113.21"}, "school.example.com": {"203.0.113.22"}})()

	dir := t.TempDir()
	c := config.Default()
	c.Policies = []config.Policy{{Name: "p", Enabled: true, Tunnels: []string{"wgc1"},
		Domains: []string{"@rules 2.1", "game.example.com and time in 21:00..07:00 -> drop", "school.example.com and not time in 21:00..07:00", "203.0.113.50 and time in 21:00..07:00 -> drop"},
		Leak:    config.Leak{IPv6: "off", WebRTC: "off"}}}
	c.Settings.PreResolve = false
	c.Normalize()
	if err := config.Save(filepath.Join(dir, "config.json"), c); err != nil {
		t.Fatal(err)
	}
	e := New(DefaultPaths(dir), fakeMerlin{})
	e.daemon = true
	now := time.Date(2027, 1, 1, 20, 59, 0, 0, time.UTC)
	e.clock.test = func() config.Clock { return config.Clock{Now: now, Set: true} }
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
	if err := e.Apply("time test"); err != nil {
		t.Fatal(err)
	}
	defer e.dns.Stop()
	w := &clockWatch{}
	e.followClock(w)
	for _, q := range []string{"game.example.com", "www.example.com", "school.example.com"} {
		if _, err := dnsinspect.Query("127.0.0.1:53", q, 3*time.Second); err != nil {
			t.Fatalf("query %s: %v", q, err)
		}
	}
	if exec.Command("ip", "netns", "add", "snakelan").Run() != nil {
		t.Skip("cannot create a network namespace for the forwarding check")
	}
	defer exec.Command("ip", "netns", "del", "snakelan").Run()
	sh(t, "sysctl -qw net.ipv4.ip_forward=1")
	sh(t, "ip link add lanv type veth peer name lanc && ip link set lanc netns snakelan && ip link set lanv master br0 && ip link set lanv up")
	sh(t, "ip addr add 192.168.77.1/24 dev br0")
	sh(t, "ip netns exec snakelan sh -c 'ip link set lo up; ip addr add 192.168.77.2/24 dev lanc; ip link set lanc up; ip route add default via 192.168.77.1'")
	time.Sleep(200 * time.Millisecond)
	check := func(when, blocked string, school bool) {
		t.Helper()
		for _, ip := range []string{"203.0.113.20", "203.0.113.21", "203.0.113.50"} {
			out, _ := exec.Command("ip", "netns", "exec", "snakelan", "timeout", "0.5", "bash", "-c", "exec 3<>/dev/tcp/"+ip+"/80 && echo open").CombinedOutput()
			if got, want := strings.Contains(string(out), "refused"), strings.Contains(blocked, ip); got != want {
				t.Errorf("%s: %s refused: %v, want %v (%s)", when, ip, got, want, out)
			}
		}
		if got := e.ipset().Test("SNK_1_d4", "203.0.113.22"); got != school {
			t.Errorf("%s: the other site is routed: %v, want %v", when, got, school)
		}
	}
	check("20:59", "", true)
	now = now.Add(time.Minute)
	e.followClock(w)
	check("21:00", "203.0.113.20 203.0.113.50", false)
	now = time.Date(2027, 1, 2, 7, 1, 0, 0, time.UTC)
	e.followClock(w)
	check("07:01", "", true)
}
