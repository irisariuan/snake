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
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/site"
)

// TestIntegrationGuard: after a boot without the USB drive that snake is on,
// the launcher in flash blocks what the policies with a kill switch take, and
// nothing else, with real packets. The policy's networks, its learned sites
// and a whole device are covered.
func TestIntegrationGuard(t *testing.T) {
	if os.Getuid() != 0 || os.Getenv("SNAKE_INTEGRATION") == "" {
		t.Skip("set SNAKE_INTEGRATION=1 and run as root inside `unshare -n`")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 needed for the test clients/server")
	}
	t.Cleanup(func() {
		_ = exec.Command("sh", "-c", "ip netns del snakea; ip netns del snakeb; ip netns del snakesrv; ip link del lanva; ip link del lanvb; ip link del wanv; ip link del br0; ip link del wgc1; "+
			"iptables -t nat -D POSTROUTING -o wanv -j MASQUERADE; for s in $(ipset list -n | grep ^SNK_); do ipset flush $s; done").Run()
	})
	for _, ns := range []string{"snakea", "snakeb", "snakesrv"} {
		if exec.Command("ip", "netns", "add", ns).Run() != nil {
			t.Skip("cannot create network namespaces")
		}
	}
	sh(t, "ip link set lo up; sysctl -qw net.ipv4.ip_forward=1")
	sh(t, "ip link add br0 type bridge; ip link set br0 up; ip addr add 192.168.77.1/24 dev br0")
	sh(t, "ip tuntap add mode tun dev wgc1; ip link set wgc1 up")
	for i, ns := range []string{"snakea", "snakeb"} {
		v, c, ip := "lanv"+ns[5:], "lanc", []string{"192.168.77.2", "192.168.77.3"}[i]
		sh(t, "ip link add "+v+" type veth peer name "+c+"; ip link set "+c+" netns "+ns+"; ip link set "+v+" master br0; ip link set "+v+" up")
		sh(t, "ip netns exec "+ns+" sh -c 'ip link set lo up; ip addr add "+ip+"/24 dev lanc; ip link set lanc up; ip route add default via 192.168.77.1'")
	}
	sh(t, "ip link add wanv type veth peer name wans; ip link set wans netns snakesrv; ip addr add 198.18.0.1/30 dev wanv; ip link set wanv up")
	sh(t, "ip netns exec snakesrv sh -c 'ip link set lo up; ip addr add 198.18.0.2/30 dev wans; ip link set wans up; ip route add default via 198.18.0.1'")
	for _, a := range []string{"80", "81", "82", "83"} {
		sh(t, "ip netns exec snakesrv ip addr add 203.0.113."+a+"/32 dev lo; ip route add 203.0.113."+a+" via 198.18.0.2")
	}
	sh(t, "iptables -t nat -A POSTROUTING -o wanv -j MASQUERADE")
	srv := exec.Command("ip", "netns", "exec", "snakesrv", "python3", "-c", `
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 80)); s.listen()
while True:
    c, _ = s.accept(); c.sendall(b"hi"); c.close()
`)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Process.Kill()

	// .80 is a network of a policy with a kill switch, .81 an address
	// learned for its site, .82 a network of a policy without one, .83 is
	// nobody's. Device B has a policy of its own for everything.
	dir := t.TempDir()
	flash := filepath.Join(dir, "flash")
	base := filepath.Join(dir, "base")
	if err := os.MkdirAll(flash, 0o755); err != nil {
		t.Fatal(err)
	}
	noLeak := config.Leak{IPv6: "off", WebRTC: "off"}
	c := config.Default()
	c.Policies = []config.Policy{
		{Name: "killed", Enabled: true, Tunnels: []string{"wgc1"}, KillSwitch: true, Domains: []string{"site.example"},
			CIDRs: []string{"203.0.113.80/32"}, ExcludeDevices: []string{"192.168.77.3"}, Leak: noLeak},
		{Name: "open", Enabled: true, Tunnels: []string{"wgc1"}, CIDRs: []string{"203.0.113.82/32"}, Leak: noLeak},
		// An address range that a set does not take as it is.
		{Name: "all", Enabled: true, Tunnels: []string{"wgc1"}, KillSwitch: true, CIDRs: []string{"0.0.0.0/0"}, Devices: []string{"192.168.77.9"}, Leak: noLeak},
		{Name: "device", Enabled: true, Tunnels: []string{"wgc1"}, KillSwitch: true, Devices: []string{"192.168.77.3"}, Leak: noLeak},
	}
	c.Settings.PreResolve = false
	c.Settings.LANInterfaces = "br0"
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := config.Save(filepath.Join(base, "config.json"), c); err != nil {
		t.Fatal(err)
	}
	p := DefaultPaths(base)
	p.Guard, p.Disabled = filepath.Join(flash, "guard"), filepath.Join(flash, "disabled")
	e := New(p, fakeMerlin{})
	if err := e.Load(); err != nil {
		t.Fatal(err)
	}
	e.DetectCaps()
	e.SeedHealth()
	e.decide()
	if err := e.Apply("guard test"); err != nil {
		t.Fatal(err)
	}
	sh(t, "ipset add "+netfilter.SetName(c.Policies[0].ID, netfilter.KindDomain, false)+" 203.0.113.81")
	if err := e.WriteGuard(); err != nil {
		t.Fatal(err)
	}

	get := func(ns, last string) bool {
		return exec.Command("ip", "netns", "exec", ns, "python3", "-c",
			`import socket; c = socket.create_connection(("203.0.113.`+last+`", 80), timeout=1); assert c.recv(2) == b"hi"`).Run() == nil
	}
	boot := func() { // what is in the kernel is gone
		sh(t, "iptables-save | sed -n '/^\\*/p; /^-A.*SNAKE/s/^-A/-D/p; /^COMMIT/p' | grep -v '^-D SNAKE' | iptables-restore --noflush")
		sh(t, "for t in raw mangle nat filter; do for c in $(iptables -t $t -S | sed -n 's/^-N \\(SNAKE.*\\)/\\1/p'); do iptables -t $t -F $c; done; done")
		sh(t, "for t in raw mangle nat filter; do for c in $(iptables -t $t -S | sed -n 's/^-N \\(SNAKE.*\\)/\\1/p'); do iptables -t $t -X $c; done; done")
		sh(t, "for n in $(ip rule show | sed -n 's/^\\(5[0-9]*\\):.*/\\1/p'); do ip rule del pref $n; done")
		sh(t, "for s in $(ipset list -n); do ipset destroy $s; done")
	}
	launcher := filepath.Join(flash, "snake")
	if err := os.WriteFile(launcher, site.Launcher(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(flash, "drive"), []byte("0123\nSSD\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	shell := []string{"sh"}
	if b, err := exec.LookPath("busybox"); err == nil {
		shell = []string{b, "ash"} // what the router has
	}
	run := func(want int, args ...string) string {
		t.Helper()
		cmd := exec.Command(shell[0], append(append(shell[1:len(shell):len(shell)], launcher), args...)...)
		cmd.Env = append(os.Environ(), "SNAKE_FLASH="+flash, "SNAKE_RUN="+filepath.Join(dir, "run"), "SNAKE_MOUNTS=/dev/null",
			"SNAKE_PIDFILE="+filepath.Join(dir, "pid"), "SNAKE_DNSMASQ="+filepath.Join(dir, "dnsmasq.conf"))
		out, _ := cmd.CombinedOutput()
		if cmd.ProcessState.ExitCode() != want {
			t.Fatalf("snake %v: exit %d, want %d\n%s", args, cmd.ProcessState.ExitCode(), want, out)
		}
		return string(out)
	}
	check := func(when string, want map[string]bool) {
		t.Helper()
		for k, ok := range want {
			if got := get("snake"+k[:1], k[1:]); got != ok {
				t.Errorf("%s: device %s to .%s: reached=%v, want %v", when, k[:1], k[1:], got, ok)
			}
		}
	}
	all := map[string]bool{"a80": true, "a81": true, "a82": true, "a83": true, "b83": true}
	killed := map[string]bool{"a80": false, "a81": false, "a82": true, "a83": true, "b83": false}

	boot()
	check("before the hooks", all)
	run(0, "hook", "firewall")
	check("firewall hook", killed)
	rules := sh(t, "iptables-save | grep -v '^[#:]'; ip rule show")
	run(0, "hook", "firewall")
	run(0, "start")
	run(0, "hook", "mount", "/tmp/mnt/other")
	if again := sh(t, "iptables-save | grep -v '^[#:]'; ip rule show"); again != rules {
		t.Errorf("applied twice, the rules differ:\n%s\n---\n%s", rules, again)
	}
	sh(t, "iptables -F FORWARD") // the firewall is restarted in part
	run(0, "start")
	if again := sh(t, "iptables -S FORWARD"); !strings.Contains(again, "SNAKE") {
		t.Errorf("not put back:\n%s", again)
	}
	sh(t, "for n in $(ip rule show | sed -n 's/^\\(5[0-9]*\\):.*/\\1/p'); do ip rule del pref $n; done")
	run(0, "start")
	check("after the rules were lost", killed)
	before := sh(t, "ls -i "+filepath.Join(dir, "run", "guarded")+"; date -r "+filepath.Join(dir, "run", "guarded")+" +%s.%N")
	run(0, "start")
	if again := sh(t, "ls -i "+filepath.Join(dir, "run", "guarded")+"; date -r "+filepath.Join(dir, "run", "guarded")+" +%s.%N"); again != before {
		t.Error("applied again without need")
	}
	// A saved entry that is refused costs nothing but itself.
	saved, _ := os.ReadFile(filepath.Join(p.Guard, "sets"))
	broken := strings.Replace(string(saved), "\nadd ", "\nadd "+netfilter.DoHSet4+" 0.0.0.0/0\nadd ", 1)
	if err := os.WriteFile(filepath.Join(p.Guard, "sets"), []byte(broken), 0o600); err != nil {
		t.Fatal(err)
	}
	boot()
	run(0, "hook", "firewall")
	check("with a refused entry", killed)
	if err := os.WriteFile(filepath.Join(p.Guard, "sets"), saved, 0o600); err != nil {
		t.Fatal(err)
	}
	boot()
	run(0, "hook", "firewall")
	if out := run(1, "status"); !strings.Contains(out, "SSD") {
		t.Errorf("status without the drive: %s", out)
	}
	run(0, "disable")
	check("disabled", all)
	run(0, "hook", "firewall")
	check("disabled, firewall hook", all)
	run(0, "enable")
	check("enabled", killed)

	// dnsmasq's part comes before the firewall's at boot: its sets must be
	// there, and what it reads stays readable for the user it runs as.
	boot()
	conf := filepath.Join(dir, "main.conf")
	if err := os.WriteFile(conf, []byte("no-resolv\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run(0, "hook", "dnsmasq", conf)
	run(0, "hook", "dnsmasq", conf)
	b, _ := os.ReadFile(conf)
	if strings.Count(string(b), "conf-file=") != 1 {
		t.Errorf("dnsmasq's configuration:\n%s", b)
	}
	b, _ = os.ReadFile(filepath.Join(dir, "dnsmasq.conf"))
	if !strings.Contains(string(b), "site.example") {
		t.Errorf("the site is not in dnsmasq's part:\n%s", b)
	}
	if !strings.Contains(sh(t, "ipset list -n"), "SNK_") {
		t.Error("no sets for dnsmasq to fill")
	}
	if _, err := exec.LookPath("dnsmasq"); err == nil {
		if out, err := exec.Command("dnsmasq", "--test", "-C", conf).CombinedOutput(); err != nil {
			t.Errorf("dnsmasq --test: %v\n%s", err, out)
		}
	}

	// Networks added later are in the guard at once, not at the next save.
	if err := e.Load(); err != nil {
		t.Fatal(err)
	}
	c = e.Config()
	c.Policies[0].CIDRs = append(c.Policies[0].CIDRs, "203.0.113.83/32")
	if err := config.Save(p.Config, c); err != nil {
		t.Fatal(err)
	}
	if err := e.Load(); err != nil {
		t.Fatal(err)
	}
	if err := e.Apply("a new network"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(p.Guard, "sets")); !strings.Contains(string(b), "203.0.113.83") || !strings.Contains(string(b), "203.0.113.81") {
		t.Errorf("sets after a change:\n%s", b)
	}
	killed["a83"] = false

	// The daemon ended without the drive: its rules are still there. They
	// are replaced, and the router starts from the drive's rules later.
	if err := e.Apply("the drive is back"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "run", "base"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(dir, "run", "guarded"))
	sh(t, "iptables -N SNAKE_HOLD; iptables -A SNAKE_HOLD -j DROP; iptables -I FORWARD 1 -j SNAKE_HOLD") // cut short before
	run(0, "start")
	time.Sleep(100 * time.Millisecond)
	check("after a crash without the drive", killed)
	if out := sh(t, "iptables -S FORWARD"); strings.Contains(out, "HOLD") {
		t.Errorf("forwarding stays off:\n%s", out)
	}
}
