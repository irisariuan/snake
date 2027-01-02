//go:build integration

package engine

import (
	"bufio"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/netfilter"
)

// The device: connections that are open and silent, TCP given as an address and UDP
// as one with a u in front, which sends all the time. It says what it sees.
const cutDevice = `
import select, socket, struct, sys, time
def say(*a): print(*a, flush=True)
def look(name):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
    q = struct.pack(">HHHHHH", 7, 0x100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0\0\1\0\1"
    s.sendto(q, ("192.168.77.1", 53)); s.recv(512)
for n in sys.argv[1].split(","): look(n)
tcp, udp = {}, {}
for a in sys.argv[2:]:
    if a[0] == "u":
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect((a[1:], 5000)); udp[s] = a
    else:
        s = socket.create_connection((a, 80), 3); tcp[s] = a
say("open")
last, heard = 0, {s: time.time() for s in udp}
while True:
    if time.time() - last > .1:
        last = time.time()
        for s in udp:
            try: s.send(b"x")
            except OSError: pass
    for s in select.select(list(tcp) + list(udp), [], [], .05)[0]:
        if s in udp:
            try: s.recv(9); heard[s] = time.time()
            except OSError: pass
            continue
        try: b = s.recv(9)
        except ConnectionResetError: say("reset", tcp.pop(s)); continue
        if not b: say("end", tcp.pop(s))
    for s in list(udp):
        if time.time() - heard[s] > .6: say("silent", udp.pop(s))
`

const cutSites = `
import socket, threading
def echo(a):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind((a, 5000))
    while True:
        b, a = u.recvfrom(99); u.sendto(b, a)
for i in 20, 30, 40: threading.Thread(target=echo, args=("203.0.113.%d" % i,), daemon=True).start()
keep = []
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 80)); s.listen(50)
print("ready", flush=True)
while True: keep.append(s.accept())
`

// TestIntegrationCut: with real packets, silent connections that are open end at once
// when a rule is saved that blocks them, when a session blocks them, and when they are
// named by Cut, and all others go on.
func TestIntegrationCut(t *testing.T) {
	if os.Getuid() != 0 || os.Getenv("SNAKE_INTEGRATION") == "" {
		t.Skip("set SNAKE_INTEGRATION=1 and run as root inside `unshare -n`")
	}
	if exec.Command("ip", "netns", "add", "snakelan").Run() != nil || exec.Command("ip", "netns", "add", "snakewan").Run() != nil {
		t.Skip("cannot create network namespaces")
	}
	t.Cleanup(func() {
		_ = exec.Command("sh", "-c", "ip netns del snakelan; ip netns del snakewan; ip link del lanv; ip link del br0; ip link del wan0; iptables -t nat -D POSTROUTING -o wan0 -j MASQUERADE; "+
			"for s in $(ipset list -n | grep ^SNK_); do ipset flush $s; done").Run()
	})
	sh(t, "ip link set lo up; sysctl -qw net.ipv4.ip_forward=1; ip link show br0 >/dev/null 2>&1 || ip link add br0 type bridge; ip link set br0 up")
	sh(t, "ip link del wan0 2>/dev/null; ip link add lanv type veth peer name lanc && ip link set lanc netns snakelan && ip link set lanv master br0 && ip link set lanv up && ip addr replace 192.168.77.1/24 dev br0")
	sh(t, "ip netns exec snakelan sh -c 'ip link set lo up; ip addr add 192.168.77.2/24 dev lanc; ip link set lanc up; ip route add default via 192.168.77.1'")
	sh(t, "ip link add wan0 type veth peer name wanc && ip link set wanc netns snakewan && ip addr add 198.51.100.2/24 dev wan0 && ip link set wan0 up && ip route replace 203.0.113.0/24 via 198.51.100.1")
	sh(t, "ip netns exec snakewan sh -c 'ip link set lo up; ip addr add 198.51.100.1/24 dev wanc; ip link set wanc up; for i in 20 30 40; do ip addr add 203.0.113.$i/32 dev lo; done'")
	sh(t, "iptables -t nat -A POSTROUTING -o wan0 -j MASQUERADE")

	table := map[string][]string{"bank.test": {"203.0.113.20"}, "game.test": {"203.0.113.30"}, "other.test": {"203.0.113.40"}}
	defer fakeDNS(t, table)()
	// What dnsmasq is for devices.
	pc, err := net.ListenPacket("udp", "192.168.77.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		for b := make([]byte, 1500); ; {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			c, err := net.Dial("udp", "127.0.0.1:53")
			if err != nil {
				continue
			}
			_, _ = c.Write(b[:n])
			_ = c.SetDeadline(time.Now().Add(time.Second))
			if n, err = c.Read(b); err == nil {
				_, _ = pc.WriteTo(b[:n], from)
			}
			c.Close()
		}
	}()

	dir := t.TempDir()
	lan := ""
	with := func(rules ...string) *config.Config {
		c := config.Default()
		c.Settings.LANInterfaces = lan
		c.Policies = []config.Policy{{Name: "p", Enabled: true, Domains: rules, Tunnels: []string{"wgc1"}, Leak: config.Leak{IPv6: "off", WebRTC: "off"}}}
		c.Settings.PreResolve = false
		c.Normalize()
		return c
	}
	if err := config.Save(filepath.Join(dir, "config.json"), with("nobody.test", "drop:nobody.test")); err != nil {
		t.Fatal(err)
	}
	e := New(DefaultPaths(dir), fakeMerlin{})
	e.daemon = true
	if err := e.Load(); err != nil {
		t.Fatal(err)
	}
	e.DetectCaps()
	if !e.caps.NFQueue || !e.caps.Conntrack {
		t.Skip("kernel without NFQUEUE, or no conntrack")
	}
	e.SeedHealth()
	e.decide()
	if err := e.Apply("cut test"); err != nil {
		t.Fatal(err)
	}
	defer e.dns.Stop()
	save := func(rules ...string) {
		t.Helper()
		if err := e.SetConfig(with(rules...)); err != nil {
			t.Fatal(err)
		}
	}
	run := func(ns, script string, args ...string) (said chan string, out func(ready string)) {
		c := exec.Command("ip", append([]string{"netns", "exec", ns, "python3", "-c", script}, args...)...)
		c.Stderr = os.Stderr
		o, _ := c.StdoutPipe()
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
		said = make(chan string, 99)
		go func() {
			for sc := bufio.NewScanner(io.Reader(o)); sc.Scan(); {
				said <- sc.Text()
			}
		}()
		return said, func(ready string) {
			t.Helper()
			select {
			case s := <-said:
				if s != ready {
					t.Fatal(s)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("does not start")
			}
		}
	}
	_, ready := run("snakewan", cutSites)
	ready("ready")
	// seen is what the device says for a while.
	seen := func(said chan string) (out []string) {
		for end := time.After(2 * time.Second); ; {
			select {
			case s := <-said:
				out = append(out, s)
			case <-end:
				slices.Sort(out)
				return out
			}
		}
	}
	all := []string{"bank.test,game.test,other.test", "203.0.113.20", "u203.0.113.20", "203.0.113.30", "u203.0.113.30", "203.0.113.40", "u203.0.113.40"}
	check := func(what string, said chan string, want ...string) {
		t.Helper()
		if got := seen(said); !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
	}

	said, ready := run("snakelan", cutDevice, all...)
	ready("open")
	check("nothing blocks them", said)
	// A WireGuard server has its own address only; its devices are known by the route.
	sh(t, "ip link add wgs1 type veth peer name peer1; ip link set peer1 up; ip addr add 10.6.0.1/32 dev wgs1; ip link set wgs1 up; ip route add 10.6.0.0/24 dev wgs1")
	if near := e.nearby(); !near.covered(netip.MustParseAddr("10.6.0.2")) || near.covered(netip.MustParseAddr("203.0.113.20")) {
		t.Error("covered: not as the routes say")
	}
	sh(t, "ip link del wgs1")

	// Where the policies are not for the device's network, nothing is blocked.
	lan = "br5"
	save("nobody.test", "drop:cidr:203.0.113.20/32")
	check("another network", said)
	lan = ""
	save("nobody.test")
	save("nobody.test", "drop:nobody.test", "drop:bank.test")
	check("a rule was saved", said, "reset 203.0.113.20", "silent u203.0.113.20")

	if out := sh(t, "conntrack -L -d 203.0.113.20 2>/dev/null"); out != "" {
		t.Errorf("the kernel still has it: %s", out)
	}
	if r := e.dns.Records("SNK_1_x4")["203.0.113.20"]; r == nil || r.Rule != "drop:bank.test" || r.Name != "bank.test" {
		t.Errorf("record: %+v", r)
	}

	// A session that blocks.
	save("nobody.test", "drop[ttl=1h]:game.test")
	if got := seen(said); len(got) != 0 {
		t.Errorf("before it starts: %q", got)
	}
	sh(t, "ip netns exec snakelan python3 -c '"+strings.ReplaceAll(cutDevice[:strings.Index(cutDevice, "tcp, udp")], "'", "")+"' game.test")
	check("a session started", said, "reset 203.0.113.30", "silent u203.0.113.30")

	// Once, by the names that the device knows it by.
	n := e.Cut(Cut{Policy: 1, Device: netip.MustParseAddr("192.168.77.2"), Fits: func(names []string, _ netip.Addr) bool { return slices.Contains(names, "other.test") }})
	check("Cut", said, "reset 203.0.113.40", "silent u203.0.113.40")
	if n != 2 {
		t.Errorf("Cut ended %d", n)
	}
	said, ready = run("snakelan", cutDevice, "other.test", "203.0.113.40", "u203.0.113.40")
	ready("open") // nothing is blocked

	// By a rule, when the device looks a site up.
	look := func(name string) {
		t.Helper()
		sh(t, "ip netns exec snakelan python3 -c '"+strings.ReplaceAll(cutDevice[:strings.Index(cutDevice, "tcp, udp")], "'", "")+"' "+name)
	}
	save("@rules 2.2", "game.test -> cut(other.test)", "other.test -> cut", "bank.test -> drop(cut: false)")
	look("bank.test")
	check("a lookup that starts nothing", said)
	look("game.test")
	check("game.test -> cut(other.test)", said, "reset 203.0.113.40", "silent u203.0.113.40")
	said, ready = run("snakelan", cutDevice, "other.test", "203.0.113.40", "u203.0.113.40")
	ready("open")
	check("it goes on itself", said)
	// drop(cut: false) has those go on that are open.
	save("@rules 2.2", "other.test -> drop(cut: false)")
	check("drop(cut: false)", said)
	if out, err := exec.Command("ip", "netns", "exec", "snakelan", "timeout", "2", "bash", "-c", "exec 3<>/dev/tcp/203.0.113.40/80").CombinedOutput(); err == nil || !strings.Contains(string(out), "refused") {
		t.Errorf("a new one: %v %s", err, out)
	}
	save("@rules 2.2", "other.test -> drop")
	check("drop", said, "reset 203.0.113.40", "silent u203.0.113.40")
	save("nobody.test")
	said, ready = run("snakelan", cutDevice, "other.test", "203.0.113.40", "u203.0.113.40")
	ready("open")

	// From the same port, too, as nothing is blocked.
	again := `
import socket, sys
for _ in 1, 2:
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 40000)); s.settimeout(5)
    s.connect(("203.0.113.30", 80)); print("open", flush=True)
    try: s.recv(1)
    except ConnectionResetError: print("reset", flush=True)
    except OSError: pass
    s.close()
`
	save("nobody.test", "drop:nobody.test")
	port, next := run("snakelan", again)
	next("open")
	if n := e.Cut(Cut{Policy: 1, Fits: func(_ []string, a netip.Addr) bool { return a.String() == "203.0.113.30" }}); n == 0 {
		t.Error("nothing to end")
	}
	next("reset")
	next("open")
	check("once", port)

	// Rules for what begins (drop(cut: false)) leave it open.
	rules := ""
	for _, r := range netfilter.DropSessionRules(nil, []netfilter.DropPair{{Src: "-s 192.168.77.2", Addr: "203.0.113.40"}}, false, true) {
		rules += "-I FORWARD " + r + "\n"
	}
	sh(t, "printf '*filter\n"+rules+"COMMIT\n' | iptables-restore --noflush")
	t.Cleanup(func() { _ = exec.Command("sh", "-c", "iptables -F FORWARD").Run() })
	check("for new ones only", said, nil...)
	if out, err := exec.Command("ip", "netns", "exec", "snakelan", "timeout", "2", "bash", "-c", "exec 3<>/dev/tcp/203.0.113.40/80").CombinedOutput(); err == nil || !strings.Contains(string(out), "refused") {
		t.Errorf("a new one: %v %s", err, out)
	}
}
