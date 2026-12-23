//go:build integration

package engine

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/netfilter"
)

// addrPy asks for the addresses of names and prints them, or the rcode.
const addrPy = `
import socket, struct, sys
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(6)
out = []
for i, n in enumerate(sys.argv[2:]):
    q = struct.pack("!6H", i + 1, 0x100, 1, 0, 0, 0) + b"".join(bytes([len(l)]) + l.encode() for l in n.split(".")) + b"\0" + struct.pack("!2H", 1, 1)
    try:
        u.sendto(q, (sys.argv[1], 53)); a, _ = u.recvfrom(2000)
        n = struct.unpack("!H", a[6:8])[0]
        out.append(socket.inet_ntoa(a[-4:]) if n else "rcode%d" % (a[3] & 15))
    except socket.timeout: out.append("none")
print(" ".join(out))
`

// TestIntegrationRedirect: with real packets, a device's lookup of a site that
// a redirect: rule leads elsewhere gets the other one's address, nobody is
// asked for the site itself, and the connection takes the policy's tunnel, or
// is blocked with it.
func TestIntegrationRedirect(t *testing.T) {
	if os.Getuid() != 0 || os.Getenv("SNAKE_INTEGRATION") == "" {
		t.Skip("set SNAKE_INTEGRATION=1 and run as root inside `unshare -n`")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 needed for the test clients")
	}
	t.Cleanup(func() {
		_ = exec.Command("sh", "-c", "ip netns del snakea; ip netns del snakeb; ip link del lanva; ip link del lanvb; ip link del br0; ip link del wan0; ip link del wgc1; "+
			"for s in $(ipset list -n | grep ^SNK_); do ipset flush $s; done").Run()
	})
	for _, ns := range []string{"snakea", "snakeb"} {
		if exec.Command("ip", "netns", "add", ns).Run() != nil {
			t.Skip("cannot create network namespaces")
		}
	}
	sh(t, "ip link set lo up; sysctl -qw net.ipv4.ip_forward=1; ip link del br0 2>/dev/null; true")
	sh(t, "ip link add br0 type bridge; ip link set br0 up; ip addr add 192.168.77.1/24 dev br0")
	sh(t, "ip link show wgc1 >/dev/null 2>&1 || ip tuntap add mode tun dev wgc1; ip link set wgc1 up")
	sh(t, "ip link add wan0 type veth peer name wan1; ip link set wan0 up; ip link set wan1 up; ip route add default dev wan0; ip route add 198.51.100.0/28 dev wan0") // another test leaves a route to that range
	macs := map[string]string{}
	for i, ns := range []string{"snakea", "snakeb"} {
		v, n := "lanv"+ns[5:], []string{"2", "3"}[i]
		sh(t, "ip link add "+v+" type veth peer name lanc; ip link set lanc netns "+ns+"; ip link set "+v+" master br0; ip link set "+v+" up")
		sh(t, "ip netns exec "+ns+" sh -c 'ip link set lo up; ip addr add 192.168.77."+n+"/24 dev lanc; ip link set lanc up; ip route add default via 192.168.77.1'")
		macs[ns] = strings.TrimSpace(sh(t, "ip netns exec "+ns+" cat /sys/class/net/lanc/address"))
	}

	// The router's resolver, which notes what it is asked.
	var mu sync.Mutex
	var seen []string
	addrs := map[string][4]byte{"new.example.org": {203, 0, 113, 80}, "old.example.org": {203, 0, 113, 1}, "bad.example.org": {203, 0, 113, 66}}
	for _, a := range []string{"192.168.77.1:53", "127.0.0.1:53"} {
		pc, err := net.ListenPacket("udp", a)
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
				if m.Unpack(buf[:n]) != nil || len(m.Questions) == 0 {
					continue
				}
				q := m.Questions[0]
				name := strings.TrimSuffix(q.Name.String(), ".")
				mu.Lock()
				seen = append(seen, name)
				mu.Unlock()
				m.Response, m.Additionals = true, nil
				if ip, ok := addrs[name]; ok && q.Type == dnsmessage.TypeA {
					m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 300}, Body: &dnsmessage.AResource{A: ip}}}
				}
				b, _ := m.Pack()
				pc.WriteTo(b, from)
			}
		}()
	}

	dir := t.TempDir()
	c := config.Default()
	c.Policies = []config.Policy{{Name: "moved", Enabled: true, Tunnels: []string{"wgc1"}, Devices: []string{macs["snakea"]}, KillSwitch: true,
		Domains: []string{"redirect:old.example.org;to:new.example.org", "redirect:gone.example.org;to:203.0.113.90", "redirect:led.example.org;to:bad.example.org", "drop:bad.example.org",
			"redirect[mode=browser]:sent.example.org;to:new.example.org",
			"redirect:198.51.100.7;to:203.0.113.91", "redirect:198.51.100.8/31;to:new.example.org", "redirect[mode=browser]:198.51.100.10;to:new.example.org",
			"redirect:198.51.100.11;to:nowhere.example.org", "redirect:198.18.7.0/24;to:198.18.7.90"},
		Leak: config.Leak{IPv6: "off", WebRTC: "off"}}}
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
	e.DetectCaps()
	if !e.caps.NFQueue || !e.caps.Raw {
		t.Skip("kernel without NFQUEUE or the raw table")
	}
	e.SeedHealth()
	e.decide()
	if err := e.Apply("redirect test"); err != nil {
		t.Fatal(err)
	}
	defer e.dns.Stop()
	defer e.dnsBlock.Stop()
	defer e.sender.Stop()
	ask := func(ns, names string) string {
		t.Helper()
		mu.Lock()
		seen = nil
		mu.Unlock()
		args := append([]string{"netns", "exec", ns, "python3", "-c", addrPy, "192.168.77.1"}, strings.Fields(names)...)
		out, err := exec.Command("ip", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v", out, err)
		}
		mu.Lock()
		defer mu.Unlock()
		slices.Sort(seen)
		return strings.TrimSpace(string(out)) + " | " + strings.Join(slices.Compact(seen), " ")
	}
	const names = "www.old.example.org gone.example.org led.example.org"
	if got, want := ask("snakea", names), "203.0.113.80 203.0.113.90 203.0.113.66 | bad.example.org new.example.org"; got != want {
		t.Errorf("the policy's device:\n got %s\nwant %s", got, want)
	}
	if got, want := ask("snakeb", "old.example.org gone.example.org"), "203.0.113.1 rcode0 | gone.example.org old.example.org"; got != want {
		t.Errorf("another device:\n got %s\nwant %s", got, want)
	}
	id := e.runtime().Policies[0].ID
	for set, want := range map[string][]string{
		netfilter.SetName(id, netfilter.KindDomain, false): {"203.0.113.80", "203.0.113.90"},
		netfilter.SetName(id, netfilter.KindDrop, false):   {"203.0.113.66"},
	} {
		for _, a := range want {
			if !e.ipset().Test(set, a) {
				t.Errorf("%s is not in %s", a, set)
			}
		}
	}
	// The connection is marked for the policy's tunnel.
	_ = exec.Command("ip", "netns", "exec", "snakea", "timeout", "1", "python3", "-c", "import socket; socket.create_connection(('203.0.113.80', 443), timeout=1)").Run()
	if s := sh(t, "iptables-save -c -t mangle"); !marked(s, netfilter.MarkChain(id)) {
		t.Errorf("the connection did not take the policy's tunnel:\n%s", s)
	}
	if dt := e.TestDomain("old.example.org"); dt.Matched != "redirect:old.example.org;to:new.example.org" || len(dt.Addrs) != 1 || dt.Addrs[0].IP != "203.0.113.80" || dt.Addrs[0].InSet == "" {
		t.Errorf("TestDomain = %+v", dt)
	}
	// Browsers are told that the page is at the other site.
	if got, want := ask("snakea", "www.sent.example.org"), "198.19.0.1 | "; got != want {
		t.Errorf("browser: got %s, want %s", got, want)
	}
	const getPy = `import socket, sys
s = socket.create_connection(("198.19.0.1", int(sys.argv[1])), timeout=3)
s.sendall(b"GET /a%2Fb?q HTTP/1.1\r\nHost: www.sent.example.org\r\n\r\n")
print(s.recv(4096).decode())`
	get := func(ns, port string) string {
		out, _ := exec.Command("ip", "netns", "exec", ns, "python3", "-c", getPy, port).CombinedOutput()
		return string(out)
	}
	if s := get("snakea", "80"); !strings.Contains(s, "Location: http://new.example.org/a%2Fb?q\r\n") {
		t.Errorf("the page: %s", s)
	}
	for _, c := range [][2]string{{"snakea", "8080"}, {"snakeb", "8080"}, {"snakeb", "80"}} {
		if s := get(c[0], c[1]); strings.Contains(s, "Location") || c[1] != "80" && !strings.Contains(s, "ConnectionRefused") {
			t.Errorf("%s, port %s: %s", c[0], c[1], s)
		}
	}
	if dt := e.TestDomain("sent.example.org"); dt.Matched == "" || dt.Error != "" || len(dt.Notes) == 0 {
		t.Errorf("TestDomain of one that browsers are sent away from = %+v", dt)
	}
	// Rules that start from an address: the connection goes to the other one,
	// by the policy's tunnel.
	e.refreshLeads()
	sh(t, "iptables -t mangle -N LEADTEST; iptables -t mangle -A POSTROUTING -j LEADTEST")
	defer exec.Command("sh", "-c", "iptables -t mangle -D POSTROUTING -j LEADTEST; iptables -t mangle -F LEADTEST; iptables -t mangle -X LEADTEST").Run()
	const connPy = `import socket, sys
try: socket.create_connection((sys.argv[1], 81), timeout=1)
except OSError as x: print(type(x).__name__)`
	for _, c := range []struct{ ns, to, out, dev, says string }{
		{"snakea", "198.51.100.7", "203.0.113.91", "wgc1", "TimeoutError"},
		{"snakea", "198.51.100.9", "203.0.113.80", "wgc1", "TimeoutError"},
		{"snakea", "198.51.100.10", "", "", "ConnectionRefusedError"},
		{"snakea", "198.51.100.11", "", "", "ConnectionRefusedError"}, // it has no address
		{"snakea", "198.18.7.5", "198.18.7.90", "wgc1", "TimeoutError"},
		{"snakea", "198.18.7.90", "198.18.7.90", "wgc1", "TimeoutError"}, // it goes there anyway
		{"snakeb", "198.51.100.7", "198.51.100.7", "wan0", ""},
	} {
		sh(t, "iptables -t mangle -F LEADTEST; iptables -t mangle -A LEADTEST -p tcp --dport 81 -j RETURN; iptables -t mangle -Z LEADTEST")
		if c.out != "" {
			sh(t, "iptables -t mangle -I LEADTEST -p tcp --dport 81 -d "+c.out+" -o "+c.dev+" -j RETURN")
		}
		out, _ := exec.Command("ip", "netns", "exec", c.ns, "python3", "-c", connPy, c.to).CombinedOutput()
		s := sh(t, "iptables -t mangle -S LEADTEST -v")
		lines := strings.Split(strings.TrimSpace(s), "\n")
		for i, l := range lines[1:] {
			if hit, want := !strings.Contains(l, "-c 0 0"), c.out != "" && i == 0; hit != want {
				t.Errorf("%s to %s: %s", c.ns, c.to, s)
			}
		}
		if c.says != "" && !strings.Contains(string(out), c.says) {
			t.Errorf("%s to %s: %s", c.ns, c.to, out)
		}
	}
	if s, _ := exec.Command("ip", "netns", "exec", "snakea", "python3", "-c", strings.ReplaceAll(getPy, "198.19.0.1", "198.51.100.10"), "80").CombinedOutput(); !strings.Contains(string(s), "Location: http://new.example.org/a%2Fb?q\r\n") {
		t.Errorf("the page by address: %s", s)
	}
	if dt := e.TestTarget("198.51.100.8", 0); len(dt.Addrs) != 1 || dt.Addrs[0].IP != "203.0.113.80" {
		t.Errorf("TestTarget = %+v", dt)
	}
	if dt := e.TestDomain("led.example.org"); !dt.Blocked || dt.Matched == "" {
		t.Errorf("TestDomain of one that leads to a blocked site = %+v", dt)
	}
	netfilter.Applier{R: e.R}.Teardown(false, c.Settings.LANInterfaces)
}

// marked reports whether a packet went through chain.
func marked(save, chain string) bool {
	for _, l := range strings.Split(save, "\n") {
		if strings.Contains(l, "-A "+chain+" ") && !strings.HasPrefix(l, "[0:0]") {
			return true
		}
	}
	return false
}
