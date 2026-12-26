//go:build integration

package engine

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"net"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/netfilter"
)

// askPy asks for names (type A) from one UDP socket, or one TCP connection
// each, and prints each result's rcode, "reset" or "none".
const askPy = `
import socket, struct, sys
how, server, names = sys.argv[1], sys.argv[2], sys.argv[3:]
fam = socket.AF_INET6 if ":" in server else socket.AF_INET
u = socket.socket(fam, socket.SOCK_DGRAM); u.settimeout(2)
out = []
for i, n in enumerate(names):
    q = struct.pack("!6H", i + 1, 0x100, 1, 0, 0, 0) + b"".join(bytes([len(l)]) + l.encode() for l in n.split(".")) + b"\0" + struct.pack("!2H", 1, 1)
    try:
        if how == "udp":
            u.sendto(q, (server, 53)); a, src = u.recvfrom(2000)
            assert src[0] == server and a[:2] == q[:2], src
        else:
            t = socket.create_connection((server, 53), timeout=2)
            t.sendall(struct.pack("!H", len(q))); t.sendall(q); a = t.recv(2000)[2:]
        out.append(str(a[3] & 15))
    except ConnectionResetError: out.append("reset")
    except socket.timeout: out.append("none")
print(" ".join(out))
`

// TestIntegrationBlockDNS: with real packets, a device's lookup of a
// blockdns=1 name gets "no such name" and reaches no resolver, over UDP and
// TCP, IPv4 and IPv6, and also when it asks another server than the router;
// other names from the same socket, and other devices, are answered.
func TestIntegrationBlockDNS(t *testing.T) {
	if os.Getuid() != 0 || os.Getenv("SNAKE_INTEGRATION") == "" {
		t.Skip("set SNAKE_INTEGRATION=1 and run as root inside `unshare -n`")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 needed for the test clients")
	}
	t.Cleanup(func() {
		_ = exec.Command("sh", "-c", "ip netns del snakea; ip netns del snakeb; ip link del lanva; ip link del lanvb; ip link del br0; ip link del wgc1; "+
			"for s in $(ipset list -n | grep ^SNK_); do ipset flush $s; done").Run()
	})
	for _, ns := range []string{"snakea", "snakeb"} {
		if exec.Command("ip", "netns", "add", ns).Run() != nil {
			t.Skip("cannot create network namespaces")
		}
	}
	sh(t, "ip link set lo up; sysctl -qw net.ipv4.ip_forward=1; ip link del br0 2>/dev/null; true")
	sh(t, "ip link add br0 type bridge; ip link set br0 up; ip addr add 192.168.77.1/24 dev br0")
	v6 := exec.Command("sh", "-c", "ip addr add fd77::1/64 dev br0 nodad").Run() == nil
	sh(t, "ip link show wgc1 >/dev/null 2>&1 || ip tuntap add mode tun dev wgc1; ip link set wgc1 up")
	macs := map[string]string{}
	for i, ns := range []string{"snakea", "snakeb"} {
		v, n := "lanv"+ns[5:], []string{"2", "3"}[i]
		sh(t, "ip link add "+v+" type veth peer name lanc; ip link set lanc netns "+ns+"; ip link set "+v+" master br0; ip link set "+v+" up")
		sh(t, "ip netns exec "+ns+" sh -c 'ip link set lo up; ip addr add 192.168.77."+n+"/24 dev lanc; ip addr add fd77::"+n+"/64 dev lanc nodad 2>/dev/null; ip link set lanc up; ip route add default via 192.168.77.1'")
		macs[ns] = strings.TrimSpace(sh(t, "ip netns exec "+ns+" cat /sys/class/net/lanc/address"))
	}

	// The router's resolver, which notes what it is asked.
	var mu sync.Mutex
	var seen []string
	answer := func(q []byte) []byte {
		var m dnsmessage.Message
		if m.Unpack(q) != nil || len(m.Questions) == 0 {
			return nil
		}
		mu.Lock()
		seen = append(seen, strings.TrimSuffix(m.Questions[0].Name.String(), "."))
		mu.Unlock()
		m.Response = true
		b, _ := m.Pack()
		return b
	}
	addrs := []string{"192.168.77.1:53"}
	if v6 {
		addrs = append(addrs, "[fd77::1]:53")
	}
	for _, a := range addrs {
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
				pc.WriteTo(answer(buf[:n]), from)
			}
		}()
	}
	ln, err := net.Listen("tcp", "192.168.77.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var q []byte
				buf := make([]byte, 2000)
				for len(q) < 2 || len(q) < 2+int(q[0])<<8+int(q[1]) {
					n, err := c.Read(buf)
					if err != nil {
						return
					}
					q = append(q, buf[:n]...)
				}
				a := answer(q[2:])
				c.Write(append([]byte{byte(len(a) >> 8), byte(len(a))}, a...))
			}()
		}
	}()

	dir := t.TempDir()
	c := config.Default()
	leak := config.Leak{IPv6: "off", WebRTC: "off", HijackDNS: true}
	c.Policies = []config.Policy{{Name: "kids", Enabled: true, Tunnels: []string{"wgc1"}, Devices: []string{macs["snakea"]},
		Domains: []string{"example.tv", "drop[blockdns=1]:ads.example.net", "drop:plain.example.net"}, Leak: leak}}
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
	if err := e.Apply("blockdns test"); err != nil {
		t.Fatal(err)
	}
	defer e.dns.Stop()
	defer e.dnsBlock.Stop()
	if !e.dnsBlock.Running() {
		t.Fatal("queue not running")
	}
	ask := func(ns, how, server, names string) string {
		t.Helper()
		mu.Lock()
		seen = nil
		mu.Unlock()
		args := append([]string{"netns", "exec", ns, "python3", "-c", askPy, how, server}, strings.Fields(names)...)
		out, err := exec.Command("ip", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v", out, err)
		}
		mu.Lock()
		defer mu.Unlock()
		return strings.TrimSpace(string(out)) + " | " + strings.Join(seen, " ")
	}
	const names = "www.example.org x.ads.example.net www.example.org ads.example.net plain.example.net"
	const rest = "www.example.org www.example.org plain.example.net"
	type want struct{ ns, how, server, got string }
	tests := []want{
		{"snakea", "udp", "192.168.77.1", "0 3 0 3 0 | " + rest},
		{"snakea", "udp", "8.8.8.8", "0 3 0 3 0 | " + rest}, // sent to the router by hijack_dns
		{"snakea", "tcp", "192.168.77.1", "0 reset 0 reset 0 | " + rest},
		{"snakeb", "udp", "192.168.77.1", "0 0 0 0 0 | " + names},
		{"snakeb", "tcp", "192.168.77.1", "0 0 0 0 0 | " + names},
	}
	if v6 && e.caps.IPv6 && e.caps.Raw6 {
		tests = append(tests, want{"snakea", "udp", "fd77::1", "0 3 0 3 0 | " + rest}, want{"snakeb", "udp", "fd77::1", "0 0 0 0 0 | " + names})
	} else {
		t.Log("no IPv6 raw table: IPv6 not tested")
	}
	for _, w := range tests {
		if got := ask(w.ns, w.how, w.server, names); got != w.got {
			t.Errorf("%s %s %s:\n got %s\nwant %s", w.ns, w.how, w.server, got, w.got)
		}
	}
	if n := e.dnsBlock.Refused(); n < 6 {
		t.Errorf("refused %d", n)
	}
	// The domain test does not ask either.
	if dt := e.TestDomain("ads.example.net"); !dt.Blocked || dt.Error != "" || dt.Matched != "drop[blockdns=1]:ads.example.net" {
		t.Errorf("TestDomain = %+v", dt)
	}

	// Without the daemon the names are looked up again.
	e.dnsBlock.Stop()
	if got := ask("snakea", "udp", "192.168.77.1", "ads.example.net"); got != "0 | ads.example.net" {
		t.Errorf("daemon gone: %s", got)
	}

	// Rule gone: queue and rules too.
	if _, err := e.UpdateConfig(func(c *config.Config) error { c.Policies[0].Domains = []string{"example.tv"}; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := e.Apply("rule gone"); err != nil {
		t.Fatal(err)
	}
	if s := sh(t, "iptables-save -t raw"); strings.Contains(s, "--dport 53") || e.dnsBlock.Running() {
		t.Errorf("rules left:\n%s", s)
	}
	netfilter.Applier{R: e.R}.Teardown(false, c.Settings.LANInterfaces)
}
