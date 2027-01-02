//go:build integration

package engine

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/dnsinspect"
	"github.com/irisariuan/snake/internal/netfilter"
)

// visitPy looks up a name and, when it gets an address, sends a packet there. It
// prints the address, or "none".
const visitPy = `
import socket, struct, sys
server, n = sys.argv[1:]
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(3)
q = struct.pack("!6H", 7, 0x100, 1, 0, 0, 0) + b"".join(bytes([len(l)]) + l.encode() for l in n.split(".")) + b"\0" + struct.pack("!2H", 1, 1)
u.sendto(q, (server, 53))
try: a = socket.inet_ntoa(u.recv(2000)[-4:])
except socket.timeout: print("none"); sys.exit()
socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", (a, 9999))
print(a)
`

// TestIntegrationFullSet: with real packets, a new site of a policy whose list of
// addresses is full does not go out past the policy. The addresses that were not
// looked up for longest make room; where none may go, the device gets no address.
func TestIntegrationFullSet(t *testing.T) {
	if os.Getuid() != 0 || os.Getenv("SNAKE_INTEGRATION") == "" {
		t.Skip("set SNAKE_INTEGRATION=1 and run as root inside `unshare -n`")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 needed for the test clients")
	}
	t.Cleanup(func() {
		_ = exec.Command("sh", "-c", "ip netns del snakef; ip link del lanvf; ip link del wanf; ip link del br0; ip link del wgc1; "+
			"for s in $(ipset list -n | grep ^SNK_); do ipset flush $s; done").Run()
	})
	if exec.Command("ip", "netns", "add", "snakef").Run() != nil {
		t.Skip("cannot create network namespaces")
	}
	sh(t, "ip link set lo up; sysctl -qw net.ipv4.ip_forward=1; ip link del br0 2>/dev/null; true")
	sh(t, "ip link add br0 type bridge; ip link set br0 up; ip addr add 192.168.77.1/24 dev br0")
	sh(t, "ip link show wgc1 >/dev/null 2>&1 || ip tuntap add mode tun dev wgc1; ip link set wgc1 up")
	sh(t, "ip link add lanvf type veth peer name lanc; ip link set lanc netns snakef; ip link set lanvf master br0; ip link set lanvf up")
	sh(t, "ip netns exec snakef sh -c 'ip link set lo up; ip addr add 192.168.77.2/24 dev lanc; ip link set lanc up; ip route add default via 192.168.77.1'")
	// WAN: what leaves by it is counted.
	sh(t, "ip link add wanf type veth peer name wanp; ip link set wanp up; ip link set wanf up; ip addr add 198.51.100.2/24 dev wanf; ip route replace default via 198.51.100.1; ip neigh replace 198.51.100.1 lladdr 02:00:00:00:00:01 dev wanf")
	sh(t, "iptables -t mangle -A POSTROUTING -o wanf -d 203.0.113.0/24")
	t.Cleanup(func() {
		_ = exec.Command("sh", "-c", "iptables -t mangle -D POSTROUTING -o wanf -d 203.0.113.0/24").Run()
	})
	past := func() string {
		for _, l := range strings.Split(sh(t, "iptables -t mangle -nvxL POSTROUTING"), "\n") {
			if f := strings.Fields(l); len(f) > 3 && strings.Contains(l, "203.0.113.0/24") {
				return f[0]
			}
		}
		t.Fatal("no counter")
		return ""
	}
	mac := strings.TrimSpace(sh(t, "ip netns exec snakef cat /sys/class/net/lanc/address"))

	// The router's resolver: N.example.tv and N.example.org have 203.0.113.N.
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
			if m.Unpack(buf[:n]) != nil || len(m.Questions) == 0 {
				continue
			}
			var last byte
			fmt.Sscanf(m.Questions[0].Name.String(), "%d.", &last)
			m.Response = true
			m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body: &dnsmessage.AResource{A: [4]byte{203, 0, 113, last}}}}
			b, _ := m.Pack()
			pc.WriteTo(b, from)
		}
	}()

	dir := t.TempDir()
	c := config.Default()
	c.Policies = []config.Policy{{Name: "tv", Enabled: true, KillSwitch: true, Tunnels: []string{"wgc1"}, Devices: []string{mac},
		Domains: []string{"*.example.tv"}, Leak: config.Leak{IPv6: "off", WebRTC: "off"}}}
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
	if !e.caps.NFQueue {
		t.Skip("kernel without NFQUEUE")
	}
	e.SeedHealth()
	e.decide()
	if err := e.Apply("full set test"); err != nil {
		t.Fatal(err)
	}
	defer e.dns.Stop()
	defer netfilter.Applier{R: e.R}.Teardown(false, c.Settings.LANInterfaces)
	visit := func(name string) string {
		t.Helper()
		return strings.TrimSpace(sh(t, "ip netns exec snakef python3 -c '"+visitPy+"' 192.168.77.1 "+name))
	}
	set := netfilter.SetName(c.Policies[0].ID, netfilter.KindDomain, false)

	if got := visit("1.example.org"); got != "203.0.113.1" || past() != "1" {
		t.Fatalf("a site of no policy: %s, %s packets out", got, past())
	}
	if got := visit("2.example.tv"); got != "203.0.113.2" || past() != "1" {
		t.Fatalf("a site of the policy: %s, %s packets out", got, past())
	}

	// Full of addresses of a year. Newer kernels keep a maximum for each part of a
	// set, so it is full once they refuse all that is new.
	var recs []dnsinspect.Record
	for n := 0; n < 200000; n++ {
		a := net.IPv4(10, byte(100+n>>16), byte(n>>8), byte(n))
		if e.nl.Add(set, []net.IP{a}) == nil {
			recs = append(recs, dnsinspect.Record{Set: set, Addr: a.String(), Name: "old.example.tv", LastSeen: time.Now().Add(-48*time.Hour - time.Duration(n)*time.Minute)})
		}
	}
	e.dns.LoadRecords(recs)
	if n := e.ipset().Count(set); n < 131000 || e.nl.Add(set, []net.IP{net.IPv4(203, 0, 113, 3)}) == nil {
		t.Fatalf("not full: %d entries", n)
	}
	held := net.IPv4(10, 100, 0, 1).String() // the connection table has one to it
	e.conntrackPath = filepath.Join(dir, "conntrack")
	line := "ipv4 2 tcp 6 431999 ESTABLISHED src=192.168.77.2 dst=" + held + " sport=5001 dport=443 src=" + held + " dst=198.51.100.2 sport=443 dport=5001 [ASSURED] mark=0 use=2\n"
	if err := os.WriteFile(e.conntrackPath, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	was, began := e.ipset().Count(set), time.Now()
	got := visit("3.example.tv")
	left := e.ipset().Count(set)
	t.Logf("first site with a full set: %s after %s, %d of %d entries left", got, time.Since(began).Round(time.Millisecond), left, was)
	if got != "203.0.113.3" || past() != "1" || !e.ipset().Test(set, "203.0.113.3") {
		t.Errorf("full set: %s, %s packets out past the policy", got, past())
	}
	if left != was-roomTaken+1 {
		t.Errorf("%d entries left of %d", left, was)
	}
	// (Of the oldest ones the record is gone: soon after a start they stay.)
	for a, want := range map[string]bool{"203.0.113.2": true, held: true, recs[2].Addr: true, recs[dnsinspect.MaxRecords*4/5].Addr: false} {
		if e.ipset().Test(set, a) != want {
			t.Errorf("%s in the set: %v", a, !want)
		}
	}
	if got := visit("2.example.tv"); got != "203.0.113.2" || past() != "1" {
		t.Errorf("a site from before: %s, %s packets out past the policy", got, past())
	}

	// Full of addresses that are all in use: the device gets no address.
	e.dns.Forget(set, nil)
	recs = nil
	for n := 0; n < 200000; n++ {
		a := net.IPv4(10, byte(100+n>>16), byte(n>>8), byte(n))
		if e.nl.Add(set, []net.IP{a}) == nil {
			recs = append(recs, dnsinspect.Record{Set: set, Addr: a.String(), Name: "new.example.tv", LastSeen: time.Now().Add(-time.Hour)})
		}
	}
	e.started = time.Now() // those without a record may be new
	e.dns.LoadRecords(recs)
	was = e.ipset().Count(set)
	if got := visit("4.example.tv"); got != "none" || past() != "1" || e.ipset().Count(set) != was {
		t.Errorf("nothing can go: %s, %s packets out past the policy, %d of %d entries left", got, past(), e.ipset().Count(set), was)
	}
	if got := visit("4.example.org"); got != "203.0.113.4" || past() != "2" {
		t.Errorf("a site of no policy: %s, %s packets out", got, past())
	}
}
