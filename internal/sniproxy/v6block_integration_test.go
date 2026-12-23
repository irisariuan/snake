//go:build integration

package sniproxy

import (
	"bytes"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake-core/shared/sni/snitest"
)

// TestIntegrationV6BlockFallback sends an IPv6 connection from a client
// namespace through a real ip6tables REDIRECT to the proxy. Its policy's
// tunnel carries IPv4 only, so the proxy resolves the server name with the
// policy's resolver and dials IPv4, both with the policy's mark: resolver
// and server are reachable through the policy's routing table only.
func TestIntegrationV6BlockFallback(t *testing.T) {
	if os.Getuid() != 0 || os.Getenv("SNAKE_INTEGRATION") == "" {
		t.Skip("set SNAKE_INTEGRATION=1 and run as root inside `unshare -n`")
	}
	sh := func(cmd string) string {
		t.Helper()
		out, err := exec.Command("sh", "-c", cmd).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", cmd, err, out)
		}
		return string(out)
	}
	for _, ns := range []string{"snkc", "snks"} {
		_ = exec.Command("ip", "netns", "del", ns).Run()
		sh("ip netns add " + ns)
		defer exec.Command("ip", "netns", "del", ns).Run()
	}
	pl, _ := net.Listen("tcp", ":0")
	port := pl.Addr().(*net.TCPAddr).Port
	pl.Close()
	// The resolver and the server exist in the policy's table only, so
	// their replies fail the reverse path check (on a router they are
	// internet addresses, which the main table knows): switched off here.
	allRP := strings.TrimSpace(sh("sysctl -n net.ipv4.conf.all.rp_filter"))
	defer exec.Command("sysctl", "-qw", "net.ipv4.conf.all.rp_filter="+allRP).Run()
	sh(`ip link set lo up; sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0
ip link add rc0 type veth peer name c0 netns snkc
ip link add rs0 type veth peer name s0 netns snks
ip addr add 10.1.0.1/24 dev rc0; ip link set rc0 up
ip addr add 10.2.0.1/24 dev rs0; ip link set rs0 up; sysctl -qw net.ipv4.conf.rs0.rp_filter=0
ip -n snkc addr add 10.1.0.2/24 dev c0; ip -n snkc link set c0 up; ip -n snkc link set lo up; ip -n snkc route add default via 10.1.0.1
ip -n snks addr add 10.2.0.2/24 dev s0; ip -n snks link set s0 up; ip -n snks link set lo up
ip -n snks addr add 10.9.0.53/32 dev lo; ip -n snks addr add 10.9.0.80/32 dev lo
ip rule add fwmark 0x10000/0xff0000 lookup 1001; ip route add default via 10.2.0.2 dev rs0 table 1001
iptables -t nat -A PREROUTING -i rc0 -p tcp --dport 443 -j REDIRECT --to-ports ` + strconv.Itoa(port))
	defer exec.Command("sh", "-c", "iptables -t nat -F; ip rule del fwmark 0x10000/0xff0000 lookup 1001").Run()

	dns := inNetns(t, "snks", func() (net.PacketConn, error) { return net.ListenPacket("udp4", "10.9.0.53:53") })
	defer dns.Close()
	asked := make(chan string, 8)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := dns.ReadFrom(buf)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(buf[:n]) != nil || len(m.Questions) == 0 {
				continue
			}
			asked <- m.Questions[0].Name.String()
			m.Response, m.Additionals = true, nil
			m.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: [4]byte{10, 9, 0, 80}}}}
			if out, err := m.Pack(); err == nil {
				_, _ = dns.WriteTo(out, from)
			}
		}
	}()
	var srv net.Listener
	_ = inNetns(t, "snks", func() (net.PacketConn, error) {
		var err error
		srv, err = net.Listen("tcp4", "10.9.0.80:443")
		return nil, err
	})
	defer srv.Close()
	go func() {
		for {
			c, err := srv.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); c.Close() }()
		}
	}()

	// The test kernel may lack IPv6: the connection arrives over IPv4 and
	// the proxy is told its destination was an IPv6 address.
	p := &Proxy{origDst: func(*net.TCPConn) (netip.AddrPort, error) { return netip.MustParseAddrPort("[2001:db8::80]:443"), nil }}
	if err := p.Configure(Config{Port: port, Policies: []Policy{{ID: 1, Name: "tv", Set: match.MustCompile([]string{"example.tv"}),
		Mark: 0x10000, ECH: ECHRoute, V6Block: true, DNSServer: "10.9.0.53"}}}); err != nil {
		t.Fatal(err)
	}
	defer p.Stop()

	for _, tc := range []struct {
		what, name string
		hello      []byte
	}{
		{"rule", "www.example.tv.", snitest.Hello(snitest.Name("www.example.tv"))},
		{"ech route", "cloudflare-ech.com.", snitest.Hello(snitest.Name("cloudflare-ech.com"), []byte{0xfe, 0x0d, 0, 1, 0})},
	} {
		var c net.Conn
		_ = inNetns(t, "snkc", func() (net.PacketConn, error) {
			var err error
			c, err = net.DialTimeout("tcp4", "198.51.100.80:443", 3*time.Second)
			return nil, err
		})
		msg := append(append([]byte(nil), tc.hello...), "ping"...)
		if _, err := c.Write(msg); err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("%s: relay over IPv4: %v (stats %+v)", tc.what, err, p.Stats())
		}
		c.Close()
		select {
		case n := <-asked:
			if n != tc.name {
				t.Fatalf("%s: resolver asked for %q", tc.what, n)
			}
		case <-time.After(time.Second):
			t.Fatalf("%s: resolver not asked", tc.what)
		}
	}
}
