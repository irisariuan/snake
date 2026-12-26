//go:build integration

package engine

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/system"
)

// onFilterRestore runs do before the IPv4 filter table is restored.
type onFilterRestore struct {
	system.Runner
	do atomic.Pointer[func()]
}

func (r *onFilterRestore) RunInput(in, name string, args ...string) (string, error) {
	if name == "iptables-restore" && strings.Contains(in, "*filter") {
		if do := r.do.Load(); do != nil {
			(*do)()
		}
	}
	return r.Runner.RunInput(in, name, args...)
}

// TestIntegrationMITMQUIC: on a network the mitm experiment intercepts,
// QUIC to a listed name is refused, so the device goes on over TCP, but
// only where the proxy would be given that TCP connection. With real
// packets: what a policy claimed stays in its tunnel, private addresses
// and port forwards on the router's own address keep working, and the
// router looks nothing up for any of them.
func TestIntegrationMITMQUIC(t *testing.T) {
	if os.Getuid() != 0 || os.Getenv("SNAKE_INTEGRATION") == "" {
		t.Skip("set SNAKE_INTEGRATION=1 and run as root inside `unshare -n`")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 needed for the test clients/server")
	}
	was := Version
	Version = "v2.0.0-exp.1"
	t.Cleanup(func() {
		Version = was
		_ = exec.Command("sh", "-c", "ip netns del snakea; ip netns del snakeb; ip netns del snakesrv; ip netns del snakevpn; ip link del br0; ip link del wgc1; "+
			"iptables -t nat -D POSTROUTING -o wanv -j MASQUERADE; iptables -t nat -D PREROUTING -d 198.18.0.1 -p udp --dport 443 -j DNAT --to 10.200.0.1; "+
			"for s in $(ipset list -n | grep ^SNK_); do ipset flush $s; done").Run()
	})
	for _, ns := range []string{"snakea", "snakeb", "snakesrv", "snakevpn"} {
		if exec.Command("ip", "netns", "add", ns).Run() != nil {
			t.Skip("cannot create network namespaces")
		}
	}
	sh(t, "ip link set lo up; sysctl -qw net.ipv4.ip_forward=1")
	sh(t, "ip link add br0 type bridge; ip link set br0 up; ip addr add 192.168.77.1/24 dev br0")
	for ns, ip := range map[string]string{"snakea": "192.168.77.2", "snakeb": "192.168.77.3"} {
		v := "lanv" + ns[5:]
		sh(t, "ip link add "+v+" type veth peer name lanc; ip link set lanc netns "+ns+"; ip link set "+v+" master br0; ip link set "+v+" up")
		sh(t, "ip netns exec "+ns+" sh -c 'ip link set lo up; ip addr add "+ip+"/24 dev lanc; ip link set lanc up; ip route add default via 192.168.77.1'")
	}
	// WAN: 203.0.113.80 and .81 are sites, 10.200.0.1 stands for a private
	// address behind the router, which the router's own address forwards to.
	sh(t, "ip link add wanv type veth peer name wans; ip link set wans netns snakesrv; ip addr add 198.18.0.1/30 dev wanv; ip link set wanv up")
	sh(t, "ip netns exec snakesrv sh -c 'ip link set lo up; ip addr add 198.18.0.2/30 dev wans; ip link set wans up; "+
		"for a in 203.0.113.80 203.0.113.81 10.200.0.1; do ip addr add $a/32 dev lo; done; ip route add default via 198.18.0.1'")
	sh(t, "ip route add 203.0.113.0/24 via 198.18.0.2; ip route add 10.200.0.1 via 198.18.0.2; iptables -t nat -A POSTROUTING -o wanv -j MASQUERADE")
	sh(t, "iptables -t nat -A PREROUTING -d 198.18.0.1 -p udp --dport 443 -j DNAT --to 10.200.0.1")
	sh(t, "ip link add wgc1 type veth peer name vpn1; ip link set vpn1 netns snakevpn; ip addr add 10.9.1.2/24 dev wgc1; ip link set wgc1 up")
	sh(t, "ip netns exec snakevpn sh -c 'ip link set lo up; ip addr add 10.9.1.1/24 dev vpn1; ip link set vpn1 up; "+
		"for a in 203.0.113.80 203.0.113.81; do ip addr add $a/32 dev lo; done; sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.vpn1.rp_filter=0'")
	server := `
import socket, sys, threading
def serve(ip):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind((ip, 443))
    while True:
        _, a = u.recvfrom(2000); u.sendto(("%s %s" % (sys.argv[1], ip)).encode(), a)
for ip in sys.argv[2:]:
    threading.Thread(target=serve, args=(ip,)).start()
`
	for ns, args := range map[string][]string{"snakesrv": {"wan", "203.0.113.80", "203.0.113.81", "10.200.0.1"}, "snakevpn": {"vpn", "203.0.113.80", "203.0.113.81"}} {
		srv := exec.Command("ip", append([]string{"netns", "exec", ns, "python3", "-c", server}, args...)...)
		if err := srv.Start(); err != nil {
			t.Fatal(err)
		}
		defer srv.Process.Kill()
	}
	// The router's resolver.
	var lookups atomic.Int32
	dns, err := net.ListenPacket("udp4", "127.0.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer dns.Close()
	go func() {
		b := make([]byte, 1500)
		for {
			if _, _, err := dns.ReadFrom(b); err != nil {
				return
			}
			lookups.Add(1)
		}
	}()

	dir := t.TempDir()
	c := config.Default()
	leak := config.Leak{IPv6: "off", WebRTC: "off"}
	c.Policies = []config.Policy{
		{Name: "all of b", Enabled: true, Tunnels: []string{"wgc1"}, KillSwitch: true, Devices: []string{"192.168.77.3"}, Leak: leak},
		{Name: "a site", Enabled: true, Tunnels: []string{"wgc1"}, KillSwitch: true, CIDRs: []string{"203.0.113.81/32"}, Leak: leak},
	}
	c.Settings.PreResolve = false
	c.Settings.LANInterfaces = "br0"
	c.MITM.Domains = []string{"www.example.com"}
	c.MITM.ECHOnly = true
	c.Experiments = map[string]config.FlagScope{config.FlagMITM: {Networks: []string{"br0"}}}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := config.Save(filepath.Join(dir, "config.json"), c); err != nil {
		t.Fatal(err)
	}
	restore := &onFilterRestore{Runner: fakeMerlin{}} // in place before the queues read e.R
	e := New(DefaultPaths(dir), restore)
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
	if err := e.Apply("mitm quic test"); err != nil {
		t.Fatal(err)
	}
	defer e.stopSNI()
	defer e.dns.Stop()
	time.Sleep(300 * time.Millisecond)

	initial, err := filepath.Abs("testdata/quic-initial-www.example.com.hex")
	if err != nil {
		t.Fatal(err)
	}
	send := func(ns, dst string) string {
		out, _ := exec.Command("ip", "netns", "exec", ns, "python3", "-c", fmt.Sprintf(`
import socket
c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.settimeout(1.5)
c.connect((%q, 443)); c.send(bytes.fromhex(open(%q).read()))
try: print(c.recv(100).decode())
except ConnectionRefusedError: print("refused")
except socket.timeout: print("no answer")
`, dst, initial)).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	for _, x := range []struct{ what, ns, dst, want string }{
		{"nothing claims it", "snakea", "203.0.113.80", "refused"},
		{"the device's whole traffic belongs in a tunnel", "snakeb", "203.0.113.80", "vpn 203.0.113.80"},
		{"the address belongs in a tunnel", "snakea", "203.0.113.81", "vpn 203.0.113.81"},
		{"a private address", "snakea", "10.200.0.1", "wan 10.200.0.1"},
		{"a port forward on the router's own address", "snakea", "198.18.0.1", "wan 10.200.0.1"},
	} {
		if got := send(x.ns, x.dst); got != x.want {
			t.Errorf("%s: got %q, want %q", x.what, got, x.want)
		}
	}

	// A listed name that a policy routes for a. Until the kernel refuses
	// QUIC, the policy's rule applies; nothing may leave by WAN.
	if _, err := e.UpdateConfig(func(c *config.Config) error {
		c.Policies = append(c.Policies, config.Policy{Name: "by name", Enabled: true, Tunnels: []string{"wgc1"}, KillSwitch: true,
			Devices: []string{"192.168.77.2"}, Domains: []string{"www.example.com"}, MITM: []string{"www.example.com"}, Leak: config.Leak{IPv6: "off", WebRTC: "off", SniffSNI: true}},
			config.Policy{Name: "others", Enabled: true, Tunnels: []string{"wgc1"}, Devices: []string{"192.168.77.9"}, Domains: []string{"drop:ads.example"}, Leak: leak})
		c.Normalize()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.decide()
	if err := e.Apply("a listed name with a policy"); err != nil {
		t.Fatal(err)
	}
	site := func(what, want string) {
		t.Helper()
		if got := send("snakea", "203.0.113.80"); got != want {
			t.Errorf("%s: got %q, want %q", what, got, want)
		}
	}
	site("a policy routes the name", "refused")
	sh(t, "ipset -exist add "+netfilter.DoHSet4+" 203.0.113.80")
	site("its address is also a DoH resolver's", "refused")
	sh(t, "ipset del "+netfilter.DoHSet4+" 203.0.113.80")
	drop := netfilter.SetName(c.Policies[len(c.Policies)-1].ID+2, netfilter.KindDrop, false)
	sh(t, "ipset -exist add "+drop+" 203.0.113.80")
	site("its address is in another device's drop set", "refused")
	sh(t, "ipset flush "+drop)

	// The refusing rules vanish behind the daemon's back (a one-shot
	// apply, a firewall restart), and the filter table is the last to come
	// back: here, not at all.
	jump := " SNAKE_FWD -p udp --dport 443 -m set --match-set SNK_QR4 src,src,dst -j SNAKE_QUIC"
	sh(t, "iptables -D"+jump)
	during := ""
	do := func() { during = send("snakea", "203.0.113.80") }
	restore.do.Store(&do)
	if err := e.Apply("rules back"); err != nil {
		t.Fatal(err)
	}
	if during != "refused" { // the policy has a list, so its own rule refuses it
		t.Errorf("while the rules were gone: got %q", during)
	}
	sh(t, "ipset flush "+netfilter.SetName(c.Policies[len(c.Policies)-1].ID+1, netfilter.KindDomain, false)+"; conntrack -D -p udp >/dev/null 2>&1; true")
	site("the rules are back", "refused")

	if n := lookups.Load(); n != 0 {
		t.Errorf("the router's resolver was asked %d times", n)
	}
	if t.Failed() {
		t.Log(sh(t, "iptables-save; ipset list SNK_QR4"))
	}
}
