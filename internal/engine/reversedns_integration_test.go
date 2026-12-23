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
	"github.com/irisariuan/snake/internal/netfilter"
)

// farPy is what lies behind an exit: servers that say which exit it is, and a
// resolver that notes what it is asked. 203.0.113.80 is host.site.example,
// 203.0.113.81 only says so.
const farPy = `
import socket, struct, sys, threading
who, log = sys.argv[1], sys.argv[2]
def tcp():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 80)); s.listen()
    while True:
        c, _ = s.accept(); c.sendall(who.encode()); c.close()
def udp(ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_IP, 15, 1); s.bind((ip, 5000))
    while True:
        _, a = s.recvfrom(2000); s.sendto(who.encode(), a)
def name(n): return b"".join(bytes([len(l)]) + l.encode() for l in n.split(".")) + b"\0"
threading.Thread(target=tcp, daemon=True).start()
for ip in ("203.0.113.80", "203.0.113.81", "203.0.113.91", "203.0.113.93"): threading.Thread(target=udp, args=(ip,), daemon=True).start()
d = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); d.bind(("9.9.9.9", 53))
open(log, "w").close()
while True:
    q, a = d.recvfrom(2000)
    i, ls = 12, []
    while q[i]: ls.append(q[i+1:i+1+q[i]].decode()); i += 1 + q[i]
    n, t = ".".join(ls), struct.unpack("!H", q[i+1:i+3])[0]
    with open(log, "a") as f: f.write(n + "\n")
    data = None
    if t == 12 and n in ("80.113.0.203.in-addr.arpa", "81.113.0.203.in-addr.arpa"): data = name("host.site.example")
    p = n.split(".")
    if t == 12 and p[0] in ("90", "91", "92", "93"): data = name("h" + p[0] + ".site.example")
    if t == 1 and p[0][0] == "h" and p[0][1:].isdigit(): data = bytes([203, 0, 113, int(p[0][1:])])
    if t == 1 and n == "host.site.example": data = bytes([203, 0, 113, 80])
    r = q[:2] + struct.pack("!5H", 0x8180 if data else 0x8183, 1, 1 if data else 0, 0, 0) + q[12:i+5]
    if data: r += b"\xc0\x0c" + struct.pack("!HHIH", t, 1, 60, len(data)) + data
    d.sendto(r, a)
`

// TestIntegrationReverseDNS: with real packets, a device's connection to an
// address nobody looked up goes into the tunnel from its first packet when the
// address's confirmed reverse DNS name matches the rule. The question goes
// through the tunnel only. Other devices, false names and a router without the
// daemon are as without the option.
func TestIntegrationReverseDNS(t *testing.T) {
	if os.Getuid() != 0 || os.Getenv("SNAKE_INTEGRATION") == "" {
		t.Skip("set SNAKE_INTEGRATION=1 and run as root inside `unshare -n`")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 needed for the test clients/server")
	}
	t.Cleanup(func() {
		_ = exec.Command("sh", "-c", "for n in snakea snakeb snakevpn snakewan; do ip netns del $n; done; ip link del lanva; ip link del lanvb; ip link del wanv; ip link del br0; ip link del wgc1; "+
			"iptables -t nat -D POSTROUTING -o wanv -j MASQUERADE; for s in $(ipset list -n | grep ^SNK_); do ipset flush $s; done; conntrack -F").Run()
	})
	for _, ns := range []string{"snakea", "snakeb", "snakevpn", "snakewan"} {
		if exec.Command("ip", "netns", "add", ns).Run() != nil {
			t.Skip("cannot create network namespaces")
		}
	}
	sh(t, "ip link set lo up; sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0; ip link del br0 2>/dev/null; ip link del wgc1 2>/dev/null; ip link del stunout 2>/dev/null; true") // what other tests leave
	sh(t, "ip link add br0 type bridge; ip link set br0 up; ip addr add 192.168.77.1/24 dev br0")
	macs := map[string]string{}
	for i, ns := range []string{"snakea", "snakeb"} {
		v, n := "lanv"+ns[5:], []string{"2", "3"}[i]
		sh(t, "ip link add "+v+" type veth peer name lanc; ip link set lanc netns "+ns+"; ip link set "+v+" master br0; ip link set "+v+" up")
		sh(t, "ip netns exec "+ns+" sh -c 'ip link set lo up; ip addr add 192.168.77."+n+"/24 dev lanc; ip link set lanc up; ip route add default via 192.168.77.1'")
		macs[ns] = strings.TrimSpace(sh(t, "ip netns exec "+ns+" cat /sys/class/net/lanc/address"))
	}
	dir := t.TempDir()
	logs := map[string]string{}
	for _, x := range [][4]string{{"vpn", "wgc1", "10.88.0.1", "10.88.0.2"}, {"wan", "wanv", "198.18.0.1", "198.18.0.2"}} {
		who, ifc, near, far := x[0], x[1], x[2], x[3]
		ns := "snake" + who
		logs[who] = filepath.Join(dir, who)
		sh(t, "ip link add "+ifc+" type veth peer name far; ip link set far netns "+ns+"; ip addr add "+near+"/30 dev "+ifc+"; ip link set "+ifc+" up")
		sh(t, "ip netns exec "+ns+" sh -c 'ip link set lo up; ip addr add "+far+"/30 dev far; ip link set far up; for a in 203.0.113.80 203.0.113.81 9.9.9.9; do ip addr add $a/32 dev lo; done; ip route add default via "+near+"'")
		srv := exec.Command("ip", "netns", "exec", ns, "python3", "-c", farPy, who, logs[who])
		srv.Stderr = os.Stderr
		if err := srv.Start(); err != nil {
			t.Fatal(err)
		}
		defer srv.Process.Kill()
	}
	sh(t, "ip route add default via 198.18.0.2; iptables -t nat -A POSTROUTING -o wanv -j MASQUERADE")
	for _, l := range logs {
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if _, err := os.Stat(l); err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("servers did not start")
			}
		}
	}

	c := config.Default()
	c.Policies = []config.Policy{{Name: "p", Enabled: true, Tunnels: []string{"wgc1"}, KillSwitch: true, Devices: []string{macs["snakea"]},
		Domains: []string{"route[matchreversedns=1]:**.site.example"}, Leak: config.Leak{IPv6: "off", WebRTC: "off", DNSServer: "9.9.9.9"}}}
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
	if err := e.Apply("reverse dns test"); err != nil {
		t.Fatal(err)
	}
	defer e.dns.Stop()
	defer e.reverse.Stop()
	if !e.reverse.Running() {
		t.Fatal("queue not running")
	}
	get := func(ns, proto, ip string) string {
		t.Helper()
		py := `import socket; c = socket.create_connection(("` + ip + `", 80), timeout=4); print(c.recv(9).decode())`
		if proto == "udp" {
			py = `import socket; c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.settimeout(4); c.connect(("` + ip + `", 5000)); r = [(c.send(b"x"), c.recv(9).decode())[1] for _ in range(3)]; assert len(set(r)) == 1, r; print(r[0])`
		}
		out, err := exec.Command("ip", "netns", "exec", ns, "python3", "-c", py).CombinedOutput()
		if err != nil {
			return "failed: " + string(out)
		}
		return strings.TrimSpace(string(out))
	}
	for _, w := range [][4]string{
		{"snakeb", "tcp", "203.0.113.80", "wan"}, // not the policy's device
		{"snakea", "tcp", "203.0.113.80", "vpn"},
		{"snakea", "udp", "203.0.113.80", "vpn"},
		{"snakea", "tcp", "203.0.113.81", "wan"}, // its name does not lead back
		{"snakea", "udp", "203.0.113.81", "wan"},
		{"snakeb", "udp", "203.0.113.80", "wan"},
	} {
		if got := get(w[0], w[1], w[2]); got != w[3] {
			t.Errorf("%s %s %s went by %q, want %s\n%s", w[0], w[1], w[2], got, w[3], sh(t, "iptables-save -c -t raw; iptables-save -c -t mangle | grep -v -- '-A SNAKE_MSS'"))
		}
	}
	if b, _ := os.ReadFile(logs["wan"]); len(b) > 0 {
		t.Errorf("asked outside the tunnel: %q", b)
	}
	if b, _ := os.ReadFile(logs["vpn"]); strings.Count(string(b), "80.113.0.203.in-addr.arpa") != 1 {
		t.Errorf("asked through the tunnel: %q", b)
	}
	found := false
	for _, s := range e.Sessions(1) {
		found = found || s.Addr == "203.0.113.80" && s.Name == "host.site.example" && s.Client == "192.168.77.2"
	}
	if !found {
		t.Errorf("sessions: %+v", e.Sessions(1))
	}

	// Connections made at the same moment: each waits for the route.
	for i, proto := range []string{"tcp", "udp", "tcp", "udp"} {
		ip := "203.0.113." + strconv.Itoa(90+i)
		sh(t, "for n in snakevpn snakewan; do ip netns exec $n ip addr add "+ip+"/32 dev lo; done")
		py := "import socket, threading\nr = []\ndef go():\n"
		if proto == "tcp" {
			py += ` c = socket.create_connection(("` + ip + `", 80), timeout=4); r.append(c.recv(9).decode())`
		} else {
			py += ` c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.settimeout(4); c.sendto(b"x", ("` + ip + `", 5000)); r.append(c.recv(9).decode())`
		}
		py += "\nts = [threading.Thread(target=go) for _ in range(12)]\nfor t in ts: t.start()\nfor t in ts: t.join()\nprint(len(r), set(r))"
		out, err := exec.Command("ip", "netns", "exec", "snakea", "python3", "-c", py).CombinedOutput()
		if err != nil || strings.TrimSpace(string(out)) != "12 {'vpn'}" {
			t.Errorf("12 connections at once, %s: %s (%v)", proto, out, err)
		}
	}

	// A block of another add-on in the raw table still counts.
	sh(t, "iptables -t raw -A PREROUTING -i br0 -d 203.0.113.81 -j DROP")
	if err := (netfilter.Applier{R: e.R}).KeepLast(e.plan.Hooks); err != nil {
		t.Fatal(err)
	}
	if s := sh(t, "iptables -t raw -S PREROUTING"); strings.Count(s, "-j SNAKE_RAW") != 1 || !strings.HasSuffix(strings.TrimSpace(s), "-j SNAKE_RAW") {
		t.Errorf("raw hook not last:\n%s", s)
	}
	if got := get("snakea", "udp", "203.0.113.81"); !strings.HasPrefix(got, "failed") {
		t.Errorf("blocked address answered by %q", got)
	}
	sh(t, "iptables -t raw -D PREROUTING -i br0 -d 203.0.113.81 -j DROP")

	// UDP flows that had a reply skip the queue.
	if s := sh(t, "ipset list "+netfilter.ReverseFlowSet4); !strings.Contains(s, "192.168.77.2,udp:") {
		t.Errorf("no flow of the device in the set:\n%s", s)
	}

	// Without the daemon connections go on.
	e.reverse.Stop()
	if got := get("snakea", "tcp", "203.0.113.81"); got != "wan" {
		t.Errorf("daemon gone: %q", got)
	}

	// Rule without the option: queue and rules gone.
	if _, err := e.UpdateConfig(func(c *config.Config) error {
		c.Policies[0].Domains = []string{"route:**.site.example"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.Apply("option gone"); err != nil {
		t.Fatal(err)
	}
	if s := sh(t, "iptables-save"); strings.Contains(s, netfilter.ChainReverse) || e.reverse.Running() {
		t.Errorf("rules left:\n%s", s)
	}
	netfilter.Applier{R: e.R}.Teardown(false, c.Settings.LANInterfaces)
}
