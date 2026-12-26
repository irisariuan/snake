//go:build integration

package engine

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/ruleset"
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/decide"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/settings"
)

// TestIntegrationDecide: with real packets, snake-core's choice is the way a new
// connection goes, only that of a new one, and the firewall's rules decide
// where it says nothing or does not answer.
func TestIntegrationDecide(t *testing.T) {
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
	sh(t, "ip tuntap add mode tun dev wgc1; ip link set wgc1 up") // the tunnel swallows everything
	for i, ns := range []string{"snakea", "snakeb"} {
		v, c, ip := "lanv"+ns[5:], "lanc", []string{"192.168.77.2", "192.168.77.3"}[i]
		sh(t, "ip link add "+v+" type veth peer name "+c+"; ip link set "+c+" netns "+ns+"; ip link set "+v+" master br0; ip link set "+v+" up")
		sh(t, "ip netns exec "+ns+" sh -c 'ip link set lo up; ip addr add "+ip+"/24 dev lanc; ip link set lanc up; ip route add default via 192.168.77.1'")
	}
	sh(t, "ip link add wanv type veth peer name wans; ip link set wans netns snakesrv; ip addr add 198.18.0.1/30 dev wanv; ip link set wanv up")
	sh(t, "ip netns exec snakesrv sh -c 'ip link set lo up; ip addr add 198.18.0.2/30 dev wans; ip addr add 203.0.113.80/32 dev lo; ip addr add 203.0.113.81/32 dev lo; ip addr add 203.0.113.82/32 dev lo; ip addr add 203.0.113.83/32 dev lo; ip link set wans up; ip route add default via 198.18.0.1'")
	sh(t, "ip route add 203.0.113.80 via 198.18.0.2; ip route add 203.0.113.81 via 198.18.0.2; ip route add 203.0.113.82 via 198.18.0.2; ip route add 203.0.113.83 via 198.18.0.2; iptables -t nat -A POSTROUTING -o wanv -j MASQUERADE")
	srv := exec.Command("ip", "netns", "exec", "snakesrv", "python3", "-c", `
import socket, threading
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("203.0.113.81", 7))
def echo():
    while True:
        b, a = u.recvfrom(99); u.sendto(b, a)
threading.Thread(target=echo, daemon=True).start()
q = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); q.bind(("203.0.113.81", 443))
def quic():
    while True:
        b, a = q.recvfrom(99); q.sendto(b, a)
threading.Thread(target=quic, daemon=True).start()
def talk():
    l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l.bind(("203.0.113.81", 9)); l.listen()
    while True:
        c, _ = l.accept()
        try:
            while True:
                b = c.recv(9)
                if not b: break
                c.sendall(b)
        except OSError: pass
threading.Thread(target=talk, daemon=True).start()
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 80)); s.listen()
while True:
    c, _ = s.accept(); c.sendall(b"hi"); c.close()
`)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Process.Kill()

	// The first policy routes .80, .82 and .83, the second blocks .82, the third
	// is for what apps send to it. The last one would let .83 out, as its
	// tunnel is down, if the first one's exclusion counted for snake-core
	// alone.
	dir := t.TempDir()
	c := config.Default()
	leak := config.Leak{IPv6: "off", WebRTC: "off"}
	calls := leak
	calls.WebRTC = config.WebRTCTrack
	c.Groups = []config.Group{{Name: "left", MACs: []string{"192.168.77.2"}}}
	c.Policies = []config.Policy{
		{Name: "routes", Enabled: true, Tunnels: []string{"wgc1"}, KillSwitch: true, Domains: []string{"!203.0.113.83", "example.com"}, CIDRs: []string{"203.0.113.80/32", "203.0.113.82/32", "203.0.113.83/32"}, ExcludeDevices: []string{"group:left"}, Leak: calls},
		{Name: "blocks", Enabled: true, Tunnels: []string{"wgc1"}, KillSwitch: true, Domains: []string{"drop:cidr:203.0.113.82"}, Leak: leak},
		{Name: "apps", Enabled: true, Tunnels: []string{"wgc1"}, KillSwitch: true, ClientTag: config.ClientTags[0], Leak: leak},
		{Name: "down", Enabled: true, Tunnels: []string{"wgc5"}, CIDRs: []string{"203.0.113.83/32"}, Leak: leak},
	}
	c.Settings.PreResolve = false
	c.Experiments = map[string]config.FlagScope{config.FlagDecide: {Router: true}}
	c.Settings.LANInterfaces = "br0"
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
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
	if err := e.Apply("decide test"); err != nil {
		t.Fatal(err)
	}
	defer e.stopSNI()
	defer e.dns.Stop()
	defer e.rtc.Stop()
	defer e.decider.Stop()
	time.Sleep(300 * time.Millisecond)
	pols := e.runtime().Policies

	// get opens a connection and tells whether the site answered (over WAN),
	// and the policy the kernel keeps for it.
	get := func(ns, ip string, tos int) (bool, int) {
		t.Helper()
		_ = exec.Command("conntrack", "-F").Run()
		ok := exec.Command("ip", "netns", "exec", ns, "python3", "-c", fmt.Sprintf(`
import socket
c = socket.socket(); c.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, %d); c.settimeout(1); c.connect(("%s", 80)); assert c.recv(2) == b"hi"`, tos, ip)).Run() == nil
		table, found := e.conntrackTable()
		if !found {
			t.Fatal("no connection table")
		}
		defer table.Close()
		mark := 0
		for sc := bufio.NewScanner(table); sc.Scan(); {
			l := sc.Text()
			if i := strings.Index(l, " mark="); i >= 0 && strings.Contains(l, "dst="+ip+" ") {
				fmt.Sscanf(l[i:], " mark=%d", &mark)
			}
		}
		return ok, int(uint32(mark) & c.Settings.ConnMarkMask >> c.Settings.ConnMarkShift())
	}
	check := func(what, ns, ip string, tos int, wan bool, policy int) {
		t.Helper()
		if ok, p := get(ns, ip, tos); ok != wan || p != policy {
			t.Errorf("%s: over WAN %v, policy %d; want %v, %d", what, ok, p, wan, policy)
		}
	}
	routed := func(want uint64) {
		t.Helper()
		if s := e.decider.Stats(); s == nil || s.Routed < want {
			t.Errorf("snake-core routed %+v, want at least %d", s, want)
		}
	}
	// The firewall's set is emptied: only snake-core knows the rule now.
	set := netfilter.SetName(pols[0].ID, netfilter.KindNet, false)
	saved := sh(t, "ipset save "+set+" | grep ^add")
	sh(t, "ipset flush "+set)
	check("routed", "snakeb", "203.0.113.80", 0, false, pols[0].ID)
	routed(1)
	check("excluded device", "snakea", "203.0.113.80", 0, true, 0)
	check("no rule", "snakeb", "203.0.113.81", 0, true, 0)
	check("an app's choice", "snakeb", "203.0.113.80", config.ClientTags[0]<<2, false, pols[2].ID)

	// With the rules' own sets again: a connection opens the device's window
	// for calls also when snake-core routes it.
	for l := range strings.Lines(saved) {
		sh(t, "ipset "+strings.TrimSpace(l))
	}
	window := netfilter.SetName(pols[0].ID, netfilter.KindSession, false)
	sh(t, "ipset flush "+window)
	check("routed again", "snakeb", "203.0.113.80", 0, false, pols[0].ID)
	if !e.ipset().Test(window, "192.168.77.3") {
		t.Error("the connection did not open the device's window for calls")
	}
	check("left out by its address, as the router reads it", "snakeb", "203.0.113.83", 0, false, pols[0].ID)
	// A later policy blocks what the first one routes.
	if out, _ := exec.Command("ip", "netns", "exec", "snakeb", "python3", "-c",
		`import socket; socket.create_connection(("203.0.113.82", 80), timeout=1)`).CombinedOutput(); !strings.Contains(string(out), "ConnectionRefused") {
		t.Errorf("a blocked site was not refused: %s", out)
	}

	// A UDP flow that began over WAN stays there when snake-core would route
	// it now.
	udp := exec.Command("ip", "netns", "exec", "snakeb", "python3", "-c", `
import socket, sys
c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.settimeout(2); c.connect(("203.0.113.81", 7))
c.send(b"one"); c.recv(9); print("one", flush=True)
sys.stdin.readline()
for x in (b"two", b"three"): c.send(x); assert c.recv(9) == x
print("stayed")`)
	in, _ := udp.StdinPipe()
	out, _ := udp.StdoutPipe()
	if err := udp.Start(); err != nil {
		t.Fatal(err)
	}
	rd := bufio.NewReader(out)
	if l, _ := rd.ReadString('\n'); l != "one\n" {
		t.Fatalf("no answer over UDP: %q", l)
	}
	was := e.decider.Stats().Routed
	all := ruleset.Compile("", nil, nil, nil, nil)
	e.decider.Configure(&decide.Config{Mask: c.Settings.RouteMask(), Policies: []decide.Policy{{ID: pols[0].ID, Whole: true, Rules: all, Mark: c.Settings.PolicyMark(pols[0].ID)}},
		Candidates: settings.Candidates(c, []config.Policy{{ID: pols[0].ID, Enabled: true, Devices: []string{"0.0.0.0/0"}}}, func(int) *ruleset.Rules { return all })})
	fmt.Fprintln(in, "go")
	if l, _ := rd.ReadString('\n'); l != "stayed\n" {
		t.Error("a running UDP flow moved into the tunnel")
	}
	_ = udp.Wait()
	routed(was + 1) // it was asked, so the firewall held the flow back
	check("a new connection", "snakeb", "203.0.113.81", 0, false, pols[0].ID)

	// Its only group has no device: it does nothing, with the experiment and
	// without. With a device it is back.
	on := c.Experiments
	c.Policies[0].Devices = []string{"group:kids"}
	for _, x := range []struct {
		what    string
		members []string
		decide  bool
	}{{"an empty group", nil, true}, {"an empty group, by the firewall", nil, false}, {"a group with devices", []string{"192.168.77.0/24"}, true}} {
		c.Groups = []config.Group{{Name: "left", MACs: []string{"192.168.77.2"}}, {Name: "kids", MACs: x.members}}
		c.Experiments = on
		if !x.decide {
			c.Experiments = nil
		}
		if err := e.SetConfig(c); err != nil {
			t.Fatal(err)
		}
		if x.members == nil {
			check(x.what, "snakeb", "203.0.113.80", 0, true, 0)
		} else {
			check(x.what, "snakeb", "203.0.113.80", 0, false, pols[0].ID)
		}
	}
	c.Policies[0].Devices = nil

	// An extension: the first policy, with its kill switch, asks it.
	defer func() { e.ext.Load().Close() }()
	c.Policies[0].Domains = append(c.Policies[0].Domains, "extension:pick")
	pick := func(what, answer string, allow, wan bool, policy int) {
		t.Helper()
		code := "function connection(c) { return c.address === '203.0.113.81' && c.port === 80 && c.protocol === 'tcp' && " + answer + " }"
		c.Extensions = []config.Extension{{Name: "pick", Code: code}}
		if err := e.SetConfig(c); err != nil {
			t.Fatal(err)
		}
		if allow {
			if err := e.Extensions().Allow("pick", &code); err != nil {
				t.Fatal(err)
			}
		}
		check(what, "snakeb", "203.0.113.81", 0, wan, policy)
	}
	e.Extensions()
	pick("an extension that may not run", "false", false, false, pols[0].ID)
	pick("an extension says no", "false", true, true, 0)
	pick("an extension says yes", "true", true, false, pols[0].ID)
	pick("an extension says block", "'block'", true, false, 0)
	if s := e.decider.Stats(); s == nil || s.Blocked == 0 {
		t.Errorf("nothing was blocked: %+v", s)
	}
	pick("its code changed", "false ", false, false, pols[0].ID)

	// While settings change the connection waits, and goes the script's way.
	pick("yes again", "true", true, false, pols[0].ID)
	now := *e.decider.InForce()
	e.decider.Pause()
	go func() { time.Sleep(500 * time.Millisecond); e.decider.Configure(&now) }()
	check("while settings change", "snakeb", "203.0.113.81", 0, false, pols[0].ID)

	// Another policy that remembers, or looks names up by the address, takes
	// nothing from the script; nor does QUIC that is read for its name.
	c.Policies[3].Domains = []string{"session:later.example", "route[matchreversedns=1]:foo.example"}
	c.Policies[3].Leak.SniffSNI = true
	pick("with rules that remember", "true", true, false, pols[0].ID)
	if !e.reverse.Running() || !e.sni.QUICRunning() {
		t.Errorf("the other queues are not open: %v %v", e.reverse.Running(), e.sni.QUICRunning())
	}
	quic := func(what, answer string, want bool) {
		t.Helper()
		code := "function connection(c) { return " + answer + " }"
		c.Extensions = []config.Extension{{Name: "pick", Code: code}}
		if err := e.SetConfig(c); err != nil {
			t.Fatal(err)
		}
		if err := e.Extensions().Allow("pick", &code); err != nil {
			t.Fatal(err)
		}
		_ = exec.Command("conntrack", "-F").Run()
		out, _ := exec.Command("ip", "netns", "exec", "snakeb", "python3", "-c", `
import socket
c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.settimeout(1); c.connect(("203.0.113.81", 443))
c.send(b"one"); c.recv(9); print("went", 1)`).CombinedOutput()
		if got := strings.Contains(string(out), "went 1"); got != want {
			t.Errorf("%s: over WAN %v, want %v: %s", what, got, want, out)
		}
	}
	quic("QUIC, yes", "true", false)
	quic("QUIC, no", "false", true)
	c.Policies[3].Domains, c.Policies[3].Leak.SniffSNI = nil, false

	// The kernel forgets a connection: what follows of it does not go out.
	pick("no, for a long connection", "false", true, true, 0)
	long := exec.Command("ip", "netns", "exec", "snakeb", "python3", "-c", `
import socket, sys
c = socket.create_connection(("203.0.113.81", 9), timeout=2)
c.send(b"one"); c.recv(9); print("one", flush=True)
sys.stdin.readline()
c.send(b"two"); print(c.recv(9), flush=True)`)
	lin, _ := long.StdinPipe()
	lout, _ := long.StdoutPipe()
	if err := long.Start(); err != nil {
		t.Fatal(err)
	}
	lrd := bufio.NewReader(lout)
	if l, _ := lrd.ReadString('\n'); l != "one\n" {
		t.Fatalf("no answer over TCP: %q", l)
	}
	_ = exec.Command("conntrack", "-F").Run()
	fmt.Fprintln(lin, "go")
	if l, _ := lrd.ReadString('\n'); l != "" {
		t.Errorf("a connection that nobody asked about went on: %q", l)
	}
	_ = long.Wait()

	// So it is for a UDP flow that the kernel forgot: one packet is lost, then
	// the script is asked again.
	pick("yes, for a flow", "false", true, true, 0)
	flow := `
import socket, sys
c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.settimeout(1); c.connect(("203.0.113.81", 7))
c.send(b"a"); c.recv(9); c.send(b"b"); c.recv(9); print("one", flush=True)
sys.stdin.readline(); n = 0
for x in (b"c", b"d", b"e"):
    c.send(x)
    try: c.recv(9); n += 1
    except OSError: pass
print("got", n)`
	again := func(what, want string, then func()) {
		t.Helper()
		x := exec.Command("ip", "netns", "exec", "snakeb", "python3", "-c", flow)
		in, _ := x.StdinPipe()
		out, _ := x.StdoutPipe()
		if err := x.Start(); err != nil {
			t.Fatal(err)
		}
		rd := bufio.NewReader(out)
		if l, _ := rd.ReadString('\n'); l != "one\n" {
			t.Fatalf("%s: no answer over UDP: %q", what, l)
		}
		then()
		fmt.Fprintln(in, "go")
		if l, _ := rd.ReadString('\n'); l != want {
			t.Errorf("%s: %q, want %q", what, l, want)
		}
		_ = x.Wait()
	}
	again("forgotten, still no", "got 2\n", func() { _ = exec.Command("conntrack", "-F").Run() })
	script := func(code string) {
		t.Helper()
		c.Extensions = []config.Extension{{Name: "pick", Code: code}}
		if err := e.SetConfig(c); err != nil {
			t.Fatal(err)
		}
		if err := e.Extensions().Allow("pick", &code); err != nil {
			t.Fatal(err)
		}
	}
	const no, yes, block = "function connection(c) { return false }", "function connection(c) { return true }", "function connection(c) { return 'block' }"
	forgotten := func(what, now string) {
		t.Helper()
		script(no)
		again(what, "got 0\n", func() {
			script(now)
			_ = exec.Command("conntrack", "-F").Run()
		})
		_ = exec.Command("conntrack", "-F").Run()
	}
	forgotten("forgotten, now yes", yes)
	// Nor does a later policy take it, whose tunnel is down.
	cidrs := c.Policies[3].CIDRs
	c.Policies[3].CIDRs = []string{"203.0.113.81/32"}
	forgotten("forgotten, now yes, and another policy has the address", yes)
	forgotten("forgotten, now block, and another policy has the address", block)
	c.Policies[3].CIDRs = cidrs

	// Two flows of one socket to two ports of a server, the first one busy.
	script(no)
	ports, _ := exec.Command("ip", "netns", "exec", "snakeb", "python3", "-c", `
import socket, time
c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.settimeout(0.02)
got = {7: 0, 443: 0}
for i in range(100):
    c.sendto(b"a", ("203.0.113.81", 7))
    if i >= 20 and i % 10 == 0: c.sendto(b"b", ("203.0.113.81", 443))
    until = time.time() + 0.02
    while time.time() < until:
        try: got[c.recvfrom(9)[1][1]] += 1
        except OSError: pass
print("fine" if got[7] > 95 and got[443] >= 7 else got)`).CombinedOutput()
	if string(ports) != "fine\n" {
		t.Errorf("two flows of one socket: %s", ports)
	}

	// jam makes the address set of the last policy fail: another set, in use
	// by a rule, has the name that its new contents are first written under.
	temp := netfilter.TempName(netfilter.SetName(pols[3].ID, netfilter.KindNet, false))
	jam := func() {
		t.Helper()
		sh(t, "ipset create "+temp+" hash:ip; iptables -N JAM; iptables -A JAM -m set --match-set "+temp+" dst")
	}
	free := func() {
		t.Helper()
		sh(t, "iptables -F JAM; iptables -X JAM; ipset destroy "+temp)
	}

	// The script's rule goes while a set fails: nothing waits for it.
	with, scripts := c.Policies[0].Domains, c.Extensions
	c.Policies[0].Domains, c.Extensions = with[:2], nil
	c.Policies[3].CIDRs = append(slices.Clone(cidrs), "0.0.0.0/0")
	jam()
	if err := e.SetConfig(c); err == nil {
		t.Error("the set did not fail")
	}
	check("the script's rule is gone and a set failed", "snakeb", "203.0.113.81", 0, true, 0)
	free()
	c.Policies[0].Domains, c.Extensions, c.Policies[3].CIDRs = with, scripts, cidrs

	// Also when a set of another policy cannot be written.
	pick("yes, once more", "true", true, false, pols[0].ID)
	c.Policies[3].CIDRs = append(c.Policies[3].CIDRs, "0.0.0.0/0")
	jam()
	if err := e.SetConfig(c); err == nil {
		t.Error("the set did not fail")
	}
	check("a set failed, and a script says yes", "snakeb", "203.0.113.81", 0, false, pols[0].ID)
	free()
	c.Policies[3].CIDRs = c.Policies[3].CIDRs[:1]
	c.Policies[0].Domains, c.Extensions = c.Policies[0].Domains[:2], nil
	if err := e.SetConfig(c); err != nil {
		t.Fatal(err)
	}

	// Nobody answers: the firewall's rules decide.
	e.decider.Stop()
	check("without snake-core, routed", "snakeb", "203.0.113.80", 0, false, pols[0].ID)
	check("without snake-core, no rule", "snakeb", "203.0.113.81", 0, true, 0)

	// A set that could not be written: the rules say more than the firewall does.
	c.Policies[3].CIDRs = append(c.Policies[3].CIDRs, "0.0.0.0/0")
	jam()
	if err := e.SetConfig(c); err == nil {
		t.Error("the set did not fail")
	}
	check("a set failed", "snakeb", "203.0.113.81", 0, true, 0)
	free()
	c.Policies[3].CIDRs = c.Policies[3].CIDRs[:1]

	if !e.rem.on {
		t.Error("snake-core does not decide what rules remember")
	}

	// Switched off, its rules go.
	c.Experiments = nil
	if err := e.SetConfig(c); err != nil {
		t.Fatal(err)
	}
	if err := e.Apply("off"); err != nil {
		t.Fatal(err)
	}
	if e.rem.on {
		t.Error("snake-core still decides what rules remember")
	}
	if s := sh(t, "iptables-save; ipset list -n"); strings.Contains(s, netfilter.ChainCore) || strings.Contains(s, netfilter.ChainCoreOld) || strings.Contains(s, netfilter.DecideFlowSet4) || e.decider.Stats() != nil {
		t.Errorf("something is left:\n%s", s)
	}
}
