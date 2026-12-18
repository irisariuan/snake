//go:build integration

package snakey

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snake/internal/system"
)

// The far end of TestIntegrationTunnels: this test binary started again in
// a network namespace of its own, running the inbound server there. It
// answers one-line commands on its standard input.
func TestMain(m *testing.M) {
	if path := os.Getenv("SNAKEY_TEST_SERVER"); path != "" {
		os.Exit(farEnd(path))
	}
	os.Exit(m.Run())
}

func farEnd(path string) int {
	fail := func(err error) int {
		fmt.Println("ERROR", err)
		return 1
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return fail(err)
	}
	var conf ServerConf
	if err := json.Unmarshal(raw, &conf); err != nil {
		return fail(err)
	}
	// The near end moves one side of a veth pair in here.
	for i := 0; ; i++ {
		if _, err := net.InterfaceByName("vfar"); err == nil {
			break
		}
		if i > 100 {
			return fail(fmt.Errorf("vfar did not appear"))
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, c := range []string{"ip link set lo up", "ip addr add 10.77.0.2/24 dev vfar", "ip addr add 10.77.0.3/24 dev vfar", "ip link set vfar up"} {
		if out, err := exec.Command("sh", "-c", c).CombinedOutput(); err != nil {
			return fail(fmt.Errorf("%s: %v: %s", c, err, out))
		}
	}
	var hostMu sync.Mutex
	host := "10.77.0.2"
	srv := &Server{R: system.Exec{}, Host: func() string {
		hostMu.Lock()
		defer hostMu.Unlock()
		return host
	}}
	if started, err := srv.Apply(&conf); err != nil || !started {
		return fail(fmt.Errorf("start: %v (started %v)", err, started))
	}
	// A second apply of the same configuration must leave it running.
	if started, err := srv.Apply(&conf); err != nil || started {
		return fail(fmt.Errorf("second apply: %v (started %v)", err, started))
	}
	fmt.Println("READY")
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		f := strings.Fields(in.Text())
		switch {
		case len(f) == 2 && f[0] == "ping":
			out, err := exec.Command("ping", "-c", "1", "-W", "3", f[1]).CombinedOutput()
			if err != nil {
				fmt.Println("FAIL", strings.ReplaceAll(string(out), "\n", " | "))
			} else {
				fmt.Println("OK")
			}
		case len(f) == 1 && f[0] == "status":
			b, _ := json.Marshal(srv.Status())
			fmt.Println(string(b))
		case len(f) == 1 && f[0] == "route":
			// A new route: connected devices get it in their session.
			// (Routes replace the default, the tunnel network.)
			conf.Routes = []netip.Prefix{conf.Address.Masked(), netip.MustParsePrefix("10.55.0.0/24")}
			if started, err := srv.Apply(&conf); err != nil || started {
				fmt.Println("FAIL", err, started)
			} else {
				fmt.Println("OK")
			}
		case len(f) == 2 && f[0] == "host":
			// The router's address changed: devices are told the new
			// invite.
			hostMu.Lock()
			host = f[1]
			hostMu.Unlock()
			if started, err := srv.Apply(&conf); err != nil || started {
				fmt.Println("FAIL", err, started)
			} else {
				fmt.Println("OK")
			}
		case len(f) == 1 && f[0] == "restart":
			// A changed configuration restarts the server.
			conf.MTU = 1300
			if _, err := srv.Apply(&conf); err != nil {
				fmt.Println("FAIL", err)
			} else {
				fmt.Println("OK")
			}
		}
	}
	srv.Stop()
	if _, err := net.InterfaceByName(conf.Iface); err == nil {
		return fail(fmt.Errorf("%s still exists after Stop", conf.Iface))
	}
	fmt.Println("STOPPED")
	return 0
}

// TestIntegrationTunnels connects two outbound tunnels of a router (one on
// the fast path, one forced onto the WebSocket fallback) to the inbound
// server of another, with real TUN interfaces on both sides and a veth
// link between two network namespaces as the Internet. Run inside
// `unshare -n`, as root.
func TestIntegrationTunnels(t *testing.T) {
	if os.Getenv("SNAKE_INTEGRATION") == "" {
		t.Skip("set SNAKE_INTEGRATION=1 and run in a network namespace")
	}
	sh := func(cmd string) string {
		t.Helper()
		out, err := exec.Command("sh", "-c", cmd).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", cmd, err, out)
		}
		return string(out)
	}
	sc := testServer(t)
	sc.MambaPort, sc.CobraPort, sc.Passthrough = 7443, 7443, true
	var err error
	if sc.MambaKey, err = NewMambaKey(); err != nil {
		t.Fatal(err)
	}
	invite, err := sc.Invite("10.77.0.2")
	if err != nil {
		t.Fatal(err)
	}
	// As a user does it: the router imports the invite, which makes its
	// key; the server's owner allows the pin.
	fast, err := Import(invite, "fast")
	if err != nil {
		t.Fatal(err)
	}
	slow, err := Import(invite, "slow")
	if err != nil {
		t.Fatal(err)
	}
	mb, err := Import(invite, "mamba")
	if err != nil {
		t.Fatal(err)
	}
	cb, err := Import(invite, "cobra")
	if err != nil {
		t.Fatal(err)
	}
	// The invite offers all four, Mamba first; each tunnel is held to
	// one protocol, named either way.
	if got := strings.Join(fast.Transports, ","); got != "mamba,cobra,quic,ws" {
		t.Fatalf("order from the invite: %s", got)
	}
	fast.Transports = []string{"Viper"}
	slow.Transports = []string{"boa"}
	mb.Transports = []string{"mamba"}
	cb.Transports = []string{"Cobra"}
	// Passthrough on both: pings are not TLS, so they stay encrypted,
	// but the notices and flags must not break anything.
	mb.Passthrough, cb.Passthrough = true, true
	for _, c := range []**Conf{&fast, &slow, &mb, &cb} {
		if *c, err = Parse((*c).Text()); err != nil {
			t.Fatal(err)
		}
	}
	sc.Devices = []ServerDevice{
		{Name: "fast", Pin: fast.Pin, Address: netip.MustParseAddr("10.99.0.2")},
		{Name: "slow", Pin: slow.Pin, Address: netip.MustParseAddr("10.99.0.3")},
		{Name: "mamba", Pin: mb.Pin, Address: netip.MustParseAddr("10.99.0.4"), MambaKey: mb.MambaPublic()},
		{Name: "cobra", Pin: cb.Pin, Address: netip.MustParseAddr("10.99.0.5"), MambaKey: cb.MambaPublic()},
	}
	confPath := t.TempDir() + "/server.json"
	raw, _ := json.Marshal(sc)
	if err := os.WriteFile(confPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	far := exec.Command("unshare", "-n", os.Args[0])
	far.Env = append(os.Environ(), "SNAKEY_TEST_SERVER="+confPath)
	far.Stderr = os.Stderr
	stdin, _ := far.StdinPipe()
	stdout, _ := far.StdoutPipe()
	if err := far.Start(); err != nil {
		t.Fatal(err)
	}
	lines := bufio.NewScanner(stdout)
	lines.Buffer(make([]byte, 1<<20), 1<<20)
	read := func() string {
		t.Helper()
		got := make(chan string, 1)
		go func() {
			if lines.Scan() {
				got <- lines.Text()
			} else {
				got <- "EOF"
			}
		}()
		select {
		case l := <-got:
			return l
		case <-time.After(30 * time.Second):
			t.Fatal("the far end did not answer")
			return ""
		}
	}
	ask := func(cmd string) string {
		t.Helper()
		fmt.Fprintln(stdin, cmd)
		return read()
	}
	defer func() {
		stdin.Close()
		_ = far.Wait()
	}()

	sh("ip link set lo up")
	sh(fmt.Sprintf("ip link add vnear type veth peer name vfar netns %d", far.Process.Pid))
	sh("ip addr add 10.77.0.1/24 dev vnear && ip link set vnear up")
	if l := read(); l != "READY" {
		t.Fatalf("far end: %s", l)
	}

	changes := make(chan string, 16)
	invites := make(chan string, 16)
	m := &Manager{R: system.Exec{}, OnChange: func(name string, up bool) { changes <- fmt.Sprintf("%s %v", name, up) },
		OnInvite: func(name string, c *Conf) { invites <- name + " " + c.Server() }}
	defer m.StopAll()
	all := []Tunnel{{Name: "skx1", Conf: fast}, {Name: "skx2", Conf: slow}, {Name: "skx3", Conf: mb}, {Name: "skx4", Conf: cb}}
	if got := m.Sync(all); strings.Join(got, ",") != "skx1,skx2,skx3,skx4" {
		t.Fatalf("started %v", got)
	}
	// The same tunnels again: nothing restarts.
	if got := m.Sync(all); len(got) != 0 {
		t.Fatalf("second sync restarted %v", got)
	}
	waitUp := func(name string, want bool) {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			if up, _ := m.Up(name); up == want {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		_, reason := m.Up(name)
		t.Fatalf("%s: up is not %v after 20 s (%s)", name, want, reason)
	}
	waitUp("skx1", true)
	waitUp("skx2", true)
	waitUp("skx3", true)
	waitUp("skx4", true)
	st := m.Status()
	if st["skx1"].Transport != "quic" || st["skx2"].Transport != "ws" || st["skx3"].Transport != "mamba" || st["skx4"].Transport != "cobra" {
		t.Fatalf("transports: %+v", st)
	}
	if strings.Join(st["skx1"].Addresses, ",") != "10.99.0.2/32" || strings.Join(st["skx2"].Addresses, ",") != "10.99.0.3/32" {
		t.Fatalf("addresses: %+v", st)
	}
	for name, addr := range map[string]string{"skx1": "10.99.0.2/32", "skx2": "10.99.0.3/32", "skx3": "10.99.0.4/32", "skx4": "10.99.0.5/32"} {
		out := sh("ip -o addr show dev " + name)
		if !strings.Contains(out, "inet "+addr) {
			t.Fatalf("%s has no %s:\n%s", name, addr, out)
		}
		if out := sh("ip -o link show dev " + name); !strings.Contains(out, "mtu 1280") || !strings.Contains(out, "UP") {
			t.Fatalf("%s link: %s", name, out)
		}
		// The tunnel must not bring routes of its own: snake's policy
		// tables decide what it carries.
		if out := sh("ip route show dev " + name); strings.TrimSpace(out) != "" {
			t.Fatalf("%s added routes: %s", name, out)
		}
	}

	// What snake's policy tables do, by hand: a route into each tunnel.
	// Replies come back on the tunnel they left through, which strict
	// reverse path filtering refuses for the second route; snake loosens
	// it on tunnels (routing.LooseRPFilter).
	sh("ip route add 10.99.0.1/32 dev skx1 metric 10 && ip route add 10.99.0.1/32 dev skx2 metric 20 && ip route add 10.99.0.1/32 dev skx3 metric 30 && ip route add 10.99.0.1/32 dev skx4 metric 40")
	for _, n := range []string{"all", "skx1", "skx2", "skx3", "skx4"} {
		_ = os.WriteFile("/proc/sys/net/ipv4/conf/"+n+"/rp_filter", []byte("2"), 0o644)
	}
	sh("ping -c 1 -W 3 -I skx1 10.99.0.1")
	sh("ping -c 1 -W 3 -I skx2 10.99.0.1")
	// A packet that fills the tunnel MTU.
	sh("ping -c 1 -W 3 -M do -s 1252 -I skx1 10.99.0.1")
	sh("ping -c 1 -W 3 -M do -s 1252 -I skx2 10.99.0.1")
	sh("ping -c 1 -W 3 -I skx3 10.99.0.1")
	sh("ping -c 1 -W 3 -M do -s 1252 -I skx3 10.99.0.1")
	sh("ping -c 1 -W 3 -I skx4 10.99.0.1")
	sh("ping -c 1 -W 3 -M do -s 1252 -I skx4 10.99.0.1")
	// From the server to the device. A reply leaves by the tunnel of
	// its source address, as snake's policy tables arrange.
	sh("ip route add 10.99.0.1/32 dev skx3 table 103 && ip rule add from 10.99.0.4 lookup 103")
	sh("ip route add 10.99.0.1/32 dev skx4 table 104 && ip rule add from 10.99.0.5 lookup 104")
	for _, a := range []string{"10.99.0.2", "10.99.0.4", "10.99.0.5"} {
		if got := ask("ping " + a); got != "OK" {
			t.Fatalf("server to device %s: %s", a, got)
		}
	}

	var srv ServerStatus
	if err := json.Unmarshal([]byte(ask("status")), &srv); err != nil {
		t.Fatal(err)
	}
	if !srv.Running || !srv.Viper || srv.Mamba != 7443 || srv.Cobra != 7443 || len(srv.Sessions) != 4 ||
		srv.Sessions[0].Device != "cobra" || srv.Sessions[0].Transport != "cobra" || srv.Sessions[0].From != "10.77.0.1" ||
		srv.Sessions[1].Device != "fast" || srv.Sessions[1].Transport != "quic" || srv.Sessions[1].From != "10.77.0.1" ||
		srv.Sessions[2].Device != "mamba" || srv.Sessions[2].Transport != "mamba" || srv.Sessions[2].From != "10.77.0.1" ||
		srv.Sessions[3].Device != "slow" || srv.Sessions[3].Transport != "ws" {
		t.Fatalf("server status: %+v", srv)
	}

	// A new route on the server reaches every tunnel in its session.
	if got := ask("route"); got != "OK" {
		t.Fatalf("route: %s", got)
	}
	for _, name := range []string{"skx1", "skx2", "skx3", "skx4"} {
		deadline := time.Now().Add(10 * time.Second)
		for {
			p, _, ok := m.session(name)
			if ok && slices.Contains(p.Routes, netip.MustParsePrefix("10.55.0.0/24")) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s did not get the new route: %+v", name, p)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	for _, name := range []string{"skx1", "skx2", "skx3", "skx4"} {
		sh("ping -c 1 -W 3 -I " + name + " 10.99.0.1")
	}

	// The router's address changes: each tunnel takes the new invite
	// (and hands it on to be saved). The restart below then finds the
	// server at its new address.
	if got := ask("host 10.77.0.3"); got != "OK" {
		t.Fatalf("host: %s", got)
	}
	took := map[string]bool{}
	for len(took) < 4 {
		select {
		case got := <-invites:
			name, server, _ := strings.Cut(got, " ")
			if !strings.Contains(server, "10.77.0.3") {
				t.Fatalf("%s took %s", name, server)
			}
			took[name] = true
		case <-time.After(20 * time.Second):
			t.Fatalf("only %v took the new invite", took)
		}
	}
	for _, name := range []string{"skx1", "skx2", "skx3", "skx4"} {
		if _, c, _ := m.session(name); c == nil || !strings.Contains(c.Server(), "10.77.0.3") {
			waitUp(name, true)
		}
		if _, c, _ := m.session(name); !strings.Contains(c.Server(), "10.77.0.3") {
			t.Fatalf("%s server: %s", name, c.Server())
		}
	}

	// Reconnect keeps the interface (the policy routes point at it).
	before, _ := net.InterfaceByName("skx1")
	for len(changes) > 0 {
		<-changes
	}
	m.Reconnect("skx1")
	expect := func(want string) {
		t.Helper()
		for {
			select {
			case got := <-changes:
				if got == want {
					return
				}
			case <-time.After(20 * time.Second):
				t.Fatalf("no change %q", want)
			}
		}
	}
	expect("skx1 false")
	expect("skx1 true")
	waitUp("skx1", true)
	after, err := net.InterfaceByName("skx1")
	if err != nil || after.Index != before.Index {
		t.Fatalf("skx1 was recreated by a reconnect: %v", err)
	}
	sh("ping -c 1 -W 3 -I skx1 10.99.0.1")

	// The server restarts (its configuration changed): both tunnels lose
	// their session, notice, and come back by themselves.
	if got := ask("restart"); got != "OK" {
		t.Fatalf("restart: %s", got)
	}
	expect("skx1 false")
	waitUp("skx1", true)
	waitUp("skx2", true)
	sh("ping -c 1 -W 3 -I skx2 10.99.0.1")
	// Mamba has no message that says the server went away. The client
	// notices that its packets go unanswered (mamba.UnansweredAfter) and
	// runs a new handshake on the same socket: the tunnel stays up.
	start := time.Now()
	for exec.Command("ping", "-c", "1", "-W", "1", "-I", "skx3", "10.99.0.1").Run() != nil {
		if time.Since(start) > 20*time.Second {
			t.Fatal("Mamba did not come back after the server restarted")
		}
	}
	t.Logf("Mamba was back %s after the server restarted", time.Since(start).Round(time.Second))
	sh("ping -c 1 -W 3 -I skx3 10.99.0.1")
	// Cobra's TCP lanes close with the server; the client cannot rejoin a
	// session the new server does not know, and dials a new one.
	start = time.Now()
	for exec.Command("ping", "-c", "1", "-W", "1", "-I", "skx4", "10.99.0.1").Run() != nil {
		if time.Since(start) > 30*time.Second {
			t.Fatal("Cobra did not come back after the server restarted")
		}
	}
	t.Logf("Cobra was back %s after the server restarted", time.Since(start).Round(time.Second))

	// A tunnel that is no longer wanted goes away, interface included.
	m.Sync([]Tunnel{{Name: "skx1", Conf: fast}})
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := net.InterfaceByName("skx2"); err != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("skx2 still exists")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, ok := m.Status()["skx2"]; ok {
		t.Fatal("skx2 still has a status")
	}
	m.StopAll()
	if _, err := net.InterfaceByName("skx1"); err == nil {
		t.Fatal("skx1 still exists after StopAll")
	}
	stdin.Close()
	if l := read(); l != "STOPPED" {
		t.Fatalf("far end at the end: %s", l)
	}
}
