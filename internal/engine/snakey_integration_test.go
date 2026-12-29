//go:build integration

package engine

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/pair"
	"github.com/irisariuan/snakey-protocol/snakey/pass"

	"github.com/irisariuan/snake-core/shared/control"
	"github.com/irisariuan/snake-core/shared/extension/worker"
	"github.com/irisariuan/snake-core/shared/synchome"
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/health"
	"github.com/irisariuan/snake/internal/snakey"
	"github.com/irisariuan/snake/internal/system"
)

// The far end of TestIntegrationSnakey: this test binary started again in
// another network namespace. It is a snakey server the router connects out
// to, and a device that connects in to the router's own server.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == worker.Arg {
		os.Exit(worker.Main(os.Args[2:]))
	}
	if path := os.Getenv("SNAKEY_FAR_END"); path != "" {
		os.Exit(snakeyFarEnd(path))
	}
	os.Exit(m.Run())
}

type farSpec struct {
	Server snakey.ServerConf
	Device string // conf text of the device that connects to the router
}

func snakeyFarEnd(path string) int {
	fail := func(err error) int {
		fmt.Println("ERROR", err)
		return 1
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return fail(err)
	}
	var spec farSpec
	if err := json.Unmarshal(raw, &spec); err != nil {
		return fail(err)
	}
	srv := &snakey.Server{R: system.Exec{}}
	if _, err := srv.Apply(&spec.Server); err != nil {
		return fail(err)
	}
	defer srv.Stop()
	conf, err := snakey.Parse(spec.Device)
	if err != nil {
		return fail(err)
	}
	m := &snakey.Manager{R: system.Exec{}}
	m.Sync([]snakey.Tunnel{{Name: "skf1", Conf: conf}})
	defer m.StopAll()
	fmt.Println("READY")
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		f := strings.Fields(in.Text())
		switch {
		case len(f) == 1 && f[0] == "wait":
			ok := false
			for i := 0; i < 400 && !ok; i++ {
				if ok, _ = m.Up("skf1"); !ok {
					time.Sleep(50 * time.Millisecond)
				}
			}
			if !ok {
				_, why := m.Up("skf1")
				fmt.Println("FAIL", why)
				continue
			}
			fmt.Println("OK", strings.Join(m.Status()["skf1"].Addresses, ","))
		case len(f) > 1 && f[0] == "sh":
			out, err := exec.Command("sh", "-c", strings.Join(f[1:], " ")).CombinedOutput()
			res := "OK"
			if err != nil {
				res = "FAIL"
			}
			fmt.Println(res, strings.ReplaceAll(strings.TrimSpace(string(out)), "\n", " | "))
		case len(f) == 3 && f[0] == "dns":
			// dns <server> <name>: one lookup at that resolver.
			r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(f[1], "53"))
			}}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			ips, err := r.LookupIP(ctx, "ip4", f[2])
			cancel()
			if err != nil || len(ips) == 0 {
				fmt.Println("FAIL", strings.ReplaceAll(fmt.Sprint(err), "\n", " "))
				continue
			}
			fmt.Println("OK", ips[0])
		case len(f) == 2 && f[0] == "onward":
			// As a device of the router's server, ask it (its address is
			// given) for the way and for a pass further on.
			c := &pass.Client{Gateway: netip.MustParseAddr(f[1])}
			_, _, pin, _ := snakey.NewIdentity("phone")
			path, err := c.Path(context.Background(), pass.MaxHops)
			var kinds []string
			for _, h := range path {
				kinds = append(kinds, fmt.Sprintf("%s/%v/%s", h.Kind, h.Passes, string(h.End)))
			}
			is, err2 := c.Issue(context.Background(), pass.Request{Name: "phone", Pin: pin, Hops: pass.MaxHops, NotHere: true})
			tok, _ := pass.ParseToken(is.Token)
			fmt.Println("OK", strings.Join(kinds, " "), tok.MambaAddr+tok.QUICAddr, len(tok.Through), err, strings.ReplaceAll(fmt.Sprint(err2), "\n", " "))
		case len(f) == 1 && f[0] == "passes":
			var names []string
			for _, g := range srv.Passes() {
				names = append(names, g.Name+"@"+g.Addresses[0].Addr().String())
			}
			fmt.Println("OK", strings.Join(names, ","))
		case len(f) == 3 && f[0] == "sync":
			// sync <address> <control.Computer>: the servers that the router
			// names to a device which syncs through it at that address.
			var c control.Computer
			raw, _ := base64.StdEncoding.DecodeString(f[2])
			if err := json.Unmarshal(raw, &c); err != nil {
				fmt.Println("FAIL", err)
				continue
			}
			conf, err := c.TLS()
			if err != nil {
				fmt.Println("FAIL", err)
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			a, err := synchome.NewClient(conf, func(ctx context.Context) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, "tcp", f[1])
			}).Get(ctx, "", 0)
			cancel()
			if err != nil {
				fmt.Println("FAIL", strings.ReplaceAll(err.Error(), "\n", " "))
				continue
			}
			fmt.Println("OK", a.ServerPin, a.WireGuardKey)
		case len(f) == 1 && f[0] == "sessions":
			var names []string
			for _, s := range srv.Status().Sessions {
				names = append(names, s.Device+"/"+s.Transport)
			}
			fmt.Println("OK", strings.Join(names, ","))
		}
	}
	return 0
}

// TestIntegrationSnakey runs a router with an outbound snakey tunnel that
// a policy routes through, and the inbound snakey server, against a far
// end in another namespace. It checks with real packets that
//
//   - a home device's traffic for the policy's destinations goes through
//     the tunnel while the tunnel's own packets leave over WAN (they are
//     the router's own, which policies never mark),
//   - a device connected to the inbound server reaches the home network
//     through a firewall that drops everything it was not told to accept.
func TestIntegrationSnakey(t *testing.T) {
	if os.Getuid() != 0 || os.Getenv("SNAKE_INTEGRATION") == "" {
		t.Skip("set SNAKE_INTEGRATION=1 and run as root inside `unshare -n`")
	}
	t.Cleanup(func() {
		_ = exec.Command("sh", "-c", "ip netns del snakea; ip netns del snakeg; ip netns del snakefar; ip link del lanva; ip link del lanvg; ip link del wanv; ip link del br0; ip link del br52; "+
			"iptables -P INPUT ACCEPT; iptables -P FORWARD ACCEPT; iptables -F INPUT; iptables -F FORWARD; for s in $(ipset list -n | grep ^SNK_); do ipset flush $s; done").Run()
	})
	for _, ns := range []string{"snakea", "snakeg", "snakefar"} {
		if exec.Command("ip", "netns", "add", ns).Run() != nil {
			t.Skip("cannot create network namespaces")
		}
	}
	// The router: a home network on br0 with one device, and WAN.
	sh(t, "ip link set lo up; sysctl -qw net.ipv4.ip_forward=1")
	sh(t, "ip link add br0 type bridge; ip link set br0 up; ip addr add 192.168.77.1/24 dev br0")
	sh(t, "ip link add lanva type veth peer name lanc; ip link set lanc netns snakea; ip link set lanva master br0; ip link set lanva up")
	sh(t, "ip netns exec snakea sh -c 'ip link set lo up; ip addr add 192.168.77.10/24 dev lanc; ip link set lanc up; ip route add default via 192.168.77.1'")
	// A guest network on its own bridge, with one device.
	sh(t, "ip link add br52 type bridge; ip link set br52 up; ip addr add 192.168.52.1/24 dev br52")
	sh(t, "ip link add lanvg type veth peer name lang; ip link set lang netns snakeg; ip link set lanvg master br52; ip link set lanvg up")
	sh(t, "ip netns exec snakeg sh -c 'ip link set lo up; ip addr add 192.168.52.10/24 dev lang; ip link set lang up; ip route add default via 192.168.52.1'")
	sh(t, "ip link add wanv type veth peer name wans; ip link set wans netns snakefar; ip addr add 198.18.0.1/30 dev wanv; ip link set wanv up")
	// WAN is the default route, as on a router. Reverse path filtering
	// in loose mode, as on Ubuntu (the CI runner's namespaces inherit it):
	// a reply that arrives on a tunnel needs some route back to its
	// source, which the default route is. Without it the router's own
	// requests through skx1 (passes) got no answer in CI only.
	sh(t, "ip route add default via 198.18.0.2; sysctl -qw net.ipv4.conf.all.rp_filter=2 net.ipv4.conf.default.rp_filter=2")
	// The far end: no route back to the home network, so only what
	// arrives through a tunnel (from a tunnel address) gets an answer.
	sh(t, "ip netns exec snakefar sh -c 'ip link set lo up; ip addr add 198.18.0.2/30 dev wans; ip link set wans up; ip addr add 203.0.113.80/32 dev lo; ip addr add 203.0.113.81/32 dev lo'")
	// A firewall like the firmware's: what is not accepted is dropped.
	sh(t, "iptables -P INPUT DROP; iptables -A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT; iptables -A INPUT -i lo -j ACCEPT; iptables -A INPUT -i br0 -j ACCEPT")
	sh(t, "iptables -P FORWARD DROP; iptables -A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT; iptables -A FORWARD -i br0 -o wanv -j ACCEPT")
	// This firewall lets the guest network go anywhere: what keeps its
	// devices from the server's devices has to be snake's own rule.
	sh(t, "iptables -A FORWARD -i br52 -j ACCEPT")

	// The far end's server, and the router as one of its devices.
	cert, key, _, err := snakey.NewIdentity("far")
	if err != nil {
		t.Fatal(err)
	}
	knock, _ := snakey.NewKnockKey()
	farMamba, _ := snakey.NewMambaKey()
	// The far end offers Mamba and Viper; the router's tunnel takes Mamba
	// (first in the invite's order).
	far := snakey.ServerConf{Iface: "sks1", Cert: cert, Key: key, KnockKey: knock, Port: 4443, MambaPort: 7443, MambaKey: farMamba,
		Address: netip.MustParsePrefix("10.98.0.1/24"), Routes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}
	farInvite, err := far.Invite("198.18.0.2")
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	c := config.Default()
	// As in the web UI: the invite is pasted, saving makes the key.
	c.Snakey = []config.Snakey{{Name: "far", Enabled: true, Conf: farInvite}}
	c.SnakeyServer = config.SnakeyServer{Enabled: true, Host: "198.18.0.1", Port: 4444, WS: true, Mamba: true, MambaPort: 4445, Reach: config.SnakeyReachLAN}
	c.Policies = []config.Policy{{ID: 1, Name: "far", Enabled: true, Tunnels: []string{"skx1"}, Devices: []string{"192.168.77.10"},
		CIDRs: []string{"203.0.113.80/32"}, Leak: config.Leak{IPv6: "off", WebRTC: "off"}},
		// Offered to snake apps and open to every device: apps may get a
		// pass to skx1's server.
		{ID: 2, Name: "direct", Enabled: true, Tunnels: []string{"skx1"}, ClientTag: 3, Leak: config.Leak{IPv6: "off", WebRTC: "off"}},
		// Moves to skx1 while an app holds a pass.
		{ID: 3, Name: "together", Enabled: true, Tunnels: []string{"wgc1", "skx1"}, KillSwitch: true, ClientTag: 5, ClientSync: true, Leak: config.Leak{IPv6: "off", WebRTC: "off"}}}
	c.Settings.PreResolve = false
	// The guest network's bridge is not among the client interfaces.
	c.Settings.LANInterfaces = "br0"
	c.Normalize()
	if c.Snakey[0].ID != "skx1" {
		t.Fatalf("tunnel id %q", c.Snakey[0].ID)
	}
	mine, err := snakey.Parse(c.Snakey[0].Conf)
	if err != nil {
		t.Fatalf("the saved tunnel: %v", err)
	}
	if mine.MambaPub() == "" {
		t.Fatal("the saved tunnel has no Mamba key")
	}
	far.Devices = []snakey.ServerDevice{{Name: "router", Pin: mine.Pin, MambaKey: mine.MambaPub(), Address: netip.MustParseAddr("10.98.0.2"), MayIssue: true}}
	if !strings.Contains(c.Settings.LANInterfaces, config.SnakeyServerIface) {
		t.Fatalf("the server's interface is not a client interface: %q", c.Settings.LANInterfaces)
	}
	// The far end as a device of the router's server.
	homeConf, err := c.SnakeyServer.Conf(nil)
	if err != nil {
		t.Fatal(err)
	}
	homeInvite, err := homeConf.Invite(c.SnakeyServer.Host)
	if err != nil {
		t.Fatal(err)
	}
	phone, err := snakey.Import(homeInvite, "phone")
	if err != nil {
		t.Fatal(err)
	}
	c.SnakeyServer.Devices = []config.SnakeyDevice{{Name: "phone", Pin: phone.Pin, MambaKey: phone.MambaPub(), Passes: true}}
	c.Normalize()
	if got := c.SnakeyServer.Devices[0].Address; got != "10.99.0.2" {
		t.Fatalf("device address %q", got)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := config.Save(filepath.Join(dir, "config.json"), c); err != nil {
		t.Fatal(err)
	}

	spec, _ := json.Marshal(farSpec{Server: far, Device: phone.Text()})
	specPath := filepath.Join(dir, "far.json")
	if err := os.WriteFile(specPath, spec, 0o600); err != nil {
		t.Fatal(err)
	}
	farCmd := exec.Command("ip", "netns", "exec", "snakefar", os.Args[0])
	farCmd.Env = append(os.Environ(), "SNAKEY_FAR_END="+specPath)
	farCmd.Stderr = os.Stderr
	stdin, _ := farCmd.StdinPipe()
	stdout, _ := farCmd.StdoutPipe()
	if err := farCmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		stdin.Close()
		_ = farCmd.Wait()
	}()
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
		case <-time.After(40 * time.Second):
			t.Fatal("the far end did not answer")
			return ""
		}
	}
	ask := func(cmd string) string {
		t.Helper()
		fmt.Fprintln(stdin, cmd)
		return read()
	}
	if l := read(); l != "READY" {
		t.Fatalf("far end: %s", l)
	}

	e := New(DefaultPaths(dir), fakeMerlin{})
	e.mu.Lock()
	e.daemon = true // the tunnels live in the daemon
	e.mu.Unlock()
	defer e.dns.Stop()
	defer e.sks.Stop()
	defer e.sk.StopAll()
	if err := e.Load(); err != nil {
		t.Fatal(err)
	}
	e.DetectCaps()
	e.SeedHealth()
	e.decide()
	if err := e.Apply("snakey test"); err != nil {
		t.Fatal(err)
	}
	// Before the tunnel is connected its policy has no tunnel.
	up := false
	for i := 0; i < 400 && !up; i++ {
		if up, _ = e.sk.Up("skx1"); !up {
			time.Sleep(50 * time.Millisecond)
		}
	}
	if !up {
		_, why := e.sk.Up("skx1")
		t.Fatalf("skx1 did not connect: %s", why)
	}
	// What the daemon does when a tunnel connects: check, decide, apply.
	st := e.mon.Seed(e.Settings(), "skx1")
	if !st.LinkOK {
		t.Fatalf("health does not see the connected tunnel: %+v", st)
	}
	e.decide()
	if err := e.Apply("snakey test: connected"); err != nil {
		t.Fatal(err)
	}
	if r := sh(t, "ip -4 route show table 1001"); !strings.Contains(r, "default dev skx1") {
		t.Fatalf("policy table: %s", r)
	}
	if got := ask("sessions"); got != "OK router/mamba" {
		t.Fatalf("far end's sessions: %s", got)
	}

	ping := func(ns, dst string) bool {
		return exec.Command("ip", "netns", "exec", ns, "ping", "-c", "1", "-W", "2", dst).Run() == nil
	}
	// 1. Out through the tunnel. The far end only answers what comes
	// from a tunnel address, so a reply proves the path.
	if !ping("snakea", "203.0.113.80") {
		t.Errorf("the home device did not reach the policy's destination through skx1\n%s\n%s",
			sh(t, "iptables-save -c | grep -i snake | head -60"), sh(t, "ip rule; ip route show table 1001; ip -s link show skx1"))
	}
	// Not the policy's destination: it goes out over WAN as it is, and
	// the far end has no way back.
	if ping("snakea", "203.0.113.81") {
		t.Error("an address outside the policy was answered: it went through the tunnel")
	}

	// 1b. Passes: the app asks, the router asks skx1's server through the
	// tunnel (bound to skx1, with its probe mark) and hands a token back.
	var direct ClientPolicy
	for _, p := range e.ClientInfo().Policies {
		if p.ID == 2 {
			direct = p
		}
		if p.ID == 1 && p.Direct {
			t.Error("a policy limited to devices is offered for direct connections")
		}
	}
	if !direct.Direct || direct.Active != "skx1" {
		t.Fatalf("policy 2 in ClientInfo: %+v", direct)
	}
	_, _, guestPin, _ := snakey.NewIdentity("guest")
	ans, err := e.ClientPass(context.Background(), 2, snakey.PassRequest{Name: "laptop", Pin: guestPin})
	if err != nil {
		t.Fatalf("ClientPass: %v\nrouter: %s\nfar end: %s", err,
			sh(t, "ip rule; ip route show table all | grep -i skx; ip -s link show skx1; ip addr show skx1; ping -I skx1 -c 1 -W 2 10.98.0.1 || true"),
			ask("sh ss -ltn; ip addr show sks1; ip -s link show sks1"))
	}
	if !strings.HasPrefix(ans.Token, "snakey-pass:") || ans.Tunnel != "skx1" {
		t.Fatalf("pass answer %+v", ans)
	}
	if got := ask("passes"); got != "OK laptop@10.98.0.3" {
		t.Fatalf("far end's passes: %s", got)
	}
	if _, err := e.ClientPass(context.Background(), 1, snakey.PassRequest{Name: "x", Pin: guestPin}); err == nil {
		t.Error("a pass for a policy limited to devices")
	}
	if alive := e.ClientHeartbeat([]string{ans.ID}); len(alive) != 1 {
		t.Fatalf("heartbeat: %v", alive)
	}
	e.ClientCancelPass(ans.ID)
	if got := ask("passes"); got != "OK " && got != "OK" {
		t.Fatalf("far end's passes after cancel: %q", got)
	}

	// 1b'. The app is told what lies behind the policy.
	way, err := e.ClientPath(context.Background(), 2)
	if err != nil || way.Tunnel != "skx1" || way.Why != "" || len(way.Servers) != 1 || way.Servers[0].Asker != "router" || !way.Servers[0].Passes {
		t.Errorf("the way behind policy 2: %+v, %v", way, err)
	}
	// This router is a hop in the middle for a device of its own server:
	// nothing sends that device's traffic on yet, then a policy does.
	if l := ask("wait"); !strings.HasPrefix(l, "OK") {
		t.Fatalf("the device did not connect: %s", l)
	}
	if l := ask("sh ip route replace 10.99.0.1 dev skf1"); !strings.HasPrefix(l, "OK") {
		t.Fatal(l)
	}
	if got := ask("onward 10.99.0.1"); !strings.HasPrefix(got, "OK router/true/last  0 <nil> pass: server refused") {
		t.Errorf("no way on: %s", got)
	}
	changeRuntime(e, func(rt *config.Config) {
		rt.Policies = append(rt.Policies, config.Policy{ID: 9, Name: "phone", Enabled: true, Tunnels: []string{"skx1"}, Devices: []string{"10.99.0.2"}})
	})
	e.mu.Lock()
	e.active[9] = "skx1"
	e.mu.Unlock()
	if got := ask("onward 10.99.0.1"); !strings.HasPrefix(got, "OK router/true/ router/true/last ") || !strings.HasSuffix(got, " 1 <nil> <nil>") || !strings.Contains(got, "198.18.0.2:") {
		t.Errorf("the way on: %s", got)
	}
	if got := ask("passes"); got != "OK phone@10.98.0.3" {
		t.Errorf("passes at the last server: %s", got)
	}
	changeRuntime(e, func(rt *config.Config) { rt.Policies = rt.Policies[:len(rt.Policies)-1] })

	// 1c. A policy that keeps the router and its devices together: on
	// another tunnel until an app gets a pass, then on skx1 until the last
	// pass is gone for a while.
	wgc1 := health.Status{Tunnel: "wgc1", Exists: true, Healthy: true, HealthySince: time.Now().Add(-time.Hour)}
	e.mon.Set(wgc1)
	steady := e.mon.Snapshot()["skx1"]
	steady.HealthySince = wgc1.HealthySince
	e.mon.Set(steady)
	together := func(when, tunnel string, offered bool) {
		t.Helper()
		for _, p := range e.ClientInfo().Policies {
			if p.ID == 3 && (p.Active != tunnel || p.Direct != offered) {
				t.Fatalf("%s: %+v, want tunnel %s, direct %v", when, p, tunnel, offered)
			}
		}
	}
	_ = e.choose(map[int]bool{3: true}, "test") // there is no wgc1 device to route to
	together("no device", "wgc1", true)
	ans, err = e.ClientPass(context.Background(), 3, snakey.PassRequest{Name: "laptop", Pin: guestPin})
	if err != nil || ans.Tunnel != "skx1" {
		t.Fatalf("pass of the policy that moves: %+v, %v", ans, err)
	}
	together("a device connected", "skx1", true)
	if r := sh(t, "ip -4 route show table 1003"); !strings.Contains(r, "default dev skx1") {
		t.Fatalf("policy table: %s", r)
	}
	if !e.passStillOK(3, "skx1") {
		t.Error("the pass would not be renewed")
	}
	e.ClientCancelPass(ans.ID)
	e.decide()
	together("just left", "skx1", true)
	e.mu.Lock()
	e.sync[3] = time.Now()
	e.mu.Unlock()
	defer func(d time.Duration) { syncHold = d }(syncHold)
	syncHold = 0
	e.decide()
	together("left for a while", "wgc1", true)
	wgc1.Healthy = false
	e.mon.Set(wgc1)
	e.decide()

	// 2. In: the far end as a device of the router's server, through a
	// firewall that drops by default.
	got := ask("wait")
	if got != "OK 10.99.0.2/32" {
		t.Fatalf("the device did not connect to the router's server: %s\n%s", got, sh(t, "iptables-save -c -t filter"))
	}
	if st := e.Status().Snakey; st == nil || st.Server == nil || !st.Server.Running || len(st.Server.Sessions) != 1 || st.Server.Sessions[0].Device != "phone" || st.Server.Sessions[0].Transport != "mamba" {
		t.Fatalf("status: %+v", st)
	} else if cl := st.Tunnels["skx1"]; !cl.Up || cl.Transport != "mamba" {
		t.Fatalf("status of skx1: %+v", cl)
	}
	// The device was told the home network is behind the tunnel; the
	// snakey program would add this route.
	if got := ask("sh ip route add 192.168.77.0/24 dev skf1 && ip route add 192.168.52.0/24 dev skf1 && ip route add 10.99.0.0/24 dev skf1"); !strings.HasPrefix(got, "OK") {
		t.Fatal(got)
	}
	if got := ask("sh ping -c 1 -W 2 192.168.77.10"); !strings.HasPrefix(got, "OK") {
		t.Errorf("the connected device did not reach the home network: %s\n%s", got, sh(t, "iptables-save -c -t filter"))
	}
	if got := ask("sh ping -c 1 -W 2 10.99.0.1"); !strings.HasPrefix(got, "OK") {
		t.Errorf("the connected device did not reach the router: %s", got)
	}
	checkSyncAway(t, e, ask)
	// From home to the device.
	if !ping("snakea", "10.99.0.2") {
		t.Error("the home device did not reach the connected device")
	}
	// The guest network is another home network. Nothing was chosen, so
	// only the main network may open connections to connected devices
	// (the device has its route back, so only the firewall is in the way).
	if ping("snakeg", "10.99.0.2") {
		t.Errorf("a device of the guest network reached the connected device\n%s", sh(t, "iptables-save -c -t filter"))
	}
	// The connected device opens connections to every home network.
	if got := ask("sh ping -c 1 -W 2 192.168.52.10"); !strings.HasPrefix(got, "OK") {
		t.Errorf("the connected device did not reach the guest network: %s\n%s", got, sh(t, "iptables-save -c -t filter"))
	}
	homes := func(why string, nets ...string) {
		t.Helper()
		if _, err := e.UpdateConfig(func(c *config.Config) error { c.SnakeyServer.HomeNetworks = nets; return nil }); err != nil {
			t.Fatal(err)
		}
		if err := e.Apply("snakey test: " + why); err != nil {
			t.Fatal(err)
		}
	}
	homes("guest network chosen", "br0", "br52")
	if !ping("snakeg", "10.99.0.2") {
		t.Errorf("a device of a chosen network did not reach the connected device\n%s", sh(t, "iptables-save -c -t filter"))
	}
	if !ping("snakea", "10.99.0.2") {
		t.Error("the home device no longer reaches the connected device")
	}
	homes("no network chosen", config.SnakeyHomeNone)
	if ping("snakea", "10.99.0.2") || ping("snakeg", "10.99.0.2") {
		t.Errorf("a home device reached the connected device with no network chosen\n%s", sh(t, "iptables-save -c -t filter"))
	}
	if got := ask("sh ping -c 1 -W 2 192.168.77.10"); !strings.HasPrefix(got, "OK") {
		t.Errorf("the connected device no longer reaches the home network: %s", got)
	}
	// The choice is the firewall's alone: the device stayed connected.
	if ss := e.Status().Snakey.Server.Sessions; len(ss) != 1 || ss[0].Device != "phone" {
		t.Errorf("sessions after the home networks changed: %+v", ss)
	}
	homes("the default again")
	if !ping("snakea", "10.99.0.2") {
		t.Error("the home device does not reach the connected device with the default choice")
	}
	save := sh(t, "iptables-save")
	for _, want := range []string{
		"-A SNAKE_IN -p udp -m udp --dport 4444 -j ACCEPT",
		"-A SNAKE_IN -p tcp -m tcp --dport 4444 -j ACCEPT",
		"-A SNAKE_IN -p udp -m udp --dport 4445 -j ACCEPT",
		"-A SNAKE_NAT -s 10.99.0.0/24 -o br0 -j RETURN",
		"-A SNAKE_FWD -i br0 -o sks1 -j ACCEPT",
		"-A SNAKE_FWD -i br+ -o sks1 -j DROP",
		"-A SNAKE_NAT -s 10.99.0.0/24 -j MASQUERADE",
		"-A PREROUTING -i sks1 -j SNAKE",
	} {
		if !strings.Contains(save, want) {
			t.Errorf("iptables-save has no %q", want)
		}
	}
	// The device is in the device picker, by its tunnel address.
	found := false
	for _, cl := range e.VPNClients() {
		found = found || (cl.MAC == "10.99.0.2" && cl.Name == "snakey: phone")
	}
	if !found {
		t.Errorf("the device picker does not list the connected device: %+v", e.VPNClients())
	}

	// "Use router DNS": the device is told to ask the router at its
	// tunnel address. A dnsmasq set up like the firmware's (bind-dynamic,
	// the home bridge only) answers there because of snake's fragment.
	if homeConf, err := e.Config().SnakeyServer.Conf(nil); err != nil || len(homeConf.DNS) != 1 || homeConf.DNS[0].String() != "10.99.0.1" {
		t.Fatalf("DNS for devices: %+v %v", homeConf, err)
	}
	startDNS := func() *exec.Cmd {
		t.Helper()
		path := filepath.Join(dir, "dnsmasq-main.conf")
		conf := "port=53\nbind-dynamic\ninterface=br0\nno-resolv\nno-hosts\nuser=root\naddress=/nas.home.test/192.168.77.10\nconf-file=" + e.P.DNSMasq + "\n"
		if err := os.WriteFile(path, []byte(conf), 0o644); err != nil {
			t.Fatal(err)
		}
		d := exec.Command("dnsmasq", "--no-daemon", "--conf-file="+path, "--pid-file="+filepath.Join(dir, "dnsmasq-main.pid"))
		if err := d.Start(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(300 * time.Millisecond)
		return d
	}
	if _, err := exec.LookPath("dnsmasq"); err != nil {
		t.Fatal("dnsmasq is required")
	}
	if frag, _ := os.ReadFile(e.P.DNSMasq); !strings.Contains(string(frag), "interface=sks1\nno-dhcp-interface=sks1\n") {
		t.Fatalf("dnsmasq fragment:\n%s", frag)
	}
	d := startDNS()
	if got := ask("dns 10.99.0.1 nas.home.test"); got != "OK 192.168.77.10" {
		t.Errorf("the device did not get an answer from the router's DNS: %s", got)
	}
	_ = d.Process.Kill()
	_ = d.Wait()
	// Without the option the router's DNS does not answer in the tunnel.
	if _, err := e.UpdateConfig(func(c *config.Config) error { c.SnakeyServer.DNSMode = config.SnakeyDNSNone; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := e.Apply("snakey test: no DNS for devices"); err != nil {
		t.Fatal(err)
	}
	// The DNS servers announced to every device changed, so every
	// session is cut off. A Mamba device notices within a few seconds
	// that its packets go unanswered (mamba.UnansweredAfter), and runs a
	// new handshake.
	start := time.Now()
	for got := ""; !strings.HasPrefix(got, "OK"); got = ask("sh ping -c 1 -W 2 10.99.0.1") {
		if time.Since(start) > 20*time.Second {
			t.Fatalf("the device did not come back after the change: %s", got)
		}
	}
	t.Logf("the Mamba device was back after %s", time.Since(start).Round(time.Second))
	d = startDNS()
	if got := ask("dns 10.99.0.1 nas.home.test"); strings.HasPrefix(got, "OK") {
		t.Errorf("the router's DNS answered in the tunnel with the option off: %s", got)
	}
	_ = d.Process.Kill()
	_ = d.Wait()

	// Adding a device leaves the server running: the connected device
	// keeps its session and is not cut off.
	_, _, otherPin, _ := snakey.NewIdentity("tablet")
	if _, err := e.UpdateConfig(func(c *config.Config) error {
		c.SnakeyServer.Devices = append(c.SnakeyServer.Devices, config.SnakeyDevice{Name: "tablet", Pin: otherPin})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.Apply("snakey test: device added"); err != nil {
		t.Fatal(err)
	}
	if got := ask("sh ping -c 1 -W 2 192.168.77.10"); !strings.HasPrefix(got, "OK") {
		t.Errorf("adding a device cut the connected one off: %s", got)
	}
	if ss := e.Status().Snakey.Server.Sessions; len(ss) != 1 || ss[0].Device != "phone" {
		t.Errorf("sessions after a device was added: %+v", ss)
	}

	// Removing the device ends its access: its session is cut off.
	if _, err := e.UpdateConfig(func(c *config.Config) error { c.SnakeyServer.Devices = nil; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := e.Apply("snakey test: device removed"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	if got := ask("sh ping -c 1 -W 2 192.168.77.10"); strings.HasPrefix(got, "OK") {
		t.Error("a removed device still reaches the home network")
	}
	if n := len(e.Status().Snakey.Server.Sessions); n != 0 {
		t.Errorf("%d sessions after the only device was removed", n)
	}
	// The outbound tunnel is not affected by the server's restart.
	if !ping("snakea", "203.0.113.80") {
		t.Error("the outbound tunnel stopped working when the server restarted")
	}

	// Switching the server off closes its port and removes its interface.
	if _, err := e.UpdateConfig(func(c *config.Config) error { c.SnakeyServer.Enabled = false; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := e.Apply("snakey test: server off"); err != nil {
		t.Fatal(err)
	}
	if save := sh(t, "iptables-save"); strings.Contains(save, "--dport 4444") || strings.Contains(save, "--dport 4445") || strings.Contains(save, "10.99.0.0/24") {
		t.Errorf("rules of the stopped server remain:\n%s", save)
	}
	if out, _ := exec.Command("ip", "link", "show", "dev", "sks1").CombinedOutput(); !strings.Contains(string(out), "does not exist") {
		t.Errorf("sks1 after the server was switched off: %s", out)
	}
}

// checkSyncAway: a device that syncs through the router reaches it by its tunnel
// to the router's snakey server, and by the firmware's WireGuard server, and
// nobody reaches the port from the guest network.
func checkSyncAway(t *testing.T, e *Engine, ask func(string) string) {
	t.Helper()
	defer func(v string) { Version = v }(Version)
	Version = "v2.3.0-exp.1"
	defer e.stopSync()
	sync := func(on bool, mtu int) {
		t.Helper()
		if _, err := e.UpdateConfig(func(c *config.Config) error {
			c.Experiments = map[string]config.FlagScope{config.FlagSync: {Router: on}}
			c.SnakeyServer.MTU = mtu
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := e.Apply("sync test"); err != nil {
			t.Fatal(err)
		}
	}
	was := e.Config().SnakeyServer.MTU
	sync(true, was)
	cert, key, pin, err := snakey.NewIdentity("pc")
	if err != nil {
		t.Fatal(err)
	}
	_, ticket, _, err := e.syncHome().Add(pair.Device{Name: "PC", Pin: pin}, "")
	if err != nil {
		t.Fatal(err)
	}
	tk, err := control.ParseTicket(ticket)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(control.NewComputer(tk, "192.168.77.1", string(cert), string(key)))
	pc := base64.StdEncoding.EncodeToString(raw)
	sv := e.Config().SnakeyServer
	mine, _ := snakey.PinOf(sv.Cert, sv.Key)
	for _, at := range []string{"192.168.77.1:7447", "10.99.0.1:7447"} {
		if got := ask("sync " + at + " " + pc); mine == "" || got != "OK "+mine+" " {
			t.Errorf("sync away from home at %s: %s\n%s", at, got, sh(t, "ss -ltnp"))
		}
	}

	// The server's interface is made anew: the port has to follow it.
	sync(true, 1300)
	if got := ask("wait"); !strings.HasPrefix(got, "OK") {
		t.Fatal(got)
	}
	ask("sh ip route replace 10.99.0.1 dev skf1")
	ok := ""
	for i := 0; i < 20 && !strings.HasPrefix(ok, "OK"); i++ {
		if ok = ask("sync 10.99.0.1:7447 " + pc); !strings.HasPrefix(ok, "OK") {
			time.Sleep(200 * time.Millisecond)
		}
	}
	if !strings.HasPrefix(ok, "OK") {
		t.Errorf("after the server started anew: %s\n%s", ok, sh(t, "ss -ltnp; ip addr"))
	}

	// A WireGuard server's interface, as far as the port sees it, and the
	// firmware's rule for it (chain WGSI). The guest network is let in here, so
	// that only the port's own binding is in the way.
	sh(t, "ip link add wgs1 type veth peer name wgsp; ip link set wgsp netns snakeg; ip addr add 10.6.0.1/24 dev wgs1; ip link set wgs1 up")
	sh(t, "ip netns exec snakeg sh -c 'ip addr add 10.6.0.2/24 dev wgsp; ip link set wgsp up'")
	sh(t, "iptables -A INPUT -i wgs1 -j ACCEPT; iptables -A INPUT -i br52 -j ACCEPT")
	e.followSyncAway() // as every 30 s
	open := func(ns, addr string) bool {
		return exec.Command("ip", "netns", "exec", ns, "timeout", "2", "bash", "-c", "</dev/tcp/"+addr+"/7447").Run() == nil
	}
	if !open("snakeg", "10.6.0.1") {
		t.Errorf("the port is not open to devices of the WireGuard server\n%s", sh(t, "ss -ltnp"))
	}
	if open("snakeg", "192.168.52.1") {
		t.Error("the port is open to the guest network")
	}
	if got := ask("sync 10.99.0.1:7447 " + pc); got != "OK "+mine+" WGPUB=" {
		t.Errorf("servers named: %s", got)
	}
	sync(false, 1300)
	if open("snakeg", "10.6.0.1") || strings.HasPrefix(ask("sync 10.99.0.1:7447 "+pc), "OK") {
		t.Error("the port is open while it is off")
	}
	sh(t, "ip link del wgs1; iptables -D INPUT -i wgs1 -j ACCEPT; iptables -D INPUT -i br52 -j ACCEPT")
	sync(false, was)
	if got := ask("wait"); !strings.HasPrefix(got, "OK") {
		t.Fatal(got)
	}
	if got := ask("sh ip route replace 192.168.77.0/24 dev skf1 && ip route replace 192.168.52.0/24 dev skf1 && ip route replace 10.99.0.0/24 dev skf1"); !strings.HasPrefix(got, "OK") {
		t.Fatal(got)
	}
}
