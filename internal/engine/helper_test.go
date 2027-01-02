package engine

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/fwnet"
	"github.com/irisariuan/snake/internal/helper"
	"github.com/irisariuan/snake/internal/inspect"
	"github.com/irisariuan/snake/internal/mitm"
	"github.com/irisariuan/snake/internal/sniproxy"
	"github.com/irisariuan/snake/internal/system"
)

// The helper takes the networks it is not on itself, the firewall's set
// is filled only while it answers ready, and two missed checks empty it
// so the router's own proxy takes the next connection.
func TestHelperForwardAndFallback(t *testing.T) {
	old := Version
	defer func() { Version = old }()
	Version = "v2.0.0-exp.7"
	rec := &system.Recorder{}
	e := New(DefaultPaths(t.TempDir()), rec)
	e.mu.Lock()
	e.daemon = true
	e.mu.Unlock()
	defer e.dns.Stop()
	e.ifaces = func() []fwnet.Iface {
		return []fwnet.Iface{
			{Name: "br0", Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")}},
			{Name: "br52", Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.52.0/24")}},
		}
	}
	cfg := config.Default()
	cfg.MITM.Domains, cfg.MITM.ECHAsSent = []string{"*"}, true
	cfg.MITM.Helper = config.MITMHelper{Addr: "192.168.50.9", Token: strings.Repeat("0123456789abcdef", 2)}
	cfg.Experiments = map[string]config.FlagScope{config.FlagMITM: {Networks: []string{"br0", "br52"}}}

	addr, port, ifaces := e.configureHelper(cfg, 5340, []string{"br0", "br52"}, nil)
	if addr != "192.168.50.9" || port != config.DefaultHelperPort || len(ifaces) != 1 || ifaces[0] != "br52" {
		t.Fatalf("forwarding %q %d %v", addr, port, ifaces)
	}
	// It has only the list for connections that no policy takes.
	cfg.MITM.Domains, cfg.Policies = nil, []config.Policy{{ID: 1, Enabled: true, MITM: []string{"*"}}}
	if a, _, _ := e.configureHelper(cfg, 5340, []string{"br0", "br52"}, nil); a != "" {
		t.Fatal("the helper is used for the policies' lists")
	}
	cfg.MITM.Domains, cfg.Policies = []string{"*"}, nil
	e.configureHelper(cfg, 5340, []string{"br0", "br52"}, nil)
	in := e.helperInfo()
	if !in.Configured || in.Alive || len(in.Skipped) != 1 || in.Skipped[0] != "br0" {
		t.Fatalf("state %+v", in)
	}

	var answer helper.Health
	var fail error
	var asked string
	e.helperHealth = func(_ context.Context, _ helper.Key, ctl string) (helper.Health, error) {
		asked = ctl
		return answer, fail
	}
	since := func(n int) string { return strings.Join(rec.Commands[n:], "\n") }

	// Running but without the router's settings yet: not used.
	answer = helper.Health{Version: "v2.0.0-exp.7"}
	n := len(rec.Commands)
	e.helperCheck(context.Background())
	if asked != "192.168.50.9:5351" {
		t.Errorf("asked %q", asked)
	}
	if e.helperInfo().Alive || strings.Contains(since(n), "SNK_HP4") {
		t.Errorf("a helper that is not ready is used: %s", since(n))
	}
	// Ready: the set is filled, and again at every check (it times out).
	answer.Ready = true
	for i := 0; i < 2; i++ {
		n = len(rec.Commands)
		e.helperCheck(context.Background())
		if got := since(n); !strings.Contains(got, "SNK_HP4") || strings.Contains(got, "flush") {
			t.Errorf("check %d of a ready helper: %q", i, got)
		}
	}
	if in := e.helperInfo(); !in.Alive || in.Error != "" || in.Health == nil || in.Since == "" {
		t.Errorf("state %+v", in)
	}
	// One missed check is forgiven (the set outlives it), the second is not.
	fail = errors.New("connection refused")
	n = len(rec.Commands)
	e.helperCheck(context.Background())
	if !e.helperInfo().Alive || strings.Contains(since(n), "flush SNK_HP4") {
		t.Errorf("one missed check took the helper out: %q", since(n))
	}
	n = len(rec.Commands)
	e.helperCheck(context.Background())
	if in := e.helperInfo(); in.Alive || !strings.Contains(in.Error, "connection refused") || !strings.Contains(since(n), "ipset flush SNK_HP4") {
		t.Errorf("two missed checks: %+v %q", in, since(n))
	}
	// And back.
	fail = nil
	n = len(rec.Commands)
	e.helperCheck(context.Background())
	if !e.helperInfo().Alive || !strings.Contains(since(n), "SNK_HP4") {
		t.Errorf("the helper did not come back: %q", since(n))
	}

	// Over the beat stream: the helper gets the traffic only after a run of
	// ready beats, loses it at the first sign of trouble, and has to earn
	// it again.
	e.helperLost(errors.New("reset"), "192.168.50.9:5351")
	n = len(rec.Commands)
	for i := 1; i < helperSteady; i++ {
		e.helperBeat(answer, "192.168.50.9:5351")
	}
	if e.helperInfo().Alive || strings.Contains(since(n), "SNK_HP4") {
		t.Errorf("used before %d steady beats: %q", helperSteady, since(n))
	}
	e.helperBeat(answer, "192.168.50.9:5351")
	if !e.helperInfo().Alive || !strings.Contains(since(n), "SNK_HP4") {
		t.Errorf("not used after steady beats: %q", since(n))
	}
	// Beats do not start a command each: the set is refreshed every few seconds.
	n = len(rec.Commands)
	for i := 0; i < 5; i++ {
		e.helperBeat(answer, "192.168.50.9:5351")
	}
	if strings.Contains(since(n), "SNK_HP4") {
		t.Errorf("every beat refreshes the set: %q", since(n))
	}
	n = len(rec.Commands)
	e.helperLost(errors.New("no beat from the helper for 1s"), "192.168.50.9:5351")
	if in := e.helperInfo(); in.Alive || !strings.Contains(in.Error, "no beat") || !strings.Contains(since(n), "ipset flush SNK_HP4") {
		t.Errorf("a lost stream: %+v %q", in, since(n))
	}
	e.helperBeat(answer, "192.168.50.9:5351")
	if e.helperInfo().Alive {
		t.Error("back after a single beat")
	}
	for i := 0; i < helperSteady; i++ {
		e.helperBeat(answer, "192.168.50.9:5351")
	}
	// A beat that says "not ready" counts as trouble.
	n = len(rec.Commands)
	e.helperBeat(helper.Health{Version: "v2.0.0-exp.8"}, "192.168.50.9:5351")
	if e.helperInfo().Alive || !strings.Contains(since(n), "ipset flush SNK_HP4") {
		t.Errorf("a helper that is not ready keeps the traffic: %q", since(n))
	}
	for i := 0; i < helperSteady; i++ {
		e.helperBeat(answer, "192.168.50.9:5351")
	}

	// What the helper is given: the authority with its key, the sites and
	// the networks it may serve, and nothing before there is an authority.
	e.mu.Lock()
	e.cfg = cfg
	e.mu.Unlock()
	if _, err := e.HelperBundle(helper.Health{}); err == nil {
		t.Error("a bundle without an authority")
	}
	if _, err := mitm.CreateCA(e.mitm.Dir, time.Now()); err != nil {
		t.Fatal(err)
	}
	e.neighbors = func() ([]sniproxy.Neighbor, error) {
		return []sniproxy.Neighbor{{IP: netip.MustParseAddr("192.168.52.20"), MAC: "aa:bb:cc:00:00:02"}, {IP: netip.MustParseAddr("192.168.52.21"), MAC: "aa:bb:cc:00:00:03", Stale: true}}, nil
	}
	b, err := e.HelperBundle(helper.Health{Version: "v2.0.0-exp.7", Ready: true, Conns: 5})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mitm.ParseCA(b.CACert, b.CAKey); err != nil {
		t.Errorf("the bundle's authority: %v", err)
	}
	if len(b.Domains) != 1 || b.Domains[0] != "*" || !b.Plain || !b.ECHAsSent || b.MaxConns != 256 || len(b.Nets) != 1 || b.Nets[0] != netip.MustParsePrefix("192.168.52.0/24") {
		t.Errorf("bundle %+v", b)
	}
	if len(b.Neighbors) != 1 || b.Neighbors[netip.MustParseAddr("192.168.52.20")] != "aa:bb:cc:00:00:02" {
		t.Errorf("neighbours %v", b.Neighbors)
	}
	if k, ok := e.HelperKey(); !ok || k != helper.KeyOf(cfg.MITM.Helper.Token) {
		t.Error("the pairing key")
	}
	// A request the helper saw reaches the router's live viewer.
	viewer := e.Hub().Subscribe()
	defer viewer.Close()
	e.HelperReport(helper.Report{Events: []inspect.Event{{ID: 3, Host: "example.com", Path: "/x"}}})
	if evs := viewer.Events(); len(evs) != 1 || evs[0].Host != "example.com" || evs[0].ID == 3 {
		t.Errorf("events %+v (the id must not clash with the router's own)", evs)
	}

	// A helper on the only network of the experiment serves nothing.
	if a, _, i := e.configureHelper(cfg, 5340, []string{"br0"}, nil); a != "" || len(i) != 0 || e.helperInfo().Configured {
		t.Errorf("forwarding the helper's own network: %q %v", a, i)
	}
	// Taken out of the settings: the set is emptied.
	e.configureHelper(cfg, 5340, []string{"br0", "br52"}, nil)
	cfg.MITM.Helper = config.MITMHelper{}
	n = len(rec.Commands)
	if a, _, _ := e.configureHelper(cfg, 5340, []string{"br0", "br52"}, nil); a != "" || !strings.Contains(since(n), "ipset flush SNK_HP4") {
		t.Errorf("removing the helper: %q %q", a, since(n))
	}
	e.mu.Lock()
	e.cfg = cfg
	e.mu.Unlock()
	if _, ok := e.HelperKey(); ok {
		t.Error("a pairing key without a helper")
	}
}

func TestHelperSettings(t *testing.T) {
	ok := config.MITMHelper{Addr: "192.168.50.9", Token: strings.Repeat("0123456789abcdef", 2)}
	for name, tc := range map[string]struct {
		h    config.MITMHelper
		good bool
	}{
		"complete":      {ok, true},
		"none":          {config.MITMHelper{}, true},
		"public":        {config.MITMHelper{Addr: "8.8.8.8", Token: ok.Token}, false},
		"ipv6":          {config.MITMHelper{Addr: "fd00::9", Token: ok.Token}, false},
		"short token":   {config.MITMHelper{Addr: ok.Addr, Token: "short"}, false},
		"low port":      {config.MITMHelper{Addr: ok.Addr, Token: ok.Token, Port: 443}, false},
		"highest port":  {config.MITMHelper{Addr: ok.Addr, Token: ok.Token, Port: 65535}, false},
		"not a address": {config.MITMHelper{Addr: "pi.local", Token: ok.Token}, false},
	} {
		cfg := config.Default()
		cfg.MITM.Helper = tc.h
		err := cfg.Validate()
		if (err == nil) != tc.good {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The loop itself against a helper's beat stream: steady beats bring the
// helper in, and when its process dies the set is emptied within the
// second, not at the next check.
func TestHelperLoopFollowsTheStream(t *testing.T) {
	key := helper.KeyOf(strings.Repeat("k", 40))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != helper.PathWatch {
			http.NotFound(w, r)
			return
		}
		rc := http.NewResponseController(w)
		for r.Context().Err() == nil {
			if helper.WriteBeat(w, key, helper.Health{Version: "t", Ready: true}) != nil || rc.Flush() != nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}))
	defer srv.Close()
	ap := netip.MustParseAddrPort(strings.TrimPrefix(srv.URL, "http://"))
	rec := &system.Recorder{}
	e := New(DefaultPaths(t.TempDir()), rec)
	e.helper.addr, e.helper.port, e.helper.key, e.helper.on = ap.Addr(), int(ap.Port())-1, key, true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.helperLoop(ctx)
	until := func(what string, d time.Duration, ok func() bool) time.Duration {
		t.Helper()
		start := time.Now()
		for time.Since(start) < d {
			if ok() {
				return time.Since(start)
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s", what)
		return 0
	}
	alive := func() bool {
		e.helper.mu.Lock()
		defer e.helper.mu.Unlock()
		return e.helper.alive
	}
	until("the helper to be used", 5*time.Second, alive)
	// It is in use a moment before the set is filled.
	until("the set to be filled", time.Second, func() bool { return strings.Contains(rec.Joined(), "SNK_HP4") })
	// The helper's process dies: its connections close. (The listener first, or the
	// router may be back before that.)
	srv.Listener.Close()
	srv.CloseClientConnections()
	took := until("the router to take over", 3*time.Second, func() bool { return !alive() })
	if took > 500*time.Millisecond {
		t.Errorf("takeover after a closed stream took %v", took)
	}
	until("the set to be emptied", time.Second, func() bool { return strings.Contains(rec.Joined(), "ipset flush SNK_HP4") })
}
