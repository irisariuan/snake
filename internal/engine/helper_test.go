package engine

import (
	"context"
	"errors"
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
	cfg.MITM.Domains = []string{"*"}
	cfg.MITM.Helper = config.MITMHelper{Addr: "192.168.50.9", Token: strings.Repeat("0123456789abcdef", 2)}
	cfg.Experiments = map[string]config.FlagScope{config.FlagMITM: {Networks: []string{"br0", "br52"}}}

	addr, port, ifaces := e.configureHelper(cfg, 5340, []string{"br0", "br52"}, nil)
	if addr != "192.168.50.9" || port != config.DefaultHelperPort || len(ifaces) != 1 || ifaces[0] != "br52" {
		t.Fatalf("forwarding %q %d %v", addr, port, ifaces)
	}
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
	if len(b.Domains) != 1 || b.Domains[0] != "*" || !b.Plain || b.MaxConns != 256 || len(b.Nets) != 1 || b.Nets[0] != netip.MustParsePrefix("192.168.52.0/24") {
		t.Errorf("bundle %+v", b)
	}
	if len(b.Neighbors) != 1 || b.Neighbors[netip.MustParseAddr("192.168.52.20")] != "aa:bb:cc:00:00:02" {
		t.Errorf("neighbours %v", b.Neighbors)
	}
	if k, ok := e.HelperKey(); !ok || k != helper.KeyOf(cfg.MITM.Helper.Token) {
		t.Error("the pairing key")
	}
	// A request the helper saw reaches the router's live viewer.
	_, ch, stop := e.mitm.Hub.Subscribe()
	e.HelperReport(helper.Report{Events: []inspect.Event{{ID: 3, Host: "example.com", Path: "/x"}}})
	select {
	case ev := <-ch:
		if ev.Host != "example.com" || ev.ID == 3 {
			t.Errorf("event %+v (its id must not clash with the router's own)", ev)
		}
	case <-time.After(2 * time.Second):
		t.Error("the helper's request did not reach the viewer")
	}
	stop()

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
