package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/system"
)

const routeRule = `if:and:(netflix.com, not:=help.netflix.com);
then:route[ttl=5m]:**.akamaized.net;
else:drop[ttl=1m]:or:(**.akamaized.net, **.nflxvideo.net);
finally:route:=info.netflix.example`

func routeEngine(t *testing.T) (*Engine, string) {
	t.Helper()
	dir := t.TempDir()
	c := config.Default()
	c.Settings.PreResolve = false
	c.Settings.SessionTTL = 60
	c.Policies = []config.Policy{{Name: "p", Enabled: true, Tunnels: []string{"wgc1"}, KillSwitch: true,
		Domains: append(strings.Split(routeRule, "\n"), "session[ttl=2m;onlookup=1]:**.example.org"), Leak: config.Leak{IPv6: "off", WebRTC: "off"}}}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := config.Save(filepath.Join(dir, "config.json"), c); err != nil {
		t.Fatal(err)
	}
	e := New(DefaultPaths(dir), &system.Recorder{})
	e.conntrackPath = filepath.Join(dir, "conntrack")
	if err := e.Load(); err != nil {
		t.Fatal(err)
	}
	if err := e.Apply("test"); err != nil {
		t.Fatal(err)
	}
	return e, e.conntrackPath
}

func conn(src, dst string) string {
	return "ipv4     2 tcp      6 431999 ESTABLISHED src=" + src + " dst=" + dst + " sport=50000 dport=443 src=" + dst + " dst=10.2.0.2 sport=443 dport=50000 [ASSURED] mark=65536 use=1\n"
}

// if:B;then:route:A;else:drop:A: a device's lookup of A starts route
// sessions while it has a live connection to an address answered for B,
// drop sessions otherwise; finally: names are routed either way.
func TestRouteCondition(t *testing.T) { bothEngines(t, routeConditionWith) }

func routeConditionWith(t *testing.T, core bool) {
	e, ct := routeEngine(t)
	e.configureRemember(core)
	p := e.runtime().Policies[0]
	set := e.domainSet(p)
	// The DNS inspector records the addresses of if: names (and routes them).
	for name, addr := range map[string]string{"www.netflix.com": "198.51.100.10", "help.netflix.com": "198.51.100.20"} {
		if r := set.MatchAny(name); len(r.Cond) == 0 || !r.Matched {
			t.Fatalf("%s: if: names are routed: %+v", name, r)
		}
		e.recordCond(p.ID, []string{addr}, set.CondHits(name))
	}
	try := func(live, name string) string {
		t.Helper()
		_ = os.WriteFile(ct, []byte(live), 0o644)
		r := set.MatchAny(name)
		if !r.Route {
			t.Fatalf("%s: route match %+v", name, r)
		}
		act, err := e.RouteAction(p.ID, "192.168.50.23", []string{"203.0.113.80"}, r.Rule, name, r.Name)
		if err != nil {
			t.Fatal(err)
		}
		return act
	}
	const cdn = "e1.akamaized.net"
	if a := try("", cdn); a != "drop" {
		t.Errorf("no live connection: %q, want the else: drop", a)
	}
	if s := e.Sessions(p.ID); len(s) != 1 || s[0].Source != SessionDrop || s[0].TTL != time.Minute {
		t.Fatalf("drop sessions %+v", s)
	}
	if a := try(conn("192.168.50.40", "198.51.100.10"), cdn); a != "drop" {
		t.Errorf("another device's connection made the condition hold: %q", a)
	}
	if a := try(conn("192.168.50.23", "198.51.100.10")+conn("192.168.50.23", "198.51.100.20"), cdn); a != "drop" {
		t.Errorf("not:=help.netflix.com ignored: %q", a)
	}
	if a := try(conn("192.168.50.23", "198.51.100.10"), "x.nflxvideo.net"); a != "drop" {
		t.Errorf("then: has no nflxvideo.net, finally: neither: nothing applies, the earlier drop stays: %q", a)
	}
	if a := try("", "info.netflix.example"); a != "route" {
		t.Errorf("finally: without the condition: %q", a)
	}
	if a := try(conn("192.168.50.23", "198.51.100.10"), cdn); a != "route" {
		t.Fatalf("condition did not hold with a live Netflix connection: %q", a)
	}
	// The route replaced the device's drop session for the address.
	routed := e.Sessions(p.ID)
	if len(routed) != 1 || routed[0].Source != SessionRule || routed[0].Client != "192.168.50.23" || routed[0].TTL != 5*time.Minute || time.Until(routed[0].Expires) < 4*time.Minute {
		t.Fatalf("sessions %+v", routed)
	}
}

// onlookup=1: the TTL counts from the lookup; live connections do not
// renew it.
func TestSessionOnLookup(t *testing.T) { bothEngines(t, sessionOnLookupWith) }

func sessionOnLookupWith(t *testing.T, core bool) {
	e, _ := routeEngine(t)
	e.configureRemember(core)
	r := e.domainSet(e.runtime().Policies[0]).MatchAny("www.example.org")
	if !r.Session || !r.Opts.OnLookup || r.Opts.TTL != 2*time.Minute {
		t.Fatalf("match %+v", r)
	}
	if err := e.AddSessions(1, "192.168.50.23", []string{"203.0.113.90"}, SessionRule, r.Rule, "www.example.org", r.Opts); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	live := strings.NewReader(conn("192.168.50.23", "203.0.113.90"))
	refreshAt(e, live, start.Add(100*time.Second))
	refreshAt(e, strings.NewReader(conn("192.168.50.23", "203.0.113.90")), start.Add(130*time.Second))
	if n := len(e.Sessions(1)); n != 0 {
		t.Fatalf("onlookup session renewed by connections (%d left)", n)
	}
}

// A lookup refused by then:drop[blockdns=1] ends the route session the
// other branch gave the device's address for the name.
func TestRefusedLookupEndsRoute(t *testing.T) { bothEngines(t, refusedLookupEndsRouteWith) }

func refusedLookupEndsRouteWith(t *testing.T, core bool) {
	e, ct := routeEngine(t)
	e.configureRemember(core)
	const rule = "if:game.example;then:drop[blockdns=1]:chat.example;else:route:chat.example"
	if _, err := e.UpdateConfig(func(c *config.Config) error {
		c.Policies[0].Domains = []string{rule, "video.example", "drop[blockdns=1]:=www.video.example"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.Apply("test"); err != nil {
		t.Fatal(err)
	}
	p := e.runtime().Policies[0]
	set := e.domainSet(p)
	e.recordCond(p.ID, []string{"198.51.100.10"}, set.CondHits("game.example"))
	const device = "192.168.50.23"
	_ = os.WriteFile(ct, nil, 0o644)
	r := set.MatchAny("chat.example")
	for _, d := range []string{device, "192.168.50.24"} {
		if a, err := e.RouteAction(p.ID, d, []string{"203.0.113.80"}, r.Rule, "chat.example", r.Name); a != match.ActRoute || err != nil {
			t.Fatalf("condition not met: %q %v", a, err)
		}
	}
	_ = os.WriteFile(ct, []byte(conn(device, "198.51.100.10")), 0o644)
	refused, ok := set.BlocksLookup("chat.example", func(r *match.Route) bool { return e.condHolds(p.ID, r, e.liveDsts(device)) })
	if !ok {
		t.Fatal("lookup not refused")
	}
	if err := e.refusedLookup(p.ID, device, refused, "chat.example"); err != nil {
		t.Fatal(err)
	}
	if a := e.sessionState(p.ID, device, []string{"203.0.113.80"}); a != match.ActDrop {
		t.Errorf("the refused device's address: %q, want drop", a)
	}
	if a := e.sessionState(p.ID, "192.168.50.24", []string{"203.0.113.80"}); a != match.ActRoute {
		t.Errorf("another device's address: %q, want route", a)
	}

	// A plain drop: rule added later: the session of a route: rule for the
	// name ends instead of being renewed.
	if _, err := e.UpdateConfig(func(c *config.Config) error {
		c.Policies[0].Domains = append(c.Policies[0].Domains, "drop[blockdns=1]:chat.example")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.Apply("test"); err != nil {
		t.Fatal(err)
	}
	rec := e.R.(*system.Recorder)
	rec.Commands = nil
	set = e.domainSet(e.runtime().Policies[0])
	refused, ok = set.BlocksLookup("chat.example", func(*match.Route) bool { return false })
	if !ok || refused != "drop[blockdns=1]:chat.example" {
		t.Fatalf("refused by %q", refused)
	}
	if err := e.refusedLookup(p.ID, "192.168.50.24", refused, "chat.example"); err != nil {
		t.Fatal(err)
	}
	if a := e.sessionState(p.ID, "192.168.50.24", []string{"203.0.113.80"}); a != "" {
		t.Errorf("session left: %q", a)
	}
	if got := strings.Join(rec.Commands, "\n"); !strings.Contains(got, netfilter.SetName(p.ID, netfilter.KindDrop, false)+" 203.0.113.80") {
		t.Errorf("address not in the drop set:\n%s", got)
	}

	// The router itself does not ask for the refused name either.
	if got := strings.Join(e.preResolveNames(e.runtime()), " "); strings.Contains(got, "www.video.example") || !strings.Contains(got, "video.example") {
		t.Errorf("asked in advance: %s", got)
	}
}

// What a drop[...]: rule excepts with not: it excepts by every name of the
// answer, also one in the middle of a chain of aliases.
func TestRouteActionDropExpression(t *testing.T) { bothEngines(t, routeActionDropExpressionWith) }

func routeActionDropExpressionWith(t *testing.T, core bool) {
	e, _ := sessionEngine(t)
	e.configureRemember(core)
	if _, err := e.UpdateConfig(func(c *config.Config) error {
		c.Policies[0].Domains = []string{"route:cdn.example", "drop[ttl=10m]:and:(~ads, not:ok.example)"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	set := e.domainSet(e.runtime().Policies[0])
	for _, tc := range []struct{ middle, want string }{{"ok.example", match.ActRoute}, {"other.example", match.ActDrop}} {
		r := set.MatchAny("www.example", tc.middle, "ads.cdn.example")
		act, err := e.RouteAction(1, "192.168.50.23", []string{"203.0.113.80"}, r.Rule, "www.example", r.Name, r.Names...)
		if err != nil || act != tc.want {
			t.Errorf("%s: %q %v, want %q", tc.middle, act, err, tc.want)
		}
	}
}

// bothEngines runs a test with the router's own code and with snake-core's.
func bothEngines(t *testing.T, f func(t *testing.T, core bool)) {
	t.Run("router", func(t *testing.T) { f(t, false) })
	t.Run("snake-core", func(t *testing.T) { f(t, true) })
}
