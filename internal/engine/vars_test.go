package engine

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-hiss/match"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/dnsinspect"
	"github.com/irisariuan/snake/internal/netfilter"
)

// varEngine has a policy with these rules. look is what the DNS inspector does with a
// device's lookup, and says what the device's session for the address does then. pass lets
// time go by.
func varEngine(t *testing.T, core bool, rules ...string) (e *Engine, look func(device, name, addr string) string, pass func(time.Duration)) {
	t.Helper()
	e, _, at := timeEngine(t, "2027-01-01 10:00", config.Policy{Name: "p", Enabled: true, Domains: append([]string{"@rules 2.1"}, rules...)})
	e.configureRemember(core)
	if p := e.runtime().Policies[0]; p.RulesMistake != "" || p.Vars == nil {
		t.Fatalf("%+v", p)
	}
	now := time.Now()
	clock := func() time.Time { return now }
	e.rem.now, e.mitm.Sessions().Now = clock, clock
	look = func(device, name, addr string) string {
		t.Helper()
		cfg := e.runtime()
		all := e.dnsRules(e.states(cfg, e.Caps()), e.Caps())
		if len(all) != 1 || all[0].LookedUp == nil {
			t.Fatalf("%+v", all)
		}
		if res := all[0].Set.MatchAny(name); res.Route {
			if _, err := all[0].Route(device, []string{addr}, res.Rule, name, res.Name, res.Names, dnsinspect.Taken{}); err != nil {
				t.Fatal(err)
			}
		}
		all[0].LookedUp(device, []string{name})
		return e.sessionState(1, device, []string{addr})
	}
	n := 0
	pass = func(d time.Duration) {
		now = now.Add(d)
		n++
		at("2027-01-01 10:00")
		e.followAllVars()
	}
	return e, look, pass
}

const varDev, varOther = "192.168.50.23", "192.168.50.24"

// A value counts for the sites that the device looked up before, at once.
func TestVarFollows(t *testing.T) { bothEngines(t, varFollows) }

func varFollows(t *testing.T, core bool) {
	e, look, _ := varEngine(t, core, "var work = false", "start.example -> set($work, true)", "stop.example -> set($work, false)",
		"chat.example and $work -> drop", "news.example and $work -> route")
	state := func(device, addr string) string { return e.sessionState(1, device, []string{addr}) }
	if a := look(varDev, "chat.example", "203.0.113.80"); a != "" {
		t.Errorf("before: %q", a)
	}
	look(varDev, "news.example", "203.0.113.81")
	look(varOther, "chat.example", "203.0.113.80")
	look(varDev, "start.example", "203.0.113.82")
	if a, b := state(varDev, "203.0.113.80"), state(varDev, "203.0.113.81"); a != match.ActDrop || b != match.ActRoute {
		t.Errorf("$work: %q %q", a, b)
	}
	if a := state(varOther, "203.0.113.80"); a != "" {
		t.Errorf("another device: %q", a)
	}
	if a := look(varDev, "www.chat.example", "203.0.113.83"); a != match.ActDrop {
		t.Errorf("a new lookup: %q", a)
	}
	look(varDev, "stop.example", "203.0.113.82")
	if s := e.Sessions(1); len(s) != 0 {
		t.Errorf("$work is over: %+v", s)
	}
}

// The kernel has the new sessions when the answer goes out.
func TestVarWritesChains(t *testing.T) {
	e, rec, _ := timeEngine(t, "2027-01-01 10:00", config.Policy{Name: "p", Enabled: true, Domains: []string{"@rules 2.1", "var x = false", "a.example -> set($x, true)", "b.example and $x -> drop"}})
	p := e.runtime().Policies[0]
	if _, err := e.RouteAction(1, varDev, []string{"203.0.113.80"}, p.Domains[0], "b.example", "b.example"); err != nil {
		t.Fatal(err)
	}
	rec.Commands = nil
	e.deviceLookedUp(1, varDev, []string{"a.example"}, nil)
	if got := strings.Join(rec.Commands, "\n"); !strings.Contains(got, netfilter.DropSessionChain(1)) {
		t.Errorf("%s", got)
	}
}

// A lookup that changes a variable goes by the value from before, also for the other kind
// of address, and then by the new one.
func TestVarOwnLookup(t *testing.T) { bothEngines(t, varOwnLookup) }

func varOwnLookup(t *testing.T, core bool) {
	e, look, pass := varEngine(t, core, "var seen = false", "a.example -> set($seen, true)", "a.example and $seen -> drop")
	for range 2 {
		if a := look(varDev, "a.example", "203.0.113.80"); a != "" {
			t.Fatalf("the first lookup: %q", a)
		}
		pass(time.Second)
	}
	pass(time.Second)
	if a := e.sessionState(1, varDev, []string{"203.0.113.80"}); a != match.ActDrop {
		t.Errorf("after it: %q", a)
	}
	// Two lookups at once switch once.
	e, look, pass = varEngine(t, core, "var quiet = false", "s.example -> set($quiet, not $quiet)", "b.example and $quiet -> drop")
	look(varDev, "b.example", "203.0.113.81")
	look(varDev, "s.example", "203.0.113.82")
	look(varDev, "s.example", "203.0.113.82")
	if a := e.sessionState(1, varDev, []string{"203.0.113.81"}); a != match.ActDrop {
		t.Errorf("switched: %q", a)
	}
	pass(3 * time.Second)
	look(varDev, "s.example", "203.0.113.82")
	if a := e.sessionState(1, varDev, []string{"203.0.113.81"}); a != "" {
		t.Errorf("switched back: %q", a)
	}
}

// Values end by for:, and what the MITM tab or the clock sets counts too.
func TestVarWithoutLookup(t *testing.T) { bothEngines(t, varWithoutLookup) }

func varWithoutLookup(t *testing.T, core bool) {
	e, look, pass := varEngine(t, core, "var x = false", "a.example -> set($x, true, for: 10m)", "b.example and $x -> drop", "c.example and $x -> drop(for: 1h)")
	look(varDev, "a.example", "203.0.113.79")
	look(varDev, "b.example", "203.0.113.80")
	look(varDev, "c.example", "203.0.113.81")
	state := func(addr string) string { return e.sessionState(1, varDev, []string{addr}) }
	if state("203.0.113.80") != match.ActDrop || state("203.0.113.81") != match.ActDrop {
		t.Fatalf("%+v", e.Sessions(1))
	}
	pass(11 * time.Minute)
	if state("203.0.113.80") != "" || state("203.0.113.81") != match.ActDrop {
		t.Errorf("for: is over: %+v", e.Sessions(1))
	}

	e, _, at := timeEngine(t, "2027-01-01 21:59", config.Policy{Name: "p", Enabled: true, Domains: []string{"@rules 2.1", "var x = false", "on time(22:00) -> set($x, true)", "b.example and $x -> drop"}})
	e.configureRemember(core)
	if _, err := e.RouteAction(1, varDev, []string{"203.0.113.80"}, e.runtime().Policies[0].Domains[0], "b.example", "b.example"); err != nil {
		t.Fatal(err)
	}
	e.followAllVars()
	if len(e.Sessions(1)) != 0 {
		t.Errorf("before 22:00: %+v", e.Sessions(1))
	}
	at("2027-01-01 22:00")
	e.followAllVars()
	if a := e.sessionState(1, varDev, []string{"203.0.113.80"}); a != match.ActDrop {
		t.Errorf("at 22:00: %q", a)
	}
}

// Without for: it holds as long as the value does, without a gap, also if the device does not
// try, and not longer.
func TestVarHolds(t *testing.T) { bothEngines(t, varHolds) }

func varHolds(t *testing.T, core bool) {
	e, look, pass := varEngine(t, core, "var x = false", "s.example -> set($x, true, for: 2h)", "b.example and $x -> drop", "r.example and $x -> route", "c.example and $x -> drop(for: 1h)")
	look(varDev, "s.example", "203.0.113.79")
	look(varDev, "b.example", "203.0.113.80")
	look(varDev, "r.example", "203.0.113.81")
	look(varDev, "c.example", "203.0.113.82")
	state := func(addr string) string { return e.sessionState(1, varDev, []string{addr}) }
	for i := range 7180 / 10 {
		pass(10 * time.Second)
		e.refreshSessions(strings.NewReader(""), e.rem.time())
		if state("203.0.113.80") != match.ActDrop || state("203.0.113.81") != match.ActRoute {
			t.Fatalf("after %d s: %+v", i*10, e.Sessions(1))
		}
	}
	if state("203.0.113.82") != "" {
		t.Error("for: 1h is not over")
	}
	// A lookup between the end of the value and the next look at it does not hide that.
	now := e.rem.time().Add(21 * time.Second)
	e.rem.now = func() time.Time { return now }
	e.mitm.Sessions().Now = e.rem.now
	look(varDev, "b.example", "203.0.113.80")
	e.followAllVars()
	if s := e.Sessions(1); len(s) != 0 {
		t.Errorf("after it: %+v", s)
	}
}

// A lookup is remembered for a day.
func TestVarForgets(t *testing.T) { bothEngines(t, varForgets) }

func varForgets(t *testing.T, core bool) {
	e, look, pass := varEngine(t, core, "var x = false", "s.example -> set($x, true)", "off.example -> set($x, false)", "** and $x and not (s|off).example -> drop")
	look(varDev, "s.example", "203.0.113.1")
	for i := range maxVarNames + 50 {
		look(varDev, fmt.Sprintf("n%d.test", i), fmt.Sprintf("198.51.%d.%d", i/200, 1+i%200))
	}
	if n := len(e.Sessions(1)); n != maxVarNames+50 {
		t.Errorf("%d sessions", n)
	}
	look(varDev, "off.example", "203.0.113.2")
	if n := len(e.Sessions(1)); n != 0 {
		t.Errorf("%d sessions of forgotten names stay", n)
	}
	pass(25 * time.Hour)
	if e.vars.n != 0 {
		t.Errorf("%d names after a day", e.vars.n)
	}
}

// Other devices do not take the place of what one looked up.
func TestVarManyDevices(t *testing.T) {
	e, look, pass := varEngine(t, false, "var x = false", "s.example -> set($x, true)", "** and $x and not s.example -> drop")
	look(varDev, "chat.example", "203.0.113.80")
	for d := range 17 {
		pass(time.Second)
		for i := range maxVarNames {
			look(fmt.Sprintf("192.168.50.%d", 100+d), fmt.Sprintf("n%d.test", i), "198.51.100.1")
		}
	}
	look(varDev, "s.example", "203.0.113.1")
	if a := e.sessionState(1, varDev, []string{"203.0.113.80"}); a != match.ActDrop {
		t.Errorf("%q", a)
	}
}

// A block that goes on by for: counts for the SNI proxy too, for its address.
func TestVarActs(t *testing.T) { bothEngines(t, varActs) }

func varActs(t *testing.T, core bool) {
	e, look, _ := varEngine(t, core, "var x = true", "off.example -> set($x, false)", "c.example and $x -> drop(for: 1h)")
	look(varDev, "c.example", "203.0.113.82")
	look(varDev, "off.example", "203.0.113.2")
	if !e.acts(1, varDev, "203.0.113.82", "c.example") || e.acts(1, varDev, "203.0.113.83", "c.example") || !e.acts(1, varOther, "203.0.113.82", "c.example") {
		t.Error("only what has a session, or a rule that holds")
	}
}

// Where a rule with for: ends, another for the same address takes over without a gap.
func TestVarTakesOver(t *testing.T) { bothEngines(t, varTakesOver) }

func varTakesOver(t *testing.T, core bool) {
	e, look, pass := varEngine(t, core, "var x = true", "var y = true", "n.example -> set($x, false), set($y, false)", "a.example and $y -> drop(for: 30m)", "b.example and $x -> drop")
	look(varDev, "b.example", "203.0.113.80")
	look(varDev, "a.example", "203.0.113.80")
	for i := range 1200 {
		pass(2 * time.Second)
		e.refreshSessions(strings.NewReader(""), e.rem.time())
		if e.sessionState(1, varDev, []string{"203.0.113.80"}) != match.ActDrop {
			t.Fatalf("open after %d s", i*2)
		}
	}
	look(varDev, "n.example", "203.0.113.1")
	if s := e.Sessions(1); len(s) != 0 {
		t.Errorf("after it: %+v", s)
	}
}

// A policy with as many sessions as there may be keeps those in use.
func TestVarFull(t *testing.T) {
	e, _, pass := varEngine(t, false, "var x = true", "n.example -> set($x, false)", "** and $x and not n.example -> drop")
	rule := e.runtime().Policies[0].Domains[0]
	for d := range 6 {
		for i := range 200 {
			var addrs []string
			for k := range 4 {
				addrs = append(addrs, fmt.Sprintf("198.18.%d.%d", 4*d+k, i))
			}
			name := fmt.Sprintf("n%d.test", i)
			if _, err := e.RouteAction(1, fmt.Sprintf("192.168.50.%d", 100+d), addrs, rule, name, name); err != nil {
				t.Fatal(err)
			}
		}
	}
	for range 50 {
		pass(20 * time.Second)
		e.refreshSessions(strings.NewReader(""), e.rem.time())
		if n := len(e.Sessions(1)); n != maxSessions {
			t.Fatalf("%d sessions", n)
		}
	}
}

// A forgotten site that a rule matched by another of its names keeps its session.
func TestVarForgetsAlias(t *testing.T) { bothEngines(t, varForgetsAlias) }

func varForgetsAlias(t *testing.T, core bool) {
	e, look, pass := varEngine(t, core, "var x = true", "n.example -> set($x, false)", "cdn.example and $x -> drop")
	p := e.runtime().Policies[0]
	res := e.domainSet(p).MatchAny("www.shop.test", "www.cdn.example")
	if _, err := e.RouteAction(1, varDev, []string{"203.0.113.80"}, res.Rule, "www.shop.test", res.Name, res.Names...); err != nil {
		t.Fatal(err)
	}
	again := func() string {
		if _, err := e.RouteAction(1, varDev, []string{"203.0.113.80"}, res.Rule, "www.shop.test", res.Name, res.Names...); err != nil {
			t.Fatal(err)
		}
		pass(3 * time.Second)
		return e.sessionState(1, varDev, []string{"203.0.113.80"})
	}
	for i := range maxVarNames + 20 {
		look(varDev, fmt.Sprintf("n%d.cdn.example", i), fmt.Sprintf("198.51.%d.%d", i/200, 1+i%200))
	}
	pass(30 * time.Second)
	if a := e.sessionState(1, varDev, []string{"203.0.113.80"}); a != match.ActDrop {
		t.Errorf("%q", a)
	}
	look(varDev, "n.example", "203.0.113.1")
	if a := again(); a != "" {
		t.Errorf("looked up again without $x: %q", a)
	}
}

func TestForDevices(t *testing.T) {
	st := func(rule string, in, out []string) netfilter.PolicyState {
		return netfilter.PolicyState{Policy: config.Policy{Domains: []string{rule}}, Clients: in, Excluded: out}
	}
	a, b := netip.MustParseAddr(varDev), netip.MustParseAddr(varOther)
	if forDevices(st("a.example", nil, nil)) != nil || forDevices(st("session[share=global]:a.example", []string{varDev}, nil)) != nil {
		t.Error("for every device")
	}
	for _, c := range []struct {
		in, out []string
		a, b    bool
	}{{[]string{varDev}, nil, true, false}, {nil, []string{varDev}, false, true}, {[]string{"192.168.50.0/24"}, []string{varOther}, true, false},
		{[]string{"AA:BB:CC:DD:EE:FF"}, nil, true, true}} { // not in the table: it may be this one
		f := forDevices(st("a.example", c.in, c.out))
		if f(a, "") != c.a || f(b, "") != c.b {
			t.Errorf("%v %v: %v %v", c.in, c.out, f(a, ""), f(b, ""))
		}
	}
}

// What blocks an address counts first, whichever of its sites was looked up last.
func TestVarSharedAddress(t *testing.T) { bothEngines(t, varSharedAddress) }

func varSharedAddress(t *testing.T, core bool) {
	e, look, _ := varEngine(t, core, "var x = false", "s.example -> set($x, true)", "b.example and $x -> drop", "z.example and $x -> route", "y.example and $x -> route(for: 1h)")
	for _, n := range []string{"b.example", "z.example", "y.example"} {
		look(varDev, n, "203.0.113.80")
	}
	look(varDev, "s.example", "203.0.113.81")
	if a := e.sessionState(1, varDev, []string{"203.0.113.80"}); a != match.ActDrop {
		t.Errorf("%q", a)
	}
}

// Changed rules count for what was looked up before, and without variables nothing stays.
func TestVarChangedRules(t *testing.T) { bothEngines(t, varChangedRules) }

func varChangedRules(t *testing.T, core bool) {
	e, look, pass := varEngine(t, core, "var x = false", "s.example -> set($x, true)", "b.example and $x -> drop")
	look(varDev, "s.example", "203.0.113.81")
	look(varDev, "b.example", "203.0.113.80")
	change := func(rules ...string) {
		t.Helper()
		if _, err := e.UpdateConfig(func(c *config.Config) error { c.Policies[0].Domains = rules; return nil }); err != nil {
			t.Fatal(err)
		}
		if err := e.Apply("test"); err != nil {
			t.Fatal(err)
		}
		pass(time.Second)
	}
	state := func() string { return e.sessionState(1, varDev, []string{"203.0.113.80"}) }
	if state() != match.ActDrop {
		t.Fatal(state())
	}
	change("@rules 2.1", "var x = false", "s.example -> set($x, true)", "b.example and not $x -> drop")
	if state() != "" {
		t.Errorf("not: %q", state())
	}
	change("@rules 2.1", "var x = false", "s.example -> set($x, true)", "b.example and $x -> drop")
	if state() != match.ActDrop {
		t.Errorf("as before: %q", state())
	}
	change("@rules 2.1", "a.example -> route")
	if state() != "" || len(e.vars.looks)+len(e.vars.rules) != 0 || e.vars.n != 0 {
		t.Errorf("without variables: %q %+v", state(), &e.vars)
	}
}

// A policy for all that its devices do stays one beside a drop with a variable.
func TestVarWholeDevice(t *testing.T) {
	for rule, whole := range map[string]bool{"a.example and $x -> drop": true, "a.example and not $x -> drop": true, "a.example and $x -> route": false} {
		c := config.Default()
		c.Policies = []config.Policy{{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"wgc1"}, Devices: []string{varDev}, Domains: []string{"@rules 2.1", "var x = false", "s.example -> set($x, true)", rule}}}
		p := c.Runtime().Policies[0]
		if p.HasDestinations() == whole || p.HasDrops() != whole || p.RulesMistake != "" {
			t.Errorf("%s: %q %s", rule, p.Domains, p.RulesMistake)
		}
	}
}

// Only so many lookups are remembered.
func TestVarLimits(t *testing.T) {
	e, _, _ := varEngine(t, false, "var x = false", "s.example -> set($x, true)", "b.example and $x -> drop")
	p := e.runtime().Policies[0]
	set := e.domainSet(p)
	for d := range 40 {
		for i := range 300 {
			name := string(rune('a'+i%26)) + string(rune('a'+i/26)) + ".b.example"
			a := e.asking(p, "192.168.50."+string(rune('0'+d/10))+string(rune('0'+d%10)), name)
			e.rememberLook(p, set, a, set.StepsOf([]string{name}, name, name), []string{"203.0.113.80"}, name, []string{name})
		}
	}
	n := 0
	for _, l := range e.vars.looks {
		if n += len(l); len(l) > maxVarNames {
			t.Errorf("%d names of a device", len(l))
		}
	}
	if n != e.vars.n || n > maxVarLooks || n < maxVarLooks/2 {
		t.Errorf("%d names, %d counted", n, e.vars.n)
	}
}

func TestShowRule(t *testing.T) {
	e, _, _ := varEngine(t, false, `var mode = "a"`, `s.example -> set($mode, "b")`, `b.example and $mode == "b" -> drop`)
	if got := e.showRule(1, e.runtime().Policies[0].Domains[0]); got != `if:$mode == "b";then:drop:b.example` {
		t.Error(got)
	}
}
