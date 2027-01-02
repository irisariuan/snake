package engine

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake-hiss/ruleset"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/system"
)

func TestZoneOf(t *testing.T) {
	winter, summer := time.Date(2027, 1, 5, 12, 0, 0, 0, time.UTC), time.Date(2027, 7, 5, 12, 0, 0, 0, time.UTC)
	for tz, want := range map[string][2]string{
		"UTC-8":                            {"20:00", "20:00"},
		"CST-8_1":                          {"20:00", "20:00"},
		"GMT0DST,M3.2.0/2,M11.1.0/2":       {"12:00", "13:00"},
		"CET-1CEST,M3.5.0,M10.5.0/3":       {"13:00", "14:00"},
		"EST5DST_2,M3.2.0/2,M11.1.0/2\n":   {"07:00", "08:00"},
		"IST-5:30":                         {"17:30", "17:30"},
		"AEST-10AEDT,M10.1.0/2,M4.1.0/3":   {"23:00", "22:00"},
		"<+0330>-3:30":                     {"15:30", "15:30"},
		"":                                 {},
		"Europe/Berlin":                    {},
		"CET-1CEST,M3.5.0,M10.5.0/3\nUTC0": {},
	} {
		z := zoneOf(tz)
		if want[0] == "" {
			if z != nil {
				t.Errorf("%q is a zone: %v", tz, winter.In(z))
			}
			continue
		}
		if z == nil {
			t.Errorf("%q cannot be read", tz)
			continue
		}
		if a, b := winter.In(z).Format("15:04"), summer.In(z).Format("15:04"); a != want[0] || b != want[1] {
			t.Errorf("%q: %s %s, want %s", tz, a, b, want)
		}
	}
}

func TestRouterClock(t *testing.T) {
	was := zonePath
	defer func() { zonePath = was }()
	zonePath = filepath.Join(t.TempDir(), "TZ")
	write := func(s string) {
		if err := os.WriteFile(zonePath, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("UTC-8\n")
	rec := &system.Recorder{Responses: map[string]string{"nvram get ntp_ready": "0\n"}}
	var c routerClock
	if c.now(rec).Set {
		t.Error("set before the time server answered")
	}
	rec.Responses["nvram get ntp_ready"] = "1\n"
	now := c.now(rec)
	if _, off := now.Now.Zone(); !now.Set || off != 8*3600 {
		t.Errorf("%+v", now)
	}
	rec.Responses["nvram get ntp_ready"] = "0\n" // as after a restart of the service
	write("UTC+3")
	if _, off := c.now(rec).Now.Zone(); off != 8*3600 || !c.now(rec).Set {
		t.Error("read too often, or not set any more")
	}
	c.looked = c.looked.Add(-zoneEvery)
	if _, off := c.now(rec).Now.Zone(); off != -3*3600 {
		t.Errorf("a new zone is not followed: %d", off)
	}
	var none routerClock // a firmware that does not say
	if !none.now(&system.Recorder{}).Set {
		t.Error("never set without ntp_ready")
	}
}

func TestClockWatch(t *testing.T) {
	var w clockWatch
	at := func(s string, set bool) config.Clock {
		x, err := time.Parse("2006-01-02 15:04", "2027-01-01 "+s)
		if err != nil {
			t.Fatal(err)
		}
		return config.Clock{Now: x, Set: set}
	}
	for _, c := range []struct {
		at, from string
		set      bool
	}{
		{"08:00", "", false}, {"10:00", "", true}, {"10:01", "10:00", true},
		{"09:58", "", true}, {"10:02", "10:01", true}, // put back a bit: nothing twice
		{"08:00", "10:02", true}, {"08:01", "08:00", true},
		{"08:02", "", false}, {"08:03", "", true}, // what was meanwhile is not known
	} {
		from, to, ok := w.look(at(c.at, c.set))
		if ok != (c.from != "") || ok && (from.Format("15:04") != c.from || to.Format("15:04") != c.at) {
			t.Errorf("%s: %v %v %v", c.at, from, to, ok)
		}
	}
	w.wait([]ruleset.Turn{{Policy: "a", On: true}, {Policy: "b", On: true}})
	w.wait([]ruleset.Turn{{Policy: "a"}})
	if !slices.Equal(w.turns, []ruleset.Turn{{Policy: "b", On: true}, {Policy: "a"}}) {
		t.Error(w.turns)
	}
}

// timeEngine has a clock that stands.
func timeEngine(t *testing.T, at string, pols ...config.Policy) (*Engine, *system.Recorder, func(at string) *clockWatch) {
	t.Helper()
	dir := t.TempDir()
	c := config.Default()
	c.Settings.PreResolve = false
	for _, p := range pols {
		p.Tunnels, p.Leak = []string{"wgc1"}, config.Leak{IPv6: "off", WebRTC: "off"}
		c.Policies = append(c.Policies, p)
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := config.Save(filepath.Join(dir, "config.json"), c); err != nil {
		t.Fatal(err)
	}
	rec := &system.Recorder{Responses: map[string]string{"ipset list -t": sets(1, 2)}}
	e := New(DefaultPaths(dir), rec)
	e.conntrackPath = filepath.Join(dir, "conntrack")
	e.daemon = true
	clock := config.Clock{}
	e.clock.test = func() config.Clock { return clock }
	set := func(at string) {
		clock.Set = at != ""
		if clock.Set {
			x, err := time.Parse("2006-01-02 15:04", at)
			if err != nil {
				t.Fatal(err)
			}
			clock.Now = x
		}
	}
	set(at)
	if err := e.Load(); err != nil {
		t.Fatal(err)
	}
	if err := e.Apply("test"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.dns.Stop(); e.dnsBlock.Stop() })
	w := &clockWatch{}
	e.followClock(w)
	return e, rec, func(at string) *clockWatch {
		rec.Commands = nil
		set(at)
		e.followClock(w)
		return w
	}
}

func sets(ids ...int) string {
	var b strings.Builder
	for _, id := range ids {
		for _, k := range []string{netfilter.KindDomain, netfilter.KindDrop, netfilter.KindHold} {
			b.WriteString("Name: " + netfilter.SetName(id, k, false) + "\nNumber of entries: 1\n")
		}
	}
	return b.String()
}

// An address that is known goes where the rules say, and only connections that it is about
// start again.
func TestFollowTime(t *testing.T) {
	e, rec, at := timeEngine(t, "2027-01-01 21:59",
		config.Policy{Name: "p", Enabled: true, Devices: []string{"192.168.50.0/25"}, Domains: []string{"@rules 2.1", "~ads and time in 22:00..07:00 -> drop", "work.example and time in 09:00..17:00", "always.example"}})
	e.caps.Conntrack = true
	ads, work, always := netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("203.0.113.2"), netip.MustParseAddr("203.0.113.3")
	e.known.note(1, "", []string{"ads.example"}, ads)
	e.known.note(1, "", []string{"www.work.example", "cdn.example"}, work)
	e.known.note(1, "", []string{"always.example"}, always)
	e.known.note(1, "", []string{"other.example"}, netip.MustParseAddr("203.0.113.4"))
	if n := len(e.known.addrsOf(1)); n != 3 {
		t.Errorf("%d addresses are known", n)
	}
	table := conn("192.168.50.23", "203.0.113.1") + conn("192.168.50.200", "203.0.113.1") + conn("192.168.50.23", "203.0.113.2") + conn("192.168.50.23", "203.0.113.3")
	if err := os.WriteFile(e.conntrackPath, []byte(table), 0o600); err != nil {
		t.Fatal(err)
	}
	says := func(when string, want ...string) {
		t.Helper()
		at(when)
		var got []string
		for _, c := range rec.Commands {
			for _, l := range strings.Split(c, "\n") {
				if strings.HasPrefix(l, "add SNK") && strings.Contains(l, " 203.") || strings.HasPrefix(l, "del SNK") || strings.HasPrefix(l, "conntrack -D") {
					got = append(got, l)
				}
			}
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(slices.Compact(got), want) {
			t.Errorf("%s:\n got %q\nwant %q", when, got, want)
		}
	}
	d, x := netfilter.SetName(1, netfilter.KindDomain, false), netfilter.SetName(1, netfilter.KindDrop, false)
	h := netfilter.SetName(1, netfilter.KindHold, false)
	flow := "conntrack -D -f ipv4 --orig-src 192.168.50.23 --orig-dst "
	says("2027-01-01 21:59")
	says("2027-01-01 22:00", "add "+x+" 203.0.113.1", "del "+d+" 203.0.113.1", "del "+h+" 203.0.113.1", flow+"203.0.113.1")
	says("2027-01-02 07:00")
	says("2027-01-02 07:01", "del "+x+" 203.0.113.1", "del "+d+" 203.0.113.1", "del "+h+" 203.0.113.1", flow+"203.0.113.1")
	says("2027-01-02 09:00", "add "+d+" 203.0.113.2", "del "+x+" 203.0.113.2", "del "+h+" 203.0.113.2", flow+"203.0.113.2")
	e.caps.Conntrack = false
	says("2027-01-02 17:01", "del "+d+" 203.0.113.2", "del "+x+" 203.0.113.2", "del "+h+" 203.0.113.2")

	// The next start knows them.
	e.saveKnown()
	was := e.known.addrsOf(1)
	e.known.of = nil
	e.learnKnown(e.runtime(), e.known.configure(e.runtime()))
	e.loadKnown()
	if got := e.known.addrsOf(1); len(got) != len(was) || !slices.Equal(got[work][0].Names, was[work][0].Names) {
		t.Errorf("read again: %v, want %v", got, was)
	}
	// Without such rules nothing is kept.
	if _, err := e.UpdateConfig(func(c *config.Config) error { c.Policies[0].Domains = []string{"a.example"}; return nil }); err != nil {
		t.Fatal(err)
	}
	e.saveKnown()
	if _, err := os.Stat(e.knownPath()); err == nil || e.known.addrsOf(1) != nil {
		t.Error("still kept")
	}
}

// Until the clock is set what blocks at some time does.
// A plain rule beside one for a device puts the address in the policy's set.
func TestPlacesOfPlain(t *testing.T) {
	p := config.Policy{ID: 1, Domains: []string{"example.com", "if:a.example;then:drop:b.example.com"}}
	got := placesOf(p, match.MustCompile(p.Domains), []seen{{Names: []string{"b.example.com"}}})
	if !got.route || got.drop || got.device == "" {
		t.Errorf("%+v", got)
	}
}

func TestFollowUnsetClock(t *testing.T) {
	e, _, at := timeEngine(t, "",
		config.Policy{Name: "p", Enabled: true, Domains: []string{"@rules 2.1", "a.example and time in 22:00..07:00 -> drop", "b.example", "on time(12:00) -> turn_off(\"p\")", "on time(12:00) -> turn_off(\"nobody\")"}},
		config.Policy{Name: "q", Enabled: true, Domains: []string{"@rules 2.1", "!(a.example and time > 12:00)", "a.example -> drop", "x.example and time < 03:00 -> drop(for: 1h)", "x.example and time > 04:00 -> route(for: 1h)"}})
	drops := func(i int) bool { return e.runtime().Policies[i].DomainRules().MatchAny("a.example").Drop }
	if !drops(0) || !drops(1) {
		t.Error("not blocked")
	}
	if w := strings.Join(e.Warnings(), "\n"); !strings.Contains(w, `the router does not know yet what time it is: until then the rules of policy "p"`) || !strings.Contains(w, `turns the policy "nobody" on or off, and no policy has this name`) {
		t.Errorf("warnings: %s", w)
	}
	at("2027-01-01 12:01") // what was due before is not done
	if drops(0) || drops(1) || !e.runtime().Policies[0].Enabled {
		t.Error("still as without a clock")
	}
	at("2027-01-02 12:00")
	if e.runtime().Policies[0].Enabled {
		t.Error("not turned off")
	}
}

func TestTurnByClock(t *testing.T) {
	e, _, at := timeEngine(t, "2027-01-01 21:59",
		config.Policy{Name: "day", Enabled: true, Domains: []string{"a.example"}},
		config.Policy{Name: "night", Domains: []string{"b.example"}},
		config.Policy{Name: "both", Enabled: true, Domains: []string{"@rules 2.1", `on time(22:00) -> turn_off("day"), turn_on("night")`, `on time(07:00) -> turn_on("day")`, `on time(07:00) and not weekday in [sat, sun] -> turn_off("night")`}})
	on := func() (out []string) {
		for _, p := range e.Config().Policies {
			if p.Enabled {
				out = append(out, p.Name)
			}
		}
		return out
	}
	// It takes nothing by itself.
	if p := e.runtime().Policies[2]; !reflect.DeepEqual(p.Domains, []string{config.NoSite}) || p.RulesMistake != "" {
		t.Errorf("%q %s", p.Domains, p.RulesMistake)
	}
	for _, c := range []struct{ at, want string }{
		{"2027-01-01 21:59", "day both"}, {"2027-01-01 22:00", "night both"}, {"2027-01-02 06:59", "night both"},
		{"2027-01-02 07:00", "day night both"}, // a Saturday
		{"2027-01-04 07:01", "day both"},       // all since then, the last one counts
	} {
		at(c.at)
		if got := strings.Join(on(), " "); got != c.want {
			t.Errorf("%s: %s, want %s", c.at, got, c.want)
		}
	}
	// What the person does stays until the next time.
	if _, err := e.UpdateConfig(func(c *config.Config) error { c.Policies[0].Enabled = false; return nil }); err != nil {
		t.Fatal(err)
	}
	at("2027-01-04 07:02")
	if got := strings.Join(on(), " "); got != "both" {
		t.Error(got)
	}
}

// A session of a rule that is over ends with it, and one with for: when that is over, also if
// it is in use.
func TestSessionsOfResting(t *testing.T) { bothEngines(t, sessionsOfResting) }

func sessionsOfResting(t *testing.T, core bool) {
	e, _, at := timeEngine(t, "2027-01-01 10:00",
		config.Policy{Name: "p", Enabled: true, Domains: []string{"@rules 2.1", "a.example and time in 09:00..17:00 -> route(for: 10m)", "c.example", "connected(c.example) and b.example and time in 09:00..17:00 -> route"}})
	e.configureRemember(core)
	rules := e.runtime().Policies[0].Domains
	i := slices.IndexFunc(rules, func(l string) bool { return strings.Contains(l, "ttl=10m") })
	j := slices.IndexFunc(rules, func(l string) bool { return strings.Contains(l, "b.example") })
	if i < 0 || j < 0 {
		t.Fatal(rules)
	}
	opts := match.Opts{TTL: 10 * time.Minute}
	if err := e.AddSessions(1, "192.168.50.23", []string{"203.0.113.80"}, SessionRule, rules[i], "a.example", opts); err != nil {
		t.Fatal(err)
	}
	if err := e.AddSessions(1, "192.168.50.23", []string{"203.0.113.81"}, SessionRule, rules[j], "b.example", match.Opts{}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	live := conn("192.168.50.23", "203.0.113.80")
	refreshAt(e, strings.NewReader(live), start.Add(8*time.Minute))
	if n := len(e.Sessions(1)); n != 2 && n != 1 {
		t.Fatalf("%d sessions", n)
	}
	at("2027-01-01 17:01")
	if s := e.Sessions(1); len(s) != 1 || s[0].Addr != "203.0.113.80" {
		t.Fatalf("after the rules ended: %+v", s)
	}
	refreshAt(e, strings.NewReader(live), start.Add(17*time.Minute))
	if n := len(e.Sessions(1)); n != 1 {
		t.Fatal("ended before its time")
	}
	refreshAt(e, strings.NewReader(live), start.Add(19*time.Minute))
	if n := len(e.Sessions(1)); n != 0 {
		t.Error("goes on for as long as it is used")
	}
}

func TestKnownLimits(t *testing.T) {
	o := &knownOf{at: map[netip.Addr][]seen{}}
	now := time.Now()
	a := netip.MustParseAddr("192.0.2.1")
	for i := range maxNames + 1 {
		o.add(a, seen{Names: []string{string(rune('a' + i))}, At: now.Add(time.Duration(i))})
	}
	if l := o.at[a]; len(l) != maxNames || l[0].Names[0] == "a" {
		t.Errorf("%d names, %v", len(l), l[0])
	}
	b := netip.MustParseAddr("2001:db8::")
	for i := range maxKnown {
		b = b.Next()
		o.add(b, seen{Names: []string{"a"}, At: now.Add(time.Duration(i) * time.Second)})
	}
	n := 0
	for _, l := range o.at {
		n += len(l)
	}
	// As after a start, when all are from the same hour.
	same := &knownOf{at: map[netip.Addr][]seen{}}
	for range maxKnown + 1 {
		b = b.Next()
		same.add(b, seen{Names: []string{"a"}, At: now})
	}
	if same.n < maxKnown*3/4-1 || same.n != len(same.at) {
		t.Errorf("%d of the same time are kept", same.n)
	}
	b = netip.MustParseAddr("2001:db8::").Next()
	for range maxKnown - 1 {
		b = b.Next()
	}
	if n != o.n || n > maxKnown || n < maxKnown/2 || o.at[b] == nil || o.at[a] != nil {
		t.Errorf("%d are kept, counted as %d", n, o.n)
	}
}

// What is always blocked is at no moment in no set: into the new one before the kernel has
// the rules, out of the old one after. If the kernel does not take them, nothing is taken out.
// dnsmasq and answers on their way can put an address back: it is taken out again.
func TestFollowTimeOrder(t *testing.T) {
	e, rec, at := timeEngine(t, "2027-01-01 21:59",
		config.Policy{Name: "p", Enabled: true, Domains: []string{"@rules 2.1", "a.example and time in 22:00..07:00 -> drop(reply: pretend)", "a.example and not time in 22:00..07:00 -> drop"}})
	e.known.note(1, "", []string{"a.example"}, netip.MustParseAddr("203.0.113.1"))
	x, h := netfilter.SetName(1, netfilter.KindDrop, false), netfilter.SetName(1, netfilter.KindHold, false)
	order := func() (out []string) {
		for _, c := range rec.Commands {
			switch {
			case strings.Contains(c, "add "+x+" 203.0.113.1"), strings.Contains(c, "add "+h+" 203.0.113.1"):
				out = append(out, "add")
			case strings.Contains(c, "del "+x+" 203.0.113.1"), strings.Contains(c, "del "+h+" 203.0.113.1"):
				out = append(out, "del")
			case strings.HasPrefix(c, "iptables-restore"):
				out = append(out, "rules")
			}
		}
		return slices.Compact(out)
	}
	at("2027-01-01 22:00")
	if got := strings.Join(order(), " "); got != "add rules del" {
		t.Error(got)
	}
	again := func(after time.Duration) []string {
		rec.Commands = nil
		e.settleShift(e.again.Load().at.Add(after))
		return order()
	}
	if got := again(4 * time.Second); got != nil {
		t.Error("too soon")
	}
	for _, after := range []time.Duration{6 * time.Second, 31 * time.Second} {
		if got := again(after); !slices.Equal(got, []string{"del"}) || strings.Contains(rec.Joined(), "del "+h+" ") {
			t.Errorf("%v: %q", after, rec.Commands)
		}
	}
	if e.again.Load() != nil {
		t.Error("goes on for ever")
	}
	rec.Fail = map[string]bool{"iptables-restore": true}
	at("2027-01-02 07:01")
	if got := strings.Join(order(), " "); strings.Contains(got, "del") || !strings.HasPrefix(got, "add") {
		t.Errorf("the kernel did not take the rules: %s", got)
	}
	rec.Commands, rec.Fail = nil, nil
	if err := e.Apply("again"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(order(), " "); got != "add rules del" {
		t.Errorf("after that: %s", got)
	}
}

// A rule that is for a device, as with for:, has the connections start again too.
func TestFollowTimeFor(t *testing.T) {
	e, rec, at := timeEngine(t, "2027-01-01 20:59",
		config.Policy{Name: "p", Enabled: true, Domains: []string{"@rules 2.1", "a.example and time in 21:00..07:00 -> drop(for: 2h)"}})
	e.caps.Conntrack = true
	e.known.note(1, "", []string{"a.example"}, netip.MustParseAddr("203.0.113.1"))
	if err := os.WriteFile(e.conntrackPath, []byte(conn("192.168.50.23", "203.0.113.1")), 0o600); err != nil {
		t.Fatal(err)
	}
	at("2027-01-01 21:00")
	if !strings.Contains(rec.Joined(), "conntrack -D -f ipv4 --orig-src 192.168.50.23 --orig-dst 203.0.113.1") {
		t.Error("the connection goes on")
	}
}

// A range that a rule names is in the former set and in the new one until the kernel has the
// new rules.
func TestFollowTimeRanges(t *testing.T) {
	_, rec, at := timeEngine(t, "2027-01-01 21:59",
		config.Policy{Name: "p", Enabled: true, Domains: []string{"@rules 2.1", "203.0.113.50 and time in 22:00..07:00 -> drop", "203.0.113.50 and not time in 22:00..07:00", "198.51.100.0/24"}})
	n, z := netfilter.SetName(1, netfilter.KindNet, false), netfilter.SetName(1, netfilter.KindDropNet, false)
	now := map[string]bool{n: true}
	follow := func() (out []string) {
		for _, c := range rec.Commands {
			for _, s := range []string{n, z} {
				if strings.Contains(c, "flush "+netfilter.TempName(s)+"\n") {
					now[s] = strings.Contains(c, "203.0.113.50")
				}
			}
			if strings.HasPrefix(c, "iptables-restore") {
				out = append(out, "rules")
			}
			out = append(out, fmt.Sprint("route:", now[n], " drop:", now[z]))
		}
		rec.Commands = nil
		return slices.Compact(out)
	}
	for _, x := range []struct{ at, want, end string }{
		{"2027-01-01 22:00", "route:true drop:true, rules", "route:false drop:true"},
		{"2027-01-02 07:01", "route:true drop:true, rules", "route:true drop:true"}, // no rule asks the drop set, which goes
	} {
		at(x.at)
		got := strings.Join(follow(), ", ")
		if !strings.Contains(got, x.want) || !strings.HasSuffix(got, x.end) || strings.Contains(got, "route:false drop:false") {
			t.Errorf("%s: %s", x.at, got)
		}
		if i := strings.Index(got, x.end); i < strings.Index(got, "rules") && x.at == "2027-01-01 22:00" {
			t.Errorf("before the rules: %s", got)
		}
	}
	rec.Fail = map[string]bool{"iptables-restore": true}
	at("2027-01-02 22:00")
	if got := strings.Join(follow(), ", "); !strings.HasSuffix(got, "route:true drop:true") {
		t.Errorf("the kernel did not take the rules: %s", got)
	}
}

// What a device's session still says goes on, with its connections.
func TestFollowTimeSessionGoesOn(t *testing.T) {
	e, rec, at := timeEngine(t, "2027-01-01 16:59",
		config.Policy{Name: "p", Enabled: true, Domains: []string{"@rules 2.1", "c.example", "a.example and time in 09:00..16:59 -> route(for: 2h)"}})
	e.caps.Conntrack = true
	a := netip.MustParseAddr("203.0.113.1")
	e.known.note(1, "", []string{"a.example"}, a)
	rules := e.runtime().Policies[0].Domains
	i := slices.IndexFunc(rules, func(l string) bool { return strings.Contains(l, "ttl=2h") })
	if err := e.AddSessions(1, "192.168.50.23", []string{a.String()}, SessionRule, rules[i], "a.example", match.Opts{TTL: 2 * time.Hour}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.conntrackPath, []byte(conn("192.168.50.23", a.String())+"\n"+conn("192.168.50.24", a.String())), 0o600); err != nil {
		t.Fatal(err)
	}
	at("2027-01-01 17:00")
	if got := rec.Joined(); strings.Contains(got, "--orig-src 192.168.50.23 ") || !strings.Contains(got, "--orig-src 192.168.50.24 ") {
		t.Error("not only the one without a session starts again")
	}
}

type runnerThen struct {
	system.Runner
	then func(line string)
}

func (r runnerThen) RunInput(in, name string, args ...string) (string, error) {
	defer r.then(in)
	return r.Runner.RunInput(in, name, args...)
}

// dnsmasq put an address in by the former rules: what began by it starts again. And an
// address that a device looked up for another site meanwhile stays.
func TestSettleShift(t *testing.T) {
	e, rec, at := timeEngine(t, "2027-01-01 22:10",
		config.Policy{Name: "p", Enabled: true, Domains: []string{"@rules 2.1", "a.example and time in 22:00..07:00", "ads.example -> drop", "b.example"}})
	e.caps.Conntrack = true
	a, b := netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("203.0.113.2")
	e.known.note(1, "", []string{"a.example"}, a)
	e.known.note(1, "", []string{"b.example"}, b)
	at("2027-01-02 07:01")
	d, x := netfilter.SetName(1, netfilter.KindDomain, false), netfilter.SetName(1, netfilter.KindDrop, false)
	rec.Responses["ipset list "+d] = "Name: " + d + "\nMembers:\n203.0.113.1 timeout 300\n203.0.113.2\n"
	if err := os.WriteFile(e.conntrackPath, []byte(conn("192.168.50.23", a.String())+"\n"+conn("192.168.50.23", b.String())), 0o600); err != nil {
		t.Fatal(err)
	}
	e.R = runnerThen{rec, func(in string) {
		if strings.Contains(in, "del "+x+" "+b.String()) {
			e.known.note(1, "", []string{"ads.example"}, b)
		}
	}}
	rec.Commands = nil
	e.settleShift(e.again.Load().at.Add(6 * time.Second))
	got := rec.Joined()
	if !strings.Contains(got, "--orig-dst "+a.String()) || strings.Contains(got, "--orig-dst "+b.String()) {
		t.Errorf("connections: %s", got)
	}
	if i, j := strings.Index(got, "del "+x+" "+b.String()), strings.Index(got, "add "+x+" "+b.String()); i < 0 || j < i {
		t.Errorf("the address of ads.example: %s", got)
	}
}

// A rule with cut(...) that the clock starts is for all devices of the policy, once.
func TestClockCuts(t *testing.T) {
	e, _, at := timeEngine(t, "2027-01-01 21:59", config.Policy{Name: "p", Enabled: true, Domains: []string{"@rules 2.2", "on time(22:00) -> cut(games.example)"}})
	var got []ruleset.Ending
	note := e.mitm.Sessions().Cut
	e.mitm.Sessions().Cut = func(x ruleset.Ending) { got = append(got, x); note(x) }
	e.mitm.Sessions().Now = func() time.Time { return time.Date(2027, 1, 1, 22, 0, 1, 0, time.UTC) }
	at("2027-01-01 22:00")
	at("2027-01-01 22:01")
	if len(got) != 1 || !got[0].Everyone || got[0].Policy != 1 || !got[0].Fits([]string{"www.games.example"}, netip.Addr{}) || got[0].Fits([]string{"a.example"}, netip.Addr{}) {
		t.Errorf("%+v", got)
	}
	if len(e.cuts.due) > 0 {
		t.Error("not done")
	}
}
