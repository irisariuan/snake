package engine

import (
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/system"
)

// sessionTexts are a policy's sessions, with what they have left at now.
func sessionTexts(e *Engine, now time.Time) []string {
	var out []string
	for _, s := range e.Sessions(1) {
		left := "always"
		if !s.Permanent {
			left = s.Expires.Sub(now).String()
		}
		out = append(out, fmt.Sprintf("%s %s %s %q %q %s type=%q share=%v onlookup=%v", s.Client, s.Addr, s.Source, s.Rule, s.Name, left, s.Type, s.Share, s.OnLookup))
	}
	slices.Sort(out)
	return out
}

// The router's own code and snake-core do the same with the same lookups,
// peers, connections, blocked attempts and times, also when the experiment is
// turned on and off meanwhile.
func TestRememberSame(t *testing.T) {
	rules := [][]string{{
		"if:and:(on.example, not:=no.on.example);then:route[ttl=5m]:**.cdn.example;else:drop[ttl=1m]:or:(**.cdn.example, **.ads.example);finally:route:=info.example",
		"route[ttl=2m;onlookup=1]:look.example",
		"route[ttl=-1;set=toggle]:switch.example",
		"drop[ttl=-1]:=x.switch.example",
		"route[ttl=-1;set=0]:off.example",
		"route[share=global;ttl=3m]:shared.example",
		"route[share=kids]:=kids.example",
		"drop[ttl=90;type=pretend;share=192.168.50.0/30]:or:(track.example, ~banner)",
		"drop[ttl=2m;share=global]:all.example",
		"route:plain.example",
		"route[ttl=4m;matchreversedns=1]:rev.example",
		"session[ttl=1h]:long.example",
		"session[ttl=45;share=kids]:own.example",
	}}
	edited := slices.Clone(rules[0])
	edited[2], edited[3], edited[9] = "route[ttl=-1;set=toggle;share=global]:switch.example", "route[ttl=70]:=x.switch.example", "drop[ttl=-1]:plain.example"
	rules = append(rules, edited)
	names := []string{"a.cdn.example", "b.ads.example", "info.example", "look.example", "switch.example", "x.switch.example", "off.example",
		"shared.example", "kids.example", "track.example", "banner.plain.example", "plain.example", "all.example", "long.example", "own.example"}
	devices := []string{"192.168.50.1", "192.168.50.2", "192.168.50.23", "192.168.50.24"}
	for seed := range uint64(25) {
		var engines [2]*Engine
		var tables [2]string
		var recs [2]*system.Recorder
		var now time.Time
		kids := []string{"192.168.50.23", "192.168.50.2"}
		edit := func(e *Engine, domains []string) {
			if _, err := e.UpdateConfig(func(c *config.Config) error {
				c.Groups = []config.Group{{Name: "kids", MACs: kids}}
				c.Policies[0].Domains = domains
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}
		start := time.Now()
		now = start
		for i := range engines {
			e, table := routeEngine(t)
			e.rem.now = func() time.Time { return now }
			edit(e, rules[0])
			e.recordCond(1, []string{"198.51.100.1"}, e.domainSet(e.runtime().Policies[0]).CondHits("on.example"))
			e.recordCond(1, []string{"198.51.100.2"}, e.domainSet(e.runtime().Policies[0]).CondHits("no.on.example"))
			e.configureRemember(i == 1)
			engines[i], tables[i], recs[i] = e, table, e.R.(*system.Recorder)
		}
		r := rand.New(rand.NewPCG(seed, 1))
		pick := func(l []string) string { return l[r.IntN(len(l))] }
		addr := func() string { return fmt.Sprintf("203.0.113.%d", r.IntN(6)) }
		conns := func() string {
			var b strings.Builder
			for range r.IntN(5) {
				a := addr()
				if r.IntN(2) == 0 {
					a = pick([]string{"198.51.100.1", "198.51.100.2"})
				}
				b.WriteString(conn(pick(devices), a))
			}
			return b.String()
		}
		var done []string
		hits := 0
		for range 70 {
			now = now.Add(time.Duration(r.Int64N(int64(25 * time.Second)))) // never just when one ends
			what := ""
			var do func(e *Engine, i int) (string, error)
			device, addrs, table := pick(devices), []string{addr(), addr()}, conns()
			if addrs[0] == addrs[1] {
				addrs = addrs[:1] // answers name an address once
			}
			switch n := r.IntN(20); {
			case n < 8:
				// A lookup, by an alias sometimes.
				chain := []string{pick(names)}
				if r.IntN(3) == 0 {
					chain = append([]string{pick(names)}, chain...)
				}
				what = fmt.Sprintf("%s looks up %v: %v, with\n%s", device, chain, addrs, table)
				do = func(e *Engine, i int) (string, error) {
					_ = os.WriteFile(tables[i], []byte(table), 0o644)
					m := e.domainSet(e.runtime().Policies[0]).MatchAny(chain...)
					switch {
					case m.Session:
						return "", e.AddSessions(1, device, addrs, SessionRule, m.Rule, chain[0], m.Opts)
					case m.Route:
						return e.RouteAction(1, device, addrs, m.Rule, chain[0], m.Name, m.Names...)
					}
					return "", nil
				}
			case n < 10:
				what = fmt.Sprintf("%s has peers %v", device, addrs)
				do = func(e *Engine, _ int) (string, error) {
					return "", e.AddSessions(1, device, addrs, SessionWebRTC, "", "", match.Opts{})
				}
			case n < 11:
				what = fmt.Sprintf("%s connects to %s, of rev.example", device, addrs[0])
				do = func(e *Engine, _ int) (string, error) {
					ok, err := e.reverseAction(1, device, addrs[0], []string{"rev.example"})
					return fmt.Sprint(ok), err
				}
			case n < 12:
				name := pick(names)
				what = fmt.Sprintf("the lookup of %s by %s is refused", name, device)
				do = func(e *Engine, _ int) (string, error) {
					return "", e.refusedLookup(1, device, "drop[blockdns=1]:"+name, name)
				}
			case n < 13:
				req := ForgetRequest{Addrs: addrs[:1]}
				if r.IntN(8) == 0 {
					req = ForgetRequest{All: true}
				}
				what = fmt.Sprintf("forget %+v", req)
				do = func(e *Engine, _ int) (string, error) {
					return fmt.Sprint(e.forgetSessions(1, pickKind(req.All), req)), nil
				}
			case n < 14:
				l := rules[r.IntN(len(rules))]
				kids = [][]string{{"192.168.50.23", "192.168.50.2"}, {"192.168.50.2"}, {"192.168.50.0/28"}}[r.IntN(3)]
				what = fmt.Sprintf("the rules are edited, the group is %v", kids)
				do = func(e *Engine, _ int) (string, error) { edit(e, l); return "", nil }
			case n < 15:
				on := r.IntN(2) == 0
				what = fmt.Sprintf("the experiment is on: %v", on)
				do = func(e *Engine, i int) (string, error) {
					if i == 1 {
						e.configureRemember(on)
					}
					return "", nil
				}
			default:
				// Blocked attempts are counted by the rules of the chain.
				var save strings.Builder
				for _, p := range engines[0].dropPairs(1, false) {
					if r.IntN(3) == 0 {
						hits++
						src := p.Src
						if src != "" {
							src += " "
						}
						fmt.Fprintf(&save, "[%d:60] -A SNAKE_D1 %s-d %s/32 -p tcp -j REJECT\n", hits, src, p.Addr)
					}
				}
				what = fmt.Sprintf("a scan, with\n%s%s", table, save.String())
				do = func(e *Engine, i int) (string, error) {
					recs[i].Responses = map[string]string{"iptables-save -c -t filter": save.String()}
					e.refreshSessions(strings.NewReader(table), now)
					recs[i].Responses = nil
					return "", nil
				}
			}
			done = append(done, now.Sub(start).String()+": "+what)
			var got [2]string
			for i, e := range engines {
				act, err := do(e, i)
				if err != nil {
					t.Fatal(err)
				}
				got[i] = act + "\n" + strings.Join(sessionTexts(e, now), "\n") + "\nchains:\n" + lastChains(recs[i])
				if m := e.rem.pol[1]; m != nil && (m.Len() != m.copied || m.copied != len(e.Sessions(1))) {
					t.Fatalf("seed %d: %d sessions, %d copied, %d there", seed, m.Len(), m.copied, len(e.Sessions(1)))
				}
				recs[i].Commands = nil
			}
			if got[0] != got[1] {
				t.Fatalf("seed %d, after\n%s\nrouter:\n%s\nsnake-core:\n%s", seed, strings.Join(done, "\n"), got[0], got[1])
			}
		}
	}
}

// lastChains is what was last written to the session chains.
func lastChains(rec *system.Recorder) string {
	for _, c := range slices.Backward(rec.Commands) {
		if strings.HasPrefix(c, "iptables-restore --noflush") && strings.Contains(c, "SNAKE_Q1 ") {
			return c
		}
	}
	return ""
}

func pickKind(peers bool) string {
	if peers {
		return LearnedPeer
	}
	return ""
}

// The policy off: nothing is remembered, and nothing comes back with it.
func TestRememberPolicyOff(t *testing.T) {
	e, _ := sessionEngine(t)
	e.configureRemember(true)
	active := e.sess.active
	add := func(addr string) {
		if err := e.AddSessions(1, "192.168.50.23", []string{addr}, SessionRule, "session:a.example", "a.example", match.Opts{TTL: -1}); err != nil {
			t.Fatal(err)
		}
	}
	add("203.0.113.80")
	e.setSessionChains(nil)
	e.setSessionChains(active)
	add("203.0.113.81")
	refreshAt(e, strings.NewReader(""), time.Now())
	if l := e.Sessions(1); len(l) != 1 || l[0].Addr != "203.0.113.81" {
		t.Errorf("%+v", l)
	}
}

// Permanent sessions read from the file again stay.
func TestRememberReload(t *testing.T) {
	e, _ := sessionEngine(t)
	e.configureRemember(true)
	for a, source := range map[string]string{"203.0.113.80": SessionRule, "203.0.113.81": SessionDrop} {
		if err := e.AddSessions(1, "192.168.50.23", []string{a}, source, "x", "a.example", match.Opts{TTL: -1}); err != nil {
			t.Fatal(err)
		}
	}
	active := e.sess.active
	e.setSessionChains(nil)
	e.loadPermanent()
	e.setSessionChains(active)
	if err := e.AddSessions(1, "192.168.50.24", []string{"203.0.113.82"}, SessionRule, "x", "a.example", match.Opts{}); err != nil {
		t.Fatal(err)
	}
	refreshAt(e, strings.NewReader(""), time.Now())
	if l := e.Sessions(1); len(l) != 3 {
		t.Errorf("%+v", l)
	}
}

// An address with a zone, which ip6tables would refuse with all others.
func TestRememberZone(t *testing.T) { bothEngines(t, rememberZoneWith) }

func rememberZoneWith(t *testing.T, core bool) {
	e, _ := sessionEngine(t)
	e.configureRemember(core)
	if err := e.AddSessions(1, "fd00::23", []string{"fe80::2%eth0", "2001:DB8::1"}, SessionRule, "x", "a.example", match.Opts{}); err != nil {
		t.Fatal(err)
	}
	if l := e.Sessions(1); len(l) != 1 || l[0].Addr != "2001:db8::1" {
		t.Errorf("%+v", l)
	}
}

// With too many sessions those that end soonest give way, not one in use.
func TestRememberMany(t *testing.T) {
	e, _ := sessionEngine(t)
	e.configureRemember(true)
	now := time.Now()
	e.rem.now = func() time.Time { return now }
	const device = "192.168.50.23"
	add := func(addr string, ttl time.Duration) {
		if _, err := e.putSessions(1, device, []string{addr}, SessionRule, "route:a.example", "a.example", match.Opts{TTL: ttl}); err != nil {
			t.Fatal(err)
		}
	}
	add("203.0.113.1", time.Minute)
	e.refreshSessions(strings.NewReader(conn(device, "203.0.113.1")), now)
	now = now.Add(50 * time.Second) // 10 s would be left, without the connection
	for i := range maxSessions + 100 {
		add(fmt.Sprintf("198.18.%d.%d", i>>8, i&255), 30*time.Second)
	}
	if n := len(e.Sessions(1)); n > maxSessions || n < maxSessions*3/4 {
		t.Errorf("%d sessions", n)
	}
	if e.sessionState(1, device, []string{"203.0.113.1"}) == "" {
		t.Error("the one in use is gone")
	}
}

func BenchmarkPutSession(b *testing.B) {
	for _, core := range []bool{false, true} {
		b.Run(fmt.Sprintf("snake-core=%v", core), func(b *testing.B) {
			e := New(DefaultPaths(b.TempDir()), &system.Recorder{})
			e.configureRemember(core)
			for i := range 4000 {
				_, _ = e.putSessions(1, "192.168.50.23", []string{fmt.Sprintf("198.18.%d.%d", i>>8, i&255)}, SessionRule, "route:a.example", "a.example", match.Opts{})
			}
			for b.Loop() {
				_, _ = e.putSessions(1, "192.168.50.23", []string{"198.18.1.1"}, SessionRule, "route:a.example", "a.example", match.Opts{})
			}
		})
	}
}
