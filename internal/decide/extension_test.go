package decide

import (
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"net/netip"

	"github.com/irisariuan/snake-core/shared/extension"
	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// scripts is an ask.Asker for extensions alone.
type scripts func(name string, c extension.Connection) ruleset.Says

func (s scripts) Says(name string, c extension.Connection, _ bool) (ruleset.Says, []extension.Start) {
	return s(name, c), nil
}

func (s scripts) Told(*hiss.Call, extension.Connection) ruleset.Told {
	return ruleset.Told{Failed: true}
}

// asked is a Decider whose extensions answer with what is in says, by name.
func asked(answers map[string]ruleset.Says, ps ...Policy) (*Decider, *[]extension.Connection) {
	var mu sync.Mutex
	got := &[]extension.Connection{}
	d := &Decider{}
	cfg := config(nil, ps...)
	cfg.Ask = scripts(func(name string, c extension.Connection) ruleset.Says {
		mu.Lock()
		defer mu.Unlock()
		*got = append(*got, c)
		if s, ok := answers[strings.ToLower(name)]; ok {
			return s
		}
		return ruleset.Says{Failed: true}
	})
	cfg.Device = func(c netip.Addr, _ string) string { return "device " + c.String() }
	d.Configure(cfg)
	return d, got
}

func TestExtensionDecides(t *testing.T) {
	d, got := asked(map[string]ruleset.Says{"yes": {Yes: true}, "no": {}, "stop": {Block: true}, "sort": {Word: "Games"}},
		pol(1, []string{"plain.example", "drop:ads.example", "!own.example", "extension:no"}, nil),
		pol(2, []string{"extension:sort;is:video"}, nil),
		pol(3, []string{"extension:sort;is:games", "!home.example"}, nil),
		pol(4, []string{"!own.example", "extension:stop"}, nil),
		pol(5, []string{"extension:Yes"}, nil))
	d.lookedUp("203.0.113.1", "www.plain.example", "cdn.example")
	d.lookedUp("203.0.113.2", "ads.example")
	d.lookedUp("203.0.113.3", "home.example")
	d.lookedUp("203.0.113.4", "home.example")
	d.lookedUp("203.0.113.4", "own.example")
	for dst, want := range map[string]int{
		"203.0.113.9": 3, // no name is known
		"203.0.113.1": 1, // a plain rule: nothing is asked
		"203.0.113.2": 0, // the firewall refuses it
		"203.0.113.3": blocked,
		"203.0.113.4": 5,
	} {
		*got = nil
		if g := d.goes(t, dst); g != want {
			t.Errorf("%s: policy %d, want %d", dst, g, want)
		}
		if n := len(*got); (n == 0) != (want < 3 && want >= 0) {
			t.Errorf("%s: asked %d times", dst, n)
		}
	}
	*got = nil
	d.goes(t, "203.0.113.4")
	c := (*got)[0]
	if !slices.Equal(c.Names, []string{"own.example", "home.example"}) || c.Address != "203.0.113.4" || c.Port != 443 ||
		c.Protocol != "tcp" || c.Device != "device 192.168.1.2" || c.App != "" || c.Network != "" {
		t.Errorf("asked about %+v", c)
	}
	if s := d.Stats(); s.Blocked != 1 || s.Left != 1 {
		t.Errorf("%+v", s)
	}
}

// Without an answer it is the more protected of the two ways.
func TestExtensionFails(t *testing.T) {
	guarded := func(p Policy, g Guard) Policy { p.Guard = g; return p }
	ext := []string{"extension:gone"}
	all := []string{"0.0.0.0/0"}
	for _, c := range []struct {
		what string
		want int
		ps   []Policy
	}{
		{"nothing after it", 1, []Policy{guarded(pol(1, ext, nil), Tunnel)}},
		{"nothing after it, and it protects nothing now", 0, []Policy{pol(1, ext, nil)}},
		{"the same after it", 2, []Policy{guarded(pol(1, ext, nil), Tunnel), guarded(pol(2, nil, all), Tunnel)}},
		{"less after it", 1, []Policy{guarded(pol(1, ext, nil), KeptBack), guarded(pol(2, nil, all), Tunnel)}},
		{"more after it", 2, []Policy{guarded(pol(1, ext, nil), Tunnel), guarded(pol(2, nil, all), KeptBack)}},
		{"the best of two", 2, []Policy{guarded(pol(1, ext, nil), Tunnel), guarded(pol(2, ext, nil), KeptBack)}},
		{"onfail=block", blocked, []Policy{guarded(pol(1, []string{"extension[onfail=block]:gone"}, nil), Tunnel), guarded(pol(2, nil, all), KeptBack)}},
		{"a policy that remembers and protects nothing after it", 1, []Policy{guarded(pol(1, ext, nil), Tunnel), {ID: 2, Rules: pol(2, nil, all).Rules, Remembers: true}}},
		{"the firewall holds it for an earlier one", 0, []Policy{{ID: 1, Rules: pol(1, []string{"a.example"}, nil).Rules, Holds: func(netip.Addr, string, netip.Addr, bool) bool { return true }},
			guarded(pol(2, ext, nil), KeptBack)}},
	} {
		d, _ := asked(nil, c.ps...)
		if g := d.goes(t, "203.0.113.9"); g != c.want {
			t.Errorf("%s: policy %d, want %d", c.what, g, c.want)
		}
		d.cfg.Load().Ask = nil
		if g := d.goes(t, "203.0.113.9"); g != c.want {
			t.Errorf("%s, nobody to ask: policy %d, want %d", c.what, g, c.want)
		}
	}
}

// A later policy blocks the site, which the firewall may not know yet: until
// then it is the more protected way too.
func TestExtensionFailsBeforeDrop(t *testing.T) {
	for _, c := range []struct {
		what        string
		first, then Guard
		whole       bool
		want        int
	}{
		{"all of a device, not protected", KeptBack, Open, true, 1},
		{"all of a device, better protected", Tunnel, KeptBack, true, 0},
		{"some sites", Tunnel, KeptBack, false, 1},
		{"nothing is protected", Open, Open, true, 0},
	} {
		first, then := pol(1, []string{"extension:gone"}, nil), pol(2, []string{"drop:example.com"}, nil)
		first.Guard, then.Guard, then.Whole = c.first, c.then, c.whole
		d, _ := asked(nil, first, then)
		d.lookedUp("203.0.113.1", "example.com")
		if got := d.goes(t, "203.0.113.1"); got != c.want {
			t.Errorf("%s: policy %d, want %d", c.what, got, c.want)
		}
	}
	// What the firewall would do until then, as without the drop: rule.
	holds := func(yes bool) func(netip.Addr, string, netip.Addr, bool) bool {
		return func(netip.Addr, string, netip.Addr, bool) bool { return yes }
	}
	drop := []string{"drop:example.com"}
	both := append(drop, "example.org")
	for _, c := range []struct {
		what string
		then Policy
		want int
	}{
		{"one that remembers and does not hold it", Policy{Rules: pol(2, both, nil).Rules, Remembers: true, Holds: holds(false)}, 1},
		{"one that remembers and holds it", Policy{Rules: pol(2, drop, nil).Rules, Remembers: true, Holds: holds(true)}, 0},
		{"another site there is routed", Policy{Rules: pol(2, both, nil).Rules}, 0},
	} {
		for _, names := range [][]string{{"example.com", "example.org"}, {"example.org", "example.com"}} {
			first := pol(1, []string{"extension:gone"}, nil)
			first.Guard, c.then.ID, c.then.Guard = Tunnel, 2, KeptBack
			d, _ := asked(nil, first, c.then)
			for _, n := range names {
				d.lookedUp("203.0.113.1", n)
			}
			if got := d.goes(t, "203.0.113.1"); got != c.want {
				t.Errorf("%s, %v: policy %d, want %d", c.what, names, got, c.want)
			}
		}
	}
	// A third policy takes it, and nobody is asked any more.
	first, last := pol(1, []string{"extension:gone"}, nil), pol(4, nil, []string{"0.0.0.0/0"})
	first.Guard, last.Guard = Tunnel, KeptBack
	d, got := asked(nil, first, pol(2, drop, nil), pol(3, []string{"extension:other"}, nil), last)
	d.lookedUp("203.0.113.1", "example.com")
	if g := d.goes(t, "203.0.113.1"); g != 0 || len(*got) != 1 {
		t.Errorf("a later policy protects better: policy %d, asked %d times", g, len(*got))
	}
}

// Waiting for a script holds up nothing else, and new settings count.
func TestExtensionWaits(t *testing.T) {
	d := &Decider{}
	hold := make(chan struct{})
	p := pol(1, []string{"extension:slow"}, nil)
	p.Guard = Tunnel
	c := config(nil, p)
	c.Ask = scripts(func(string, extension.Connection) ruleset.Says {
		<-hold
		return ruleset.Says{Yes: true}
	})
	d.Configure(c)
	v := d.decide(syn("203.0.113.9"), "", 0)
	if v.ask == nil {
		t.Fatal("it did not say that it has to wait")
	}
	done := make(chan verdict)
	go func() { done <- v.ask() }()
	time.Sleep(10 * time.Millisecond)
	d.Pause()
	close(hold)
	time.Sleep(10 * time.Millisecond)
	other := *c
	other.Policies = []Policy{p}
	other.Policies[0].Mark = 0x00050000
	d.Configure(&other)
	if v := <-done; v.own || v.mark != other.Policies[0].Mark {
		t.Errorf("not by the new settings: %+v", v)
	}
	d.Pause()
	if v := d.decide(syn("203.0.113.9"), "", 0); v.ask == nil {
		t.Errorf("settings change, and it did not wait: %+v", v)
	} else {
		d.Stop()
		if v := v.ask(); !v.own {
			t.Errorf("turned off: %+v", v)
		}
	}
	d.Configure(c)
	var all []verdict
	for range asksEach {
		all = append(all, d.decide(syn("203.0.113.9"), "", 0))
	}
	if v := d.decide(syn("203.0.113.9"), "", 0); v.ask != nil || v.own || v.mark != p.Mark {
		t.Errorf("one too many: %+v", v)
	}
	for _, v := range all {
		v.ask()
	}
	if d.waits != 0 || len(d.asking) != 0 {
		t.Errorf("%d are still waiting: %v", d.waits, d.asking)
	}
}

// Rules that remember are the firewall's, but nobody else asks a script.
func TestExtensionAmongRulesThatRemember(t *testing.T) {
	all := []string{"0.0.0.0/0"}
	mem := func(p Policy, holds bool) Policy {
		if len(p.Rules.Extensions()) > 0 {
			p.Scripts = ruleset.Compile("", []string{"extension:" + p.Rules.Extensions()[0]}, nil, nil, nil)
		}
		p.Remembers, p.Holds = true, func(netip.Addr, string, netip.Addr, bool) bool { return holds }
		return p
	}
	says := map[string]ruleset.Says{"yes": {Yes: true}, "no": {}, "stop": {Block: true}}
	for _, c := range []struct {
		what  string
		want  int
		asked int
		ps    []Policy
	}{
		{"its own yes", 1, 1, []Policy{mem(pol(1, []string{"session:a.example", "extension:yes"}, nil), false)}},
		{"its own block", blocked, 1, []Policy{mem(pol(1, []string{"extension:stop"}, nil), false)}},
		{"it holds the connection", 0, 0, []Policy{mem(pol(1, []string{"extension:stop"}, nil), true)}},
		{"a later one", 2, 1, []Policy{mem(pol(1, []string{"session:a.example"}, nil), false), pol(2, []string{"extension:yes"}, nil)}},
		{"a later one, held before", 0, 0, []Policy{mem(pol(1, []string{"session:a.example"}, nil), true), pol(2, []string{"extension:stop"}, nil)}},
		{"no, and a plain rule after it", 0, 1, []Policy{mem(pol(1, []string{"extension:no"}, nil), false), pol(2, nil, all)}},
		{"a name another device looked up", blocked, 1, []Policy{mem(pol(1, []string{"session:a.example", "drop[ttl=1m]:b.example", "extension:stop"}, nil), false)}},
		{"the same in an earlier policy", blocked, 1, []Policy{mem(pol(1, []string{"session:a.example", "route:b.example"}, nil), false), pol(2, []string{"extension:stop"}, nil)}},
		{"none asks", 0, 0, []Policy{mem(pol(1, []string{"session:a.example"}, nil), false), pol(2, nil, all)}},
	} {
		d, got := asked(says, c.ps...)
		d.lookedUp("203.0.113.9", "a.example")
		d.lookedUp("203.0.113.9", "b.example")
		if g := d.goes(t, "203.0.113.9"); g != c.want || len(*got) != c.asked {
			t.Errorf("%s: policy %d, asked %d times; want %d, %d", c.what, g, len(*got), c.want, c.asked)
		}
	}
}

// Packets that another queue lets go on come here.
func TestAfter(t *testing.T) {
	d, _ := asked(map[string]ruleset.Says{"stop": {Block: true}}, pol(1, []string{"extension:stop"}, nil))
	a := &After{D: d}
	next := func(raw []byte) any {
		a.Note(7, raw, "", 0)
		v, _ := a.m.LoadAndDelete(uint32(7))
		return v
	}
	if f := next(syn("203.0.113.9")); f == nil || !f.(func() verdict)().drop {
		t.Error("the script was not asked")
	}
	d.last.Load().Not = func(_, dst netip.Addr, _ []byte) bool { return dst.String() == "203.0.113.9" }
	if f := next(syn("203.0.113.9")); f == nil || !f.(func() verdict)().own {
		t.Error("one that is not decided here")
	}
	a.Note(8, syn("203.0.113.9"), "", 0)
	a.Drop(8)
	if a.Accept(8, nil) {
		t.Error("a dropped packet is still known")
	}
	d.Configure(config(nil, pol(1, nil, []string{"0.0.0.0/0"})))
	if next(syn("203.0.113.9")) != nil || (&After{}).Accept(1, nil) {
		t.Error("without extensions the other queue decides")
	}
}

// A name that the policy leaves out, looked up for another site at the same
// address, does not keep the script from being asked.
func TestExtensionAndLeftOutName(t *testing.T) {
	rules := []string{"!b.example # not this", "extension:stop"}
	p := pol(1, rules, nil)
	p.Scripts = ruleset.Compile("", rules, nil, nil, nil)
	d, got := asked(map[string]ruleset.Says{"stop": {Block: true}}, p)
	d.lookedUp("203.0.113.9", "a.example")
	d.lookedUp("203.0.113.9", "b.example")
	d.lookedUp("203.0.113.8", "b.example")
	if g := d.goes(t, "203.0.113.9"); g != blocked || len(*got) != 1 || !slices.Equal((*got)[0].Names, []string{"a.example"}) {
		t.Errorf("went %d, asked about %+v", g, *got)
	}
	if g := d.goes(t, "203.0.113.8"); g != 0 || len(*got) != 1 {
		t.Errorf("left out, and went %d", g)
	}
}

// The new settings have no scripts, and cannot be put in force.
func TestExtensionGone(t *testing.T) {
	d, _ := asked(nil, pol(1, []string{"extension:x"}, nil))
	d.Pause()
	v := d.decide(syn("203.0.113.9"), "", 0)
	if v.ask == nil {
		t.Fatal("it does not wait for the new settings")
	}
	d.AsksNobody()
	if v := v.ask(); !v.own {
		t.Errorf("%+v", v)
	}
	if v := d.decide(syn("203.0.113.9"), "", 0); !v.own {
		t.Errorf("%+v", v)
	}
}
