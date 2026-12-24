package decide

import (
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"net/netip"

	"github.com/irisariuan/snake-core/shared/extension"
	"github.com/irisariuan/snake-core/shared/ruleset"
)

// asked is a Decider whose extensions answer with what is in says, by name.
func asked(says map[string]ruleset.Says, ps ...Policy) (*Decider, *[]extension.Connection) {
	var mu sync.Mutex
	got := &[]extension.Connection{}
	d := &Decider{}
	d.Configure(&Config{Policies: ps, Mask: 0xc0ff0000,
		Ask: func(name string, c extension.Connection) ruleset.Says {
			mu.Lock()
			defer mu.Unlock()
			*got = append(*got, c)
			if s, ok := says[strings.ToLower(name)]; ok {
				return s
			}
			return ruleset.Says{Failed: true}
		},
		Device: func(c netip.Addr, _ string) string { return "device " + c.String() }})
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
		{"a policy that remembers after it", 0, []Policy{guarded(pol(1, ext, nil), Tunnel), {ID: 2, Rules: pol(2, nil, all).Rules, Remembers: true}}},
		{"the firewall holds it for an earlier one", 0, []Policy{{ID: 1, Rules: pol(1, []string{"a.example"}, nil).Rules, Holds: func(_, _ netip.Addr, _ bool) bool { return true }},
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

// Waiting for a script holds up nothing else, and new settings count.
func TestExtensionWaits(t *testing.T) {
	d := &Decider{}
	hold := make(chan struct{})
	p := pol(1, []string{"extension:slow"}, nil)
	p.Guard = Tunnel
	c := &Config{Policies: []Policy{p}, Mask: 0xc0ff0000, Ask: func(string, extension.Connection) ruleset.Says {
		<-hold
		return ruleset.Says{Yes: true}
	}}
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
	if v := <-done; !v.own {
		t.Errorf("a mark of settings that are gone: %+v", v)
	}
	d.Configure(c)
	var all []verdict
	for range asksMax {
		all = append(all, d.decide(syn("203.0.113.9"), "", 0))
	}
	if v := d.decide(syn("203.0.113.9"), "", 0); v.ask != nil || v.own || v.mark != p.Mark {
		t.Errorf("one too many: %+v", v)
	}
	for _, v := range all {
		v.ask()
	}
	if n := d.asking.Load(); n != 0 {
		t.Errorf("%d are still waiting", n)
	}
}
