package sniproxy

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/irisariuan/snake-hiss/match"
)

// A request that is sent again goes as a new connection of the device would,
// and never past a policy that blocks it.
func TestAgain(t *testing.T) {
	p, marks := mitmHarness(t, &fakeMITM{})
	const mac = "aa:bb:cc:00:00:01"
	client, dst := netip.MustParseAddr("192.168.52.9"), netip.MustParseAddrPort("203.0.113.9:443")
	kernel := func(ks ...Policy) {
		t.Helper()
		if err := p.Configure(Config{Kernel: ks}); err != nil {
			t.Fatal(err)
		}
	}
	says := func(takes, blocks bool, err error) func(netip.Addr, netip.Addr) (bool, bool, error) {
		return func(c, d netip.Addr) (bool, bool, error) {
			if c != client || d != dst.Addr() {
				t.Errorf("asked for %s to %s", c, d)
			}
			return takes, blocks, err
		}
	}
	mark := func(name, mac string) uint32 {
		t.Helper()
		r, err := p.Again(client, mac, dst, name)
		if err != nil {
			t.Fatal(err)
		}
		c, err := r.Dial(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		r.Done()
		if n := len(p.Stats().OpenByPolicy); n != 0 {
			t.Errorf("%d policies still in use", n)
		}
		return <-marks
	}
	refused := func(name, why string) {
		t.Helper()
		if _, err := p.Again(client, "", dst, name); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// By the rules, also while the address is in no set.
	names := Policy{ID: 7, Name: "names", Mark: 0x70000, Set: match.MustCompile([]string{"example.com", "drop:bad.test", "!skip.example.com"}), Claims: says(false, false, nil)}
	kernel(names)
	if a, b, c := mark("www.example.com", ""), mark("else.test", ""), mark("skip.example.com", ""); a != 0x70000 || b != 0 || c != 0 {
		t.Errorf("marks %#x %#x %#x", a, b, c)
	}
	refused("bad.test", `"names" blocks`)

	// By the address: the first policy counts, and what any blocks is blocked.
	whole := Policy{ID: 9, Name: "whole", Mark: 0x90000, Claims: says(true, false, nil)}
	kernel(whole, names)
	if a, b := mark("else.test", ""), mark("www.example.com", ""); a != 0x90000 || b != 0x90000 {
		t.Errorf("marks %#x %#x", a, b)
	}
	refused("bad.test", `"names" blocks`)
	kernel(whole, Policy{ID: 8, Name: "drops", Claims: says(false, true, nil)})
	refused("else.test", `"drops" blocks`)
	kernel(whole, Policy{ID: 8, Name: "unknown", Claims: says(false, false, errors.New("no answer"))})
	refused("else.test", "no answer")
	led := whole
	led.Leads = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	kernel(led)
	refused("else.test", `"whole" redirects`)

	// Where a lookup leads elsewhere, the address is the old place.
	moved := Policy{ID: 5, Name: "moved", Mark: 0x50000, Set: match.MustCompile([]string{"redirect:old.example.com;to:new.example.org", "if:x.example;then:route:old.example.com"}),
		Claims: says(false, false, nil), Route: func(netip.Addr, netip.Addr, string, string) (string, error) { return "", nil }}
	kernel(moved)
	refused("old.example.com", `"moved" redirects`)

	// By the device's condition; only the first policy with one is asked.
	act, asked := match.ActRoute, 0
	cond := Policy{ID: 6, Name: "cond", Mark: 0x60000, Set: match.MustCompile([]string{"route:example.com"}), Claims: says(false, false, nil),
		Route: func(netip.Addr, netip.Addr, string, string) (string, error) { asked++; return act, nil }}
	if res := cond.Set.MatchAny("example.com"); !res.Route {
		t.Fatalf("%+v", res)
	}
	kernel(cond, cond)
	if m := mark("example.com", ""); m != 0x60000 || asked != 1 {
		t.Errorf("mark %#x, asked %d times", m, asked)
	}
	act = ""
	if m := mark("example.com", ""); m != 0 {
		t.Errorf("mark %#x", m)
	}
	cond.Set = match.MustCompile([]string{"**", "route:example.com"}) // a plain rule beside it
	kernel(cond)
	if m := mark("example.com", ""); m != 0x60000 {
		t.Errorf("mark %#x", m)
	}
	act = match.ActDrop
	refused("example.com", `"cond" blocks`)

	// A device that is not on the network any more is still the one it was.
	whole.MACs = map[string]bool{mac: true}
	kernel(whole)
	if a, b := mark("else.test", mac), mark("else.test", ""); a != 0x90000 || b != 0 {
		t.Errorf("marks %#x %#x", a, b)
	}
	whole.MACs, whole.ExcludeMACs = nil, map[string]bool{mac: true}
	kernel(whole)
	if a, b := mark("else.test", mac), mark("else.test", ""); a != 0 || b != 0x90000 {
		t.Errorf("marks %#x %#x", a, b)
	}
}
