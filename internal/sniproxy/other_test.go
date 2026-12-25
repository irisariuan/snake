package sniproxy

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/match"
)

// Requests to first.test that a rewrite: line leads to second.test go by the
// policy of first.test, if that has a tunnel, and never past what protects or
// blocks second.test for the device.
func TestOther(t *testing.T) {
	p, marks := mitmHarness(t, &fakeMITM{})
	client, dst := netip.MustParseAddr("192.168.52.9"), netip.MustParseAddrPort("203.0.113.9:443")
	site, home := netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("192.168.1.1")
	const none = 1
	lookedUp, during := uint32(none), func() {}
	p.lookupV4 = func(_ context.Context, pol Policy, name string) ([]netip.Addr, error) {
		lookedUp = pol.Mark
		during()
		if name == "home.test" {
			return []netip.Addr{home}, nil
		}
		return []netip.Addr{site}, nil
	}
	claims := func(takes, blocks string) func(netip.Addr, netip.Addr) (bool, bool, error) {
		return func(_, a netip.Addr) (bool, bool, error) {
			return strings.Contains(takes, a.String()), blocks == a.String(), nil
		}
	}
	pol := func(id, guard int, rules ...string) Policy {
		return Policy{ID: id, Name: "p" + string(rune('0'+id)), Mark: uint32(id) << 16, Guard: guard, Set: match.MustCompile(rules), Claims: claims("", "")}
	}
	// The first site's: open (its tunnel does not work), with a tunnel, with a
	// kill switch.
	open, tunnel, kept := pol(1, 0, "first.test"), pol(2, 1, "first.test"), pol(3, 2, "first.test")
	own, ownKept := pol(4, 1, "second.test"), pol(5, 2, "second.test")
	byAddr := pol(6, 2)
	byAddr.Claims = claims(site.String(), "")
	addrOpen := pol(6, 0)
	addrOpen.Claims = byAddr.Claims
	p.v4Cache = map[string]v4CacheEntry{"0 alias.test": {names: []string{"carrier.test"}}, "6 alias.test": {names: []string{"carrier.test"}}, "3 alias.test": {names: []string{"carrier.test"}}}
	whole := pol(7, 1)
	whole.Whole, whole.Claims = true, claims(site.String()+dst.Addr().String(), "")
	blocksAddr := pol(8, 1)
	blocksAddr.Claims = claims("", site.String())
	elsewhere := pol(9, 1, "drop:second.test")
	elsewhere.Nets = []netip.Prefix{netip.MustParsePrefix("192.168.77.0/24")}
	unsure := pol(9, 2)
	unsure.Script = func(name string, _ netip.Addr) (bool, bool) { return name == "second.test", false }
	for _, c := range []struct {
		name   string
		taker  int
		site   string
		pols   []Policy
		mark   uint32
		lookup uint32
		err    string
	}{
		{"no policy", 0, "second.test", []Policy{}, 0, 0, ""},
		{"the first site's tunnel", 0, "second.test", []Policy{tunnel, own}, 0x20000, 0x20000, ""},
		{"its kill switch", 0, "second.test", []Policy{ownKept, kept}, 0x30000, 0x30000, ""},
		{"it has no tunnel now", 0, "second.test", []Policy{open}, 0, 0, ""},
		{"nor has it, but the other site's has", 0, "second.test", []Policy{open, own}, 0x40000, 0x40000, ""},
		{"only the other site's has a kill switch", 0, "second.test", []Policy{tunnel, ownKept}, 0x50000, 0x50000, ""},
		{"the other site's by address", 0, "second.test", []Policy{open, byAddr}, 0x60000, 0, ""},
		{"all of the device", 0, "second.test", []Policy{whole}, 0x70000, 0x70000, ""},
		{"an extension may want it", 0, "second.test", []Policy{unsure}, 0x90000, 0x90000, ""},
		{"taken another way", 3, "second.test", []Policy{pol(3, 2)}, 0x30000, 0x30000, ""},
		{"taken, and not by the first in order", 3, "second.test", []Policy{tunnel, pol(3, 2)}, 0x30000, 0x30000, ""},
		{"its policy is gone", 3, "second.test", []Policy{own}, 0, none, "has a policy that is gone"},
		{"an alias", 0, "alias.test", []Policy{pol(5, 2, "carrier.test"), pol(6, 0)}, 0x50000, 0, ""},
		{"an alias, before one that takes the address", 0, "alias.test", []Policy{pol(5, 2, "carrier.test"), addrOpen}, 0x50000, 0, ""},
		{"an alias of a site that is left out", 0, "alias.test", []Policy{pol(6, 2, "!alias.test", "carrier.test")}, 0, 0, ""},
		{"an alias, before one that protects better", 0, "alias.test", []Policy{pol(6, 0, "if:x.test;then:route:carrier.test"), pol(3, 2, "alias.test")}, 0x30000, 0x30000, ""},
		{"a blocked alias", 0, "alias.test", []Policy{kept, pol(5, 2, "drop:carrier.test")}, 0, 0x30000, `"p5" blocks`},
		{"maybe not to be looked up", 0, "second.test", []Policy{kept, pol(8, 1, "if:x.test;then:drop[blockdns=1]:second.test")}, 0, none, `"p8" blocks`},
		{"an alias, of two policies", 0, "alias.test", []Policy{pol(6, 0, "if:x.test;then:route:carrier.test"), pol(5, 2, "carrier.test")}, 0x50000, 0, ""},
		{"an alias that is left out", 0, "alias.test", []Policy{pol(6, 0, "alias.test", "!carrier.test"), pol(5, 2, "alias.test")}, 0x50000, 0x60000, ""},
		{"an alias that is left out, by the only policy", 0, "alias.test", []Policy{pol(6, 2, "alias.test", "!carrier.test")}, 0x60000, 0x60000, ""},
		{"led by a rule that may not count now", 0, "second.test", []Policy{pol(6, 0, "if:x.test;then:route:second.test", "redirect:second.test;to:third.test"), ownKept}, 0, none, "redirect: rule leads"},
		{"a rule that may not count now", 0, "second.test", []Policy{pol(6, 0, "if:x.test;then:route:second.test"), ownKept}, 0x50000, 0x50000, ""},
		{"nor if another rule allows it", 0, "second.test", []Policy{kept, pol(8, 1, "if:x.test;then:drop[blockdns=1]:second.test", "if:y.test;then:route:second.test")}, 0, none, `"p8" blocks`},
		{"nor in the other branch", 0, "second.test", []Policy{kept, pol(8, 1, "if:x.test;then:route:else.test;else:drop[blockdns=1]:second.test")}, 0, none, `"p8" blocks`},
		{"blocked by name", 0, "second.test", []Policy{kept, pol(8, 1, "drop:second.test")}, 0, none, `"p8" blocks`},
		{"blocked by address", 0, "second.test", []Policy{kept, blocksAddr}, 0, 0x30000, `"p8" blocks`},
		{"blocked for another device", 0, "second.test", []Policy{kept, elsewhere}, 0x30000, 0x30000, ""},
		{"led", 0, "second.test", []Policy{pol(8, 1, "second.test", "redirect:second.test;to:third.test")}, 0, none, "redirect: rule leads"},
		{"led, through the tunnel", 0, "second.test", []Policy{tunnel, pol(8, 1, "second.test", "redirect:second.test;to:third.test")}, 0x20000, 0x20000, ""},
		{"at home", 0, "home.test", []Policy{kept}, 0, 0x30000, "at home"},
		{"an address", 0, site.String(), []Policy{kept}, 0x30000, none, ""},
		{"a blocked address", 0, site.String(), []Policy{kept, blocksAddr}, 0, none, `"p8" blocks`},
	} {
		if err := p.Configure(Config{Kernel: c.pols}); err != nil {
			t.Fatal(err)
		}
		if p.MayReach = nil; p.otherWay(client, "", dst, "first.test", decision{}) != nil {
			t.Fatal("a way to anywhere")
		}
		p.MayReach = func(a netip.Addr) error {
			if a == home {
				return errors.New("at home")
			}
			return nil
		}
		lookedUp = none
		way := p.otherWay(client, "", dst, "first.test", decision{pol: Policy{ID: c.taker}, routed: c.taker != 0})(c.site)
		conn, err := way.Dial(t.Context())
		if err == nil {
			if n := len(p.Stats().OpenByPolicy); n != min(1, int(c.mark)) {
				t.Errorf("%s: %d policies in use", c.name, n)
			}
			_ = conn.Close()
			if m := <-marks; m != c.mark || c.err != "" {
				t.Errorf("%s: mark %#x", c.name, m)
			}
		} else if c.err == "" || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s: %v", c.name, err)
		}
		if lookedUp != c.lookup || len(marks) != 0 || len(p.Stats().OpenByPolicy) != 0 {
			t.Errorf("%s: looked up by %#x, %d connections, %v in use", c.name, lookedUp, len(marks), p.Stats().OpenByPolicy)
		}
		if _, err := way.DNS(); (err != nil) != (c.lookup == none && c.site == "second.test") {
			t.Errorf("%s: its resolver: %v", c.name, err)
		}
	}
	// The rules change during the lookup: from the start by those of now.
	if err := p.Configure(Config{Kernel: []Policy{tunnel}}); err != nil {
		t.Fatal(err)
	}
	during = func() {
		during = func() {}
		if err := p.Configure(Config{Kernel: []Policy{kept}}); err != nil {
			t.Error(err)
		}
	}
	conn, err := p.otherWay(client, "", dst, "first.test", decision{})("second.test").Dial(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if m := <-marks; m != 0x30000 || len(marks) != 0 {
		t.Errorf("after the change: %#x", m)
	}
	// Not once Snake stops, on a connection that goes on.
	way := p.otherWay(client, "", dst, "first.test", decision{pol: kept, routed: true})("second.test")
	p.EndErrands()
	if _, err := way.Dial(t.Context()); !errors.Is(err, errNotRouted) {
		t.Errorf("stopped: %v", err)
	}
	if _, err := way.DNS(); !errors.Is(err, errNotRouted) {
		t.Errorf("stopped: its resolver: %v", err)
	}
}
