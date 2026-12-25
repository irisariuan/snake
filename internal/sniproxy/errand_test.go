package sniproxy

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/match"
)

// What an extension asks for goes by the policies that name the site, for
// whomever they are, and never past one that blocks it.
func TestErrand(t *testing.T) {
	p, marks := mitmHarness(t, &fakeMITM{})
	site := netip.MustParseAddr("203.0.113.9")
	lookedUp := uint32(0)
	p.lookupV4 = func(_ context.Context, pol Policy, name string) ([]netip.Addr, error) {
		lookedUp = pol.Mark
		if name == "home.test" {
			return []netip.Addr{netip.MustParseAddr("192.168.1.1")}, nil
		}
		return []netip.Addr{site}, nil
	}
	may := func(a netip.Addr) error {
		if a != site {
			return errors.New("at home")
		}
		return nil
	}
	claims := func(takes, blocks bool) func(netip.Addr, netip.Addr) (bool, bool, error) {
		return func(netip.Addr, netip.Addr) (bool, bool, error) { return takes, blocks, nil }
	}
	names := Policy{ID: 7, Name: "names", Mark: 0x70000, Claims: claims(false, false), MACs: map[string]bool{"aa:bb:cc:00:00:01": true},
		Set: match.MustCompile([]string{"example.com", "drop:bad.test", "route:cond.test", "old.test", "redirect:old.test;to:new.test"}),
		Route: func(netip.Addr, netip.Addr, string, string) (string, error) {
			t.Error("a device was asked about")
			return "", nil
		}}
	whole := Policy{ID: 9, Name: "whole", Mark: 0x90000, Whole: true, Claims: claims(true, true)}
	script := func(perhaps, blocks bool) func(string, netip.Addr) (bool, bool) {
		return func(string, netip.Addr) (bool, bool) { return perhaps, blocks }
	}
	kept := Policy{ID: 3, Name: "kept", Mark: 0x30000, Guard: 2, Claims: claims(false, false), Script: script(true, false)}
	open := Policy{ID: 4, Name: "open", Mark: 0x40000, Guard: 1, Claims: claims(false, false), Script: script(true, false)}
	blocks := Policy{ID: 5, Name: "blocks", Claims: claims(false, false), Script: script(false, true)}
	for _, c := range []struct {
		site   string
		pols   []Policy
		mark   uint32
		lookup uint32
		err    string
	}{
		{"www.example.com", []Policy{whole, names}, 0x70000, 0x70000, ""},
		{"cond.test", []Policy{names}, 0x70000, 0x70000, ""},
		{"else.test", []Policy{whole, names}, 0, 0, ""},
		{"else.test", nil, 0, 0, ""},
		{"else.test", []Policy{names, {ID: 2, Mark: 0x20000, Claims: claims(true, false)}}, 0x20000, 0, ""},
		{"bad.test", []Policy{names}, 0, 0, `"names" blocks`},
		{"else.test", []Policy{names, {ID: 2, Name: "drops", Claims: claims(false, true)}}, 0, 0, `"drops" blocks`},
		{"old.test", []Policy{names}, 0, 0x70000, `"names" redirects`},
		{"home.test", nil, 0, 0, "at home"},
		{"else.test", []Policy{open, kept}, 0x30000, 0, ""},
		{"www.example.com", []Policy{names, open}, 0x40000, 0x70000, ""},
		{"www.example.com", []Policy{names, blocks}, 0, 0x70000, `"blocks" blocks`},
	} {
		if err := p.Configure(Config{Kernel: c.pols}); err != nil {
			t.Fatal(err)
		}
		conn, err := p.Errand(t.Context(), c.site, may)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s: %v, not %s", c.site, err, c.err)
			}
		} else if err != nil {
			t.Errorf("%s: %v", c.site, err)
		} else {
			conn.Close()
			if m := <-marks; m != c.mark {
				t.Errorf("%s: mark %#x, not %#x", c.site, m, c.mark)
			}
		}
		if lookedUp != c.lookup {
			t.Errorf("%s: looked up with %#x, not %#x", c.site, lookedUp, c.lookup)
		}
	}
	if len(marks) != 0 {
		t.Error("a connection too many")
	}
	if n := len(p.Stats().OpenByPolicy); n != 0 {
		t.Error("still counted")
	}
	if _, err := (&Proxy{}).Errand(t.Context(), "else.test", may); err == nil {
		t.Error("without any policies in force")
	}
}
