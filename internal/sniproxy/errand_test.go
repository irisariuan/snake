package sniproxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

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
		Set: match.MustCompile([]string{"example.com", "drop:bad.test", "route:cond.test", "drop[ttl=1h]:toggle.test", "if:a.test;then:route:b.test;else:drop:branch.test", "old.test", "redirect:old.test;to:new.test"}),
		Route: func(netip.Addr, netip.Addr, string, string) (string, error) {
			t.Error("a device was asked about")
			return "", nil
		}}
	whole := Policy{ID: 9, Name: "whole", Mark: 0x90000, Whole: true, Claims: claims(true, false)}
	tablet := Policy{ID: 8, Name: "tablet", Mark: 0x80000, Whole: true, Claims: claims(true, false), Set: match.MustCompile([]string{"drop:bad.test", "!fine.bad.test"})}
	tabletNet := Policy{ID: 8, Name: "tablet", Mark: 0x80000, Whole: true, Claims: claims(true, true)}
	script := func(perhaps, blocks bool) func(string, netip.Addr) (bool, bool) {
		return func(string, netip.Addr) (bool, bool) { return perhaps, blocks }
	}
	kept := Policy{ID: 3, Name: "kept", Mark: 0x30000, Guard: 2, Claims: claims(false, false), Script: script(true, false)}
	open := Policy{ID: 4, Name: "open", Mark: 0x40000, Guard: 1, Claims: claims(false, false), Script: script(true, false)}
	blocks := Policy{ID: 5, Name: "blocks", Claims: claims(false, false), Script: script(false, true)}
	const none = 1 // not looked up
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
		{"else.test", []Policy{}, 0, 0, ""},
		{"else.test", nil, 0, none, "nothing is routed"},
		{"toggle.test", []Policy{names}, 0, none, `"names" blocks`},
		{"branch.test", []Policy{names}, 0, none, `"names" blocks`},
		{"bad.test", []Policy{tablet}, 0, none, `"tablet" blocks`},
		{"fine.bad.test", []Policy{tablet}, 0, 0, ""},
		{"else.test", []Policy{tabletNet}, 0, 0, `"tablet" blocks`},
		{"else.test", []Policy{names, {ID: 2, Mark: 0x20000, Claims: claims(true, false)}}, 0x20000, 0, ""},
		{"bad.test", []Policy{names}, 0, none, `"names" blocks`},
		{"else.test", []Policy{names, {ID: 2, Name: "drops", Claims: claims(false, true)}}, 0, 0, `"drops" blocks`},
		{"old.test", []Policy{names}, 0, none, `"names" redirects`},
		{"home.test", []Policy{}, 0, 0, "at home"},
		{"else.test", []Policy{open, kept}, 0x30000, 0x30000, ""},
		{"www.example.com", []Policy{names, open}, 0x40000, 0x40000, ""},
		{"www.example.com", []Policy{names, blocks}, 0, none, `"blocks" blocks`},
	} {
		if err := p.Configure(Config{Kernel: c.pols}); err != nil {
			t.Fatal(err)
		}
		lookedUp = none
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

// What changes during the lookup counts, and what ends ends the request.
func TestErrandMeanwhile(t *testing.T) {
	p, marks := mitmHarness(t, &fakeMITM{})
	site := netip.MustParseAddr("203.0.113.9")
	may := func(netip.Addr) error { return nil }
	set := func(mark uint32) {
		pol := Policy{ID: int(mark >> 16), Mark: mark, Claims: func(netip.Addr, netip.Addr) (bool, bool, error) { return true, false, nil }}
		if err := p.Configure(Config{Kernel: []Policy{pol}}); err != nil {
			t.Error(err)
		}
	}
	during := func() {}
	p.lookupV4 = func(context.Context, Policy, string) ([]netip.Addr, error) {
		f := during
		during = func() {}
		f()
		return []netip.Addr{site}, nil
	}

	set(0x20000)
	during = func() { set(0x30000) }
	c, err := p.Errand(t.Context(), "a.test", may)
	if err != nil {
		t.Fatal(err)
	}
	if m := <-marks; m != 0x30000 {
		t.Errorf("by the old policy: %#x", m)
	}

	// Another name of the site counts too.
	for rule, want := range map[string]string{"drop:cdn.test": "blocks this site", "drop[ttl=1h]:cdn.test": "blocks this site", "cdn.test": ""} {
		if err := p.Configure(Config{Kernel: []Policy{{ID: 5, Name: "cdn", Mark: 0x50000, Set: match.MustCompile([]string{rule}), Claims: func(netip.Addr, netip.Addr) (bool, bool, error) { return false, false, nil }}}}); err != nil {
			t.Fatal(err)
		}
		p.v4Mu.Lock()
		p.v4Cache = map[string]v4CacheEntry{"0 a.test": {names: []string{"cdn.test"}}}
		p.v4Mu.Unlock()
		c, err := p.Errand(t.Context(), "a.test", may)
		if want != "" {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %v", rule, err)
			}
			continue
		}
		if err != nil {
			t.Fatal(rule, err)
		}
		c.Close()
		if m := <-marks; m != 0x50000 {
			t.Errorf("%s: %#x", rule, m)
		}
	}

	// An open connection ends with the policies; what a person sends again
	// still goes by them.
	set(0x20000)
	p.EndErrands()
	if len(p.applicableTo(p.kernel.Load(), site, "")) != 1 {
		t.Error("no policies for devices any more")
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Errorf("still open: %v", err)
	}
	c.Close()

	for name, end := range map[string]func(){"ended": p.EndErrands, "stopped": p.Stop} {
		set(0x20000)
		during = end
		if _, err := p.Errand(t.Context(), "a.test", may); !errors.Is(err, errNotRouted) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := p.Errand(t.Context(), "a.test", may); !errors.Is(err, errNotRouted) {
			t.Errorf("%s, after it: %v", name, err)
		}
	}
	set(0x20000)
	if c, err = p.Errand(t.Context(), "a.test", may); err != nil {
		t.Fatal("not again: ", err)
	}
	c.Close()
	if m := <-marks; m != 0x20000 || len(marks) != 0 {
		t.Errorf("%#x, and %d more", m, len(marks))
	}
}
