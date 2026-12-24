package sniproxy

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/match"
)

// A request that is sent again goes as a new connection of the device would:
// by the kernel's policies first, then by the site's name, and never past a
// policy that blocks it.
func TestAgain(t *testing.T) {
	p, marks := mitmHarness(t, &fakeMITM{})
	client, dst := netip.MustParseAddr("192.168.52.9"), netip.MustParseAddrPort("203.0.113.9:443")
	pols := []Policy{{ID: 7, Name: "p", Set: match.MustCompile([]string{"example.com", "drop:bad.test"}), Mark: 0x70000, Set4: "SNK_7_d4"}}
	kernel := func(ks ...Policy) {
		t.Helper()
		if err := p.Configure(Config{Policies: pols, Kernel: ks}); err != nil {
			t.Fatal(err)
		}
	}
	says := func(takes, blocks bool) func(netip.Addr, netip.Addr) (bool, bool) {
		return func(c, d netip.Addr) (bool, bool) {
			if c != client || d != dst.Addr() {
				t.Errorf("asked for %s to %s", c, d)
			}
			return takes, blocks
		}
	}
	mark := func(name string) uint32 {
		t.Helper()
		r, err := p.Again(client, dst, name)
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
	blocked := func(name, by string) {
		t.Helper()
		if _, err := p.Again(client, dst, name); err == nil || !strings.Contains(err.Error(), `"`+by+`" blocks`) {
			t.Errorf("%s: %v", name, err)
		}
	}
	kernel()
	if m := mark("www.example.com"); m != 0x70000 {
		t.Errorf("mark %#x", m)
	}
	if m := mark("else.test"); m != 0 {
		t.Errorf("mark %#x", m)
	}
	blocked("bad.test", "p")

	// The whole device goes through another policy now: not past its tunnel,
	// and what the names say does not count.
	whole := Policy{ID: 9, Name: "whole", Mark: 0x90000, Claims: says(true, false)}
	kernel(Policy{ID: 8, Name: "none", Mark: 0x80000, Claims: says(false, false)}, whole, Policy{ID: 10, Name: "later", Mark: 0xa0000, Claims: says(true, false)})
	if a, b := mark("else.test"), mark("www.example.com"); a != 0x90000 || b != 0x90000 {
		t.Errorf("marks %#x %#x", a, b)
	}
	blocked("bad.test", "p")
	kernel(whole, Policy{ID: 8, Name: "drops", Claims: says(false, true)})
	blocked("else.test", "drops")
	// Not for this device.
	whole.Nets = []netip.Prefix{netip.MustParsePrefix("192.168.60.0/24")}
	kernel(whole)
	if m := mark("else.test"); m != 0 {
		t.Errorf("mark %#x", m)
	}
}
