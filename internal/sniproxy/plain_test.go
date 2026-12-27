package sniproxy

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake/internal/mitm"
)

// http:// pages: the list that counts is that of the policy that took the
// connection, or the one for no policy, and nothing is routed by the Host.
func TestPlain(t *testing.T) {
	f := &fakeMITM{take: true, lists: map[int][]string{0: {"free.test", "www.example.com"}, 7: {"www.example.com"}, mitm.ListOf(7, "new.test"): {"old.test"}}}
	p, marks := mitmHarness(t, f)
	p.origDst = func(*net.TCPConn) (netip.AddrPort, error) { return netip.MustParseAddrPort("203.0.113.9:80"), nil }
	claimed := false
	p.Claimed = func(netip.Addr, netip.Addr) (Policy, bool) { return Policy{ID: 7, Mark: 0x70000}, claimed }
	p.Leads = func(_ netip.Addr, _, name string) (int, string, mitm.DNS, bool) {
		if name != "old.test" {
			return 0, "", mitm.DNS{}, false
		}
		return 7, "new.test", mitm.DNS{}, true
	}
	p.kernel.Store(&[]Policy{{ID: 7, Name: "p", Set: match.MustCompile([]string{"example.com"})}})
	for _, c := range []struct {
		target, host string
		claimed      bool
		taken        bool
		to           string
		mark         uint32
	}{
		{target: "/", host: "free.test", taken: true},
		{target: "http://free.test/", host: "free.test"},
		{target: "/", host: "www.example.com"}, // a policy's site, which it has not taken
		{target: "/", host: "other.test"},
		{target: "/", host: "old.test"}, // looked up elsewhere: at its own address
		{target: "/", host: "old.test", claimed: true, taken: true, to: "new.test", mark: 0x70000},
		{target: "/", host: "www.example.com", claimed: true, taken: true, mark: 0x70000},
		{target: "/", host: "free.test", claimed: true, mark: 0x70000},
	} {
		claimed, f.reqs = c.claimed, nil
		said := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\n\r\n", c.target, c.host)
		want := said // the site echoes
		if c.taken {
			want = "TAKEN"
		}
		if got := sendTo(t, p, []byte(said)); !strings.HasPrefix(string(got), want) {
			t.Errorf("%+v: got %q", c, got)
		}
		if m := <-marks; m != c.mark {
			t.Errorf("%+v: mark %x", c, m)
		}
		if c.taken && (len(f.reqs) != 1 || f.reqs[0].To != c.to || f.reqs[0].Name != c.host) {
			t.Errorf("%+v: %+v", c, f.reqs)
		}
	}
	// No HTTP: relayed at once.
	claimed = true
	start := time.Now()
	if got := sendTo(t, p, []byte("\x00\x01hello")); string(got) != "\x00\x01hello" || time.Since(start) > 3*time.Second {
		t.Errorf("%q after %v", got, time.Since(start))
	}
}
