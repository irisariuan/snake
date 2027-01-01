package engine

import (
	"net/netip"
	"testing"
	"time"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/netfilter"
)

func TestMoves(t *testing.T) {
	a, b, x, y := netip.MustParseAddr("192.168.1.2"), netip.MustParseAddr("192.168.1.3"), netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("2001:db8::1")
	st := netfilter.PolicyState{Policy: config.Policy{ID: 4, Ports: map[string]int{"x.example": 8443, "y.example": 9000}}, Moves: true, Clients: []string{"192.168.1.0/24"}}
	pick := netfilter.PolicyState{Policy: config.Policy{ID: 9, ChoiceOf: 4}}
	var m moves
	now := time.Now()
	if m.note(4, []netip.Addr{a}, []netip.Addr{x}, 8443, now) {
		t.Error("noted for no policy")
	}
	m.configure([]netfilter.PolicyState{st, pick})
	m.done = m.seen
	if m.note(5, []netip.Addr{a}, []netip.Addr{x}, 0, now) {
		t.Error("nothing was to be told")
	}
	if !m.note(4, []netip.Addr{a}, []netip.Addr{x}, 8443, now) || !m.note(4, nil, []netip.Addr{y}, 9000, now) {
		t.Error("the kernel is to be told")
	}
	m.done = m.seen
	if m.note(4, []netip.Addr{a}, []netip.Addr{x}, 8443, now) {
		t.Error("the kernel knows that")
	}
	for _, c := range []struct {
		policy       int
		client, addr netip.Addr
		want         uint16
	}{{4, a, x, 8443}, {0, a, x, 8443}, {4, b, x, 0}, {4, b, y, 9000}, {9, b, y, 9000}, {0, b, y, 0}, {5, b, y, 0}} {
		if got := m.port(c.policy, c.client, c.addr); got != c.want {
			t.Errorf("%+v: %d", c, got)
		}
	}
	if r := m.rules(false); len(r) != 1 || r[0].Client != a || r[0].Port != 8443 {
		t.Error(r)
	}
	if r := m.rules(true); len(r) != 1 || r[0].Client.IsValid() || len(r[0].Policies) != 2 {
		t.Error(r)
	}
	// The last lookup counts, also one by a rule without a port.
	m.note(4, []netip.Addr{a}, []netip.Addr{x}, 9000, now)
	if m.port(4, a, x) != 9000 {
		t.Error("not the last one")
	}
	m.note(5, []netip.Addr{a}, []netip.Addr{x}, 0, now)
	if m.port(4, a, x) != 0 {
		t.Error("still moved")
	}
	// Other devices or ports end what was noted.
	m.note(4, []netip.Addr{a}, []netip.Addr{x}, 8443, now)
	st.Policy.Ports = map[string]int{"x.example": 8443}
	m.configure([]netfilter.PolicyState{st})
	if m.port(4, a, x) != 8443 || m.port(4, b, y) != 0 {
		t.Error("after a change of the ports")
	}
	st.Clients = []string{"192.168.1.9"}
	if m.configure([]netfilter.PolicyState{st}); m.port(4, a, x) != 0 {
		t.Error("after a change of the devices")
	}
	// There is a limit, and the oldest go.
	next := netip.MustParseAddr("10.0.0.0")
	for i := range 3 * movesMax {
		next = next.Next()
		m.note(4, []netip.Addr{next}, []netip.Addr{x}, 8443, now.Add(time.Duration(i)))
	}
	if len(m.m) > movesMax || m.port(4, next, x) != 8443 {
		t.Error(len(m.m))
	}
}
