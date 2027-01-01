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
	note := func(policy int, client, addr netip.Addr, to string, port int, at time.Time) string {
		t.Helper()
		var cs []netip.Addr
		if client.IsValid() {
			cs = []netip.Addr{client}
		}
		tell, err := m.note(policy, cs, "", []netip.Addr{addr}, to, port, at)
		if err != nil {
			return err.Error()
		}
		if tell {
			m.done = m.seen
			return "tell"
		}
		return ""
	}
	is := func(got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	is(note(4, a, x, "x.example", 8443, now), errMoveRule.Error())
	m.configure([]netfilter.PolicyState{st, pick})
	is(note(4, a, x, "x.example", 8443, now), errMoveApply.Error())
	m.applied()
	is(note(5, a, x, "z.example", 0, now), "")
	is(note(4, a, x, "x.example", 8443, now), "tell")
	is(note(4, netip.Addr{}, y, "y.example", 9000, now), "tell")
	is(note(4, a, x, "x.example", 8443, now), "")
	is(note(4, a, x, "x.example", 9000, now), errMoveRule.Error()) // one that began by older rules
	// A family that could not be written does not hold up the other, nor a rule without a port.
	m.seen[1]++
	is(note(4, a, x, "x.example", 8443, now), "")
	is(note(5, netip.Addr{}, y, "z.example", 0, now), "")
	is(note(4, netip.Addr{}, y, "y.example", 9000, now), "tell")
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
	is(note(4, a, x, "y.example", 9000, now), "tell")
	if m.port(4, a, x) != 9000 {
		t.Error("not the last one")
	}
	is(note(5, a, x, "z.example", 0, now), "tell")
	if m.port(4, a, x) != 0 {
		t.Error("still moved")
	}
	// While an apply writes what was, a lookup waits for it.
	note(4, a, x, "x.example", 8443, now)
	m.hold()
	if tell, _ := m.note(4, []netip.Addr{a}, "", []netip.Addr{x}, "x.example", 8443, now); !tell || m.write.TryLock() {
		t.Error("does not wait")
	}
	m.done = m.seen
	m.release()
	is(note(4, a, x, "x.example", 8443, now), "")
	// Ports that are gone, devices that are gone, and time end what was noted.
	note(4, a, x, "x.example", 8443, now)
	note(4, b, x, "x.example", 8443, now)
	st.Policy.Ports = map[string]int{"x.example": 8443}
	st.Clients = []string{"192.168.1.2", "192.168.1.9"}
	m.configure([]netfilter.PolicyState{st})
	if m.port(4, a, x) != 8443 || m.port(4, b, x) != 0 || m.port(4, b, y) != 0 {
		t.Error("after a change of the ports and devices")
	}
	m.done = m.seen
	if m.sweep(now.Add(moveLife-time.Second)) || !m.sweep(now.Add(moveLife)) || len(m.m) > 0 {
		t.Error("after its time")
	}
	// There is a limit, and the oldest go.
	next := netip.MustParseAddr("10.0.0.0")
	for i := range 3 * movesMax {
		next = next.Next()
		note(4, next, x, "x.example", 8443, now.Add(time.Duration(i)))
	}
	if len(m.m) > movesMax || m.port(4, next, x) != 8443 {
		t.Error(len(m.m))
	}
}
