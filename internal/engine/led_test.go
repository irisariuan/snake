package engine

import (
	"maps"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/dnsinspect"
	"github.com/irisariuan/snake/internal/mitm"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/sniproxy"
)

// Interception goes by the device's address: a device gets IPv4 addresses alone
// where the site has any, and with the others all its own IPv6 ones count.
func TestLedFamilies(t *testing.T) {
	e, rec := lookupEngine(t)
	e.daemon = true
	if err := e.mitm.Configure(mitm.Config{Enabled: true, Lists: map[int][]string{1: {"old.example"}}, MaxConns: 9, Plain: true, Policies: map[int]bool{1: true}}); err != nil {
		t.Fatal(err)
	}
	e.neighbors = func() ([]sniproxy.Neighbor, error) {
		return []sniproxy.Neighbor{{IP: netip.MustParseAddr("192.168.1.5"), MAC: "a"}, {IP: netip.MustParseAddr("2001:db8::5"), MAC: "a"},
			{IP: netip.MustParseAddr("fe80::5"), MAC: "a"}, {IP: netip.MustParseAddr("2001:db8::6"), MAC: "b"}}, nil
	}
	st := netfilter.PolicyState{Policy: e.cfg.Policies[0], ActiveTunnel: "wgc1", IPv6Mode: netfilter.V6Route, Led: true}
	e.syncLed(e.ledPolicies(e.cfg, []netfilter.PolicyState{st}), nil)
	e.dns.SetRules([]dnsinspect.Rules{{ID: 1, Set: e.domainSet(st.Policy), Set4: "SNK_1_d4", Set6: "SNK_1_d6"}})
	const v4, v6 = "203.0.113.1", "2001:db8:1::1"
	for _, c := range []struct {
		what, client, name string
		has4, has6, ask6   bool
		want, pair         string // the answer, and the address noted with it
	}{
		{"IPv4 of both", "192.168.1.5", "old.example", true, true, false, v4, "192.168.1.5"},
		{"IPv6 of both, asked over IPv4", "192.168.1.5", "old.example", true, true, true, "", ""},
		{"IPv6 alone, asked over IPv4", "192.168.1.5", "old.example", false, true, true, v6, "2001:db8::5"},
		{"IPv4 of both, asked over IPv6", "fe80::5", "old.example", true, true, false, v4, "192.168.1.5"},
		{"IPv6 of both, asked over IPv6", "fe80::5", "old.example", true, true, true, "", ""},
		{"IPv6 alone, asked over IPv6", "fe80::5", "old.example", false, true, true, v6, "2001:db8::5"},
		{"IPv6 of both, IPv4 not known", "2001:db8::6", "old.example", true, true, true, v6, "2001:db8::6"},
		{"not intercepted", "192.168.1.5", "free.example", true, true, true, v6, ""},
	} {
		l := e.newLeader(e.cfg, st)
		for six, ip := range map[bool]string{false: v4, true: v6} {
			r := &lead{done: make(chan struct{}), exp: time.Now().Add(time.Hour)}
			close(r.done)
			if !six && c.has4 || six && c.has6 {
				r.ans = dnsinspect.Answer{IPs: []net.IP{net.ParseIP(ip)}}
			}
			l.m[leadKey{"new.example", six}] = r
		}
		rec.Commands = nil
		e.led.m = nil
		got, _, err := l.lead(c.client, "redirect:old.example;to:new.example", c.name, "new.example", c.ask6)
		if err != nil {
			t.Fatal(err)
		}
		s := ""
		if len(got) > 0 {
			s = got[0].String()
		}
		if s != c.want {
			t.Errorf("%s: answered %q, want %q", c.what, s, c.want)
		}
		if c.pair == "" {
			if len(e.led.m) != 0 || strings.Contains(rec.Joined(), "_m") {
				t.Errorf("%s: noted %v", c.what, e.led.m)
			}
			continue
		}
		p, ok := e.ledClaimed(netip.MustParseAddr(c.pair), got[0])
		if !ok || p.ID != 1 || p.Mark != e.cfg.Settings.PolicyMark(1) || len(e.led.m) != 1 || !strings.Contains(rec.Joined(), c.pair+",tcp:443,"+s) || !strings.Contains(rec.Joined(), c.pair+",udp:443,"+s) {
			t.Errorf("%s: noted %v, wrote\n%s", c.what, e.led.m, rec.Joined())
		}
	}
}

// A link-local address is in no network that interception is on for: the
// device's others count.
func TestLedWantsByNetwork(t *testing.T) {
	e, _ := lookupEngine(t)
	e.daemon = true
	if err := e.mitm.Configure(mitm.Config{Enabled: true, Lists: map[int][]string{1: {"old.example"}}, MaxConns: 9, Plain: true, Nets: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}}); err != nil {
		t.Fatal(err)
	}
	e.neighbors = func() ([]sniproxy.Neighbor, error) {
		return []sniproxy.Neighbor{{IP: netip.MustParseAddr("192.168.1.5"), MAC: "a"}, {IP: netip.MustParseAddr("fe80::5"), MAC: "a"}, {IP: netip.MustParseAddr("fe80::6"), MAC: "b"}}, nil
	}
	st := netfilter.PolicyState{Policy: e.cfg.Policies[0], Led: true}
	for from, want := range map[string]bool{"192.168.1.5": true, "fe80::5": true, "fe80::6": false, "192.168.2.5": false} {
		if got := e.ledWants(st, netip.MustParseAddr(from), "old.example", "new.example"); got != want {
			t.Errorf("%s: %v", from, got)
		}
	}
	// A site that the policy opens by itself.
	if err := e.mitm.Configure(mitm.Config{Enabled: true, Lists: map[int][]string{-1: {"old.example"}}, MaxConns: 9, Plain: true, Router: true}); err != nil {
		t.Fatal(err)
	}
	a := netip.MustParseAddr("192.168.1.5")
	if !e.ledWants(st, a, "old.example", "new.example") || e.ledWants(st, a, "old.example", "203.0.113.9") || e.ledWants(st, a, "other.example", "new.example") || e.mitm.Wants(a, nil, 1, "old.example") {
		t.Error("a site that is opened by itself")
	}
}

func TestLedPairs(t *testing.T) {
	e, rec := lookupEngine(t)
	e.daemon = true
	e.cfg.Policies[0].Domains = []string{"redirect:old.example;to:new.example"}
	e.rt = e.cfg.Runtime()
	st := netfilter.PolicyState{Policy: e.rt.Policies[0], Led: true, Clients: []string{"192.168.1.5"}}
	k := ledPair{netip.MustParseAddr("192.168.1.5"), netip.MustParseAddr("203.0.113.1")}
	now := time.Now()
	left := func() time.Duration { return e.led.m[k][1].Sub(now) }
	sync := func(sts ...netfilter.PolicyState) {
		rec.Commands = nil
		e.syncLed(e.ledPolicies(e.cfg, sts), sts)
	}
	note := func(sts netfilter.PolicyState) {
		e.newLeader(e.cfg, sts).noteLed([]netip.Addr{k.client}, []netip.Addr{k.dst})
	}

	sync(st)
	note(st)
	if sync(st); left() < time.Hour || strings.Contains(rec.Joined(), "flush") {
		t.Errorf("nothing changed, and %v are left:\n%s", left(), rec.Joined())
	}
	// Other devices: the pairs end, but not for what is on its way here.
	other := st
	other.Clients = []string{"192.168.1.6"}
	if sync(other); left() > ledGrace+time.Second || !strings.Contains(rec.Joined(), "ipset flush SNK_1_m4") {
		t.Errorf("another device: %v are left:\n%s", left(), rec.Joined())
	}
	if _, ok := e.ledClaimed(k.client, k.dst); !ok {
		t.Error("ended at once")
	}
	e.led.m = nil
	if note(st); len(e.led.m) != 0 { // a lookup that began before the change
		t.Error("noted for the policy as it was")
	}
	// The kernel still sends them here: they count.
	sync(st)
	note(st)
	rec.Fail = map[string]bool{"ipset flush": true}
	if sync(); left() < time.Hour {
		t.Errorf("not flushed, and %v are left", left())
	}
	rec.Fail = nil
	if p, ok := e.ledClaimed(k.client, k.dst); !ok || p.ID != 1 {
		t.Error("the policy is not known any more")
	}
	if sync(); left() > ledGrace+time.Second {
		t.Errorf("the policy is gone: %v are left", left())
	}
	if e.led.settled(); len(e.led.m)+len(e.led.pols) != 0 {
		t.Errorf("left: %v %v", e.led.m, e.led.pols)
	}
	// A flush that fails is done by the next apply; nothing is noted until then.
	sync(st)
	note(st)
	rec.Fail = map[string]bool{"ipset flush": true}
	sync(other)
	e.led.m = map[ledPair]map[int]time.Time{k: e.led.m[k]}
	rec.Fail = nil
	rec.Fail = map[string]bool{"ipset flush": true}
	// The device is still the policy's, another one is new: its connections must
	// not come to the proxy, which does not know them any more.
	states := []netfilter.PolicyState{st, {Policy: config.Policy{ID: 2}, Led: true}}
	states[0].Clients = []string{"192.168.1.5", "192.168.1.6"}
	if e.syncLed(e.ledPolicies(e.cfg, states), states) == nil || left() < time.Hour {
		t.Error("the failure is not told, or the pair ended before the new rules")
	}
	if states[0].Led || !states[1].Led {
		t.Errorf("the new rules use the set: %v, those of another policy: %v", states[0].Led, states[1].Led)
	}
	before := maps.Clone(e.led.m[k])
	if e.led.settled(); left() > ledGrace+time.Second {
		t.Errorf("with the new rules %v are left", left())
	}
	e.led.m[k], rec.Fail = before, nil
	if sync(other); left() > ledGrace+time.Second {
		t.Errorf("not tried again: %v are left", left())
	}
	// A drop session for other devices changes nothing.
	sync(st)
	note(st)
	if err := e.AddSessions(1, "192.168.1.7", []string{"203.0.113.1"}, SessionDrop, "x", "new.example", match.Opts{Share: []string{"192.168.1.8"}}); err != nil {
		t.Fatal(err)
	}
	if left() < time.Hour {
		t.Errorf("another device's drop session: %v are left", left())
	}
	// One for a MAC address while the device's is not known may be for it.
	if err := e.AddSessions(1, "192.168.1.7", []string{"203.0.113.2"}, SessionDrop, "x", "new.example", match.Opts{Share: []string{"02:00:00:00:00:09"}}); err != nil {
		t.Fatal(err)
	}
	if !e.dropsFor(ledPair{k.client, netip.MustParseAddr("203.0.113.2")}) {
		t.Error("a shared drop session may be for this device")
	}
	// This one takes the pair out, and keeps it out.
	sync(st)
	note(st)
	rec.Commands = nil
	if err := e.AddSessions(1, "192.168.1.5", []string{"203.0.113.1"}, SessionDrop, "drop[ttl=10m]:new.example", "new.example", match.Opts{}); err != nil {
		t.Fatal(err)
	}
	if left() > ledGrace+time.Second || !strings.Contains(rec.Joined(), "del SNK_1_m4 192.168.1.5,tcp:443,203.0.113.1") {
		t.Errorf("a drop session: %v are left:\n%s", left(), rec.Joined())
	}
	e.led.m = nil
	if note(st); len(e.led.m) != 0 {
		t.Error("noted although it is blocked")
	}
}
