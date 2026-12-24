package engine

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake/internal/dnsinspect"
	"github.com/irisariuan/snake/internal/mitm"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/sniproxy"
)

// Interception goes by the device's address: a device gets the site's addresses
// of the family it asks over, and the others only if there are none of those.
func TestLedFamilies(t *testing.T) {
	e, rec := lookupEngine(t)
	e.daemon = true
	if err := e.mitm.Configure(mitm.Config{Enabled: true, Domains: []string{"old.example"}, MaxConns: 9, Plain: true, Policies: map[int]bool{1: true}}); err != nil {
		t.Fatal(err)
	}
	e.neighbors = func() ([]sniproxy.Neighbor, error) {
		return []sniproxy.Neighbor{{IP: netip.MustParseAddr("192.168.1.5"), MAC: "a"}, {IP: netip.MustParseAddr("2001:db8::5"), MAC: "a"},
			{IP: netip.MustParseAddr("fe80::5"), MAC: "a"}, {IP: netip.MustParseAddr("2001:db8::6"), MAC: "b"}}, nil
	}
	st := netfilter.PolicyState{Policy: e.cfg.Policies[0], ActiveTunnel: "wgc1", IPv6Mode: netfilter.V6Route, Led: true}
	e.led.set(e.ledPolicies(e.cfg, []netfilter.PolicyState{st}))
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
		{"IPv4 of both, asked over IPv6", "2001:db8::5", "old.example", true, true, false, "", ""},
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
	// A policy that is gone takes its pairs along.
	e.led.add(1, ledPair{netip.MustParseAddr("192.168.1.5"), netip.MustParseAddr(v4)}, time.Now())
	if e.led.set(nil); len(e.led.m) != 0 {
		t.Errorf("left: %v", e.led.m)
	}
}
