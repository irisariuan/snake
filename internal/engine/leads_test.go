package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/dnsinspect"
	"github.com/irisariuan/snake/internal/netfilter"
)

func TestRefreshLeads(t *testing.T) {
	e, rec := lookupEngine(t)
	c := e.cfg
	c.Policies[0].Domains = []string{"redirect:198.51.100.0/24;to:new.example"}
	c.Policies[0].ClientTag, c.Policies[0].ClientTunnels = 3, []config.ClientTunnel{{Tunnel: "wgc2", ID: 7}}
	e.rt = c.Runtime()
	st := netfilter.PolicyState{Policy: e.rt.Policies[0], ActiveTunnel: "wgc1", Leads: e.leadsOf(e.rt, e.rt.Policies[0])}
	pick := st
	pick.Policy = e.rt.Policies[1]
	if pick.Leads = e.leadsOf(e.rt, pick.Policy); len(pick.Leads) != 1 || pick.Policy.ChoiceOf != 1 {
		t.Fatalf("a picked tunnel has the rules %+v", pick.Leads)
	}
	states := []netfilter.PolicyState{st, pick}
	e.leadIn = leadsIn(netfilter.Build(c.Settings, states, netfilter.Options{}), states, 0)
	if len(e.leadIn.rules) != 4 {
		t.Fatalf("chains %v", e.leadIn.rules)
	}
	l := e.newLeader(c, st)
	e.leaders = map[int]*leader{1: l}
	answer := func(ip string, err error) {
		r := &lead{done: make(chan struct{}), exp: time.Now().Add(time.Hour), err: err}
		close(r.done)
		if ip != "" {
			r.ans = dnsinspect.Answer{IPs: []net.IP{net.ParseIP(ip)}}
		}
		l.m[leadKey{"new.example", false}] = r
	}
	step := func(what string, again bool, wrote ...string) {
		t.Helper()
		rec.Commands = nil
		if got := e.refreshLeads(); got != again {
			t.Errorf("%s: again %v", what, got)
		}
		got := rec.Joined()
		if len(wrote) == 0 && got != "" {
			t.Errorf("%s: wrote %s", what, got)
		}
		for _, w := range wrote {
			if !strings.Contains(got, w) {
				t.Errorf("%s: lacks %q:\n%s", what, w, got)
			}
		}
	}
	const one, seven = "-A SNAKE_A1 -d 198.51.100.0/24 -j DNAT --to-destination ", "-A SNAKE_A7 -d 198.51.100.0/24 -j DNAT --to-destination "
	answer("", errors.New("not ready"))
	step("not ready", true)
	answer("203.0.113.1", nil)
	rec.Fail = map[string]bool{"iptables-restore": true}
	step("a failed write", true, one)
	rec.Fail = nil
	step("the next one", false, one+"203.0.113.1", seven+"203.0.113.1")
	step("the same", false)
	answer("", errors.New("no answer"))
	step("a failed lookup", false)
	answer("198.51.100.9", nil)
	e.caps.Conntrack = true
	step("into its own range", false, one+"198.51.100.9", "*filter", "-A SNAKE_A1 -d 198.51.100.9 -j RETURN")
	e.leadIn.at = time.Now().Add(-leadRewrite)
	step("in case another process wrote", false, one+"198.51.100.9")

	answer("198.51.100.8", nil)
	rec.Fail = map[string]bool{"iptables-restore": true}
	step("on from its own range, not written", true, one+"198.51.100.8")
	rec.Fail = nil
	step("on from its own range", false, one+"198.51.100.8", "--orig-dst 198.51.100.9 --reply-src 198.51.100.9")
	step("only once", false)
	e.caps.Conntrack = false

	// Nothing is sent into a tunnel that sleeps, unless no address is known.
	e.idle.idle = map[string]bool{"wgc1": true}
	answer("203.0.113.2", nil)
	step("idle", false)
	k := leadFor{1, "new.example", false}
	e.leadTo[k] = netip.Addr{}
	step("idle, just asked", false, "-A SNAKE_A1 -d 198.51.100.0/24 -j RETURN")
	e.leadAsked[k] = time.Now().Add(-leadIdle)
	step("idle, unknown", false, one+"203.0.113.2")
	e.idle.idle = nil
	answer("10.0.0.1", nil)
	step("a private address", false, "*nat\n:SNAKE_A1 - [0:0]\n-A SNAKE_A1 -d 198.51.100.0/24 -j RETURN")
}

// A name that is never found is asked for about once a minute, for good.
func TestLeadLoopWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, _ := lookupEngine(t)
		c := e.cfg
		c.Policies[0].Domains = []string{"redirect:198.51.100.7;to:new.example"}
		e.rt = c.Runtime()
		st := netfilter.PolicyState{Policy: e.rt.Policies[0], ActiveTunnel: "wgc1", Leads: e.leadsOf(e.rt, e.rt.Policies[0])}
		states := []netfilter.PolicyState{st}
		e.leadIn = leadsIn(netfilter.Build(c.Settings, states, netfilter.Options{}), states, 0)
		l := e.newLeader(c, st)
		var n atomic.Int32
		l.dial = func(context.Context, string) (net.Conn, error) { n.Add(1); return nil, errors.New("down") }
		e.leaders = map[int]*leader{1: l}
		ctx, cancel := context.WithCancel(t.Context())
		go e.leadLoop(ctx)
		e.kickLeads()
		time.Sleep(2 * time.Minute)
		if got := n.Load(); got < 4 || got > 8 {
			t.Errorf("asked %d times at first", got)
		}
		n.Store(0)
		time.Sleep(3 * time.Hour)
		if got := n.Load(); got < 150 || got > 180 {
			t.Errorf("asked %d times in 3 hours", got)
		}
		cancel()
		synctest.Wait()
	})
}

func TestLeadNote(t *testing.T) {
	e, _ := lookupEngine(t)
	p := e.cfg.Policies[0]
	p.Domains = []string{"redirect:2001:db8::/32;to:2001:db8:1::1", "redirect:198.51.100.7;to:203.0.113.1"}
	for mode, want := range map[string]string{netfilter.V6Off: "go out directly", netfilter.V6Block: "", netfilter.V6Route: "made to 2001:db8:1::1"} {
		e.leaders = map[int]*leader{1: e.newLeader(e.cfg, netfilter.PolicyState{Policy: p, IPv6Mode: mode})}
		if got, _ := e.leadNote(p, netip.MustParseAddr("2001:db8::5")); (got == "") != (want == "") || !strings.Contains(got, want) {
			t.Errorf("%s: %q", mode, got)
		}
		if got, a := e.leadNote(p, netip.MustParseAddr("198.51.100.7")); !strings.Contains(got, "made to 203.0.113.1") || a.String() != "203.0.113.1" {
			t.Errorf("%s: %q", mode, got)
		}
	}
}

func TestFlushLeads(t *testing.T) {
	e, rec := lookupEngine(t)
	e.caps.Conntrack = true
	cfg := func(rule string) *config.Config {
		c := config.Default()
		c.Settings.FlushConntrack = true
		c.Policies = []config.Policy{{ID: 1, Enabled: true, Domains: []string{rule}, ClientTag: 3, ClientTunnels: []config.ClientTunnel{{Tunnel: "wgc2", ID: 7}}}, {ID: 2, Enabled: true}}
		return c.Runtime()
	}
	old := cfg("redirect:198.51.100.7;to:203.0.113.1")
	for rule, n := range map[string]int{"redirect:198.51.100.7;to:203.0.113.1": 0, "redirect:198.51.100.7;to:203.0.113.2": 2, "x.example": 2} {
		rec.Commands = nil
		now := cfg(rule)
		e.rt = now
		e.flushLeads(old, now)
		if got := strings.Count(rec.Joined(), "conntrack -D -f ipv4"); got != n {
			t.Errorf("%s: %d flushes: %s", rule, got, rec.Joined())
		}
	}
}
