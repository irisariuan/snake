package sniproxy

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/sni"
	"github.com/irisariuan/snake/internal/mitm"
)

// A connection that a policy claimed by where a redirect: rule leads it goes
// that policy's way, whatever the rules for its name say, and nothing is learned.
func TestClaimed(t *testing.T) {
	f := &fakeMITM{want: map[string]bool{"www.example.com": true}, take: true}
	p, marks := mitmHarness(t, f)
	sets := p.Sets.(*fakeSets)
	cfg := p.cfg
	p.Stop() // the hooks are set before it starts
	var on atomic.Bool
	p.Claimed = func(client, dst netip.Addr) (Policy, bool) {
		return Policy{ID: 9, Name: "led", Mark: 0x90000}, on.Load() && dst == netip.MustParseAddr("203.0.113.9")
	}
	p.Leads = func(_ netip.Addr, _, name string) (string, mitm.DNS, bool) {
		return "new.example.org", mitm.DNS{Server: "192.0.2.1:53"}, name == "www.example.com"
	}
	if err := p.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	on.Store(true)
	if got := string(sendTo(t, p, helloWithALPN(t, "www.example.com", "h2"))); got != "TAKEN" {
		t.Fatalf("got %q", got)
	}
	f.mu.Lock()
	r, asked := f.reqs[0], f.asked[0]
	f.mu.Unlock()
	if m := <-marks; m != 0x90000 || r.To != "new.example.org" || r.ToDNS.Server != "192.0.2.1:53" || r.DNS.Dial != nil || !r.Elsewhere || len(asked) != 2 || asked[1] != 9 {
		t.Errorf("mark %#x, policies %v, %+v", m, asked, r)
	}
	// Another name at the same address: relayed, also that way.
	hello := helloWithALPN(t, "other.example.net")
	if got := sendTo(t, p, hello); string(got) != string(hello) {
		t.Errorf("relayed %d bytes of %d", len(got), len(hello))
	}
	if m := <-marks; m != 0x90000 {
		t.Errorf("another name: mark %#x", m)
	}
	if n := p.Stats().Matched; n != 0 {
		t.Errorf("%d were decided by name", n)
	}
	sets.mu.Lock()
	if len(sets.add) != 0 {
		t.Errorf("learned %v", sets.add)
	}
	sets.mu.Unlock()
	// Not claimed: by the rules for the name.
	on.Store(false)
	sendTo(t, p, helloWithALPN(t, "www.example.com"))
	if m := <-marks; m != 0x70000 {
		t.Errorf("not claimed: mark %#x", m)
	}
}

// The rule changes while the site is dialed: the connection is not kept for the
// old one.
func TestLeadsWhileDialing(t *testing.T) {
	f := &fakeMITM{want: map[string]bool{"www.example.com": true}, take: true}
	p, marks := mitmHarness(t, f)
	cfg := p.cfg
	p.Stop()
	p.Claimed = func(netip.Addr, netip.Addr) (Policy, bool) { return Policy{ID: 9, Mark: 0x90000}, true }
	var to atomic.Value
	to.Store("new.example.org")
	p.Leads = func(netip.Addr, string, string) (string, mitm.DNS, bool) {
		return to.Load().(string), mitm.DNS{}, true
	}
	dial := p.dial
	p.dial = func(ctx context.Context, mark uint32, addr string) (net.Conn, error) {
		to.Store("newer.example.org")
		p.RecheckLeads()
		return dial(ctx, mark, addr)
	}
	if err := p.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp4", p.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write(helloWithALPN(t, "www.example.com", "h2"))
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := c.Read(make([]byte, 16)); n > 0 || err == nil || isTimeout(err) {
		t.Errorf("%d bytes, %v", n, err)
	}
	if m := <-marks; m != 0x90000 {
		t.Errorf("mark %#x", m)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.reqs) != 0 {
		t.Errorf("taken for the old site: %+v", f.reqs[0])
	}
}

// When the rule leads elsewhere, the connections it led end; the others stay.
func TestRecheckLeads(t *testing.T) {
	p := &Proxy{}
	var to atomic.Value
	to.Store("new.example.org")
	p.Leads = func(netip.Addr, string, string) (string, mitm.DNS, bool) {
		return to.Load().(string), mitm.DNS{}, to.Load() != ""
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	open := func() net.Conn {
		c, err := net.Dial("tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		s, _ := ln.Accept()
		p.track(s.(*net.TCPConn), &ledConn{lead: lead{netip.MustParseAddr("127.0.0.1"), "", "old.example.org", to.Load().(string)}})
		t.Cleanup(func() { c.Close(); s.Close() })
		return c
	}
	ended := func(c net.Conn) bool {
		_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		_, err := c.Read(make([]byte, 1))
		return err != nil && !isTimeout(err)
	}
	c := open()
	if p.RecheckLeads(); ended(c) {
		t.Error("ended although nothing changed")
	}
	to.Store("newer.example.org")
	if p.RecheckLeads(); !ended(c) {
		t.Error("goes on after the rule changed")
	}
	c = open()
	to.Store("")
	if p.RecheckLeads(); !ended(c) {
		t.Error("goes on after the rule is gone")
	}
}

// What a fake: line answers did not go to the place that the rule leads to, but
// is noted with its address: it is not sent again there either.
func TestFakeWhereLed(t *testing.T) {
	f := &fakeMITM{fakes: true}
	p := &Proxy{MITM: f}
	for _, led := range []bool{false, true} {
		p.fake(nil, netip.MustParseAddr("192.168.50.9"), netip.MustParseAddrPort("203.0.113.9:443"), sni.Hello{ServerName: "old.example.org"}, 9, 0, led, nil, true)
		if r := f.reqs[len(f.reqs)-1]; r.Elsewhere != led {
			t.Errorf("led %v: %+v", led, r)
		}
	}
}
