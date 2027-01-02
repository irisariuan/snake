package sniproxy

import (
	"context"
	"fmt"
	"io"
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
	p.Leads = func(_ netip.Addr, _, name string) (int, string, mitm.DNS, bool) {
		return 8, "new.example.org", mitm.DNS{Server: "192.0.2.1:53"}, name == "www.example.com"
	}
	// Another port: what the rule for the name says, or else what the kernel does.
	p.LeadPort = func(policy int, to string) uint16 {
		if policy != 8 || to != "new.example.org" {
			t.Errorf("asked for the port of %d, %s", policy, to)
		}
		return 8443
	}
	p.Moved = func(policy int, client, dst netip.Addr) uint16 {
		if policy == 9 {
			return 9000
		}
		return 0
	}
	var dialed atomic.Value
	dial := p.dial
	p.dial = func(ctx context.Context, mark uint32, addr string) (net.Conn, error) {
		dialed.Store(addr)
		return dial(ctx, mark, addr)
	}
	goes := func(want string) {
		t.Helper()
		if got := dialed.Load(); got != want {
			t.Errorf("went to %v, not %s", got, want)
		}
	}
	if err := p.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	on.Store(true)
	if got := string(sendTo(t, p, helloWithALPN(t, "www.example.com", "h2"))); got != "TAKEN" {
		t.Fatalf("got %q", got)
	}
	f.mu.Lock()
	r, asked := f.reqs[0], append(f.asked[0], f.takers...)
	f.mu.Unlock()
	if m := <-marks; m != 0x90000 || r.To != "new.example.org" || r.ToDNS.Server != "192.0.2.1:53" || r.DNS.Dial != nil || !r.Elsewhere || r.Policy != -8 || r.Taker != 9 || fmt.Sprint(asked[1:]) != "[9 8 -8]" {
		t.Errorf("mark %#x, policies %v, %+v", m, asked, r)
	}
	goes("203.0.113.9:8443")
	// The list is that of the policy whose rule it is, which may be another one
	// than the first that leads to the address.
	// Another name at the same address: relayed, also that way.
	hello := helloWithALPN(t, "other.example.net")
	if got := sendTo(t, p, hello); string(got) != string(hello) {
		t.Errorf("relayed %d bytes of %d", len(got), len(hello))
	}
	if m := <-marks; m != 0x90000 {
		t.Errorf("another name: mark %#x", m)
	}
	goes("203.0.113.9:9000")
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
	goes("203.0.113.9:443")
}

// What a policy opens only because its rule leads it to another name counts for
// nothing else.
func TestLedByItself(t *testing.T) {
	f := &fakeMITM{lists: map[int][]string{-7: {"www.example.com"}, 7: {"listed.example.com"}}}
	p := &Proxy{MITM: f}
	c, dst := netip.MustParseAddr("192.168.50.9"), netip.MustParseAddrPort("203.0.113.9:443")
	pol := Policy{ID: 7}
	for _, x := range []struct {
		name string
		d    decision
		list int
	}{
		{"www.example.com", decision{pol: pol, routed: true, leader: 7, to: "new.example.org"}, -7},
		{"www.example.com", decision{pol: pol, routed: true, leader: 7, to: "192.0.2.1"}, 0},
		{"listed.example.com", decision{pol: pol, routed: true, leader: 7, to: "192.0.2.1"}, 7},
		{"www.example.com", decision{pol: pol, routed: true}, 0}, // the old site itself
	} {
		if list, want := p.wantsMITM(c, dst, sni.Hello{ServerName: x.name}, x.d); list != x.list || want != (x.list != 0) {
			t.Errorf("%s led to %q: %d %v", x.name, x.d.to, list, want)
		}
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
	p.Leads = func(netip.Addr, string, string) (int, string, mitm.DNS, bool) {
		return 9, to.Load().(string), mitm.DNS{}, true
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
	p.Leads = func(netip.Addr, string, string) (int, string, mitm.DNS, bool) {
		return 9, to.Load().(string), mitm.DNS{}, to.Load() != ""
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
		p.track(s.(*net.TCPConn), &ledConn{lead: lead{client: netip.MustParseAddr("127.0.0.1"), name: "old.example.org", to: to.Load().(string)}})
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

// A connection on a policy's own port is that policy's: nothing is decided or
// learned, and its list counts.
func TestTaken(t *testing.T) {
	f := &fakeMITM{lists: map[int][]string{9: {"www.example.com"}}, take: true}
	p, marks := mitmHarness(t, f)
	sets := p.Sets.(*fakeSets)
	cfg := p.cfg
	p.Stop()
	l, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	busy, _ := net.Listen("tcp4", "0.0.0.0:0")
	defer busy.Close()
	other := busy.Addr().(*net.TCPAddr).Port
	l.Close()
	cfg.Taken = []Taken{{Policy: Policy{ID: 9, Mark: 0x90000}, Port: port}, {Policy: Policy{ID: 8, Mark: 0x80000}, Port: other}}
	if err := p.Configure(cfg); err == nil {
		t.Error("nothing said about a port that is taken")
	}
	if got := p.TakenPorts(); len(got) != 1 || !got[port] {
		t.Errorf("served: %v", got)
	}
	send := func(hello []byte) string {
		c, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			return err.Error()
		}
		defer c.Close()
		_, _ = c.Write(hello)
		_ = c.(*net.TCPConn).CloseWrite()
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		b, _ := io.ReadAll(c)
		return string(b)
	}
	if got := send(helloWithALPN(t, "www.example.com", "h2")); got != "TAKEN" {
		t.Fatalf("got %q", got)
	}
	if m := <-marks; m != 0x90000 || f.reqs[0].Policy != 9 {
		t.Errorf("mark %#x, %+v", m, f.reqs[0])
	}
	hello := helloWithALPN(t, "other.example.net")
	if got := send(hello); got != string(hello) {
		t.Errorf("relayed %d bytes of %d", len(got), len(hello))
	}
	if m := <-marks; m != 0x90000 {
		t.Errorf("another name: mark %#x", m)
	}
	sets.mu.Lock()
	if len(sets.add) != 0 || p.Stats().Matched != 0 {
		t.Errorf("learned %v", sets.add)
	}
	sets.mu.Unlock()
	cfg.Taken = nil
	if err := p.Configure(cfg); err != nil {
		t.Error(err)
	}
	if got := send(hello); got != string(hello) { // until the kernel has the new rules
		t.Errorf("closed too early: %q", got)
	}
	if m := <-marks; m != 0x90000 {
		t.Errorf("ending: mark %#x", m)
	}
	if p.Settled(); len(p.TakenPorts()) != 0 {
		t.Errorf("still served: %v", p.TakenPorts())
	}
	if got := send(hello); got == string(hello) {
		t.Error("still served")
	}
}

// What a fake: line answers did not go to the place that the rule leads to, but
// is noted with its address: it is not sent again there either.
func TestFakeWhereLed(t *testing.T) {
	f := &fakeMITM{fakes: true} // those of policy 2
	p := &Proxy{MITM: f}
	for _, leader := range []int{0, 2} {
		p.fake(nil, netip.MustParseAddr("192.168.50.9"), netip.MustParseAddrPort("203.0.113.9:443"), sni.Hello{ServerName: "old.example.org"}, decision{pol: Policy{ID: 2}, routed: true, leader: leader}, 0, nil, true)
		if r := f.reqs[len(f.reqs)-1]; r.Elsewhere != (leader != 0) {
			t.Errorf("leader %d: %+v", leader, r)
		}
	}
}

// End resets the connections it is asked to, and the one to the site with them.
func TestEnd(t *testing.T) {
	site, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer site.Close()
	dst := netip.MustParseAddrPort("203.0.113.9:443")
	p := &Proxy{origDst: func(*net.TCPConn) (netip.AddrPort, error) { return dst, nil },
		dial: func(ctx context.Context, _ uint32, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", site.Addr().String())
		}}
	if err := p.Configure(Config{KeepRunning: true}); err != nil {
		t.Fatal(err)
	}
	defer p.Stop()
	open := func() (c, s net.Conn) {
		c, err := net.Dial("tcp4", p.Addr())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		_, _ = io.WriteString(c, "not TLS at all")
		if s, err = site.Accept(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		b := make([]byte, 14)
		_ = s.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(s, b); err != nil {
			t.Fatal(err)
		}
		return c, s
	}
	goesOn := func(c net.Conn) bool {
		_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		_, err := c.Read(make([]byte, 1))
		return isTimeout(err)
	}
	c1, s1 := open()
	c2, s2 := open()
	n := p.End(func(client netip.AddrPort, to netip.Addr, name string) bool {
		if to != dst.Addr() || name != "" {
			t.Errorf("%s %q", to, name)
		}
		return client.String() == c1.LocalAddr().String()
	})
	if n != 1 || goesOn(c1) || goesOn(s1) || !goesOn(c2) || !goesOn(s2) {
		t.Errorf("%d ended, or the wrong one, or one side only", n)
	}
	c2.Close()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		s2.Close()
		p.openMu.Lock()
		left := len(p.opens)
		p.openMu.Unlock()
		if left == 0 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("they are kept although they are over")
		}
	}
}
