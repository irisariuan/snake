package sniproxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake/internal/mitm"
)

// http:// pages: the list that counts is that of the policy that took the
// connection, or the one for no policy, and nothing is routed by the Host.
func TestPlain(t *testing.T) {
	f := &fakeMITM{take: true, lists: map[int][]string{0: {"free.test", "www.example.com"}, 7: {"www.example.com"}, mitm.ListOf(7, "new.test"): {"old.test"}}}
	var claimed atomic.Bool
	p, marks := mitmHarness(t, f, func(p *Proxy) {
		p.origDst = func(*net.TCPConn) (netip.AddrPort, error) { return netip.MustParseAddrPort("203.0.113.9:80"), nil }
		p.Claimed = func(netip.Addr, netip.Addr) (Policy, bool) { return Policy{ID: 7, Mark: 0x70000}, claimed.Load() }
		p.Leads = func(_ netip.Addr, _, name string) (int, string, mitm.DNS, bool) {
			if name != "old.test" {
				return 0, "", mitm.DNS{}, false
			}
			return 7, "new.test", mitm.DNS{}, true
		}
	})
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
		claimed.Store(c.claimed)
		f.mu.Lock()
		f.reqs = nil
		f.mu.Unlock()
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
		f.mu.Lock()
		reqs := f.reqs
		f.mu.Unlock()
		if c.taken && (len(reqs) != 1 || reqs[0].To != c.to || reqs[0].Name != c.host) {
			t.Errorf("%+v: %+v", c, reqs)
		}
	}
	// No HTTP: relayed at once.
	claimed.Store(true)
	start := time.Now()
	if got := sendTo(t, p, []byte("\x00\x01hello")); string(got) != "\x00\x01hello" || time.Since(start) > 3*time.Second {
		t.Errorf("%q after %v", got, time.Since(start))
	}
}

// Over IPv6: a tunnel that does not carry it is given the name's IPv4 address,
// and what is at home is not connected to, by neither address.
func TestPlainIPv6(t *testing.T) {
	p, _ := mitmHarness(t, &fakeMITM{})
	inner := p.dial
	p.dial = func(ctx context.Context, mark uint32, addr string) (net.Conn, error) {
		if strings.HasPrefix(addr, "[") {
			return nil, errors.New("no IPv6")
		}
		if addr != "192.0.2.7:80" || mark != 0x70000 {
			t.Errorf("%s, mark %x", addr, mark)
		}
		return inner(ctx, mark, addr)
	}
	home4, home6 := netip.MustParseAddr("192.168.50.1"), netip.MustParseAddr("2001:db8::1")
	p.lookupV4 = func(_ context.Context, _ Policy, name string) ([]netip.Addr, error) {
		switch name {
		case "a.test":
			return []netip.Addr{home4, netip.MustParseAddr("192.0.2.7")}, nil
		case "home.test":
			return []netip.Addr{home4}, nil
		}
		t.Errorf("asked for %q", name)
		return nil, errors.New("unknown")
	}
	p.MayReach = func(a netip.Addr) error {
		if a == home4 || a == home6 {
			return errors.New("at home")
		}
		return nil
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	away := netip.MustParseAddr("2001:db8:1::9")
	for _, c := range []struct {
		to     netip.Addr
		host   string
		passed bool
	}{{away, "a.test", true}, {away, "home.test", false}, {home6, "a.test", false}} {
		said := "GET / HTTP/1.1\r\nHost: " + c.host + "\r\n\r\n"
		app, err := net.Dial("tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		in, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		_ = app.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = app.Write([]byte(said))
		_ = app.(*net.TCPConn).CloseWrite()
		go p.handlePlain(in.(*net.TCPConn), netip.MustParseAddr("2001:db8::5"), netip.AddrPortFrom(c.to, 80), decision{pol: Policy{ID: 7, Mark: 0x70000}, routed: true}, false, true, 0)
		want := ""
		if c.passed {
			want = said
		}
		if b, err := io.ReadAll(app); string(b) != want || isTimeout(err) {
			t.Errorf("%+v: %q, %v", c, b, err)
		}
		app.Close()
	}
}
