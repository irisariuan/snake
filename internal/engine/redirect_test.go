package engine

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/fwnet"
	"github.com/irisariuan/snake/internal/netfilter"
)

// The lookup goes the way of the policy's own names, or nowhere.
func TestLeaderResolver(t *testing.T) {
	e, _ := lookupEngine(t)
	p := e.cfg.Policies[0]
	st := func(set func(*netfilter.PolicyState)) netfilter.PolicyState {
		s := netfilter.PolicyState{Policy: p, ActiveTunnel: "wgc1", IPv6Mode: netfilter.V6Off}
		set(&s)
		return s
	}
	for name, c := range map[string]struct {
		st           netfilter.PolicyState
		server, fail string
		tunnel       bool
	}{
		"through the tunnel": {st(func(s *netfilter.PolicyState) {}), "9.9.9.9:53", "", true},
		"as the router asks": {st(func(s *netfilter.PolicyState) { s.Policy.Leak.DNSViaTunnel = false }), "127.0.0.1:53", "", false},
		"no tunnel":          {st(func(s *netfilter.PolicyState) { s.ActiveTunnel, s.Policy.KillSwitch = "", false }), "", "no healthy tunnel", false},
		"kill switch":        {st(func(s *netfilter.PolicyState) { s.ActiveTunnel, s.Policy.KillSwitch = "", true }), "", "no healthy tunnel", false},
		"encrypted, not up":  {st(func(s *netfilter.PolicyState) { s.Policy.Leak.DNSProtocol = config.DNSDoT }), "", "not running", false},
	} {
		l := e.newLeader(e.cfg, c.st)
		d, server, err := l.resolver()
		if c.fail != "" {
			if err == nil || !strings.Contains(err.Error(), c.fail) {
				t.Errorf("%s: %v", name, err)
			}
			if _, _, err := l.find("new.example", false); err == nil {
				t.Errorf("%s: found", name)
			}
			continue
		}
		if err != nil || server != c.server || (d.Control != nil) != c.tunnel {
			t.Errorf("%s: %s %v, in the tunnel %v", name, server, err, d.Control != nil)
		}
	}
	l := e.newLeader(e.cfg, st(func(s *netfilter.PolicyState) {}))
	if a, _, err := l.find("192.0.2.1", false); err != nil || len(a.IPs) != 1 {
		t.Errorf("an address: %+v %v", a, err)
	}
	if a, _, err := l.find("new.example", true); err != nil || len(a.IPs) != 0 {
		t.Errorf("IPv6 the policy does not carry: %+v %v", a, err)
	}
}

func TestLeaderFind(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	var n atomic.Int32
	go func() {
		buf := make([]byte, 2000)
		for {
			k, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			n.Add(1)
			var m dnsmessage.Message
			if m.Unpack(buf[:k]) != nil {
				continue
			}
			time.Sleep(50 * time.Millisecond) // the others wait for it
			q := m.Questions[0]
			alias := dnsmessage.MustNewName("cdn.example.")
			h := dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 300}
			m.Response, m.Additionals = true, nil
			m.Answers = []dnsmessage.Resource{{Header: h, Body: &dnsmessage.CNAMEResource{CNAME: alias}}}
			h.Name = alias
			for _, a := range [][4]byte{{127, 0, 0, 1}, {192, 0, 2, 1}} {
				m.Answers = append(m.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AResource{A: a}})
			}
			b, _ := m.Pack()
			pc.WriteTo(b, from)
		}
	}()
	e, _ := lookupEngine(t)
	l := e.newLeader(e.cfg, netfilter.PolicyState{Policy: e.cfg.Policies[0]})
	l.dial = func(ctx context.Context, network string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, pc.LocalAddr().String())
	}
	done := make(chan bool)
	for range 5 {
		go func() {
			a, ttl, err := l.find("new.example", false)
			done <- err == nil && len(a.IPs) == 1 && a.IPs[0].Equal(net.IPv4(192, 0, 2, 1)) && slices.Equal(a.Chain, []string{"cdn.example"}) && ttl > 50*time.Second && ttl <= leadLife
		}()
	}
	for range 5 {
		if !<-done {
			t.Error("wrong answer")
		}
	}
	if n.Load() != 1 {
		t.Errorf("asked %d times", n.Load())
	}
}

// An https:// page is sent on only for what HTTPS interception takes.
func TestSendCert(t *testing.T) {
	old := Version
	defer func() { Version = old }()
	Version = "v1.3.25-exp.1"
	e, _ := lookupEngine(t)
	cfg := e.cfg
	cfg.MITM.Domains = []string{"old.example"}
	cfg.Experiments = map[string]config.FlagScope{config.FlagMITM: {Networks: []string{"br52"}}}
	e.configureMITM(cfg, []fwnet.Iface{{Name: "br52", Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.52.0/24")}}})
	in, out := netip.MustParseAddr("192.168.52.7"), netip.MustParseAddr("192.168.1.7")
	if c, err := e.sendCert(in, "old.example"); err != nil || c == nil {
		t.Error(err)
	}
	if _, err := e.sendCert(in, "other.example"); err == nil {
		t.Error("a site that is not listed")
	}
	if _, err := e.sendCert(out, "old.example"); err == nil {
		t.Error("a device of another network")
	}
}
