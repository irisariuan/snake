package reversedns

import (
	"context"
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake/internal/dnsinspect"
)

const mac = "02:00:00:00:00:01"

// rig is a queue with a resolver: 203.0.113.30 is host.site.example.
type rig struct {
	*Queue
	c Config

	mu       sync.Mutex
	asked    []string
	accepted []uint32
	dropped  int
	matched  []string
	delay    time.Duration
	named    map[string]bool // looked up addresses
	decided  map[string]bool
}

func newRig(rules ...string) *rig {
	r := &rig{Queue: &Queue{}, named: map[string]bool{}, decided: map[string]bool{}}
	r.c = Config{
		Policies: []Policy{{ID: 1, Name: "p", Set: match.MustCompile(rules), Ask: r.ask("p")}},
		Answered: func(a netip.Addr) bool { return r.named[a.String()] },
		Refuses:  func(_ netip.Addr, _, name string) bool { return name == "blocked.example" },
		Decided:  func(_ int, _, addr string) bool { return r.decided[addr] },
		Matched: func(p int, client, addr string, names []string) (bool, error) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.matched = append(r.matched, client+" "+addr+" "+strings.Join(names, " "))
			return true, nil
		},
	}
	r.Configure(r.c)
	return r
}

func (r *rig) ask(who string) func(context.Context, []byte) []byte {
	return func(ctx context.Context, q []byte) []byte {
		var m dnsmessage.Message
		if m.Unpack(q) != nil {
			return nil
		}
		n := strings.TrimSuffix(m.Questions[0].Name.String(), ".")
		r.mu.Lock()
		r.asked = append(r.asked, who+" "+n)
		d := r.delay
		r.mu.Unlock()
		select {
		case <-time.After(d):
		case <-ctx.Done():
			return nil
		}
		m.Response, m.Additionals = true, nil
		h := dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Class: dnsmessage.ClassINET}
		switch n {
		case "30.113.0.203.in-addr.arpa":
			m.Answers = []dnsmessage.Resource{{Header: h, Body: &dnsmessage.PTRResource{PTR: dnsmessage.MustNewName("host.site.example.")}}}
		case "31.113.0.203.in-addr.arpa":
			m.Answers = []dnsmessage.Resource{{Header: h, Body: &dnsmessage.PTRResource{PTR: dnsmessage.MustNewName("blocked.example.")}}}
		case "host.site.example":
			m.Answers = []dnsmessage.Resource{{Header: h, Body: &dnsmessage.AResource{A: [4]byte{203, 0, 113, 30}}}}
		}
		b, _ := m.Pack()
		return b
	}
}

// send queues the first packet of a connection from port.
func (r *rig) send(id uint32, proto byte, dst string, port uint16) {
	r.packet(id, packetTo(proto, dst, port), mac, func(id uint32, ok bool) {
		r.mu.Lock()
		defer r.mu.Unlock()
		if !ok {
			r.dropped++
			return
		}
		r.accepted = append(r.accepted, id)
	})
}

func packetTo(proto byte, dst string, port uint16) []byte {
	to := netip.MustParseAddrPort(dst)
	b := make([]byte, 40)
	b[0], b[9] = 0x45, proto
	binary.BigEndian.PutUint16(b[2:], 40)
	copy(b[12:], []byte{192, 168, 1, 5})
	a := to.Addr().As4()
	copy(b[16:], a[:])
	binary.BigEndian.PutUint16(b[20:], port)
	binary.BigEndian.PutUint16(b[22:], to.Port())
	if proto == 6 {
		b[32], b[33] = 0x50, 2
	} else {
		binary.BigEndian.PutUint16(b[24:], 20)
	}
	return b
}

func (r *rig) want(t *testing.T, what string, accepted, asked, matched int) {
	t.Helper()
	synctest.Wait()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.accepted) != accepted || len(r.asked) != asked || len(r.matched) != matched {
		t.Errorf("%s: released %v, asked %q, matched %q", what, r.accepted, r.asked, r.matched)
	}
}

const rule = "route[matchreversedns=1]:site.example"

func TestQueueHoldsAndMatches(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(rule)
		r.delay = 100 * time.Millisecond
		r.send(1, 6, "203.0.113.30:80", 4000)
		r.send(2, 6, "203.0.113.30:80", 4000) // sent again
		r.want(t, "at once", 0, 1, 0)
		time.Sleep(time.Second)
		r.want(t, "found", 2, 2, 1)
		if !slices.Equal(r.accepted, []uint32{1, 2}) || r.matched[0] != "192.168.1.5 203.0.113.30 host.site.example" {
			t.Errorf("%v %q", r.accepted, r.matched)
		}
		r.send(3, 17, "203.0.113.30:5000", 4001)
		r.want(t, "known", 3, 2, 2)
		r.send(4, 17, "203.0.113.30:5000", 4001)
		r.want(t, "decided", 4, 2, 2)
		if len(r.flows)+len(r.clients) > 0 {
			t.Error("connections left")
		}
	})
}

// A lookup that takes long holds a connection for a moment, the next ones to
// the address not at all.
func TestQueueSlowLookup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(rule)
		r.delay = 1400 * time.Millisecond
		r.send(1, 6, "203.0.113.30:80", 4000)
		time.Sleep(1900 * time.Millisecond)
		r.want(t, "held", 0, 2, 0)
		time.Sleep(200 * time.Millisecond)
		r.want(t, "let go", 1, 2, 0)
		time.Sleep(2 * time.Second)
		r.send(2, 6, "203.0.113.30:80", 4001)
		r.want(t, "next", 2, 2, 1)
		// What is known grew old: used at once, and looked up again.
		time.Sleep(2 * time.Hour)
		r.send(3, 6, "203.0.113.30:80", 4002)
		r.want(t, "old", 3, 3, 2)
		time.Sleep(10 * time.Second)
	})
}

func TestQueueLetsThrough(t *testing.T) {
	for name, c := range map[string]struct {
		dst string
		set func(*rig)
	}{
		"private":      {"192.168.7.7:80", func(*rig) {}},
		"shared":       {"100.64.7.7:80", func(*rig) {}},
		"looked up":    {"203.0.113.30:80", func(r *rig) { r.named["203.0.113.30"] = true }},
		"session":      {"203.0.113.30:80", func(r *rig) { r.decided["203.0.113.30"] = true }},
		"this network": {"203.0.113.30:80", func(r *rig) { r.c.Local = func(a netip.Addr) bool { return a.String() == "203.0.113.30" } }},
		"not ready":    {"203.0.113.30:80", func(r *rig) { r.c.Policies[0].Ready = func() bool { return false } }},
		"no tunnel":    {"203.0.113.30:80", func(r *rig) { r.c.Policies[0].Ask = nil }},
		"other device": {"203.0.113.30:80", func(r *rig) {
			r.c.Policies[0].Devices.MACs = map[string]bool{"02:00:00:00:00:02": true}
		}},
		"excluded device":  {"203.0.113.30:80", func(r *rig) { r.c.Policies[0].Devices.ExcludeMACs = map[string]bool{mac: true} }},
		"server name read": {"203.0.113.30:443", func(r *rig) { r.c.Named4 = []dnsinspect.Devices{{}} }},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newRig(rule)
				c.set(r)
				r.Configure(r.c)
				r.send(1, 6, c.dst, 4000)
				r.want(t, name, 1, 0, 0)
			})
		})
	}
}

func TestQueueNames(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(rule, "!host.site.example")
		r.send(1, 6, "203.0.113.30:80", 4000)
		r.want(t, "excluded", 1, 2, 0)

		r = newRig("route[matchreversedns=1]:blocked.example")
		r.send(1, 6, "203.0.113.31:80", 4000)
		r.want(t, "not to be looked up", 1, 1, 0)

		// The encrypted server of the first policy does not answer: the
		// question does not go out in the open for the second.
		r = newRig(rule)
		open := r.c.Policies[0]
		r.c.Policies = []Policy{{ID: 2, Name: "private", Set: open.Set, Encrypted: true, Ask: func(context.Context, []byte) []byte { return nil }}, open}
		r.Configure(r.c)
		r.send(1, 6, "203.0.113.30:80", 4000)
		time.Sleep(10 * time.Second)
		r.want(t, "encrypted", 1, 0, 0)
	})
}

// One device cannot take all the room, and connections over the limit go on.
// Packets over the limit of a held connection are dropped.
func TestQueueLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(rule)
		r.delay = time.Minute
		for i := range perClient + 10 {
			r.send(uint32(i), 17, "203.0.113.30:5000", uint16(4000+i))
		}
		r.want(t, "connections", 10, 1, 0)
		for i := range maxHeld + 5 {
			r.send(uint32(1000+i), 17, "203.0.113.30:5000", 4000)
		}
		// None goes ahead of the held ones.
		r.want(t, "packets", 10, 1, 0)
		if r.dropped != 6 {
			t.Errorf("%d dropped", r.dropped)
		}
		time.Sleep(20 * time.Second)
		r.want(t, "all go on", perClient+10+maxHeld-1, 2, 0)
	})
}

func TestQueueUnreadable(t *testing.T) {
	r := newRig(rule)
	n := 0
	r.packet(1, []byte("?"), mac, func(uint32, bool) { n++ })
	(&Queue{}).packet(2, nil, mac, func(uint32, bool) { n++ })
	if n != 2 {
		t.Errorf("%d released", n)
	}
}

// A running flow is not stopped for a lookup later on.
func TestQueueRunningFlows(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(rule)
		r.SetRunning([]Flow{{true, netip.MustParseAddrPort("192.168.1.5:4000"), netip.MustParseAddrPort("203.0.113.30:5000")}})
		for i := range 5 {
			r.send(uint32(i), 17, "203.0.113.30:5000", 4000)
			time.Sleep(2 * time.Minute)
		}
		r.want(t, "before the queue", 5, 0, 0)

		// Went on while there was no tunnel.
		ready := false
		r = newRig(rule)
		r.c.Policies[0].Ready = func() bool { return ready }
		r.Configure(r.c)
		r.send(1, 17, "203.0.113.30:5000", 4000)
		ready = true
		time.Sleep(2 * time.Minute)
		r.send(2, 17, "203.0.113.30:5000", 4000)
		r.want(t, "tunnel came up", 2, 0, 0)
		r.send(3, 17, "203.0.113.30:5000", 4001)
		r.want(t, "new flow", 3, 2, 1)
	})
}

// A packet is answered on the queue it came from.
func TestQueueReopened(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(rule)
		r.delay = 100 * time.Millisecond
		r.send(1, 17, "203.0.113.30:5000", 4000)
		var again []uint32
		r.packet(1, packetTo(17, "203.0.113.30:5000", 4000), mac, func(id uint32, _ bool) { again = append(again, id) })
		time.Sleep(time.Second)
		synctest.Wait()
		if len(r.accepted) != 1 || len(again) != 1 {
			t.Errorf("%v %v", r.accepted, again)
		}
	})
}

// A queue that is opened again can have two readers for a moment, and both
// let the same connection go.
func TestQueueReleaseTwice(t *testing.T) {
	q := &Queue{}
	q.release(Flow{UDP: true})
	if len(q.clients) != 0 {
		t.Errorf("clients: %v", q.clients)
	}
}
