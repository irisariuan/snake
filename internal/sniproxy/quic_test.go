package sniproxy

import (
	"encoding/binary"
	"errors"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake-core/shared/sni/snitest"
)

// --- queue logic ---

type verdict struct {
	id   uint32
	kind string // accept, mark, drop
	mark uint32
}

type recVerdicts struct {
	mu  sync.Mutex
	got []verdict
}

func (r *recVerdicts) add(v verdict) error {
	r.mu.Lock()
	r.got = append(r.got, v)
	r.mu.Unlock()
	return nil
}
func (r *recVerdicts) Accept(id uint32) error { return r.add(verdict{id, "accept", 0}) }
func (r *recVerdicts) Drop(id uint32) error   { return r.add(verdict{id, "drop", 0}) }
func (r *recVerdicts) AcceptMark(id, mark uint32) error {
	return r.add(verdict{id, "mark", mark})
}

// wait returns the verdicts once there are n.
func (r *recVerdicts) wait(t *testing.T, n int) []verdict {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		r.mu.Lock()
		got := append([]verdict(nil), r.got...)
		r.mu.Unlock()
		if len(got) >= n {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatalf("verdicts %+v, want %d", got, n)
		}
		time.Sleep(time.Millisecond)
	}
}

// udp4 wraps a datagram in IPv4/UDP headers from the client to dst:443.
func udp4(src string, sport uint16, dst string, payload []byte) []byte {
	h := make([]byte, 28)
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], uint16(28+len(payload)))
	h[9] = 17
	copy(h[12:16], net.ParseIP(src).To4())
	copy(h[16:20], net.ParseIP(dst).To4())
	binary.BigEndian.PutUint16(h[20:22], sport)
	binary.BigEndian.PutUint16(h[22:24], 443)
	binary.BigEndian.PutUint16(h[24:26], uint16(8+len(payload)))
	return append(h, payload...)
}

func quicProxy(pols ...Policy) (*Proxy, *quicState, *fakeSets) {
	sets := &fakeSets{}
	p := &Proxy{Sets: sets, askSite: realECHSite}
	p.pol.Store(&pols)
	// A kernel that cannot refuse for the proxy: connections interception
	// wants over TCP are dropped, for the tests to see.
	refuse := func(netip.AddrPort, netip.Addr) (bool, error) { return false, errors.New("no kernel") }
	p.refuseQUIC.Store(&refuse)
	return p, newQUICState(4455, 0x00ff0000), sets
}

func quicPolicy() Policy {
	return Policy{ID: 2, Name: "tv", Set: match.MustCompile([]string{"example.tv", "drop:ads.example.tv"}), Mark: 0x20000,
		Set4: "SNK_2_d4", DropSet4: "SNK_2_x4", Session4: "SNK_2_s4"}
}

func TestQUICQueueRoutesSplitHello(t *testing.T) {
	p, q, sets := quicProxy(quicPolicy())
	r := &recVerdicts{}
	pkts := snitest.Split(snitest.V1, []byte{9, 9, 9, 9}, snitest.RealQUIC(t, "play.example.tv"), 700, rand.New(rand.NewSource(2)))
	for i, d := range pkts {
		p.quicPacket(q, r, uint32(10+i), 0x1, udp4("192.168.50.20", 50000, "203.0.113.80", d))
		if i < len(pkts)-1 {
			if len(r.got) != 0 {
				t.Fatalf("released before the ClientHello was complete: %+v", r.got)
			}
		}
	}
	got := r.wait(t, len(pkts))
	for i, v := range got {
		// Released in arrival order, unmarked: the policy's set routes them.
		if v.id != uint32(10+i) || v.kind != "accept" {
			t.Fatalf("verdicts %+v", got)
		}
	}
	if a := sets.get("SNK_2_d4"); len(a) != 1 || a[0] != "203.0.113.80" {
		t.Errorf("destination not learned before release: %v", a)
	}
	if a := sets.get("SNK_2_s4"); len(a) != 1 || a[0] != "192.168.50.20" {
		t.Errorf("session window not opened: %v", a)
	}
	// A retransmission of the decided flow is released at once.
	p.quicPacket(q, r, 99, 0, udp4("192.168.50.20", 50000, "203.0.113.80", pkts[0]))
	if got := r.wait(t, len(pkts)+1); got[len(pkts)] != (verdict{99, "accept", 0}) {
		t.Errorf("retransmission: %+v", got[len(pkts)])
	}
	if st := p.Stats(); st.QUIC != 1 || st.Matched != 1 || st.ByPolicy[2] != 1 {
		t.Errorf("stats %+v", st)
	}
}

func TestQUICQueueUnmatchedAndOther(t *testing.T) {
	p, q, sets := quicProxy(quicPolicy())
	r := &recVerdicts{}
	d := snitest.Initial(snitest.V1, []byte{8, 8, 8, 8}, 0, snitest.Crypto(0, snitest.Message(snitest.Name("www.netflix.com"))))
	p.quicPacket(q, r, 1, 0, udp4("192.168.50.20", 50001, "198.51.100.1", d))
	// Not QUIC, a short header packet, not UDP: on at once.
	p.quicPacket(q, r, 2, 0, udp4("192.168.50.20", 50002, "198.51.100.1", []byte("hello")))
	p.quicPacket(q, r, 3, 0, udp4("192.168.50.20", 50003, "198.51.100.1", append([]byte{0x41}, make([]byte, 40)...)))
	p.quicPacket(q, r, 4, 0, []byte{0x45, 0, 0, 20})
	got := r.wait(t, 4)
	for _, v := range got {
		if v.kind != "accept" {
			t.Fatalf("%+v", got)
		}
	}
	if len(sets.get("SNK_2_d4")) != 0 {
		t.Error("unmatched destination learned")
	}
}

func TestQUICQueueDropAndECH(t *testing.T) {
	ech := []byte{0xfe, 0x0d, 0, 1, 0}
	one := func(t *testing.T, p *Proxy, q *quicState, msg []byte, dst string) verdict {
		t.Helper()
		r := &recVerdicts{}
		d := snitest.Initial(snitest.V1, []byte{7, 7, 7, 7}, 0, snitest.Crypto(0, msg))
		p.quicPacket(q, r, 5, 0, udp4("192.168.50.20", 50010, dst, d))
		return r.wait(t, 1)[0]
	}
	t.Run("drop rule", func(t *testing.T) {
		p, q, sets := quicProxy(quicPolicy())
		// Released into the drop set: the router rejects it.
		if v := one(t, p, q, snitest.Message(snitest.Name("ads.example.tv")), "203.0.113.66"); v.kind != "accept" {
			t.Errorf("%+v", v)
		}
		if a := sets.get("SNK_2_x4"); len(a) != 1 || a[0] != "203.0.113.66" {
			t.Errorf("drop set %v", a)
		}
		// Without a drop set to reject it, the packets are dropped.
		pol := quicPolicy()
		pol.DropSet4 = ""
		p, q, _ = quicProxy(pol)
		if v := one(t, p, q, snitest.Message(snitest.Name("ads.example.tv")), "203.0.113.66"); v.kind != "drop" {
			t.Errorf("%+v", v)
		}
	})
	t.Run("ech drop", func(t *testing.T) {
		pol := quicPolicy()
		pol.ECH = ECHDrop
		p, q, _ := quicProxy(pol)
		if v := one(t, p, q, snitest.Message(snitest.Name("cloudflare-ech.com"), ech), "203.0.113.70"); v.kind != "drop" {
			t.Errorf("%+v", v)
		}
	})
	t.Run("ech route", func(t *testing.T) {
		pol := quicPolicy()
		pol.ECH = ECHRoute
		p, q, sets := quicProxy(pol)
		// Marked, and the shared CDN address is not learned.
		if v := one(t, p, q, snitest.Message(snitest.Name("cloudflare-ech.com"), ech), "203.0.113.70"); v.kind != "mark" || v.mark != 0x20000 {
			t.Errorf("%+v", v)
		}
		if len(sets.get("SNK_2_d4")) != 0 {
			t.Error("ECH CDN address learned")
		}
	})
	t.Run("ipv6 off", func(t *testing.T) {
		// Set6 "" / V6Off: the policy leaves IPv6 alone (including ech: route),
		// so nothing is learned or marked.
		pol := quicPolicy()
		pol.V6Off = true
		pol.ECH = ECHRoute
		p, q, _ := quicProxy(pol)
		r := &recVerdicts{}
		d := snitest.Initial(snitest.V1, []byte{7}, 0, snitest.Crypto(0, snitest.Message(snitest.Name("example.tv"))))
		p.quicPacket(q, r, 6, 0, udp6("2001:db8::20", 50020, "2001:db8:1::80", d))
		if v := r.wait(t, 1)[0]; v.kind != "accept" {
			t.Errorf("%+v", v)
		}
		r2 := &recVerdicts{}
		d2 := snitest.Initial(snitest.V1, []byte{8}, 0, snitest.Crypto(0, snitest.Message(snitest.Name("cloudflare-ech.com"), ech)))
		p.quicPacket(q, r2, 7, 0, udp6("2001:db8::20", 50021, "2001:db8:1::81", d2))
		if v := r2.wait(t, 1)[0]; v.kind != "accept" {
			t.Errorf("ech route with V6Off marked IPv6: %+v", v)
		}
	})
}

func udp6(src string, sport uint16, dst string, payload []byte) []byte {
	h := make([]byte, 48)
	h[0] = 0x60
	binary.BigEndian.PutUint16(h[4:6], uint16(8+len(payload)))
	h[6] = 17
	copy(h[8:24], net.ParseIP(src))
	copy(h[24:40], net.ParseIP(dst))
	binary.BigEndian.PutUint16(h[40:42], sport)
	binary.BigEndian.PutUint16(h[42:44], 443)
	binary.BigEndian.PutUint16(h[44:46], uint16(8+len(payload)))
	return append(h, payload...)
}

func TestQUICQueueMarkWhenSetFails(t *testing.T) {
	p, q, _ := quicProxy(quicPolicy())
	p.Sets = failSets{}
	r := &recVerdicts{}
	d := snitest.Initial(snitest.V1, []byte{3}, 0, snitest.Crypto(0, snitest.Message(snitest.Name("example.tv"))))
	// QoS direction bits and old snake bits are cleared, the rest kept.
	p.quicPacket(q, r, 7, 0xc0ff0001, udp4("192.168.50.20", 50030, "203.0.113.81", d))
	if v := r.wait(t, 1)[0]; v.kind != "mark" || v.mark != 0x20001 {
		t.Errorf("%+v", v)
	}
}

type failSets struct{}

func (failSets) AddMany(string, []string) error { return os.ErrPermission }

func TestQUICQueueTimeoutUsesPartialHello(t *testing.T) {
	old := quicHelloWait
	quicHelloWait = 20 * time.Millisecond
	defer func() { quicHelloWait = old }()
	p, q, sets := quicProxy(quicPolicy())
	r := &recVerdicts{}
	big := append([]byte{0x00, 0x15, 0x05, 0x00}, make([]byte, 0x500)...)
	msg := snitest.Message(snitest.Name("x.example.tv"), big)
	// Only the first packet arrives; the second was lost.
	d := snitest.Initial(snitest.V1, []byte{4}, 0, snitest.Crypto(0, msg[:600]))
	p.quicPacket(q, r, 8, 0, udp4("192.168.50.20", 50040, "203.0.113.82", d))
	if v := r.wait(t, 1)[0]; v.kind != "accept" {
		t.Errorf("%+v", v)
	}
	if a := sets.get("SNK_2_d4"); len(a) != 1 {
		t.Errorf("server name from the partial ClientHello not used: %v", a)
	}
}

func TestQUICQueueDeviceScope(t *testing.T) {
	pol := quicPolicy()
	pol.Nets = []netip.Prefix{netip.MustParsePrefix("192.168.50.99/32")}
	p, q, sets := quicProxy(pol)
	r := &recVerdicts{}
	d := snitest.Initial(snitest.V1, []byte{5}, 0, snitest.Crypto(0, snitest.Message(snitest.Name("example.tv"))))
	p.quicPacket(q, r, 9, 0, udp4("192.168.50.20", 50050, "203.0.113.83", d))
	if v := r.wait(t, 1)[0]; v.kind != "accept" || len(sets.get("SNK_2_d4")) != 0 {
		t.Errorf("another device's connection routed: %+v %v", v, sets.get("SNK_2_d4"))
	}
}

// blockSets holds AddMany until released.
type blockSets struct {
	fakeSets
	gate chan struct{}
}

func (b *blockSets) AddMany(name string, entries []string) error {
	<-b.gate
	return b.fakeSets.AddMany(name, entries)
}

func TestQUICQueueHoldsWhileDeciding(t *testing.T) {
	p, q, _ := quicProxy(quicPolicy())
	bs := &blockSets{gate: make(chan struct{})}
	p.Sets = bs
	r := &recVerdicts{}
	d := snitest.Initial(snitest.V1, []byte{6}, 0, snitest.Crypto(0, snitest.Message(snitest.Name("example.tv"))))
	p.quicPacket(q, r, 1, 0, udp4("192.168.50.20", 50060, "203.0.113.84", d))
	// While the destination is being added, a later packet of the flow
	// (here a short header one) must wait too.
	time.Sleep(10 * time.Millisecond)
	p.quicPacket(q, r, 2, 0, udp4("192.168.50.20", 50060, "203.0.113.84", append([]byte{0x41}, make([]byte, 40)...)))
	time.Sleep(10 * time.Millisecond)
	r.mu.Lock()
	early := len(r.got)
	r.mu.Unlock()
	if early != 0 {
		t.Fatalf("released before the destination was added: %+v", r.got)
	}
	close(bs.gate)
	got := r.wait(t, 2)
	if got[0].id != 1 || got[1].id != 2 || got[0].kind != "accept" || got[1].kind != "accept" {
		t.Errorf("%+v", got)
	}
	if a := bs.get("SNK_2_d4"); len(a) != 1 {
		t.Errorf("%v", a)
	}
}
