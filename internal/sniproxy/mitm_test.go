package sniproxy

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/sni/snitest"
	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake/internal/mitm"
)

// helloWithALPN captures the ClientHello crypto/tls sends for a name.
func helloWithALPN(t *testing.T, name string, protos ...string) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() { _ = tls.Client(a, &tls.Config{ServerName: name, NextProtos: protos}).Handshake() }()
	buf := make([]byte, 16384)
	_ = b.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := b.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

type fakeMITM struct {
	plain  bool // sites without ECH are intercepted too
	mu     sync.Mutex
	want   map[string]bool
	lists  map[int][]string // instead of want: the sites of each policy's list
	asked  [][]int
	takers []int
	reqs   []mitm.Request
	take   bool // take the connection over (answer "TAKEN")
	redial bool // use a second upstream connection for the relay
	drops  int
	noECH  bool   // sites are known to publish no ECH configuration
	blocks bool   // the device refused the certificate and is blocked
	fakes  bool   // fake: lines answer everything
	list   []byte // the sites' ECH configuration
}

func (f *fakeMITM) Wants(client netip.Addr, policies []int, taker int, name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked, f.takers = append(f.asked, policies), append(f.takers, taker)
	if f.lists != nil {
		return slices.Contains(f.lists[taker], name)
	}
	return f.want[name]
}
func (f *fakeMITM) WantsPlain(client netip.Addr, policies []int, taker int, name string) bool {
	return f.Wants(client, policies, taker, name)
}
func (f *fakeMITM) InterceptPlain(r mitm.Request) (bool, error) {
	_, done, err := f.Intercept(r)
	return done, err
}
func (f *fakeMITM) Fakes(_ netip.Addr, _ []int, taker int, _ string) (bool, bool) {
	yes := f.fakes && max(taker, -taker) == 2
	return yes, yes
}
func (f *fakeMITM) Ended() uint64 { return 0 }
func (f *fakeMITM) EndFakes()     {}

func (f *fakeMITM) ECHOf(context.Context, string, mitm.DNS) []byte { return f.list }
func (f *fakeMITM) NoECH(string) bool                              { return f.noECH }
func (f *fakeMITM) Plain() bool                                    { return f.plain }
func (f *fakeMITM) Blocks(netip.Addr, string) bool                 { return f.blocks }

func (f *fakeMITM) NoteQUICDrop() {
	f.mu.Lock()
	f.drops++
	f.mu.Unlock()
}
func (f *fakeMITM) Intercept(r mitm.Request) (net.Conn, bool, error) {
	f.mu.Lock()
	f.reqs = append(f.reqs, r)
	f.mu.Unlock()
	if f.take {
		_, _ = r.Client.Write([]byte("TAKEN"))
		_ = r.Client.Close()
		_ = r.Up.Close()
		return nil, true, nil
	}
	if f.redial {
		_ = r.Up.Close()
		up, err := r.Redial(context.Background())
		return up, false, err
	}
	return r.Up, false, nil
}

// mitmHarness starts a proxy; with changes it before that.
func mitmHarness(t *testing.T, f *fakeMITM, with ...func(*Proxy)) (*Proxy, chan uint32) {
	t.Helper()
	up, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := up.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); c.Close() }()
		}
	}()
	marks := make(chan uint32, 10)
	p := &Proxy{Sets: &fakeSets{}, MITM: f,
		// HTTPS: the original destination is port 443 somewhere.
		origDst: func(*net.TCPConn) (netip.AddrPort, error) { return netip.MustParseAddrPort("203.0.113.9:443"), nil },
		dial: func(ctx context.Context, mark uint32, addr string) (net.Conn, error) {
			marks <- mark
			var d net.Dialer
			return d.DialContext(ctx, "tcp", up.Addr().String())
		},
	}
	for _, w := range with {
		w(p)
	}
	pol := Policy{ID: 7, Name: "p", Set: match.MustCompile([]string{"example.com"}), Mark: 0x70000, Set4: "SNK_7_d4"}
	if err := p.Configure(Config{Port: 0, Policies: []Policy{pol}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Stop(); up.Close() })
	return p, marks
}

func sendTo(t *testing.T, p *Proxy, payload []byte) []byte {
	t.Helper()
	c, err := net.Dial("tcp4", p.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write(payload)
	_ = c.(*net.TCPConn).CloseWrite()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	b, _ := io.ReadAll(c)
	return b
}

func TestMITMHandover(t *testing.T) {
	f := &fakeMITM{want: map[string]bool{"www.example.com": true}, take: true}
	p, marks := mitmHarness(t, f)
	hello := helloWithALPN(t, "www.example.com", "h2", "http/1.1")
	if got := string(sendTo(t, p, hello)); got != "TAKEN" {
		t.Fatalf("got %q", got)
	}
	if m := <-marks; m != 0x70000 {
		t.Fatalf("upstream mark %#x: the intercepted connection must leave through the policy's tunnel", m)
	}
	f.mu.Lock()
	r := f.reqs[0]
	asked, taker := f.asked[0], f.takers[0]
	f.mu.Unlock()
	if taker != 7 || r.Policy != 7 {
		t.Fatalf("asked for policy %d, intercepted for %d", taker, r.Policy)
	}
	if r.Name != "www.example.com" || len(r.ALPN) != 2 || r.ALPN[0] != "h2" || r.ALPN[1] != "http/1.1" || string(r.Prefix) != string(hello) ||
		r.ClientAddr.String() != "127.0.0.1" || r.DNS.Server != "1.1.1.1:53" || len(asked) != 1 || asked[0] != 7 {
		t.Fatalf("request %+v, policies %v", r, asked)
	}

	// Not taken: the bytes are relayed untouched (the echo server
	// returns the ClientHello), on the first or a second connection.
	for _, redial := range []bool{false, true} {
		f.take, f.redial = false, redial
		if got := sendTo(t, p, hello); string(got) != string(hello) {
			t.Fatalf("redial %v: relayed %d bytes, want the %d of the ClientHello", redial, len(got), len(hello))
		}
		<-marks
		if redial {
			if m := <-marks; m != 0x70000 {
				t.Fatalf("second connection's mark %#x", m)
			}
		}
	}

	// A name outside the policy's rules goes via WAN and asks the
	// router's own resolver.
	f.want["other.test"] = true
	sendTo(t, p, helloWithALPN(t, "other.test"))
	if m := <-marks; m != 0 {
		t.Fatalf("mark %#x for an unrouted connection", m)
	}
	f.mu.Lock()
	last, taker := f.reqs[len(f.reqs)-1], f.takers[len(f.takers)-1]
	f.mu.Unlock()
	if taker != 0 || last.Policy != 0 {
		t.Fatalf("policies %d and %d for a connection that none takes", taker, last.Policy)
	}
	if last.Name != "other.test" || last.DNS.Server != "127.0.0.1:53" {
		t.Fatalf("request %+v", last)
	}
}

// What the experiment never sees: names it does not want, connections
// that already use ECH, and anything that is not TLS.
func TestMITMLeavesOthersAlone(t *testing.T) {
	f := &fakeMITM{want: map[string]bool{"www.example.com": true, "cloudflare-ech.com": true}, take: true}
	p, marks := mitmHarness(t, f)
	plain := helloWithALPN(t, "unlisted.example.com", "h2")
	if got := sendTo(t, p, plain); string(got) != string(plain) {
		t.Fatal("an unlisted name was not relayed untouched")
	}
	<-marks
	p.askSite = realECHSite
	ech := snitest.Hello(snitest.Name("cloudflare-ech.com"), []byte{0xfe, 0x0d, 0, 1, 0})
	if got := sendTo(t, p, ech); string(got) != string(ech) {
		t.Fatal("an ECH connection was not relayed untouched")
	}
	<-marks
	if got := sendTo(t, p, []byte("SSH-2.0-test\r\n")); string(got) != "SSH-2.0-test\r\n" {
		t.Fatal("a non-TLS connection was not relayed untouched")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.reqs) != 0 {
		t.Fatalf("intercepted %+v", f.reqs)
	}
}

// QUIC to a name the experiment intercepts over TCP is dropped (the
// device falls back to TCP), but only when the site publishes an ECH
// configuration: otherwise nothing would be intercepted over TCP either.
func TestMITMDropsQUIC(t *testing.T) {
	one := func(t *testing.T, p *Proxy, q *quicState, name string) verdict {
		t.Helper()
		r := &recVerdicts{}
		d := snitest.Initial(snitest.V1, []byte{7, 7, 7, 7}, 0, snitest.Crypto(0, snitest.Message(snitest.Name(name))))
		p.quicPacket(q, r, 5, 0, udp4("192.168.50.20", 50010, "203.0.113.80", d))
		return r.wait(t, 1)[0]
	}
	f := &fakeMITM{want: map[string]bool{"www.example.tv": true}}
	p, q, _ := quicProxy(quicPolicy())
	p.MITM = f
	if v := one(t, p, q, "www.example.tv"); v.kind != "drop" || f.drops != 1 {
		t.Fatalf("%+v, drops %d", v, f.drops)
	}
	p, q, _ = quicProxy(quicPolicy()) // a new flow table: the verdict is kept per flow
	p.MITM = f
	if v := one(t, p, q, "unlisted.example.tv"); v.kind == "drop" {
		t.Fatalf("unlisted name: %+v", v)
	}
	f.noECH = true
	p, q, _ = quicProxy(quicPolicy())
	p.MITM = f
	if v := one(t, p, q, "www.example.tv"); v.kind == "drop" {
		t.Fatalf("no ECH configuration: %+v", v)
	}
	// Not if the device refused the certificate and is blocked for that.
	f.blocks = true
	p, q, _ = quicProxy(quicPolicy())
	p.MITM = f
	if v := one(t, p, q, "www.example.tv"); v.kind != "drop" {
		t.Fatalf("a blocked device: %+v", v)
	}
	f.blocks = false
	// Sites without ECH are intercepted over TCP too: their QUIC goes as well.
	f.plain = true
	p, q, _ = quicProxy(quicPolicy())
	p.MITM = f
	if v := one(t, p, q, "www.example.tv"); v.kind != "drop" {
		t.Fatalf("no ECH configuration, plain interception: %+v", v)
	}
}

// With no policy at all the proxy still runs for a redirected network,
// relays what the experiment does not take, and hands over what it does.
func TestMITMNetworkWithoutPolicies(t *testing.T) {
	f := &fakeMITM{want: map[string]bool{"www.example.com": true}, take: true}
	p, marks := mitmHarness(t, f)
	if err := p.Configure(Config{Port: 0, KeepRunning: true}); err != nil || !p.Running() {
		t.Fatalf("proxy stopped without policies: %v", err)
	}
	hello := helloWithALPN(t, "www.example.com", "h2")
	if got := string(sendTo(t, p, hello)); got != "TAKEN" {
		t.Fatalf("got %q", got)
	}
	if m := <-marks; m != 0 {
		t.Fatalf("mark %#x: nothing routes this connection, it goes via WAN", m)
	}
	f.mu.Lock()
	asked, dns := f.asked[0], f.reqs[0].DNS.Server
	f.mu.Unlock()
	if len(asked) != 0 || dns != "127.0.0.1:53" {
		t.Fatalf("policies %v, resolver %s", asked, dns)
	}
	other := helloWithALPN(t, "other.test", "h2")
	if got := sendTo(t, p, other); string(got) != string(other) {
		t.Fatal("an unlisted name was not relayed untouched")
	}
	if err := p.Configure(Config{Port: 0}); err != nil || p.Running() {
		t.Fatal("the proxy keeps running with nothing to do")
	}
}

// Which QUIC connections interception wants refused is the kernel's to
// carry out: a policy may have claimed them, and the proxy cannot tell.
func TestMITMQUICKernel(t *testing.T) {
	errFull := errors.New("set full")
	for _, c := range []struct {
		what    string
		applies bool
		err     error
		kind    string
		learned bool
	}{
		{"refused by the rules unless claimed", true, nil, "accept", false},
		{"TCP of this kind is not intercepted: the policy's rule applies", false, nil, "accept", true},
		{"the kernel could not be told", false, errFull, "drop", false},
	} {
		f := &fakeMITM{want: map[string]bool{"www.example.tv": true}}
		p, q, sets := quicProxy(quicPolicy())
		p.MITM = f
		var got []string
		refuse := func(client netip.AddrPort, dst netip.Addr) (bool, error) {
			got = append(got, client.String()+" "+dst.String())
			return c.applies, c.err
		}
		p.refuseQUIC.Store(&refuse)
		r := &recVerdicts{}
		d := snitest.Initial(snitest.V1, []byte{7, 7, 7, 7}, 0, snitest.Crypto(0, snitest.Message(snitest.Name("www.example.tv"))))
		p.quicPacket(q, r, 5, 0x1, udp4("192.168.50.20", 50010, "203.0.113.80", d))
		if v := r.wait(t, 1)[0]; v.kind != c.kind || v.mark != 0 {
			t.Errorf("%s: %+v", c.what, v)
		}
		if len(got) != 1 || got[0] != "192.168.50.20:50010 203.0.113.80" {
			t.Errorf("%s: asked for %v", c.what, got)
		}
		if l := len(sets.get("SNK_2_d4")) > 0; l != c.learned {
			t.Errorf("%s: learned %v", c.what, l)
		}
	}
}
