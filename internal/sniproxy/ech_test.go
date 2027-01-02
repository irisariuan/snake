package sniproxy

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/sni/snitest"
	"github.com/irisariuan/snake-hiss/match"
)

// echExt is an ECH extension; no test here depends on what is in it.
var echExt = []byte{0xfe, 0x0d, 0, 1, 0}

// realECHSite answers for sites whose ECH is taken to be real.
func realECHSite(context.Context, func(context.Context) (net.Conn, error), string, []byte, *x509.CertPool) (bool, error) {
	return true, nil
}

// tlsSite is a TLS server with a certificate for names. public, if not "",
// is the public name of its ECH configuration.
func tlsSite(t *testing.T, public string, names ...string) (addr string, roots *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "site"}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	roots = x509.NewCertPool()
	roots.AddCert(cert)
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	if public != "" {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		c := append([]byte{1, 0, 0x20, 0, 32}, k.PublicKey().Bytes()...)
		c = append(c, 0, 4, 0, 1, 0, 1, 0, byte(len(public)))
		c = append(append(c, public...), 0, 0)
		conf := binary.BigEndian.AppendUint16([]byte{0xfe, 0x0d}, uint16(len(c)))
		cfg.EncryptedClientHelloKeys = []tls.EncryptedClientHelloKey{{Config: append(conf, c...), PrivateKey: k.Bytes(), SendAsRetry: true}}
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				_ = tls.Server(c, cfg).Handshake()
			}()
		}
	}()
	return ln.Addr().String(), roots
}

// Chrome and Firefox send a made-up ECH extension to every site without
// ECH. Those connections are intercepted; a connection whose name may
// stand for a hidden one is not.
func TestMITMTakesMadeUpECH(t *testing.T) {
	const name = "www.example.com"
	for what, tc := range map[string]struct {
		public string
		take   bool
	}{
		"site without ECH":                        {"", true},
		"site behind a provider with ECH":         {"provider-ech.example", true},
		"the provider's public name (hidden one)": {name, false},
	} {
		f := &fakeMITM{want: map[string]bool{name: true}, take: true}
		p, _ := mitmHarness(t, f)
		addr, roots := tlsSite(t, tc.public, name)
		var marks sync.Map
		p.Roots = roots
		p.dial = func(ctx context.Context, mark uint32, _ string) (net.Conn, error) {
			marks.Store(mark, true)
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		}
		got := string(sendTo(t, p, snitest.Hello(snitest.Name(name), echExt)))
		if (got == "TAKEN") != tc.take || (len(f.reqs) == 1) != tc.take {
			t.Errorf("%s: got %q, handed over %d", what, got, len(f.reqs))
		}
		marks.Range(func(m, _ any) bool {
			if m != uint32(0x70000) {
				t.Errorf("%s: the site was reached outside the policy's tunnel (mark %#x)", what, m)
			}
			return true
		})
	}
}

// The site's configuration is looked up before it is asked, but only for a
// connection that would be intercepted.
func TestAskedWithList(t *testing.T) {
	for _, mode := range []string{ECHRelay, ECHRoute} {
		f := &fakeMITM{want: map[string]bool{"www.example.com": true}, take: true, list: []byte("list")}
		p, _ := mitmHarness(t, f)
		pol := Policy{ID: 7, Name: "p", ECH: mode, Set: match.MustCompile([]string{"example.com"}), Mark: 0x70000}
		other := pol
		other.ID, other.Mark, other.Set = 8, 0x80000, match.MustCompile([]string{"else.test"})
		other.ECH = ECHDrop
		if err := p.Configure(Config{Port: 0, Policies: []Policy{pol, other}}); err != nil {
			t.Fatal(err)
		}
		var mu sync.Mutex
		got := map[string]string{}
		p.askSite = func(_ context.Context, _ func(context.Context) (net.Conn, error), name string, list []byte, _ *x509.CertPool) (bool, error) {
			mu.Lock()
			defer mu.Unlock()
			got[name] = string(list)
			return false, nil
		}
		for name, want := range map[string]string{"www.example.com": "list", "www.else.test": ""} {
			sendTo(t, p, snitest.Hello(snitest.Name(name), echExt))
			mu.Lock()
			if list, asked := got[name]; !asked || list != want {
				t.Errorf("%q: %s: asked %v with %q", mode, name, asked, list)
			}
			mu.Unlock()
		}
	}
}

// The site cannot be asked whether the name may be hidden: the connection
// goes on, unless the device refused the certificate and is blocked for that.
func TestMITMBlockedWithUnknownECH(t *testing.T) {
	const name = "www.example.com"
	for _, blocks := range []bool{false, true} {
		f := &fakeMITM{want: map[string]bool{name: true}, take: true, blocks: blocks}
		p, _ := mitmHarness(t, f)
		var hellos atomic.Int32 // that got to the site as the device sent them
		var sites sync.WaitGroup
		hello := snitest.Hello(snitest.Name(name), echExt)
		p.dial = func(context.Context, uint32, string) (net.Conn, error) {
			a, b := net.Pipe()
			sites.Add(1)
			go func() {
				defer sites.Done()
				defer b.Close()
				got := make([]byte, len(hello))
				if n, _ := io.ReadAtLeast(b, got, 1); bytes.Equal(got[:n], hello) {
					hellos.Add(1)
				}
			}()
			return a, nil
		}
		sendTo(t, p, hello)
		sites.Wait() // until each has counted what it got
		if (hellos.Load() == 0) != blocks || len(f.reqs) != 0 {
			t.Errorf("blocked %v: %d got to the site, %d handed over", blocks, hellos.Load(), len(f.reqs))
		}
	}
}

type askFunc = func(context.Context, func(context.Context) (net.Conn, error), string, []byte, *x509.CertPool) (bool, error)

// answers makes an askSite that calls f with the name.
func answers(f func(name string) (bool, error)) askFunc {
	return func(_ context.Context, _ func(context.Context) (net.Conn, error), name string, _ []byte, _ *x509.CertPool) (bool, error) {
		return f(name)
	}
}

// A site is asked once, however many connections wait for its answer, and
// a failure is kept for a while, but only for who had it.
func TestAskSiteOnce(t *testing.T) {
	var asked atomic.Int32
	var fail atomic.Bool
	p := &Proxy{askSite: answers(func(string) (bool, error) {
		asked.Add(1)
		time.Sleep(50 * time.Millisecond)
		if fail.Load() {
			return false, errors.New("unreachable")
		}
		return false, nil
	})}
	dst := netip.MustParseAddrPort("203.0.113.9:443")
	one, two := netip.MustParseAddr("192.168.50.20"), netip.MustParseAddr("192.168.50.21")
	if a := p.echKnown("a.example", dst); a != echUnknown {
		t.Fatalf("before asking: %v", a)
	}
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if a := p.askECH(one, "a.example", dst, 1, nil, nil); a != echOpen {
				t.Errorf("%v", a)
			}
		})
	}
	wg.Wait()
	if a, b := p.echKnown("a.example", dst), p.askECH(two, "a.example", dst, 2, nil, nil); a != echOpen || b != echOpen || asked.Load() != 1 {
		t.Fatalf("%v %v, asked %d times", a, b, asked.Load())
	}

	fail.Store(true)
	for range 2 {
		if a := p.askECH(one, "b.example", dst, 1, nil, nil); a != echUnknown {
			t.Fatalf("no answer: %v", a)
		}
	}
	if asked.Load() != 2 {
		t.Fatalf("a failure is not kept: asked %d times", asked.Load())
	}
	fail.Store(false)
	// Through another tunnel, or from another device, it is asked.
	if a := p.askECH(one, "b.example", dst, 2, nil, nil); a != echOpen {
		t.Fatalf("another tunnel got the failure: %v", a)
	}
	if a := p.askECH(one, "b.example", dst, 1, nil, nil); a != echOpen {
		t.Fatalf("a valid answer is not shared: %v", a)
	}
}

// One device cannot keep the others from asking: its own questions wait,
// and one that did not get its turn is asked the next time.
func TestAskSiteLimits(t *testing.T) {
	defer func(d time.Duration) { echAskTimeout = d }(echAskTimeout)
	echAskTimeout = 300 * time.Millisecond
	release := make(chan struct{})
	var running, most atomic.Int32
	p := &Proxy{askSite: answers(func(name string) (bool, error) {
		if name == "quick.example" {
			return false, nil
		}
		if n := running.Add(1); n > most.Load() {
			most.Store(n)
		}
		defer running.Add(-1)
		<-release
		return false, nil
	})}
	dst := netip.MustParseAddrPort("203.0.113.9:443")
	busy, other := netip.MustParseAddr("192.168.50.20"), netip.MustParseAddr("192.168.50.21")
	var wg sync.WaitGroup
	for i := range 3 * echMaxPerClient {
		wg.Go(func() { p.askECH(busy, fmt.Sprint(i, ".example"), dst, 1, nil, nil) })
	}
	// Until then a place is free, and who gets it waits for release.
	for end := time.Now().Add(10 * time.Second); running.Load() < echMaxPerClient; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("only %d are asked", running.Load())
		}
	}
	if a := p.askECH(other, "quick.example", dst, 1, nil, nil); a != echOpen {
		t.Fatalf("another device: %v", a)
	}
	if a := p.askECH(busy, "late.example", dst, 1, nil, nil); a != echUnknown {
		t.Fatalf("past the limit: %v", a)
	}
	close(release)
	wg.Wait()
	if a := p.askECH(busy, "late.example", dst, 1, nil, nil); a != echOpen {
		t.Fatalf("not asked again although it never was: %v", a)
	}
	e := &p.echAnswers
	if most.Load() != echMaxPerClient || e.asking != 0 || len(e.perClient) != 0 {
		t.Fatalf("%d at once, %d left over, %v", most.Load(), e.asking, e.perClient)
	}
	// What is kept stays bounded.
	p.askSite = answers(func(name string) (bool, error) {
		if name[0]%2 == 0 {
			return false, errors.New("unreachable")
		}
		return false, nil
	})
	for i := range 3 * echMaxAnswers {
		p.askECH(busy, fmt.Sprint(i%10, i, ".example"), dst, 1, nil, nil)
	}
	if len(e.kept) > echMaxAnswers || len(e.questions) > echMaxAnswers {
		t.Fatalf("%d answers and %d questions kept", len(e.kept), len(e.questions))
	}
}

// No valid answer (a tunnel that is down, a bad certificate): the
// connection must not get past a rule for its name, and no address, which
// may be shared by many sites, is learned.
func TestNoAnswerAboutECH(t *testing.T) {
	first := func(mode string) Policy {
		return Policy{ID: 1, Name: "first", ECH: mode, Mark: 0x10000, Set4: "SNK_1_d4", DropSet4: "SNK_1_x4", Set: match.MustCompile([]string{"drop:own-ads.example"})}
	}
	second := Policy{ID: 2, Name: "second", Mark: 0x20000, Set4: "SNK_2_d4", DropSet4: "SNK_2_x4", Set: match.MustCompile([]string{"two.example", "drop:ads.example"})}
	const refused = 0xffffffff
	for _, c := range []struct {
		mode, name string
		want       uint32
	}{
		{ECHPassthrough, "two.example", 0x20000}, // by its tunnel or kill switch, not by WAN
		{ECHPassthrough, "ads.example", refused},
		{ECHPassthrough, "own-ads.example", refused},
		{ECHPassthrough, "other.example", 0},
		{ECHRoute, "two.example", 0x10000},
		{ECHRoute, "ads.example", refused},
		{ECHRoute, "other.example", 0x10000},
		{ECHDrop, "two.example", refused},
		{ECHDrop, "own-ads.example", refused},
		{ECHDrop, "other.example", refused},
	} {
		what := c.mode + ", " + c.name
		h := newHarness(t, []Policy{first(c.mode), second})
		h.p.askSite = answers(func(string) (bool, error) { return true, errors.New("tunnel down") })
		hello := snitest.Hello(snitest.Name(c.name), echExt)
		got, _ := h.send(t, hello)
		if c.want == refused {
			if len(got) != 0 {
				t.Errorf("%s: relayed", what)
			}
		} else if m := h.mark(t); m != c.want || !bytes.Equal(got, hello) {
			t.Errorf("%s: mark %#x, want %#x", what, m, c.want)
		}
		for _, set := range []string{"SNK_1_d4", "SNK_1_x4", "SNK_2_d4", "SNK_2_x4"} {
			if a := h.sets.get(set); len(a) != 0 {
				t.Errorf("%s: learned into %s: %v", what, set, a)
			}
		}
	}

	// The same for QUIC, which is not asked about at all.
	for _, c := range []struct{ mode, name, want string }{
		{ECHPassthrough, "two.example", "drop"},
		{ECHPassthrough, "ads.example", "drop"},
		{ECHPassthrough, "other.example", "accept"},
		{ECHRoute, "ads.example", "drop"},
		{ECHRoute, "two.example", "mark"},
		{ECHDrop, "two.example", "drop"},
	} {
		p, q, sets := quicProxy(first(c.mode), second)
		noDial(t, p)
		r := &recVerdicts{}
		d := snitest.Initial(snitest.V1, []byte{7, 7, 7, 7}, 0, snitest.Crypto(0, snitest.Message(snitest.Name(c.name), echExt)))
		p.quicPacket(q, r, 5, 0, udp4("192.168.50.20", 50010, "203.0.113.80", d))
		if v := r.wait(t, 1)[0]; v.kind != c.want || v.kind == "mark" && v.mark != 0x10000 {
			t.Errorf("QUIC, %s, %s: %+v, want %s", c.mode, c.name, v, c.want)
		}
		if a := append(sets.get("SNK_1_x4"), sets.get("SNK_2_x4")...); len(a) != 0 {
			t.Errorf("QUIC, %s, %s: learned %v", c.mode, c.name, a)
		}
	}
}

// noDial fails the test when p asks or connects to a site.
func noDial(t *testing.T, p *Proxy) {
	p.askSite = answers(func(name string) (bool, error) {
		t.Errorf("%s was asked", name)
		return true, nil
	})
	p.dial = func(_ context.Context, mark uint32, addr string) (net.Conn, error) {
		t.Errorf("connected to %s, mark %#x", addr, mark)
		return nil, errors.New("not here")
	}
}

// A QUIC packet never makes the router connect to a site: the device may
// belong to a policy that does not sniff (its whole traffic in a tunnel),
// and the address may be a private one.
func TestQUICNeverAsks(t *testing.T) {
	for _, dst := range []string{"203.0.113.80", "192.168.1.10"} {
		p, q, _ := quicProxy()
		noDial(t, p)
		p.MITM = &fakeMITM{want: map[string]bool{"www.example.tv": true}, plain: true}
		r := &recVerdicts{}
		d := snitest.Initial(snitest.V1, []byte{7, 7, 7, 7}, 0, snitest.Crypto(0, snitest.Message(snitest.Name("www.example.tv"), echExt)))
		p.quicPacket(q, r, 5, 0, udp4("192.168.50.20", 50010, dst, d))
		if v := r.wait(t, 1)[0]; v.kind != "drop" {
			t.Errorf("%s: %+v", dst, v)
		}
		time.Sleep(20 * time.Millisecond) // nothing in the background either
	}
}

// ech: drop, route and passthrough concern hidden names: a connection with
// a made-up extension follows the rules for its name.
func TestMadeUpECHFollowsRules(t *testing.T) {
	first := func(mode string) Policy {
		return Policy{ID: 1, Name: "first", ECH: mode, Mark: 0x10000, Set: match.MustCompile([]string{"one.example", "drop:ads.example"})}
	}
	second := Policy{ID: 2, Name: "second", Mark: 0x20000, Set: match.MustCompile([]string{"two.example"})}
	const refused = 0xffffffff
	for _, mode := range []string{ECHDrop, ECHRoute, ECHPassthrough, ECHRelay} {
		for name, want := range map[string]uint32{"one.example": 0x10000, "two.example": 0x20000, "other.example": 0, "ads.example": refused} {
			for _, real := range []bool{false, true} {
				asked := make(chan uint32, 1)
				h := newHarness(t, []Policy{first(mode), second})
				h.p.askSite = func(ctx context.Context, dial func(context.Context) (net.Conn, error), _ string, _ []byte, _ *x509.CertPool) (bool, error) {
					c, err := dial(ctx)
					if err != nil {
						return true, err
					}
					c.Close()
					asked <- h.mark(t)
					return real, nil
				}
				want := want
				if real {
					switch {
					case mode == ECHDrop:
						want = refused
					case mode == ECHPassthrough:
						want = 0
					case mode == ECHRoute && want != refused:
						want = 0x10000
					}
				}
				hello := snitest.Hello(snitest.Name(name), echExt)
				got, _ := h.send(t, hello)
				what := fmt.Sprintf("%s, %s, real %v", mode, name, real)
				if want == refused {
					if len(got) != 0 {
						t.Errorf("%s: relayed", what)
					}
				} else if !bytes.Equal(got, hello) {
					t.Errorf("%s: not relayed", what)
				} else if m := h.mark(t); m != want {
					t.Errorf("%s: mark %#x, want %#x", what, m, want)
				}
				// The site is asked through a policy that takes the
				// connection, never past them, and never when the
				// connection is refused either way.
				select {
				case m := <-asked:
					if mode == ECHRelay || m == 0 || mode == ECHRoute && m != 0x10000 || name == "two.example" && mode != ECHRoute && m != 0x20000 || name == "ads.example" && mode != ECHPassthrough {
						t.Errorf("%s: asked through mark %#x", what, m)
					}
				default:
				}
			}
		}
	}
}

// QUIC connections follow what a site answered over TCP.
func TestQUICMadeUpECH(t *testing.T) {
	const name = "www.example.tv"
	port := uint16(50010)
	one := func(p *Proxy, q *quicState) verdict {
		t.Helper()
		r := &recVerdicts{}
		port++
		d := snitest.Initial(snitest.V1, []byte{7, 7, 7, 7}, 0, snitest.Crypto(0, snitest.Message(snitest.Name(name), echExt)))
		p.quicPacket(q, r, 5, 0, udp4("192.168.50.20", port, "203.0.113.80", d))
		return r.wait(t, 1)[0]
	}
	for _, mode := range []string{ECHRelay, ECHDrop, ECHRoute, ECHPassthrough} {
		for _, mitm := range []bool{false, true} {
			for _, real := range []bool{false, true} {
				what := fmt.Sprintf("%s, mitm %v, real %v", mode, mitm, real)
				pol := quicPolicy()
				pol.ECH = mode
				p, q, _ := quicProxy(pol)
				noDial(t, p)
				if mitm {
					p.MITM = &fakeMITM{want: map[string]bool{name: true}, plain: true}
				}
				want := "accept" // its address is in the policy's set
				if mitm || mode == ECHDrop || mode == ECHPassthrough {
					want = "drop" // the client goes on over TCP
				}
				if v := one(p, q); v.kind != want {
					t.Errorf("%s: before the answer: %+v, want %s", what, v, want)
				}
				p.askSite = answers(func(string) (bool, error) { return real, nil })
				p.askECH(netip.MustParseAddr("192.168.50.99"), name, netip.MustParseAddrPort("203.0.113.80:443"), 0, nil, nil)
				want = "accept"
				if mode == ECHDrop && real || mitm && !real {
					want = "drop"
				}
				if v := one(p, q); v.kind != want {
					t.Errorf("%s: after the answer: %+v, want %s", what, v, want)
				}
			}
		}
	}
}

// While it is not known whether the ECH of a connection is made up, an ech:
// route policy takes it, but the list for its name counts for interception
// too: a connection of a blocked app or over QUIC gets no way around.
func TestUnknownECHKeepsNamesList(t *testing.T) {
	first := Policy{ID: 1, Name: "first", ECH: ECHRoute, Mark: 0x10000, Set: match.MustCompile([]string{"one.example"})}
	second := Policy{ID: 2, Name: "second", Mark: 0x20000, Set: match.MustCompile([]string{"two.example"})}
	third := Policy{ID: 3, Name: "conditions", Mark: 0x30000, Set: match.MustCompile([]string{"if:x.example;then:route:cond.example"})}
	lists := map[int][]string{0: {"other.example", "cond.example"}, 2: {"two.example"}}
	site, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer site.Close()
	go func() {
		for {
			c, err := site.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); c.Close() }()
		}
	}()
	for name, listed := range map[string]bool{"two.example": true, "other.example": true, "cond.example": true, "free.example": false} {
		tcp := &Proxy{Sets: &fakeSets{}, MITM: &fakeMITM{lists: lists, plain: true, blocks: true},
			origDst: func(*net.TCPConn) (netip.AddrPort, error) { return netip.MustParseAddrPort("203.0.113.9:443"), nil },
			askSite: func(context.Context, func(context.Context) (net.Conn, error), string, []byte, *x509.CertPool) (bool, error) {
				return false, errors.New("no answer")
			},
			dial: func(ctx context.Context, _ uint32, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", site.Addr().String())
			}}
		if err := tcp.Configure(Config{Policies: []Policy{first, second, third}}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tcp.Stop)
		hello := snitest.Hello(snitest.Name(name), echExt)
		if got := sendTo(t, tcp, hello); (len(got) == 0) != listed {
			t.Errorf("%s: %d bytes relayed", name, len(got))
		}

		p, q, _ := quicProxy()
		noDial(t, p)
		if err := p.Configure(Config{Policies: []Policy{first, second, third}, RefuseQUIC: func(netip.AddrPort, netip.Addr) (bool, error) { return true, errors.New("not here") }}); err != nil {
			t.Fatal(err)
		}
		p.MITM = &fakeMITM{lists: lists, plain: true}
		r := &recVerdicts{}
		d := snitest.Initial(snitest.V1, []byte{7, 7, 7, 7}, 0, snitest.Crypto(0, snitest.Message(snitest.Name(name), echExt)))
		p.quicPacket(q, r, 5, 0, udp4("192.168.50.20", 50010, "203.0.113.80", d))
		if v := r.wait(t, 1)[0]; (v.kind == "drop") != listed {
			t.Errorf("QUIC, %s: %+v", name, v)
		}
	}
}
