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
	"math/big"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snake/pkg/match"
)

// echExt is an ECH extension; no test here depends on what is in it.
var echExt = []byte{0xfe, 0x0d, 0, 1, 0}

// realECHSite answers for sites whose ECH is taken to be real.
func realECHSite(context.Context, func(context.Context) (net.Conn, error), string, *x509.CertPool) (bool, error) {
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
		got := string(sendTo(t, p, buildHello(sniExt(name), echExt)))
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

// A site is asked once, however many connections wait for its answer, and
// one that cannot be asked is asked again after a while.
func TestAskSiteOnce(t *testing.T) {
	var asked atomic.Int32
	var fail atomic.Bool
	p := &Proxy{askSite: func(context.Context, func(context.Context) (net.Conn, error), string, *x509.CertPool) (bool, error) {
		asked.Add(1)
		time.Sleep(50 * time.Millisecond)
		if fail.Load() {
			return false, errors.New("unreachable")
		}
		return false, nil
	}}
	dst := netip.MustParseAddrPort("203.0.113.9:443")
	if hides, known := p.hidesName("a.example", dst, nil, false); !hides || known {
		t.Fatalf("without waiting: %v %v", hides, known)
	}
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if hides, known := p.hidesName("a.example", dst, nil, true); hides || !known {
				t.Errorf("%v %v", hides, known)
			}
		})
	}
	wg.Wait()
	if hides, known := p.hidesName("a.example", dst, nil, false); hides || !known || asked.Load() != 1 {
		t.Fatalf("%v %v, asked %d times", hides, known, asked.Load())
	}

	defer func(d time.Duration) { echFailTTL = d }(echFailTTL)
	echFailTTL = 0
	fail.Store(true)
	if hides, _ := p.hidesName("b.example", dst, nil, true); !hides {
		t.Fatal("a site that gave no answer: the name was taken for the real one")
	}
	fail.Store(false)
	if hides, _ := p.hidesName("b.example", dst, nil, true); hides {
		t.Fatal("not asked again")
	}

	// The table stays bounded, and a panic counts as no answer.
	quick := &Proxy{askSite: func(_ context.Context, _ func(context.Context) (net.Conn, error), name string, _ *x509.CertPool) (bool, error) {
		if name == "panic.example" {
			panic("test")
		}
		return false, nil
	}}
	if hides, _ := quick.hidesName("panic.example", dst, nil, true); !hides {
		t.Fatal("panic")
	}
	for i := range echMaxAnswers + 10 {
		quick.hidesName(fmt.Sprint(i, ".example"), dst, nil, true)
	}
	if n := len(quick.echAnswers.m); n > echMaxAnswers || quick.echAnswers.asking != 0 {
		t.Fatalf("%d answers kept, %d being asked", n, quick.echAnswers.asking)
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
				h.p.askSite = func(ctx context.Context, dial func(context.Context) (net.Conn, error), _ string, _ *x509.CertPool) (bool, error) {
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
				hello := buildHello(sniExt(name), echExt)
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

// QUIC packets do not wait for the site's answer.
func TestQUICMadeUpECH(t *testing.T) {
	const name = "www.example.tv"
	port := uint16(50010)
	one := func(p *Proxy, q *quicState) verdict {
		t.Helper()
		r := &recVerdicts{}
		port++
		d := sealInitial(t, quicV1, 1, []byte{7, 7, 7, 7}, 0, cryptoFrame(0, helloMsg(buildHello(sniExt(name), echExt))))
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
				answer := make(chan struct{})
				p.askSite = func(context.Context, func(context.Context) (net.Conn, error), string, *x509.CertPool) (bool, error) {
					<-answer
					return real, nil
				}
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
				close(answer)
				if mitm || mode != ECHRelay {
					p.hidesName(name, netip.MustParseAddrPort("203.0.113.80:443"), nil, true)
				}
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
