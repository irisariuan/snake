package sniproxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake-core/shared/sni"
	"github.com/irisariuan/snake-core/shared/sni/snitest"

	"github.com/irisariuan/snake/internal/mitm"
)

// fakeHarness is a proxy with the real mitm package, on for the loopback
// network, and a site that answers "site" and counts connections to it.
type fakeHarness struct {
	p     *Proxy
	m     *mitm.Proxy
	conf  mitm.Config
	dials atomic.Int32
	down  atomic.Bool // the site cannot be reached
}

func newFakeHarness(t *testing.T, lines ...string) *fakeHarness {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "site") }))
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	h := &fakeHarness{m: mitm.New(t.TempDir(), roots)}
	h.conf = mitm.Config{Enabled: true, Sites: lines, Plain: true, Nets: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}
	h.configure(t)
	h.p = &Proxy{Sets: &fakeSets{}, MITM: h.m, Roots: roots, DNSServer: "127.0.0.1:1",
		origDst: func(*net.TCPConn) (netip.AddrPort, error) { return netip.MustParseAddrPort("203.0.113.9:443"), nil },
		dial: func(ctx context.Context, _ uint32, _ string) (net.Conn, error) {
			h.dials.Add(1)
			if h.down.Load() {
				return nil, errors.New("the site is down")
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
		},
	}
	if err := h.p.Configure(Config{KeepRunning: true, Policies: []Policy{h.policy("127.0.0.0/8")}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.p.Stop)
	return h
}

// policy is one for the devices of a network that takes no site.
func (h *fakeHarness) policy(network string) Policy {
	return Policy{ID: 3, Set: match.MustCompile([]string{"other.example"}), Nets: []netip.Prefix{netip.MustParsePrefix(network)}}
}

func (h *fakeHarness) configure(t *testing.T) {
	t.Helper()
	if err := h.m.Configure(h.conf); err != nil {
		t.Fatal(err)
	}
}

// client is a device that knows the router's authority.
func (h *fakeHarness) client(t *testing.T, protos ...string) *http.Client {
	pool := x509.NewCertPool()
	pool.AddCert(h.m.CA().Cert)
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, NextProtos: protos}, ForceAttemptHTTP2: slices.Contains(protos, "h2"),
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", h.p.Addr())
		}}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func get(t *testing.T, c *http.Client, url string) (int, string) {
	t.Helper()
	r, err := c.Get(url)
	if err != nil {
		t.Errorf("%s: %v", url, err)
		return 0, ""
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return r.StatusCode, string(b)
}

// A site of which every request is answered hears nothing of it.
func TestFakeWholeSite(t *testing.T) {
	for _, protos := range [][]string{nil, {"http/1.1"}, {"h2", "http/1.1"}} {
		h := newFakeHarness(t, `fake[status=404;header="X-Test: 1"]:www.example.com;body:"not here"`)
		if code, body := get(t, h.client(t, protos...), "https://www.example.com/a"); code != 404 || body != "not here" {
			t.Errorf("%v: %d %q", protos, code, body)
		}
		if n := h.dials.Load(); n != 0 {
			t.Errorf("%v: %d connections to the site", protos, n)
		}
		if st := h.m.Stats(); st.Intercepted != 1 || st.Alone != 1 || st.Plain != 0 {
			t.Errorf("%v: %+v", protos, st)
		}
	}
}

// Where some are, the others go to the site; without it those are still
// answered.
func TestFakeSomeOfSite(t *testing.T) {
	h := newFakeHarness(t, `fake:www.example.com/api;body:fake`)
	c := h.client(t)
	if _, body := get(t, c, "https://www.example.com/api/user"); body != "fake" {
		t.Errorf("%q", body)
	}
	if _, body := get(t, c, "https://www.example.com/"); body != "site" {
		t.Errorf("%q", body)
	}
	h.down.Store(true)
	c = h.client(t)
	if code, body := get(t, c, "https://www.example.com/api"); code != 200 || body != "fake" {
		t.Errorf("site down: %d %q", code, body)
	}
	if code, body := get(t, c, "https://www.example.com/"); code < 500 || body == "site" {
		t.Errorf("site down: %d %q", code, body)
	}
}

// A condition leaves other requests to the site.
func TestFakeCondition(t *testing.T) {
	h := newFakeHarness(t, `fake[param="id=1"]:www.example.com;body:fake`)
	c := h.client(t)
	if _, body := get(t, c, "https://www.example.com/?id=1"); body != "fake" {
		t.Errorf("%q", body)
	}
	if _, body := get(t, c, "https://www.example.com/?id=10"); body != "site" {
		t.Errorf("%q", body)
	}
}

// A device that the experiment is off for now gets the site again, also where
// it keeps its connection.
func TestFakeEnds(t *testing.T) {
	for what, change := range map[string]func(h *fakeHarness) error{
		"another network": func(h *fakeHarness) error {
			h.conf.Nets = []netip.Prefix{netip.MustParsePrefix("192.168.52.0/24")}
			return h.m.Configure(h.conf)
		},
		"stopped": func(h *fakeHarness) error {
			h.p.Stop()
			return nil
		},
		"left the policy": func(h *fakeHarness) error {
			return h.p.Configure(Config{KeepRunning: true, Policies: []Policy{h.policy("192.168.52.0/24")}})
		},
		"the policy takes the site": func(h *fakeHarness) error {
			p := h.policy("127.0.0.0/8")
			p.Set = match.MustCompile([]string{"www.example.com"})
			return h.p.Configure(Config{KeepRunning: true, Policies: []Policy{p}})
		},
	} {
		h := newFakeHarness(t, `fake:www.example.com;body:fake`)
		if what == "left the policy" {
			h.conf.Nets, h.conf.Policies = nil, map[int]bool{3: true}
			h.configure(t)
		}
		c := h.client(t)
		if _, body := get(t, c, "https://www.example.com/"); body != "fake" {
			t.Fatalf("%s: %q", what, body)
		}
		if err := change(h); err != nil {
			t.Fatal(err)
		}
		for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			r, err := c.Get("https://www.example.com/")
			if err != nil { // the site's own certificate, which this device does not know, or nobody listens
				break
			}
			r.Body.Close()
			if time.Now().After(end) {
				t.Fatalf("%s: still answered", what)
			}
		}
		if h.dials.Load() == 0 && what != "stopped" {
			t.Errorf("%s: the site was not asked", what)
		}
	}
}

// With the ECH extension the name may hide another one: nothing is answered
// for it before the site has said that it does not.
func TestFakeWaitsForECHAnswer(t *testing.T) {
	const name = "www.example.com"
	dst := netip.MustParseAddrPort("203.0.113.9:443")
	for ech, want := range map[echAnswer]bool{echUnknown: false, echHides: false, echOpen: true} {
		h := newFakeHarness(t, `fake:www.example.com;body:x`)
		h.down.Store(true)
		if ech != echUnknown {
			h.p.echAnswers.kept = map[echSite]echKept{{name, dst}: {ech, time.Now().Add(time.Hour)}}
		}
		got := sendTo(t, h.p, snitest.Hello(snitest.Name(name), echExt))
		if (h.dials.Load() == 0) != want || (len(got) > 0) != want {
			t.Errorf("answer %d: %d connections to the site, the device got %d bytes", ech, h.dials.Load(), len(got))
		}
	}
}

// A device that refused the certificate and is blocked for it does not get to
// the site; without the block it does, untouched.
func TestFakeRefused(t *testing.T) {
	for _, block := range []bool{true, false} {
		h := newFakeHarness(t, `fake:www.example.com;body:x`)
		h.conf.BlockRefused = block
		h.configure(t)
		dial := func() {
			c, err := tls.Dial("tcp", h.p.Addr(), &tls.Config{ServerName: "www.example.com", RootCAs: x509.NewCertPool()})
			if err == nil {
				c.Close()
				t.Fatal("the certificate was accepted")
			}
		}
		dial()
		for end := time.Now().Add(5 * time.Second); len(h.m.Stats().Bypass) == 0; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("the refusal was not noted")
			}
		}
		dial()
		if got := h.dials.Load() > 0; got == block {
			t.Errorf("blocked %v: got to the site %v", block, got)
		}
	}
}

// Where only sites with ECH are intercepted, a dial that fails is no reason to
// show the router's certificate for a site that is otherwise left alone.
func TestFakeECHOnly(t *testing.T) {
	for line, want := range map[string]bool{`fake:www.example.com/api;body:x`: false, `fake:www.example.com;body:x`: true} {
		h := newFakeHarness(t, line)
		h.conf.Plain = false
		h.configure(t)
		h.down.Store(true)
		got := sendTo(t, h.p, snitest.Hello(snitest.Name("www.example.com")))
		if (len(got) > 0) != want {
			t.Errorf("%s: the device got %d bytes", line, len(got))
		}
	}
}

// Over QUIC the device would get past the answers where only sites with ECH
// are intercepted.
func TestFakeQUIC(t *testing.T) {
	for _, fakes := range []bool{false, true} {
		p := &Proxy{MITM: &fakeMITM{want: map[string]bool{"www.example.com": true}, noECH: true, fakes: fakes}}
		refuse := func(netip.AddrPort, netip.Addr) (bool, error) { return true, nil }
		p.refuseQUIC.Store(&refuse)
		h := sni.Hello{ServerName: "www.example.com"}
		if refused, _ := p.quicMITM(netip.MustParseAddrPort("192.168.50.10:5000"), netip.MustParseAddrPort("203.0.113.9:443"), h, decision{byName: []int{2}}); refused != fakes {
			t.Errorf("all answered %v: refused %v", fakes, refused)
		}
	}
}
