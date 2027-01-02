package mitm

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
	"encoding/hex"
	"errors"
	shared "github.com/irisariuan/snake-core/shared/config"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// echKey makes an ECH key pair and its ECHConfig (draft-ietf-tls-esni /
// RFC 9849 layout: version 0xfe0d, HpkeKeyConfig, maximum_name_length,
// public_name, extensions) for X25519, HKDF-SHA256, AES-128-GCM.
func echKey(t testing.TB, id uint8, publicName string) tls.EncryptedClientHelloKey {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := k.PublicKey().Bytes()
	var c []byte
	c = append(c, id)
	c = binary.BigEndian.AppendUint16(c, 0x0020) // KEM: DHKEM(X25519, HKDF-SHA256)
	c = binary.BigEndian.AppendUint16(c, uint16(len(pub)))
	c = append(c, pub...)
	c = binary.BigEndian.AppendUint16(c, 4)      // cipher suites length
	c = binary.BigEndian.AppendUint16(c, 0x0001) // KDF: HKDF-SHA256
	c = binary.BigEndian.AppendUint16(c, 0x0001) // AEAD: AES-128-GCM
	c = append(c, 32)                            // maximum_name_length
	c = append(c, uint8(len(publicName)))
	c = append(c, publicName...)
	c = binary.BigEndian.AppendUint16(c, 0) // extensions
	cfg := binary.BigEndian.AppendUint16(nil, 0xfe0d)
	cfg = binary.BigEndian.AppendUint16(cfg, uint16(len(c)))
	cfg = append(cfg, c...)
	return tls.EncryptedClientHelloKey{Config: cfg, PrivateKey: k.Bytes(), SendAsRetry: true}
}

func configList(keys ...tls.EncryptedClientHelloKey) []byte {
	var all []byte
	for _, k := range keys {
		all = append(all, k.Config...)
	}
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(all))), all...)
}

// site is a TLS server that speaks ECH: its certificate covers the secret
// name and the public (outer) name.
type site struct {
	ln    net.Listener
	cfg   *tls.Config // changed only before the first connection
	roots *x509.CertPool
	mu    sync.Mutex
	seen  []tls.ConnectionState
}

const (
	secretName = "secret.example"
	publicName = "public.example"
)

func newSite(t *testing.T, keys ...tls.EncryptedClientHelloKey) *site {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "public web CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caT, caT, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	lt := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: secretName}, DNSNames: []string{secretName, publicName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, lt, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	s := &site{roots: x509.NewCertPool()}
	s.roots.AddCert(caCert)
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"h2", "http/1.1"},
		EncryptedClientHelloKeys: keys}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.ln, s.cfg = ln, cfg
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				tc := tls.Server(c, cfg)
				if err := tc.Handshake(); err != nil {
					return
				}
				s.mu.Lock()
				s.seen = append(s.seen, tc.ConnectionState())
				s.mu.Unlock()
				buf := make([]byte, 1024)
				for {
					n, err := tc.Read(buf)
					if n > 0 {
						_, _ = tc.Write(bytes.ToUpper(buf[:n]))
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return s
}

func (s *site) states() []tls.ConnectionState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]tls.ConnectionState(nil), s.seen...)
}

// front plays the SNI proxy: it accepts a device's connection, reads its
// ClientHello record, dials the site and hands the connection to m. What
// m does not take is relayed untouched.
type front struct {
	ln   net.Listener
	ech  []byte // what the resolver says about every name
	alpn []string
	mu   sync.Mutex
	done []bool // per connection: intercepted?
}

func readRecord(c net.Conn) ([]byte, error) {
	h := make([]byte, 5)
	if _, err := io.ReadFull(c, h); err != nil {
		return nil, err
	}
	body := make([]byte, binary.BigEndian.Uint16(h[3:]))
	if _, err := io.ReadFull(c, body); err != nil {
		return nil, err
	}
	return append(h, body...), nil
}

func newFront(t *testing.T, m *Proxy, s *site, ech []byte) *front {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &front{ln: ln, ech: ech, alpn: []string{"h2", "http/1.1"}}
	t.Cleanup(func() { ln.Close() })
	dial := func(context.Context) (net.Conn, error) { return net.Dial("tcp", s.ln.Addr().String()) }
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				hello, err := readRecord(c)
				if err != nil {
					c.Close()
					return
				}
				up, err := dial(context.Background())
				if err != nil {
					c.Close()
					return
				}
				client := netip.MustParseAddr("192.168.50.10")
				done := false
				if m.Wants(client, []int{1}, 0, secretName) {
					up, done, err = m.Intercept(Request{Client: c, ClientAddr: client, Prefix: hello, Name: secretName, ALPN: f.alpn, Up: up, Redial: dial, DNS: f.dns(t)})
				}
				f.mu.Lock()
				f.done = append(f.done, done)
				f.mu.Unlock()
				if done {
					return
				}
				if err != nil || up == nil {
					c.Close()
					return
				}
				_, _ = up.Write(hello)
				go func() { _, _ = io.Copy(up, c); up.Close() }()
				_, _ = io.Copy(c, up)
				c.Close()
			}()
		}
	}()
	return f
}

// dns is a resolver that knows what f.ech says.
func (f *front) dns(t *testing.T) DNS {
	return DNS{Server: "resolver:53", Dial: func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			q := make([]byte, 2048)
			n, err := b.Read(q)
			if err != nil {
				return
			}
			var recs []dnsmessage.HTTPSResource
			if f.ech != nil {
				r := dnsmessage.SVCBResource{Priority: 1, Target: dnsmessage.MustNewName(".")}
				r.SetParam(dnsmessage.SVCParamECH, f.ech)
				recs = append(recs, dnsmessage.HTTPSResource{SVCBResource: r})
			}
			_, _ = b.Write(dnsAnswer(t, q[:n], recs...))
		}()
		return a, nil
	}}
}

func waitStats(t *testing.T, m *Proxy, what string, ok func(Stats) bool) Stats {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		st := m.Stats()
		if ok(st) {
			return st
		}
		if time.Now().After(end) {
			t.Fatalf("%s: %+v", what, st)
		}
	}
}

func (f *front) intercepted() []bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]bool(nil), f.done...)
}

func newProxy(t *testing.T, s *site) *Proxy {
	t.Helper()
	m := New(t.TempDir(), s.roots)
	if err := m.Configure(Config{Enabled: true, Sites: []string{"*.example"}, Router: true}); err != nil {
		t.Fatal(err)
	}
	return m
}

// device connects like a client that trusts roots and returns the issuer
// of the certificate it saw and the echo of "hello".
func device(t *testing.T, f *front, roots *x509.CertPool) (issuer, echo, proto string, err error) {
	t.Helper()
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", f.ln.Addr().String(),
		&tls.Config{ServerName: secretName, RootCAs: roots, NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		return "", "", "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("hello")); err != nil {
		return "", "", "", err
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(c, buf); err != nil {
		return "", "", "", err
	}
	st := c.ConnectionState()
	return st.PeerCertificates[0].Issuer.CommonName, string(buf), st.NegotiatedProtocol, nil
}

func deviceRoots(m *Proxy) *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(m.CA().Cert)
	return p
}

func TestInterceptWithECH(t *testing.T) {
	key := echKey(t, 1, publicName)
	s := newSite(t, key)
	m := newProxy(t, s)
	f := newFront(t, m, s, configList(key))

	issuer, echo, proto, err := device(t, f, deviceRoots(m))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(issuer, "snake router CA") || echo != "HELLO" || proto != "h2" {
		t.Fatalf("issuer %q, echo %q, protocol %q", issuer, echo, proto)
	}
	st := s.states()
	if len(st) != 1 || !st[0].ECHAccepted || st[0].ServerName != secretName || st[0].NegotiatedProtocol != "h2" {
		t.Fatalf("the site saw %+v", st)
	}
	for end := time.Now().Add(5 * time.Second); m.Stats().Active != 0 && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	if got := m.Stats(); got.Intercepted != 1 || got.Active != 0 || got.CA == nil || len(got.Bypass) != 0 {
		t.Fatalf("stats %+v", got)
	}
	// The key file is private, and the authority survives a restart.
	fi, err := os.Stat(filepath.Join(m.Dir, caKeyFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v", fi, err)
	}
	m2 := New(m.Dir, nil)
	if err := m2.Configure(Config{Enabled: true, Sites: []string{"*.example"}, Router: true}); err != nil {
		t.Fatal(err)
	}
	if m2.CA().Info().Fingerprint != m.CA().Info().Fingerprint {
		t.Fatal("a second start created another authority")
	}
}

// A site without an ECH configuration is not intercepted: the device sees
// the site's own certificate.
func TestNoECHPassesThrough(t *testing.T) {
	s := newSite(t)
	m := newProxy(t, s)
	f := newFront(t, m, s, nil)
	issuer, echo, _, err := device(t, f, s.roots)
	if err != nil {
		t.Fatal(err)
	}
	if issuer != "public web CA" || echo != "HELLO" {
		t.Fatalf("issuer %q, echo %q", issuer, echo)
	}
	if got := m.Stats(); got.Intercepted != 0 || got.NoECH != 1 {
		t.Fatalf("stats %+v", got)
	}
	if d := f.intercepted(); len(d) != 1 || d[0] {
		t.Fatalf("intercepted %v", d)
	}
}

// With Plain, a site without ECH is intercepted too: the router connects
// to it with ordinary TLS, and the site sees the name as it would have
// from the device.
func TestPlainInterceptsWithoutECH(t *testing.T) {
	s := newSite(t) // no ECH keys
	m := newProxy(t, s)
	if err := m.Configure(Config{Enabled: true, Sites: []string{"*.example"}, Router: true, Plain: true}); err != nil {
		t.Fatal(err)
	}
	if !m.Plain() {
		t.Fatal("Plain not reported")
	}
	f := newFront(t, m, s, nil)
	issuer, echo, proto, err := device(t, f, deviceRoots(m))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(issuer, "snake router CA") || echo != "HELLO" || proto != "h2" {
		t.Fatalf("issuer %q, echo %q, protocol %q", issuer, echo, proto)
	}
	if st := s.states(); len(st) != 1 || st[0].ECHAccepted || st[0].ServerName != secretName {
		t.Fatalf("the site saw %+v", st)
	}
	for end := time.Now().Add(5 * time.Second); m.Stats().Active != 0 && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	if got := m.Stats(); got.Intercepted != 1 || got.Plain != 1 || got.NoECH != 0 {
		t.Fatalf("stats %+v", got)
	}
}

// Names are hidden where a site can do that, unless they are to go as sent. If
// only sites with ECH are intercepted, they are always hidden.
func TestNameAsSent(t *testing.T) {
	for _, c := range []struct{ plain, asSent, hidden bool }{{true, false, true}, {true, true, false}, {false, true, true}} {
		key := echKey(t, 1, publicName)
		s := newSite(t, key)
		m := newProxy(t, s)
		if err := m.Configure(Config{Enabled: true, Sites: []string{"*.example"}, Router: true, Plain: c.plain, AsSent: c.asSent}); err != nil {
			t.Fatal(err)
		}
		issuer, _, _, err := device(t, newFront(t, m, s, configList(key)), deviceRoots(m))
		if err != nil || !strings.HasPrefix(issuer, "snake router CA") {
			t.Fatalf("%+v: not intercepted: %q %v", c, issuer, err)
		}
		if st := s.states(); len(st) != 1 || st[0].ECHAccepted != c.hidden || st[0].ServerName != secretName {
			t.Errorf("%+v: the site saw %+v", c, st)
		}
	}
}

// A device that does not trust the authority fails once, then its
// connections to that name pass through.
func TestRefusingDeviceIsBypassed(t *testing.T) {
	key := echKey(t, 1, publicName)
	s := newSite(t, key)
	m := newProxy(t, s)
	f := newFront(t, m, s, configList(key))
	if _, _, _, err := device(t, f, s.roots); err == nil {
		t.Fatal("a device without the authority accepted the router's certificate")
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(m.Stats().Bypass) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	client := netip.MustParseAddr("192.168.50.10")
	if m.Wants(client, nil, 0, secretName) {
		t.Fatal("still intercepting for a device that refused the certificate")
	}
	if !m.Wants(netip.MustParseAddr("192.168.50.11"), nil, 0, secretName) || !m.Wants(client, nil, 0, "other.example") {
		t.Fatal("the bypass must cover one device and one name only")
	}
	issuer, echo, _, err := device(t, f, s.roots)
	if err != nil || issuer != "public web CA" || echo != "HELLO" {
		t.Fatalf("after the bypass: issuer %q, echo %q, %v", issuer, echo, err)
	}
	st := m.Stats()
	if st.ClientErr != 1 || len(st.Bypass) != 1 || st.Bypass[0].Name != secretName || st.Bypass[0].Client != "192.168.50.10" ||
		st.Bypass[0].Reason != "refused the router's certificate" || st.Bypass[0].Dropped {
		t.Fatalf("stats %+v", st)
	}
	m.ClearBypass()
	if !m.Wants(client, nil, 0, secretName) {
		t.Fatal("clearing the bypass did not bring interception back")
	}
}

// With BlockRefused, a device that refused the certificate does not get
// to the site untouched: its later connections to that name are dropped,
// other names and other devices are still intercepted, and clearing the
// list lets it try again.
func TestRefusingDeviceIsBlocked(t *testing.T) {
	key := echKey(t, 1, publicName)
	s := newSite(t, key)
	m := newProxy(t, s)
	c := *m.cfg.Load()
	c.BlockRefused = true
	if err := m.Configure(c); err != nil {
		t.Fatal(err)
	}
	f := newFront(t, m, s, configList(key))
	if _, _, _, err := device(t, f, s.roots); err == nil {
		t.Fatal("a device without the authority accepted the router's certificate")
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(m.Stats().Bypass) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	client := netip.MustParseAddr("192.168.50.10")
	// Still taken (so QUIC to the name stays dropped too), and dropped.
	if !m.Wants(client, nil, 0, secretName) {
		t.Fatal("a blocked device's connections must still be taken, to be dropped")
	}
	for i := 0; i < 2; i++ {
		if issuer, echo, _, err := device(t, f, s.roots); err == nil {
			t.Fatalf("connection %d reached a site: issuer %q, echo %q", i, issuer, echo)
		}
	}
	st := m.Stats()
	if st.Blocked != 2 || st.Bypassed != 0 || st.ClientErr != 1 || !st.Bypass[0].Dropped || !st.BlockRefused || st.Intercepted != 0 {
		t.Fatalf("stats %+v", st)
	}
	// Turned off again: the same list passes through, as before.
	c.BlockRefused = false
	if err := m.Configure(c); err != nil {
		t.Fatal(err)
	}
	if m.Wants(client, nil, 0, secretName) {
		t.Fatal("without the option the device passes through")
	}
	if issuer, echo, _, err := device(t, f, s.roots); err != nil || issuer != "public web CA" || echo != "HELLO" {
		t.Fatalf("pass-through: issuer %q, echo %q, %v", issuer, echo, err)
	}
}

// foxConn is a connection of a program that says that it does not know the
// authority, as Firefox does; crypto/tls only calls the certificate bad.
type foxConn struct{ net.Conn }

func (c foxConn) Write(b []byte) (int, error) {
	if bytes.Equal(b, []byte{21, 3, 3, 0, 2, 2, 42}) { // bad_certificate, in clear until TLS 1.3
		b = []byte{21, 3, 3, 0, 2, 2, 48} // unknown_ca
	}
	return c.Conn.Write(b)
}

func useFirefox(t *testing.T, f *front, roots *x509.CertPool) (issuer string, err error) {
	t.Helper()
	c, err := net.Dial("tcp", f.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	tc := tls.Client(foxConn{c}, &tls.Config{ServerName: secretName, RootCAs: roots, MaxVersion: tls.VersionTLS12})
	if _, err := tc.Write([]byte("hello")); err != nil {
		return "", err
	}
	if _, err = io.ReadFull(tc, make([]byte, 5)); err != nil {
		return "", err
	}
	return tc.ConnectionState().PeerCertificates[0].Issuer.CommonName, nil
}

// Every site is left alone for a Firefox that does not know the authority, not
// after an error at each, and nothing else of the device. crypto/tls cannot
// send Firefox's hello, so the proxy is told which connections are Firefox's.
func TestFirefoxDoesNotKnowAuthority(t *testing.T) {
	start := func(block bool) (*Proxy, *front, *site, *atomic.Bool) {
		s := newSite(t)
		m := newProxy(t, s)
		is := new(atomic.Bool)
		is.Store(true)
		m.isFire = func([]byte) bool { return is.Load() }
		if err := m.Configure(Config{Enabled: true, Sites: []string{"*.example"}, Router: true, Plain: true, BlockRefused: block}); err != nil {
			t.Fatal(err)
		}
		return m, newFront(t, m, s, nil), s, is
	}
	client := netip.MustParseAddr("192.168.50.10")
	one := func(st Stats) bool { return len(st.Bypass) == 1 }

	m, f, s, is := start(false)
	if _, err := useFirefox(t, f, s.roots); err == nil {
		t.Fatal("accepted")
	}
	if st := waitStats(t, m, "listed", one); st.Bypass[0].Name != "*" || st.Bypass[0].Client != "192.168.50.10 (Firefox)" || st.Bypass[0].Reason != firefoxUnknown || st.ClientErr != 1 {
		t.Fatalf("%+v", st)
	}
	if iss, err := useFirefox(t, f, s.roots); err != nil || iss != "public web CA" {
		t.Fatalf("not left alone: %q, %v", iss, err)
	}
	// The device's other programs are still intercepted.
	is.Store(false)
	var trusted atomic.Int32
	m.OnTrust(func(a netip.Addr) {
		if a == client {
			trusted.Add(1)
		}
	})
	if iss, err := useFirefox(t, f, deviceRoots(m)); err != nil || !strings.HasPrefix(iss, "snake router CA") {
		t.Fatalf("another program: %q, %v", iss, err)
	}
	waitStats(t, m, "trusts", func(Stats) bool { return trusted.Load() == 1 })
	// One of those refusing says nothing about its other sites.
	m.ClearBypass()
	_, _ = useFirefox(t, f, s.roots)
	if st := waitStats(t, m, "listed", one); st.Bypass[0].Name != secretName || st.Bypass[0].Reason != "does not know the router's certificate" {
		t.Fatalf("%+v", st)
	}

	// Blocked instead: nothing gets through, also where nobody has looked
	// which program it is.
	m, f, s, is = start(true)
	for i := range 2 {
		if iss, err := useFirefox(t, f, s.roots); err == nil {
			t.Fatalf("reached the site: %q", iss)
		}
		waitStats(t, m, "dropped", func(st Stats) bool { return one(st) && st.Bypass[0].Dropped && st.Blocked == uint64(i) })
	}
	if !m.NoECH(secretName) || !m.Wants(client, nil, 0, secretName) || !m.Blocks(client, secretName) {
		t.Fatal("QUIC is a way around")
	}
	if m.Blocks(netip.MustParseAddr("192.168.50.11"), secretName) || m.Blocks(client, "other.example") {
		t.Fatal("another device or site is blocked")
	}
	// Another program could not be given the site: it is let through, the
	// Firefox is not.
	roots := m.engine.Roots
	m.engine.Roots = x509.NewCertPool()
	is.Store(false)
	if iss, err := useFirefox(t, f, s.roots); err != nil || iss != "public web CA" {
		t.Fatalf("another program: %q, %v", iss, err)
	}
	is.Store(true)
	if !m.Wants(client, nil, 0, secretName) {
		t.Fatal("QUIC is a way around")
	}
	if iss, err := useFirefox(t, f, s.roots); err == nil {
		t.Fatalf("reached the site: %q", iss)
	}
	m.engine.Roots = roots
	if iss, err := useFirefox(t, f, deviceRoots(m)); err != nil || !strings.HasPrefix(iss, "snake router CA") {
		t.Fatalf("still blocked: %q, %v", iss, err)
	}
}

// The site's side: what the page says when it is not the device's fault, and
// that too many connections pass.
func TestSiteFails(t *testing.T) {
	s := newSite(t)
	m := New(t.TempDir(), x509.NewCertPool()) // the router trusts nobody
	c := Config{Enabled: true, Sites: []string{"*.example"}, Router: true, Plain: true, BlockRefused: true, MaxConns: 1}
	if err := m.Configure(c); err != nil {
		t.Fatal(err)
	}
	f := newFront(t, m, s, nil)
	if issuer, _, _, err := device(t, f, s.roots); err != nil || issuer != "public web CA" {
		t.Fatalf("issuer %q, %v", issuer, err)
	}
	if st := m.Stats(); st.UpstreamErr != 1 || len(st.Bypass) != 1 || st.Bypass[0].Reason != "the router could not verify the site" || st.Bypass[0].Dropped {
		t.Fatalf("%+v", st)
	}

	// A program that speaks what the site does not opens it to no other one.
	m = newProxy(t, s)
	if err := m.Configure(c); err != nil {
		t.Fatal(err)
	}
	f = newFront(t, m, s, nil)
	f.alpn = []string{"odd"}
	if _, err := tls.Dial("tcp", f.ln.Addr().String(), &tls.Config{ServerName: secretName, RootCAs: s.roots, NextProtos: f.alpn}); err == nil {
		t.Fatal("the site speaks it")
	}
	f.alpn = []string{"h2", "http/1.1"}
	if issuer, _, _, err := device(t, f, deviceRoots(m)); err != nil || issuer == "public web CA" {
		t.Fatalf("issuer %q, %v", issuer, err)
	}

	m = newProxy(t, s)
	if err := m.Configure(c); err != nil {
		t.Fatal(err)
	}
	f = newFront(t, m, s, nil)
	open, err := tls.Dial("tcp", f.ln.Addr().String(), &tls.Config{ServerName: secretName, RootCAs: deviceRoots(m)})
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	if issuer, _, _, err := device(t, f, s.roots); err != nil || issuer != "public web CA" || m.Stats().Busy != 1 {
		t.Fatalf("issuer %q, %v, %+v", issuer, err, m.Stats())
	}
}

// The helper's agent configures every few seconds: what did not change costs
// nothing, and a changed list in the same slice is seen.
func TestConfigureAgain(t *testing.T) {
	m := New(t.TempDir(), nil)
	c := Config{Enabled: true, Router: true, Sites: []string{"a.example"}, Policies: map[int]bool{}}
	for range 2 {
		if err := m.Configure(c); err != nil {
			t.Fatal(err)
		}
	}
	first := m.cfg.Load()
	if _ = m.Configure(c); m.cfg.Load() != first {
		t.Fatal("configured again")
	}
	a := netip.MustParseAddr("192.168.52.7")
	c.Sites[0] = "b.example"
	if _ = m.Configure(c); m.Wants(a, nil, 0, "a.example") || !m.Wants(a, nil, 0, "b.example") {
		t.Fatal("the change was not seen")
	}

	// Without files there is one from elsewhere only.
	m = New("", nil)
	if _ = m.Configure(Config{}); m.Stats().CAError != "" {
		t.Fatalf("%+v", m.Stats())
	}
}

func TestIsFirefox(t *testing.T) {
	hello := func(sid int, ciphers string) []byte {
		b := append([]byte{0x16, 3, 1, 7, 0x51, 1, 0, 7, 0x4d, 3, 3}, make([]byte, 32)...)
		b = append(append(b, byte(sid)), make([]byte, sid)...)
		c, _ := hex.DecodeString(ciphers)
		return append(append(b, byte(len(c)>>8), byte(len(c))), c...)
	}
	const (
		firefox162 = "130113031302c02bc02fcca9cca8c02cc030c013c014009c009d002f0035"
		chromium   = "caca130113021303c02bc02fc02cc030cca9cca8c013c014009c009d002f0035"
	)
	if !isFirefox(hello(32, firefox162)) || !isFirefox(hello(0, firefox162)) {
		t.Error("Firefox 162 is not known")
	}
	if isFirefox(hello(32, chromium)) {
		t.Error("Chromium taken for Firefox")
	}
	whole := hello(32, firefox162)
	for i := range whole {
		isFirefox(whole[:i]) // does not panic
	}
	if isFirefox(nil) || isFirefox(whole[:len(whole)-25]) {
		t.Error("cut short")
	}
}

func TestWantsScope(t *testing.T) {
	s := newSite(t)
	m := newProxy(t, s)
	a := netip.MustParseAddr("192.168.52.7")
	set := func(c Config) {
		c.Enabled, c.Sites = true, []string{"example.com"}
		if err := m.Configure(c); err != nil {
			t.Fatal(err)
		}
	}
	set(Config{})
	if m.Wants(a, []int{1}, 0, "www.example.com") {
		t.Fatal("on with no scope")
	}
	set(Config{Policies: map[int]bool{2: true}})
	if m.Wants(a, []int{1}, 0, "www.example.com") || !m.Wants(a, []int{1, 2}, 0, "www.example.com") {
		t.Fatal("policy scope")
	}
	set(Config{Nets: []netip.Prefix{netip.MustParsePrefix("192.168.52.0/24")}})
	if !m.Wants(a, nil, 0, "example.com") || m.Wants(netip.MustParseAddr("192.168.50.7"), nil, 0, "example.com") {
		t.Fatal("network scope")
	}
	set(Config{Router: true})
	if m.Wants(a, nil, 0, "notexample.com") || m.Wants(a, nil, 0, "") || !m.Wants(a, nil, 0, "a.b.example.com") {
		t.Fatal("domain matching")
	}
	// A router whose clock is not set issues nothing.
	m.CA().Now = func() time.Time { return time.Date(2018, 5, 5, 0, 0, 0, 0, time.UTC) }
	if m.Wants(a, nil, 0, "example.com") || m.Stats().CAError == "" {
		t.Fatal("intercepting with an unset clock")
	}
	if _, err := CreateCA(t.TempDir(), time.Date(2018, 5, 5, 0, 0, 0, 0, time.UTC)); err == nil {
		t.Fatal("created an authority with an unset clock")
	}
	if err := m.Configure(Config{}); err != nil || m.Wants(a, nil, 0, "example.com") {
		t.Fatal("off")
	}
}

func TestLeafCertificate(t *testing.T) {
	ca, err := CreateCA(t.TempDir(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	l, err := ca.Leaf("www.example.com")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	if _, err := l.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "www.example.com", KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Fatal(err)
	}
	if life := l.Leaf.NotAfter.Sub(l.Leaf.NotBefore); life > 825*24*time.Hour {
		t.Fatalf("leaf lifetime %s", life)
	}
	if l2, _ := ca.Leaf("www.example.com"); l2 != l {
		t.Fatal("leaf not cached")
	}
	if !ca.Cert.IsCA || !ca.Cert.MaxPathLenZero || ca.Cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Fatal("authority certificate constraints")
	}
	mc := string(ca.MobileConfig())
	if !strings.Contains(mc, "com.apple.security.root") || !strings.Contains(mc, "<data>") {
		t.Fatal("mobileconfig")
	}
	if _, err := LoadCA(t.TempDir()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadCA on an empty directory: %v", err)
	}
}

// dnsAnswer builds an answer with HTTPS records for name.
func dnsAnswer(t *testing.T, q []byte, recs ...dnsmessage.HTTPSResource) []byte {
	t.Helper()
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil {
		t.Fatal(err)
	}
	qs, err := p.Question()
	if err != nil {
		t.Fatal(err)
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true})
	_ = b.StartQuestions()
	_ = b.Question(qs)
	_ = b.StartAnswers()
	for _, r := range recs {
		if err := b.HTTPSResource(dnsmessage.ResourceHeader{Name: qs.Name, Class: dnsmessage.ClassINET, TTL: 300}, r); err != nil {
			t.Fatal(err)
		}
	}
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestWantsWildcardAndExclusion(t *testing.T) {
	s := newSite(t)
	m := newProxy(t, s)
	if err := m.Configure(Config{Enabled: true, Router: true, Sites: []string{"**", "!bank.example"}}); err != nil {
		t.Fatal(err)
	}
	a := netip.MustParseAddr("192.168.52.7")
	if !m.Wants(a, nil, 0, "anything.test") || m.Wants(a, nil, 0, "bank.example") || m.Wants(a, nil, 0, "www.bank.example") {
		t.Fatal("wildcard with an exclusion")
	}
}

// "*" in a policy's list is the sites in its rules; in that of no policy each.
func TestWantsNamed(t *testing.T) {
	m := newProxy(t, newSite(t))
	if err := m.Configure(Config{Enabled: true, Router: true, Lists: map[int][]string{3: {"*"}, -3: {"*", "old.example"}}, Named: map[int][]string{3: {"a.example", "!no.a.example"}}}); err != nil {
		t.Fatal(err)
	}
	a := netip.MustParseAddr("192.168.52.7")
	for name, want := range map[string]bool{"www.a.example": true, "no.a.example": false, "b.example": false} {
		if m.Wants(a, nil, 3, name) != want || m.Wants(a, nil, -3, name) != want {
			t.Errorf("%s: want %v", name, want)
		}
	}
}

// "*" in version 2 is what the policy's rules take, and what they lead elsewhere is
// opened by itself only for such connections.
func TestWantsHiss(t *testing.T) {
	m := newProxy(t, newSite(t))
	c := Config{Enabled: true, Router: true, Hiss: map[int]Tab{
		3: {Text: []string{"@rules 2\n*\n!no.a.example"}, Rules: shared.HissTexts{All: []string{"@rules 2\na.example\nads.example -> drop"}}},
		4: {Text: []string{"@rules 2\n!no.example"}, Auto: true},
		5: {Text: []string{"@rules 2\nbroken ->"}},
	}}
	if err := m.Configure(c); err != nil {
		t.Fatal(err)
	}
	a := netip.MustParseAddr("192.168.52.7")
	for _, x := range []struct {
		taker int
		name  string
		want  bool
	}{{3, "www.a.example", true}, {-3, "www.a.example", true}, {3, "no.a.example", false}, {3, "ads.example", false}, {3, "b.example", false},
		{4, "b.example", false}, {-4, "b.example", true}, {-4, "no.example", false}, {5, "broken", false}, {-5, "b.example", false}} {
		if m.Wants(a, nil, x.taker, x.name) != x.want {
			t.Errorf("%d %s: want %v", x.taker, x.name, x.want)
		}
	}
}

// The site tells whether the name next to a device's ECH extension may
// stand for a hidden one.
func TestHidesName(t *testing.T) {
	ask := func(s *site, name string, roots *x509.CertPool) (bool, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return HidesName(ctx, func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", s.ln.Addr().String())
		}, name, nil, roots)
	}
	none, with := newSite(t), newSite(t, echKey(t, 1, "other.example"), echKey(t, 2, publicName))
	old := newSite(t)
	old.cfg.MaxVersion = tls.VersionTLS12
	picky := newSite(t) // has TLS 1.3, fails the first handshake
	var n atomic.Int32
	picky.cfg.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		if n.Add(1) == 1 {
			return nil, errors.New("not now")
		}
		return nil, nil
	}
	for what, c := range map[string]struct {
		s     *site
		name  string
		hides bool
		fails bool
	}{
		"no ECH":                 {s: none, name: secretName},
		"another public name":    {s: with, name: secretName},
		"its public name":        {s: with, name: publicName, hides: true},
		"TLS 1.2 only":           {s: old, name: secretName},
		"handshake fails once":   {s: picky, name: secretName, hides: true, fails: true},
		"no certificate for it":  {s: none, name: "elsewhere.example", hides: true, fails: true},
		"not a name ECH can use": {s: none, name: "under_score.example"},
	} {
		if hides, err := ask(c.s, c.name, c.s.roots); hides != c.hides || (err != nil) != c.fails {
			t.Errorf("%s: %v, %v", what, hides, err)
		}
	}
	if hides, err := ask(none, secretName, x509.NewCertPool()); !hides || err == nil {
		t.Errorf("untrusted certificate: %v, %v", hides, err)
	}
	none.ln.Close()
	if hides, err := ask(none, secretName, none.roots); !hides || err == nil {
		t.Errorf("unreachable: %v, %v", hides, err)
	}
}

// sent keeps what goes to a site.
type sent struct {
	net.Conn
	b *bytes.Buffer
}

func (s sent) Write(b []byte) (int, error) {
	s.b.Write(b)
	return s.Conn.Write(b)
}

// Asking does not show a name that the router's own connection hides.
func TestHidesNameUnseen(t *testing.T) {
	k, old := echKey(t, 1, publicName), echKey(t, 2, publicName)
	for what, c := range map[string]struct {
		list  []byte
		keys  []tls.EncryptedClientHelloKey
		name  string
		hides bool
		shown bool
		old   bool
	}{
		"its key":           {list: configList(k), keys: []tls.EncryptedClientHelloKey{k}, name: secretName},
		"an old key":        {list: configList(old), keys: []tls.EncryptedClientHelloKey{k}, name: secretName},
		"no ECH any more":   {list: configList(k), name: secretName, shown: true},
		"another server":    {list: configList(echKey(t, 3, "cdn.example")), name: secretName, shown: true},
		"only TLS 1.2":      {list: configList(k), name: secretName, old: true, shown: true},
		"no ECH":            {name: secretName, shown: true},
		"hides other names": {list: configList(k), keys: []tls.EncryptedClientHelloKey{k}, name: publicName, hides: true, shown: true},
	} {
		s := newSite(t, c.keys...)
		if c.old {
			s.cfg.MaxVersion = tls.VersionTLS12
		}
		var out bytes.Buffer
		hides, err := HidesName(t.Context(), func(context.Context) (net.Conn, error) {
			c, err := net.Dial("tcp", s.ln.Addr().String())
			return sent{c, &out}, err
		}, c.name, c.list, s.roots)
		if err != nil || hides != c.hides || bytes.Contains(out.Bytes(), []byte(c.name)) != c.shown {
			t.Errorf("%s: %v %v, shown %v", what, hides, err, !c.shown)
		}
	}
}

func TestHasPublicName(t *testing.T) {
	one, two := echKey(t, 1, "a.example"), echKey(t, 2, "B.example")
	other := append([]byte{0xfe, 0x0a}, echKey(t, 3, "c.example").Config[2:]...) // an older version
	list := configList(one, tls.EncryptedClientHelloKey{Config: other}, two)
	for name, want := range map[string]bool{"a.example": true, "b.example": true, "c.example": false, "d.example": false} {
		if got, err := hasPublicName(list, name); got != want || err != nil {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
	if got, err := hasPublicName(nil, "a.example"); got || err != nil {
		t.Errorf("no list: %v %v", got, err)
	}
	for i := 1; i < len(list); i++ {
		if got, err := hasPublicName(list[:i], "d.example"); !got || err == nil {
			t.Fatalf("cut at %d: %v %v", i, got, err)
		}
	}
}

// Each policy's list is for the connections it takes, and the one for the rest
// is for no other.
func TestListPerPolicy(t *testing.T) {
	m := New(t.TempDir(), nil)
	c := Config{Enabled: true, Router: true, Plain: true, Sites: []string{"rest.example"}, Lists: map[int][]string{2: {"two.example", "!no.two.example"}}}
	if err := m.Configure(c); err != nil {
		t.Fatal(err)
	}
	a := netip.MustParseAddr("192.168.50.9")
	for _, w := range []struct {
		taker int
		name  string
		want  bool
	}{{0, "rest.example", true}, {0, "two.example", false}, {2, "two.example", true}, {2, "no.two.example", false}, {2, "rest.example", false}, {3, "rest.example", false}, {3, "two.example", false}} {
		if got := m.Wants(a, nil, w.taker, w.name); got != w.want {
			t.Errorf("policy %d, %s: %v", w.taker, w.name, got)
		}
	}
	c.Lists[2] = []string{"fake:two.example;body:x"}
	if err := m.Configure(c); err != nil {
		t.Fatal(err)
	}
	if some, all := m.Fakes(a, nil, 2, "two.example"); !some || !all {
		t.Error("the policy's list does not answer")
	}
	if some, _ := m.Fakes(a, nil, 0, "two.example"); some {
		t.Error("the policy's list answers for no policy")
	}
	c.Lists = map[int][]string{3: {"two.example"}}
	if err := m.Configure(c); err != nil || m.Wants(a, nil, 2, "two.example") || !m.Wants(a, nil, 3, "two.example") {
		t.Errorf("after a change: %v", err)
	}
}

// A name that is not going to be hidden is not looked up for that.
func TestECHOfAsSent(t *testing.T) {
	for _, c := range []struct {
		conf  Config
		looks bool
	}{
		{Config{Plain: true}, true},
		{Config{Plain: true, AsSent: true}, false},
		{Config{AsSent: true}, true}, // only sites that hide it are intercepted
	} {
		m := New(t.TempDir(), nil)
		if err := m.Configure(c.conf); err != nil {
			t.Fatal(err)
		}
		looked := false
		m.ECHOf(t.Context(), secretName, DNS{Server: "x", Dial: func(context.Context, string, string) (net.Conn, error) {
			looked = true
			return nil, errors.New("no")
		}})
		if looked != c.looks {
			t.Errorf("%+v: looked up %v", c.conf, looked)
		}
	}
}
