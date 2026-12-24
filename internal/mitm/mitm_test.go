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

	shared "github.com/irisariuan/snake-core/shared/mitm"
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

func newFront(t *testing.T, m *Proxy, s *site, name string) *front {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &front{ln: ln, alpn: []string{"h2", "http/1.1"}}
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
				if m.Wants(client, []int{1}, name) {
					up, done, err = m.Intercept(Request{Client: c, ClientAddr: client, Prefix: hello, Name: name, ALPN: f.alpn, Up: up, Redial: dial})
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

func (f *front) intercepted() []bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]bool(nil), f.done...)
}

func newProxy(t *testing.T, s *site) *Proxy {
	t.Helper()
	m := &Proxy{Dir: t.TempDir(), Roots: s.roots}
	if err := m.Configure(Config{Enabled: true, Domains: []string{"example"}, Router: true}); err != nil {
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
	m.ech.Put(secretName, configList(key), time.Hour, time.Now())
	f := newFront(t, m, s, secretName)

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
	m2 := &Proxy{Dir: m.Dir}
	if err := m2.Configure(Config{Enabled: true, Domains: []string{"example"}, Router: true}); err != nil {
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
	m.ech.Put(secretName, nil, time.Hour, time.Now())
	f := newFront(t, m, s, secretName)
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

// The site rotated its ECH key: the first handshake is rejected with the
// current configuration, the second one succeeds.
func TestECHRetry(t *testing.T) {
	old := echKey(t, 1, publicName)
	cur := echKey(t, 2, publicName)
	s := newSite(t, cur)
	m := newProxy(t, s)
	m.ech.Put(secretName, configList(old), time.Hour, time.Now())
	f := newFront(t, m, s, secretName)
	issuer, echo, _, err := device(t, f, deviceRoots(m))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(issuer, "snake router CA") || echo != "HELLO" {
		t.Fatalf("issuer %q, echo %q", issuer, echo)
	}
	if got := m.Stats(); got.Intercepted != 1 || got.ECHRetried != 1 {
		t.Fatalf("stats %+v", got)
	}
	if cfg, ok := m.ech.Get(secretName, time.Now()); !ok || !bytes.Equal(cfg, configList(cur)) {
		t.Fatal("the fresh configuration was not cached")
	}
}

// The site does not do ECH at all although DNS says so: untouched relay,
// and no further attempts for a while.
func TestECHRejectedPassesThrough(t *testing.T) {
	stale := echKey(t, 1, publicName)
	s := newSite(t) // no ECH keys
	m := newProxy(t, s)
	m.ech.Put(secretName, configList(stale), time.Hour, time.Now())
	f := newFront(t, m, s, secretName)
	issuer, echo, _, err := device(t, f, s.roots)
	if err != nil {
		t.Fatal(err)
	}
	if issuer != "public web CA" || echo != "HELLO" {
		t.Fatalf("issuer %q, echo %q", issuer, echo)
	}
	if got := m.Stats(); got.Intercepted != 0 || got.UpstreamErr != 1 {
		t.Fatalf("stats %+v", got)
	}
	if cfg, ok := m.ech.Get(secretName, time.Now()); !ok || cfg != nil {
		t.Fatal("the rejection was not remembered")
	}
}

// With Plain, a site without ECH is intercepted too: the router connects
// to it with ordinary TLS, and the site sees the name as it would have
// from the device.
func TestPlainInterceptsWithoutECH(t *testing.T) {
	s := newSite(t) // no ECH keys
	m := newProxy(t, s)
	if err := m.Configure(Config{Enabled: true, Domains: []string{"example"}, Router: true, Plain: true}); err != nil {
		t.Fatal(err)
	}
	if !m.Plain() {
		t.Fatal("Plain not reported")
	}
	m.ech.Put(secretName, nil, time.Hour, time.Now())
	f := newFront(t, m, s, secretName)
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

// With Plain, a site that turns ECH down (a stale configuration in DNS)
// is intercepted with ordinary TLS on a second connection.
func TestPlainAfterECHRejected(t *testing.T) {
	stale := echKey(t, 1, publicName)
	s := newSite(t) // no ECH keys
	m := newProxy(t, s)
	if err := m.Configure(Config{Enabled: true, Domains: []string{"example"}, Router: true, Plain: true}); err != nil {
		t.Fatal(err)
	}
	m.ech.Put(secretName, configList(stale), time.Hour, time.Now())
	f := newFront(t, m, s, secretName)
	issuer, echo, _, err := device(t, f, deviceRoots(m))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(issuer, "snake router CA") || echo != "HELLO" {
		t.Fatalf("issuer %q, echo %q", issuer, echo)
	}
	for end := time.Now().Add(5 * time.Second); m.Stats().Active != 0 && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	if got := m.Stats(); got.Intercepted != 1 || got.Plain != 1 || got.UpstreamErr != 0 {
		t.Fatalf("stats %+v", got)
	}
	if cfg, ok := m.ech.Get(secretName, time.Now()); !ok || cfg != nil {
		t.Fatal("the rejection was not remembered")
	}
}

// The router does not trust the site's certificate: it must not vouch for
// it. The device gets the site's certificate and judges it itself.
func TestBadUpstreamCertificateIsNotHidden(t *testing.T) {
	key := echKey(t, 1, publicName)
	s := newSite(t, key)
	m := newProxy(t, s)
	m.Roots = x509.NewCertPool() // the router trusts nobody
	m.ech.Put(secretName, configList(key), time.Hour, time.Now())
	f := newFront(t, m, s, secretName)
	if _, _, _, err := device(t, f, deviceRoots(m)); err == nil {
		t.Fatal("the device accepted a connection the router could not verify")
	}
	issuer, _, _, err := device(t, f, s.roots)
	if err != nil || issuer != "public web CA" {
		t.Fatalf("issuer %q, %v", issuer, err)
	}
	if got := m.Stats(); got.Intercepted != 0 || got.UpstreamErr != 2 {
		t.Fatalf("stats %+v", got)
	}
}

// A device that does not trust the authority fails once, then its
// connections to that name pass through.
func TestRefusingDeviceIsBypassed(t *testing.T) {
	key := echKey(t, 1, publicName)
	s := newSite(t, key)
	m := newProxy(t, s)
	m.ech.Put(secretName, configList(key), time.Hour, time.Now())
	f := newFront(t, m, s, secretName)
	if _, _, _, err := device(t, f, s.roots); err == nil {
		t.Fatal("a device without the authority accepted the router's certificate")
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(m.Stats().Bypass) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	client := netip.MustParseAddr("192.168.50.10")
	if m.Wants(client, nil, secretName) {
		t.Fatal("still intercepting for a device that refused the certificate")
	}
	if !m.Wants(netip.MustParseAddr("192.168.50.11"), nil, secretName) || !m.Wants(client, nil, "other.example") {
		t.Fatal("the bypass must cover one device and one name only")
	}
	issuer, echo, _, err := device(t, f, s.roots)
	if err != nil || issuer != "public web CA" || echo != "HELLO" {
		t.Fatalf("after the bypass: issuer %q, echo %q, %v", issuer, echo, err)
	}
	st := m.Stats()
	if st.ClientErr != 1 || len(st.Bypass) != 1 || st.Bypass[0].Name != secretName {
		t.Fatalf("stats %+v", st)
	}
	m.ClearBypass()
	if !m.Wants(client, nil, secretName) {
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
	m.ech.Put(secretName, configList(key), time.Hour, time.Now())
	f := newFront(t, m, s, secretName)
	if _, _, _, err := device(t, f, s.roots); err == nil {
		t.Fatal("a device without the authority accepted the router's certificate")
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(m.Stats().Bypass) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	client := netip.MustParseAddr("192.168.50.10")
	// Still taken (so QUIC to the name stays dropped too), and dropped.
	if !m.Wants(client, nil, secretName) {
		t.Fatal("a blocked device's connections must still be taken, to be dropped")
	}
	for i := 0; i < 2; i++ {
		if issuer, echo, _, err := device(t, f, s.roots); err == nil {
			t.Fatalf("connection %d reached a site: issuer %q, echo %q", i, issuer, echo)
		}
	}
	st := m.Stats()
	if st.Blocked != 2 || st.Bypassed != 0 || st.ClientErr != 1 || !st.BlockRefused || st.Intercepted != 0 {
		t.Fatalf("stats %+v", st)
	}
	// Turned off again: the same list passes through, as before.
	c.BlockRefused = false
	if err := m.Configure(c); err != nil {
		t.Fatal(err)
	}
	if m.Wants(client, nil, secretName) {
		t.Fatal("without the option the device passes through")
	}
	if issuer, echo, _, err := device(t, f, s.roots); err != nil || issuer != "public web CA" || echo != "HELLO" {
		t.Fatalf("pass-through: issuer %q, echo %q, %v", issuer, echo, err)
	}
}

// firefox is a connection of a program that says that it does not know the
// authority, as Firefox does; crypto/tls only calls the certificate bad.
type firefox struct{ net.Conn }

func (c firefox) Write(b []byte) (int, error) {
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
	tc := tls.Client(firefox{c}, &tls.Config{ServerName: secretName, RootCAs: roots, MaxVersion: tls.VersionTLS12})
	if _, err := tc.Write([]byte("hello")); err != nil {
		return "", err
	}
	if _, err = io.ReadFull(tc, make([]byte, 5)); err != nil {
		return "", err
	}
	return tc.ConnectionState().PeerCertificates[0].Issuer.CommonName, nil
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

// A Firefox that does not know the authority is left alone at every site,
// not after an error at each. crypto/tls cannot send Firefox's hello, so the
// proxy is told which connections are Firefox's.
func TestFirefoxDoesNotKnowAuthority(t *testing.T) {
	start := func(block bool) (*Proxy, *front, *site, *atomic.Bool) {
		s := newSite(t)
		m := newProxy(t, s)
		is := new(atomic.Bool)
		is.Store(true)
		m.isFire = func([]byte) bool { return is.Load() }
		c := *m.cfg.Load()
		c.Plain, c.BlockRefused = true, block
		if err := m.Configure(c); err != nil {
			t.Fatal(err)
		}
		for _, n := range []string{secretName, "other.example"} {
			m.ech.Put(n, nil, time.Hour, time.Now())
		}
		return m, newFront(t, m, s, secretName), s, is
	}
	client := netip.MustParseAddr("192.168.50.10")
	one := func(st Stats) bool { return len(st.Bypass) == 1 }

	m, f, s, is := start(false)
	if _, err := useFirefox(t, f, s.roots); err == nil {
		t.Fatal("accepted")
	}
	if st := waitStats(t, m, "listed", one); st.Bypass[0].Name != "*" || st.ClientErr != 1 {
		t.Fatalf("%+v", st)
	}
	if _, ok := m.refused(client, "other.example", true); !ok {
		t.Fatal("not for its other sites")
	}
	if iss, err := useFirefox(t, f, s.roots); err != nil || iss != "public web CA" {
		t.Fatalf("not left alone: %q, %v", iss, err)
	}
	// The device's other programs are still intercepted.
	is.Store(false)
	if iss, err := useFirefox(t, f, deviceRoots(m)); err != nil || !strings.HasPrefix(iss, "snake router CA") {
		t.Fatalf("another program: %q, %v", iss, err)
	}
	// One of those refusing says nothing about its other sites.
	m.ClearBypass()
	_, _ = useFirefox(t, f, s.roots)
	if st := waitStats(t, m, "listed", one); st.Bypass[0].Name != secretName {
		t.Fatalf("%+v", st)
	}

	// It used an intercepted connection before: only this site.
	m, f, s, _ = start(false)
	if _, err := useFirefox(t, f, deviceRoots(m)); err != nil {
		t.Fatal(err)
	}
	waitStats(t, m, "accepted", func(Stats) bool { return m.knownToFirefox(client) })
	_, _ = useFirefox(t, f, s.roots)
	if st := waitStats(t, m, "listed", one); st.Bypass[0].Name != secretName {
		t.Fatalf("%+v", st)
	}

	// Blocked instead: nothing gets through, until it knows the authority.
	m, f, s, _ = start(true)
	n := uint64(0)
	shut := func(what string) {
		t.Helper()
		if iss, err := useFirefox(t, f, s.roots); err == nil {
			t.Fatalf("%s: reached the site: %q", what, iss)
		}
		waitStats(t, m, what, func(st Stats) bool { return one(st) && st.Bypass[0].Name == secretName && st.Blocked == n })
		n++
	}
	shut("first")
	shut("offered again")
	// Where the certificate cannot be offered.
	c := *m.cfg.Load()
	set := func(c Config) {
		t.Helper()
		if err := m.Configure(c); err != nil {
			t.Fatal(err)
		}
	}
	busy := c
	busy.MaxConns = 1
	set(busy)
	m.active.Add(1)
	shut("busy")
	m.active.Add(-1)
	ech := c
	ech.Plain = false
	set(ech)
	shut("the site has no ECH")
	if !m.NoECH(secretName) || !m.Blocks(client, secretName) {
		t.Fatal("QUIC is a way around without ECH")
	}
	set(c)
	roots := m.Roots
	m.Roots = x509.NewCertPool()
	shut("the site cannot be vouched for")
	m.Roots = roots
	if iss, err := useFirefox(t, f, deviceRoots(m)); err != nil || !strings.HasPrefix(iss, "snake router CA") {
		t.Fatalf("still blocked: %q, %v", iss, err)
	}
	waitStats(t, m, "forgotten", func(st Stats) bool { return len(st.Bypass) == 0 })

	// Refused on one connection while another waits for the site, which
	// then cannot be vouched for.
	m, _, s, _ = start(true)
	m.Roots = x509.NewCertPool()
	dial := func() (net.Conn, error) { return net.Dial("tcp", s.ln.Addr().String()) }
	up, err := dial()
	if err != nil {
		t.Fatal(err)
	}
	here, there := net.Pipe()
	defer there.Close()
	_, done, _ := m.Intercept(Request{Client: here, ClientAddr: client, Name: secretName, Up: up, Redial: func(context.Context) (net.Conn, error) { return dial() },
		DNS: DNS{Dial: func(context.Context, string, string) (net.Conn, error) { return nil, io.EOF }}})
	if done {
		t.Fatal("nobody refused yet")
	}
	up, _ = dial()
	m.ech = shared.ECHCache{}
	_, done, _ = m.Intercept(Request{Client: here, ClientAddr: client, Name: secretName, Up: up, Redial: func(context.Context) (net.Conn, error) { return dial() },
		DNS: DNS{Dial: func(context.Context, string, string) (net.Conn, error) {
			m.setBypass(bypassKey(client, secretName), bypassEntry{unknown: true})
			return nil, io.EOF
		}}})
	if !done {
		t.Fatal("let through though refused meanwhile")
	}

	// Every site was left alone, and now it is to be blocked.
	m, f, s, _ = start(false)
	_, _ = useFirefox(t, f, s.roots)
	waitStats(t, m, "listed", func(st Stats) bool { return one(st) && st.Bypass[0].Name == "*" })
	set(c)
	if iss, err := useFirefox(t, f, s.roots); err == nil {
		t.Fatalf("reached the site: %q", iss)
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
		c.Enabled, c.Domains = true, []string{"example.com"}
		if err := m.Configure(c); err != nil {
			t.Fatal(err)
		}
	}
	set(Config{})
	if m.Wants(a, []int{1}, "www.example.com") {
		t.Fatal("on with no scope")
	}
	set(Config{Policies: map[int]bool{2: true}})
	if m.Wants(a, []int{1}, "www.example.com") || !m.Wants(a, []int{1, 2}, "www.example.com") {
		t.Fatal("policy scope")
	}
	set(Config{Nets: []netip.Prefix{netip.MustParsePrefix("192.168.52.0/24")}})
	if !m.Wants(a, nil, "example.com") || m.Wants(netip.MustParseAddr("192.168.50.7"), nil, "example.com") {
		t.Fatal("network scope")
	}
	set(Config{Router: true})
	if m.Wants(a, nil, "notexample.com") || m.Wants(a, nil, "") || !m.Wants(a, nil, "a.b.example.com") {
		t.Fatal("domain matching")
	}
	// A router whose clock is not set issues nothing.
	m.CA().Now = func() time.Time { return time.Date(2018, 5, 5, 0, 0, 0, 0, time.UTC) }
	if m.Wants(a, nil, "example.com") || m.Stats().CAError == "" {
		t.Fatal("intercepting with an unset clock")
	}
	if _, err := CreateCA(t.TempDir(), time.Date(2018, 5, 5, 0, 0, 0, 0, time.UTC)); err == nil {
		t.Fatal("created an authority with an unset clock")
	}
	if err := m.Configure(Config{}); err != nil || m.Wants(a, nil, "example.com") {
		t.Fatal("off")
	}
}

func TestConnectionCap(t *testing.T) {
	key := echKey(t, 1, publicName)
	s := newSite(t, key)
	m := newProxy(t, s)
	if err := m.Configure(Config{Enabled: true, Domains: []string{"example"}, Router: true, MaxConns: 1}); err != nil {
		t.Fatal(err)
	}
	m.active.Store(1) // one interception running
	up, done, err := m.Intercept(Request{Name: secretName, Up: &net.TCPConn{}})
	if done || err != nil || up == nil || m.Stats().Busy != 1 {
		t.Fatalf("done %v, err %v, busy %d", done, err, m.Stats().Busy)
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

func TestLookupECH(t *testing.T) {
	want := []byte{0, 4, 1, 2, 3, 4}
	var asked []string
	d := DNS{Server: "resolver:53", Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			buf := make([]byte, 2048)
			n, err := b.Read(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			_, _ = p.Start(buf[:n])
			q, _ := p.Question()
			asked = append(asked, network+" "+q.Name.String()+" "+q.Type.String())
			var recs []dnsmessage.HTTPSResource
			switch q.Name.String() {
			case "alias.example.":
				recs = append(recs, dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{Priority: 0, Target: dnsmessage.MustNewName("cdn.example.")}})
			case "cdn.example.":
				other := dnsmessage.SVCBResource{Priority: 1, Target: dnsmessage.MustNewName(".")}
				other.SetParam(dnsmessage.SVCParamPort, []byte{0x20, 0xfb}) // port 8443: not ours
				other.SetParam(dnsmessage.SVCParamECH, []byte{9, 9})
				r := dnsmessage.SVCBResource{Priority: 2, Target: dnsmessage.MustNewName(".")}
				r.SetParam(dnsmessage.SVCParamALPN, []byte{2, 'h', '2'})
				r.SetParam(dnsmessage.SVCParamECH, want)
				recs = append(recs, dnsmessage.HTTPSResource{SVCBResource: other}, dnsmessage.HTTPSResource{SVCBResource: r})
			case "plain.example.":
				r := dnsmessage.SVCBResource{Priority: 1, Target: dnsmessage.MustNewName(".")}
				r.SetParam(dnsmessage.SVCParamALPN, []byte{2, 'h', '2'})
				recs = append(recs, dnsmessage.HTTPSResource{SVCBResource: r})
			}
			_, _ = b.Write(dnsAnswer(t, buf[:n], recs...))
		}()
		return a, nil
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cfg, ttl, err := lookupECH(ctx, d, "alias.example")
	if err != nil || !bytes.Equal(cfg, want) || ttl != 5*time.Minute {
		t.Fatalf("alias: %v %v %v", cfg, ttl, err)
	}
	if len(asked) != 2 || asked[0] != "udp alias.example. TypeHTTPS" || asked[1] != "udp cdn.example. TypeHTTPS" {
		t.Fatalf("asked %v", asked)
	}
	for _, name := range []string{"plain.example", "none.example"} {
		if cfg, _, err := lookupECH(ctx, d, name); err != nil || cfg != nil {
			t.Fatalf("%s: %v %v", name, cfg, err)
		}
	}
	m := &Proxy{}
	if got := m.ECH(ctx, d, "cdn.example"); !bytes.Equal(got, want) {
		t.Fatalf("ECH: %v", got)
	}
	n := len(asked)
	if got := m.ECH(ctx, d, "cdn.example"); !bytes.Equal(got, want) || len(asked) != n {
		t.Fatal("the answer was not cached")
	}
}

func TestWantsWildcardAndExclusion(t *testing.T) {
	s := newSite(t)
	m := newProxy(t, s)
	if err := m.Configure(Config{Enabled: true, Router: true, Domains: []string{"*", "!bank.example"}}); err != nil {
		t.Fatal(err)
	}
	a := netip.MustParseAddr("192.168.52.7")
	if !m.Wants(a, nil, "anything.test") || m.Wants(a, nil, "bank.example") || m.Wants(a, nil, "www.bank.example") {
		t.Fatal("wildcard with an exclusion")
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
		}, name, roots)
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
