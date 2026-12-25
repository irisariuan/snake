package sniproxy

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/inspect"
	"github.com/irisariuan/snake/internal/mitm"
)

// A request waits on a connection that a redirect: rule leads elsewhere. It
// goes there as long as the rule does, and never once the rule has changed.
func TestLedRequestWaits(t *testing.T) {
	for _, tt := range []struct {
		name, now string // where the rule leads when the request goes on
		used      bool   // the connection had a request before
	}{
		{"same rule", "new.example.org", false},
		{"same rule, used before", "new.example.org", true},
		{"other rule", "newer.example.org", false},
		{"other rule, used before", "newer.example.org", true},
		{"no rule", "", false},
		{"no rule, used before", "", true},
	} {
		t.Run(tt.name, func(t *testing.T) { ledRequestWaits(t, tt.now, tt.used) })
	}
}

func ledRequestWaits(t *testing.T, now string, used bool) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"new.example.org"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ = x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h1 := []string{"http/1.1"}
	var got atomic.Int32 // what the site was sent of the request
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if b, _ := io.ReadAll(r.Body); r.URL.Path == "/secret" {
			got.Add(1)
			if string(b) != "SECRET" {
				t.Errorf("the site got %q", b)
			}
		}
		_, _ = io.WriteString(w, "ok")
	}), TLSConfig: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: h1}}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	defer srv.Close()

	m := mitm.New(t.TempDir(), roots)
	if err := m.Configure(mitm.Config{Enabled: true, Plain: true, Router: true, Lists: map[int][]string{9: {"old.example.org"}}}); err != nil {
		t.Fatal(err)
	}
	m.Hub().SetContent(true)
	defer m.Hub().Subscribe().Close()

	var to atomic.Value
	to.Store("new.example.org")
	set := config.Policy{ID: 9, Enabled: true, Domains: []string{"redirect:old.example.org;to:new.example.org"}}.DomainRules()
	pol := Policy{ID: 9, Name: "moved", Mark: 0x90000}
	kernel := pol
	kernel.Set, kernel.Claims = set, func(_, _ netip.Addr) (bool, bool, error) { return true, false, nil }
	dst := netip.MustParseAddrPort("203.0.113.80:443")
	p := &Proxy{MITM: m,
		origDst: func(*net.TCPConn) (netip.AddrPort, error) { return dst, nil },
		dial: func(ctx context.Context, mark uint32, _ string) (net.Conn, error) {
			if mark != 0x90000 {
				t.Errorf("mark %#x", mark)
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp4", ln.Addr().String())
		},
		Claimed: func(_, _ netip.Addr) (Policy, bool) { return pol, true },
		Leads: func(netip.Addr, string, string) (int, string, mitm.DNS, bool) {
			s := to.Load().(string)
			return 9, s, mitm.DNS{Dial: func(context.Context, string, string) (net.Conn, error) { return nil, io.EOF }}, s != ""
		}}
	if err := p.Configure(Config{KeepRunning: true, Kernel: []Policy{kernel}}); err != nil {
		t.Fatal(err)
	}
	defer p.Stop()

	raw, err := net.Dial("tcp4", p.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	ca := x509.NewCertPool()
	ca.AddCert(m.CA().Cert)
	c := tls.Client(raw, &tls.Config{ServerName: "old.example.org", RootCAs: ca, NextProtos: h1})
	br := bufio.NewReader(c)
	answer := func() error {
		r, err := http.ReadResponse(br, nil)
		if err == nil {
			_, err = io.Copy(io.Discard, r.Body)
		}
		return err
	}
	if used {
		_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: old.example.org\r\n\r\n")
		if err := answer(); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Hub().Hold([]string{"old.example.org"}, ""); err != nil {
		t.Fatal(err)
	}
	// Nobody reads this body while it waits, or sees the connection end.
	if _, err := io.WriteString(c, "POST /secret HTTP/1.1\r\nHost: old.example.org\r\nContent-Type: application/octet-stream\r\nContent-Length: 6\r\n\r\nSECRET"); err != nil {
		t.Fatal(err)
	}
	var id uint64
	for end := time.Now().Add(5 * time.Second); id == 0; time.Sleep(5 * time.Millisecond) {
		for _, n := range m.Hub().Has(nil) {
			if e, _ := m.Hub().Event(n); e.Held == "waiting" {
				id = n
			}
		}
		if time.Now().After(end) {
			t.Fatal("it does not wait")
		}
	}
	to.Store(now)
	p.RecheckLeads()
	if err := m.Hub().LetGo(id, inspect.Answer{}); err != nil {
		t.Fatal(err)
	}
	err = answer()
	if now == "new.example.org" {
		if err != nil || got.Load() != 1 {
			t.Errorf("the site got it %d times, %v", got.Load(), err)
		}
	} else {
		if err == nil {
			t.Error("answered")
		}
		var why string
		for end := time.Now().Add(5 * time.Second); why == "" && time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
			e, _ := m.Hub().Event(id)
			why = e.Error
		}
		if got.Load() != 0 || why == "" {
			t.Errorf("the former site got it %d times (%q)", got.Load(), why)
		}
	}

	// Sent again it would go there past the rule, whatever that is now.
	d, err := m.Hub().Draft(id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Send(d, p.Again); err == nil || !strings.Contains(err.Error(), "redirect: rule") {
		t.Errorf("sent again: %v", err)
	}
}
