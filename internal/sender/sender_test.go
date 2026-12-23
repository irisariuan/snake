package sender

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/sendon"
	"github.com/irisariuan/snake/internal/mitm"
)

func TestServer(t *testing.T) {
	ca, err := mitm.CreateCA(t.TempDir(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		Dst: func(*net.TCPConn) (netip.AddrPort, error) { return netip.MustParseAddrPort("198.19.0.1:80"), nil },
		To: func(d netip.Addr, name string, dst netip.Addr) (string, bool) {
			return "new.example", dst == sendon.Addr && d == netip.MustParseAddr("127.0.0.1") && (name == "old.example" || name == "bare.example")
		},
		Certificate: func(_ netip.Addr, name string) (*tls.Certificate, error) {
			if name != "old.example" {
				return nil, errors.New("not listed")
			}
			return ca.Leaf(name)
		},
	}
	if err := s.Listen(0); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	addr := s.Addr()
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	c := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: roots}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "tcp", addr)
		}}}
	for url, want := range map[string]string{
		"http://old.example/a%2Fb?q=1": "http://new.example/a%2Fb?q=1",
		"https://OLD.example/a":        "https://new.example/a",
		"http://bare.example/":         "http://new.example/",
		"https://bare.example/":        "", // no certificate for it
		"http://other.example/":        "",
		"https://other.example/":       "",
	} {
		r, err := c.Get(url)
		got := ""
		if err == nil {
			got = r.Header.Get("Location")
			r.Body.Close()
		}
		if got != want || want != "" && r.StatusCode != 307 {
			t.Errorf("%s: %q %v", url, got, err)
		}
	}
	// One device does not take every place, and closed ones are given back.
	var open []net.Conn
	for range maxDevice + 1 {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		open = append(open, c)
	}
	last := open[maxDevice]
	last.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := last.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("one too many: %v", err)
	}
	for _, c := range open {
		c.Close()
	}
	for i := 0; ; i++ {
		s.mu.Lock()
		n, m := len(s.conns), len(s.count)
		s.mu.Unlock()
		if n == 0 && m == 0 {
			break
		}
		if i > 500 {
			t.Fatalf("%d connections, %d devices left", n, m)
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.Stop()
	if s.Addr() != "" {
		t.Error("still listening")
	}
}
