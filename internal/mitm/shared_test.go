package mitm

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake/internal/inspect"
)

// A resolver that does not answer over UDP, or answers something else, is
// asked over TCP: "no answer" would send the site's name in clear.
func TestLookupECHOverTCP(t *testing.T) {
	want := []byte{0, 4, 1, 2, 3, 4}
	for name, udp := range map[string]func(q []byte) []byte{
		"nothing over UDP": nil,
		"another ID": func(q []byte) []byte {
			a := dnsAnswer(t, q)
			a[0]++
			return a
		},
		"cut short": func(q []byte) []byte {
			a := dnsAnswer(t, q)
			a[2] |= 2 // TC
			return a
		},
	} {
		d := DNS{Server: "resolver:53", Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network == "udp" && udp == nil {
				return nil, errors.New("refused")
			}
			a, b := net.Pipe()
			go func() {
				defer b.Close()
				if network == "udp" {
					buf := make([]byte, 2048)
					n, _ := b.Read(buf)
					_, _ = b.Write(udp(buf[:n]))
					return
				}
				var l [2]byte
				_, _ = io.ReadFull(b, l[:])
				q := make([]byte, binary.BigEndian.Uint16(l[:]))
				_, _ = io.ReadFull(b, q)
				r := dnsmessage.SVCBResource{Priority: 1, Target: dnsmessage.MustNewName(".")}
				r.SetParam(dnsmessage.SVCParamECH, want)
				out := dnsAnswer(t, q, dnsmessage.HTTPSResource{SVCBResource: r})
				_, _ = b.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
			}()
			return a, nil
		}}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if cfg, _, err := lookupECH(ctx, d, "a.example"); err != nil || !bytes.Equal(cfg, want) {
			t.Errorf("%s: %v %v", name, cfg, err)
		}
		cancel()
	}
	d := DNS{Dial: func(_ context.Context, network, _ string) (net.Conn, error) {
		return nil, errors.New(network + " refused")
	}}
	if _, _, err := lookupECH(context.Background(), d, "a.example"); err == nil || err.Error() != "udp refused" {
		t.Errorf("neither answers: %v", err)
	}
}

// An answer that the site's side cut off reaches the device as cut off, not
// as a whole one.
func TestCutOffAnswer(t *testing.T) {
	s := newSite(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cfg := s.cfg.Clone()
	cfg.NextProtos = []string{"http/1.1"}
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer raw.Close() // without TLS's goodbye
				c := tls.Server(raw, cfg)
				if _, err := http.ReadRequest(bufio.NewReader(c)); err == nil {
					_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhalf")
				}
			}()
		}
	}()
	m := newProxy(t, s)
	if err := m.Configure(Config{Enabled: true, Domains: []string{"example"}, Router: true, Plain: true}); err != nil {
		t.Fatal(err)
	}
	m.Hub = &inspect.Hub{}
	viewer := m.Hub.Subscribe() // relayed as HTTP, though the client does not say what it speaks
	defer viewer.Close()
	m.ech.Put(secretName, nil, time.Hour, time.Now())
	f := newFront(t, m, &site{ln: ln, roots: s.roots}, secretName)
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: deviceRoots(m)},
		DialContext: func(context.Context, string, string) (net.Conn, error) { return net.Dial("tcp", f.ln.Addr().String()) }}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Get("https://" + secretName + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if b, err := io.ReadAll(resp.Body); string(b) != "half" || err == nil {
		t.Errorf("the device got %q, %v", b, err)
	}
	if evs := viewer.Events(); len(evs) != 1 || evs[0].Host != secretName || evs[0].Status != 200 {
		t.Errorf("the viewer saw %+v", evs)
	}
}

// A site that ends connections nobody used is not a device that refuses the
// certificate, whether they are relayed as bytes or, with the viewer open, as
// HTTP.
func TestSiteEndsUnusedConnections(t *testing.T) {
	s := newSite(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = tls.Server(raw, s.cfg).Handshake(); raw.Close() }()
		}
	}()
	for _, viewer := range []bool{false, true} {
		m := newProxy(t, s)
		if err := m.Configure(Config{Enabled: true, Domains: []string{"example"}, Router: true, Plain: true}); err != nil {
			t.Fatal(err)
		}
		m.Hub = &inspect.Hub{}
		if viewer {
			cancel := m.Hub.Subscribe().Close
			defer cancel()
		}
		m.ech.Put(secretName, nil, time.Hour, time.Now())
		f := newFront(t, m, &site{ln: ln, roots: s.roots}, secretName)
		for range silentStrikes + 1 {
			c, err := tls.Dial("tcp", f.ln.Addr().String(), &tls.Config{ServerName: secretName, RootCAs: deviceRoots(m), NextProtos: []string{"h2"}})
			if err != nil {
				t.Fatal(err)
			}
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			if viewer { // what a browser says first; as bytes it would count as use
				_, _ = c.Write([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"))
			}
			if _, err := io.Copy(io.Discard, c); errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal("the device does not hear that the site ended the connection")
			}
			c.Close()
		}
		for end := time.Now().Add(5 * time.Second); m.Stats().Active != 0 && time.Now().Before(end); {
			time.Sleep(5 * time.Millisecond)
		}
		if st := m.Stats(); len(st.Bypass) != 0 || st.Intercepted != silentStrikes+1 {
			t.Errorf("viewer %v: taken to refuse: %+v", viewer, st)
		}
	}
}

// The page translates these texts by their exact words.
func TestAuthorityTexts(t *testing.T) {
	list, err := os.ReadFile("../../web/i18n/daemon.txt")
	if err != nil {
		t.Fatal(err)
	}
	early := time.Date(2018, 5, 5, 0, 0, 0, 0, time.UTC)
	_, noClock := CreateCA(t.TempDir(), early)
	dir, other := t.TempDir(), t.TempDir()
	for _, d := range []string{dir, other} {
		if _, err := CreateCA(d, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	cert, key, _ := ReadCAFiles(dir)
	_, key2, _ := ReadCAFiles(other)
	_, damaged := ParseCA([]byte("x"), key)
	_, mismatch := ParseCA(cert, key2)
	ca, err := ParseCA(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	at := func(now time.Time) error {
		ca.Now = func() time.Time { return now }
		return ca.Usable()
	}
	for _, err := range []error{noClock, damaged, mismatch, at(early), at(time.Now().AddDate(-1, 0, 0)), at(time.Now().AddDate(11, 0, 0))} {
		if err == nil {
			t.Error("no error")
			continue
		}
		if s := strings.ReplaceAll(err.Error(), "2018-05-05", "{0}"); !strings.Contains("\n"+string(list), "\n"+s+"\n") {
			t.Errorf("not in daemon.txt: %q", s)
		}
	}
	if s := ca.Cert.Subject.CommonName; !strings.HasPrefix(s, "snake router CA ") {
		t.Errorf("name %q", s)
	}
	if mc := string(ca.MobileConfig()); !strings.Contains(mc, "<string>com.github.irisariuan.snake.ca.") || !strings.Contains(mc, "your router (snake TLS interception experiment)") {
		t.Error("the profile's texts")
	}
}
