package mitm

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"

	shared "github.com/irisariuan/snake-core/shared/mitm"

	"github.com/irisariuan/snake-core/shared/sitelist"
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/inspect"
)

// relayFixture is a site, the relay in front of it and a device's client.
func relayFixture(t *testing.T, proto string, rules []config.ContentRule, hub *inspect.Hub, site http.Handler, lines ...string) *http.Client {
	t.Helper()
	srv := httptest.NewUnstartedServer(site)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	ca, err := CreateCA(t.TempDir(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	set := inspect.Compile(3, "Work", rules).With(sitelist.Compile(nil, lines).Actions, "site.test")
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				leaf, err := ca.Leaf("site.test")
				if err != nil {
					return
				}
				dev := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{*leaf}, NextProtos: []string{proto}})
				if dev.Handshake() != nil {
					return
				}
				raw, err := net.Dial("tcp", srv.Listener.Addr().String())
				if err != nil {
					return
				}
				up := tls.Client(shared.Watch(raw), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{proto}})
				if up.Handshake() != nil {
					return
				}
				if !useHTTP(proto, set, hub) {
					shared.Relay(dev, up, nil)
					return
				}
				relayHTTP(dev, up, proto, "site.test", netip.MustParseAddr("192.168.52.9"), netip.MustParseAddr("203.0.113.5"), set, hub)
			}()
		}
	}()
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	tr := &http.Transport{
		TLSClientConfig:    &tls.Config{RootCAs: pool, ServerName: "site.test"},
		ForceAttemptHTTP2:  proto == "h2",
		DisableCompression: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
		},
	}
	if proto != "h2" {
		tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func gz(s string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.Bytes()
}

func TestHTTPRelayRules(t *testing.T) {
	page := strings.Repeat("<p>The price is 100 EUR today.</p>\n", 2000)
	site := http.NewServeMux()
	site.HandleFunc("/page", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("X-Proto", r.Proto)
		_, _ = w.Write(gz(page))
	})
	site.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprintf(w, "ua=%s q=%s body=%s", r.Header.Get("User-Agent"), r.URL.RawQuery, b)
	})
	site.HandleFunc("/secret", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "this is classified material")
	})
	site.HandleFunc("/image", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = io.WriteString(w, "100 EUR classified")
	})
	rules := []config.ContentRule{
		{Direction: "download", Where: "body", Pattern: `(\d+) EUR`, Regex: true, Action: "replace", Replace: "$1 USD"},
		{Direction: "download", Where: "body", Pattern: "classified", Action: "block"},
		{Direction: "upload", Where: "body", Pattern: "hunter2", Action: "replace", Replace: "*******"},
		{Direction: "upload", Where: "headers", Pattern: `^user-agent: .*`, Regex: true, Action: "replace", Replace: "user-agent: redacted"},
		{Direction: "upload", Where: "url", Pattern: "/forbidden", Action: "block"},
		{Direction: "upload", Where: "url", Pattern: `track=[^&]*`, Regex: true, Action: "replace", Replace: "track=0"},
	}
	for proto, want := range map[string]string{"h2": "HTTP/2.0", "http/1.1": "HTTP/1.1"} {
		t.Run(proto, func(t *testing.T) {
			hub := inspect.NewHub()
			c := relayFixture(t, proto, rules, hub, site)
			// A compressed page: rewritten, sent on decompressed.
			res, err := c.Get("https://site.test/page")
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(res.Body)
			_ = res.Body.Close()
			if err != nil || string(body) != strings.ReplaceAll(page, "100 EUR", "100 USD") {
				t.Fatalf("page: err %v, %d bytes, rewritten %v", err, len(body), strings.Contains(string(body), "100 USD"))
			}
			if res.Header.Get("Content-Encoding") != "" || res.Header.Get("X-Proto") != want || res.Proto != want {
				t.Errorf("encoding %q, site saw %q, device saw %q", res.Header.Get("Content-Encoding"), res.Header.Get("X-Proto"), res.Proto)
			}
			// Upload: body, header and address rewritten.
			req, _ := http.NewRequest("POST", "https://site.test/echo?a=1&track=xyz", strings.NewReader("user=bob&password=hunter2&again=HUNTER2"))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("User-Agent", "Browser/9")
			res, err = c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ = io.ReadAll(res.Body)
			_ = res.Body.Close()
			if got := string(body); got != "ua=redacted q=a=1&track=0 body=user=bob&password=*******&again=*******" {
				t.Errorf("echo: %q", got)
			}
			// Blocks: by address (the site is not asked), and in the body.
			res, err = c.Get("https://site.test/forbidden/x")
			if err != nil {
				t.Fatal(err)
			}
			_ = res.Body.Close()
			if res.StatusCode != http.StatusForbidden {
				t.Errorf("blocked address: %d", res.StatusCode)
			}
			// A POST: Go's client asks again by itself when a GET's connection
			// ends without an answer, and that would count as another block.
			res, err = c.Post("https://site.test/secret", "", nil)
			if err == nil {
				body, err = io.ReadAll(res.Body)
				_ = res.Body.Close()
				if err == nil && res.StatusCode == 200 {
					t.Errorf("blocked body arrived: %q", body)
				}
				if strings.Contains(string(body), "classified") {
					t.Errorf("the match was passed on: %q", body)
				}
			}
			// Not text: untouched.
			res, err = c.Get("https://site.test/image")
			if err != nil {
				t.Fatal(err)
			}
			body, _ = io.ReadAll(res.Body)
			_ = res.Body.Close()
			if string(body) != "100 EUR classified" {
				t.Errorf("image: %q", body)
			}
			st := inspect.Stats(hub)
			if st.Replaced < 2000+4 || st.Blocked != 2 {
				t.Errorf("counters %+v", st)
			}
			viewer := hub.Subscribe()
			past := viewer.Events()
			viewer.Close()
			if len(past) != 5 || past[0].Path != "/page" || past[0].Status != 200 || !past[0].Done || !past[0].Edited || past[2].Blocked != "upload" {
				t.Errorf("events: %+v", past)
			}
		})
	}
}

// Without rules and without a viewer the connection is relayed as bytes;
// a viewer alone makes it HTTP and sees the exchange.
// A rule that only blocks keeps what it matches from the device, in short
// answers and at the end of long ones, in every encoding.
func TestBlockedAnswers(t *testing.T) {
	filler := strings.Repeat("nothing to see here. ", 5000)
	pack := func(enc, text string) []byte {
		var b bytes.Buffer
		var w io.WriteCloser
		switch enc {
		case "gzip":
			w = gzip.NewWriter(&b)
		case "br":
			w = brotli.NewWriter(&b)
		case "zstd":
			w, _ = zstd.NewWriter(&b)
		default:
			return []byte(text)
		}
		_, _ = w.Write([]byte(text))
		_ = w.Close()
		return b.Bytes()
	}
	site := http.NewServeMux()
	for path, text := range map[string]string{"/short": "this is classified material", "/long": filler + "classified!", "/fine": filler, "/empty": ""} {
		site.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			if enc := r.URL.RawQuery; enc != "" {
				w.Header().Set("Content-Encoding", enc)
			}
			if text == "" { // without a length
				w.(http.Flusher).Flush()
				return
			}
			_, _ = w.Write(pack(r.URL.RawQuery, text))
		})
	}
	rules := []config.ContentRule{{Direction: "download", Where: "body", Pattern: "classified", Action: "block"}}
	for _, proto := range []string{"h2", "http/1.1"} {
		hub := &inspect.Hub{}
		c := relayFixture(t, proto, rules, hub, site)
		ask := func(path string) (string, error) {
			// (A GET is sent again when it is cut.)
			res, err := c.Post("https://site.test"+path, "", nil)
			if err != nil {
				return "", err
			}
			defer res.Body.Close()
			b, err := io.ReadAll(res.Body)
			return string(b), err
		}
		for _, enc := range []string{"", "gzip", "br", "zstd"} {
			for _, path := range []string{"/short", "/long"} {
				if b, err := ask(path + "?" + enc); err == nil || strings.Contains(b, "class") {
					t.Errorf("%s %s %q: %d bytes arrived, %v", proto, path, enc, len(b), err)
				}
			}
			if b, err := ask("/fine?" + enc); err != nil || b != filler {
				t.Fatalf("%s %q: %d bytes, %v", proto, enc, len(b), err)
			}
			if b, err := ask("/empty?" + enc); err != nil || b != "" {
				t.Errorf("%s %q, empty: %q, %v", proto, enc, b, err)
			}
		}
		if st := inspect.Stats(hub); st.Blocked != 8 {
			t.Errorf("%s: counters %+v", proto, st)
		}
	}
}

func TestHTTPRelayOnlyWhenNeeded(t *testing.T) {
	hub := &inspect.Hub{}
	if useHTTP("h2", nil, hub) || useHTTP("http/1.1", nil, nil) {
		t.Fatal("HTTP relay without rules or viewer")
	}
	if set := inspect.Compile(1, "p", []config.ContentRule{{Direction: "upload", Where: "url", Pattern: "x", Action: "record"}}); !useHTTP("h2", set, nil) || useHTTP("", set, nil) || useHTTP("imap", set, nil) {
		t.Fatal("rules: HTTP for h2 only")
	}
	viewer := hub.Subscribe()
	defer viewer.Close()
	hub.SetContent(true)
	c := relayFixture(t, "h2", nil, hub, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	res, err := c.Get("https://site.test/api?x=1")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case <-viewer.Wake():
			evs := viewer.Events()
			if len(evs) == 0 || !evs[0].Done {
				continue
			}
			ev := evs[0]
			if ev.Host != "site.test" || ev.Path != "/api?x=1" || ev.Status != 200 || ev.RespBody != `{"ok":true}` || ev.Client != "192.168.52.9" || len(ev.ReqHeaders) == 0 {
				t.Errorf("event %+v", ev)
			}
			return
		case <-deadline:
			t.Fatal("the viewer saw nothing")
		}
	}
}

// An Upgrade (WebSocket over HTTP/1.1) is relayed as bytes after the
// handshake, both ways, until either side ends.
func TestHTTPRelayUpgrade(t *testing.T) {
	site := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "echo") {
			http.Error(w, "no upgrade", 400)
			return
		}
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
		_ = rw.Flush()
		buf := make([]byte, 64)
		for {
			n, err := rw.Read(buf)
			if n > 0 {
				_, _ = c.Write(bytes.ToUpper(buf[:n]))
			}
			if err != nil {
				return
			}
		}
	})
	rules := []config.ContentRule{{Direction: "download", Where: "body", Pattern: "ping", Action: "block"}}
	c := relayFixture(t, "http/1.1", rules, nil, site)
	req, _ := http.NewRequest("GET", "https://site.test/ws", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "echo")
	res, err := c.Transport.RoundTrip(req) // a client with a timeout hides the stream
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d", res.StatusCode)
	}
	rwc, ok := res.Body.(io.ReadWriteCloser)
	if !ok {
		t.Fatal("no stream after the upgrade")
	}
	defer rwc.Close()
	for _, msg := range []string{"ping", "second message"} {
		if _, err := rwc.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(rwc, buf); err != nil || string(buf) != strings.ToUpper(msg) {
			t.Fatalf("echo of %q: %q, %v", msg, buf, err)
		}
	}
}

// The lines of the list of sites that do something with the traffic, behind
// the policy's rules and without any.
func TestRelaySiteActions(t *testing.T) {
	site := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprintf(w, "%s: the old text", r.URL.Path)
	})
	policy := []config.ContentRule{{Direction: "download", Where: "body", Pattern: "text", Action: "replace", Replace: "word"}}
	for _, rules := range [][]config.ContentRule{nil, policy} {
		c := relayFixture(t, "h2", rules, inspect.NewHub(), site, "drop:site.test/ads", "replace:*;text:old;to:new", "drop:other.test", `drop[app="name:x"]:site.test`)
		for path, want := range map[string]string{"/page": "/page: the new text", "/ads/1": ""} {
			resp, err := c.Get("https://site.test" + path)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if rules != nil {
				want = strings.ReplaceAll(want, "text", "word")
			}
			if got := string(b); want != "" && got != want || want == "" && (resp.StatusCode != 403 || strings.Contains(got, "the old")) {
				t.Errorf("%s: %d %q", path, resp.StatusCode, got)
			}
		}
	}
}

// The commands of the list that do more than look for a text.
func TestRelayEditLines(t *testing.T) {
	site := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := fmt.Fprintf(w, `{"user":{"name":"Al"},"agent":%q}`, r.UserAgent()); err != nil {
			return
		}
	})
	for _, proto := range []string{"h2", "http/1.1"} {
		c := relayFixture(t, proto, nil, nil, site, `header:site.test;set:"User-Agent: Test"`, "replace:site.test;field:user.name;to:Bob",
			`append:*;body:"\n"`, "drop[method=DELETE]:site.test", "slow[delay=100ms]:site.test/slow")
		for path, wait := range map[string]time.Duration{"/": 0, "/slow": 100 * time.Millisecond} {
			begun := time.Now()
			resp, err := c.Get("https://site.test" + path)
			if err != nil {
				t.Fatal(err)
			}
			b, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if want := `{"user":{"name":"Bob"},"agent":"Test"}` + "\n"; err != nil || string(b) != want || time.Since(begun) < wait {
				t.Errorf("%s %s: %q %v", proto, path, b, err)
			}
		}
		req, _ := http.NewRequest("DELETE", "https://site.test/", nil)
		if resp, err := c.Do(req); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Errorf("%s: DELETE: %s", proto, resp.Status)
			}
		}
	}
}
