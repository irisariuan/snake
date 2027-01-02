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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/ruleset"

	"github.com/irisariuan/snake/internal/config"
	settings "github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/inspect"
)

// extensionsOf gives the fixture's proxy extensions (nil: none).
var extensionsOf func(m *Proxy) []settings.Extension

// relayFixture is a site, the proxy in front of it and a device's client.
func relayFixture(t *testing.T, proto string, rules []config.ContentRule, view func(*inspect.Hub), site http.Handler, lines ...string) (*http.Client, *inspect.Hub) {
	t.Helper()
	srv := httptest.NewUnstartedServer(site)
	srv.EnableHTTP2 = proto == "h2"
	srv.StartTLS()
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	m := New(t.TempDir(), roots)
	c, policy := Config{Enabled: true, Router: true, Plain: true, Sites: append(lines, "example.com")}, 0
	if settings.IsHiss(lines) { // a policy's
		tab := Tab{Text: []string{strings.Join(lines, "\n")}}
		if extensionsOf != nil {
			tab.Extensions = extensionsOf(m)
		}
		c.Sites, c.Hiss, policy = nil, map[int]Tab{3: tab}, 3
	}
	if err := m.Configure(c); err != nil {
		t.Fatal(err)
	}
	if view != nil {
		view(m.Hub())
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	set := inspect.Compile(3, "Work", rules)
	dial := func(context.Context) (net.Conn, error) { return net.Dial("tcp", srv.Listener.Addr().String()) }
	noECH := &front{}
	// The device's client can open a connection that it then does not need. When the
	// test ends and closes the site, such a one may still be connecting to it, and is
	// left alone.
	var over sync.Mutex
	ended := false
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				hello, err := readRecord(c)
				if err != nil {
					return
				}
				up, err := dial(nil)
				if err != nil {
					return
				}
				if _, done, err := m.Intercept(Request{Client: c, ClientAddr: netip.MustParseAddr("192.168.52.9"), Prefix: hello, Policy: policy, Name: "example.com",
					ALPN: []string{proto}, Up: up, Redial: dial, DNS: noECH.dns(t), Content: set, Dst: netip.MustParseAddr("203.0.113.5")}); !done {
					over.Lock()
					defer over.Unlock()
					if !ended {
						t.Errorf("not intercepted: %v", err)
					}
				}
			}()
		}
	}()
	tr := &http.Transport{
		TLSClientConfig:    &tls.Config{RootCAs: deviceRoots(m)},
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
	t.Cleanup(func() { // the first to run
		over.Lock()
		defer over.Unlock()
		ended = true
	})
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}, m.Hub()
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
			c, hub := relayFixture(t, proto, rules, nil, site)
			// A compressed page: rewritten, sent on decompressed.
			res, err := c.Get("https://example.com/page")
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
			req, _ := http.NewRequest("POST", "https://example.com/echo?a=1&track=xyz", strings.NewReader("user=bob&password=hunter2&again=HUNTER2"))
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
			res, err = c.Get("https://example.com/forbidden/x")
			if err != nil {
				t.Fatal(err)
			}
			_ = res.Body.Close()
			if res.StatusCode != http.StatusForbidden {
				t.Errorf("blocked address: %d", res.StatusCode)
			}
			// A POST: Go's client asks again by itself when a GET's connection
			// ends without an answer, and that would count as another block.
			res, err = c.Post("https://example.com/secret", "", nil)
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
			res, err = c.Get("https://example.com/image")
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
		c, hub := relayFixture(t, proto, rules, nil, site)
		ask := func(path string) (string, error) {
			// (A GET is sent again when it is cut.)
			res, err := c.Post("https://example.com"+path, "", nil)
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

// A viewer alone makes the relay HTTP and sees the exchange.
func TestViewerWithoutRules(t *testing.T) {
	var viewer *inspect.Viewer
	open := func(h *inspect.Hub) { viewer = h.Subscribe(); h.SetContent(true) }
	c, _ := relayFixture(t, "h2", nil, open, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer viewer.Close()
	res, err := c.Get("https://example.com/api?x=1")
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
			if ev.Host != "example.com" || ev.Path != "/api?x=1" || ev.Status != 200 || ev.RespBody != `{"ok":true}` || ev.Client != "192.168.52.9" || len(ev.ReqHeaders) == 0 {
				t.Errorf("event %+v", ev)
			}
			return
		case <-deadline:
			t.Fatal("the viewer saw nothing")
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
		c, _ := relayFixture(t, "h2", rules, nil, site, "drop:example.com/ads", "replace:*;text:old;to:new", "drop:other.test", `drop[app="name:x"]:example.com`)
		for path, want := range map[string]string{"/page": "/page: the new text", "/ads/1": ""} {
			resp, err := c.Get("https://example.com" + path)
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

// The same in version 2 of the rules, with a variable that a request sets.
func TestRelayHiss(t *testing.T) {
	site := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprintf(w, "%s: the old text", r.URL.Path)
	})
	c, _ := relayFixture(t, "h2", nil, nil, site, "@rules 2", "var seen = false",
		"example.com/start -> set($seen, true)", "example.com/ads -> drop", "example.com and $seen -> replace('old', 'new')")
	for _, x := range [][2]string{{"/a", "/a: the old text"}, {"/ads/1", ""}, {"/start", "/start: the"}, {"/b", "/b: the new text"}} {
		resp, err := c.Get("https://example.com" + x[0])
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if got := string(b); x[1] != "" && !strings.HasPrefix(got, x[1]) || x[1] == "" && resp.StatusCode != 403 {
			t.Errorf("%s: %d %q", x[0], resp.StatusCode, got)
		}
	}
}

// A function of an extension is asked about the device and the site that is opened.
func TestRelayExtensionFunction(t *testing.T) {
	site := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "here") })
	var asked atomic.Pointer[string]
	extensionsOf = func(m *Proxy) []settings.Extension {
		m.SetExtensions(nil, func(client netip.Addr, site string, q *hiss.Call) ruleset.Told {
			said := fmt.Sprint(client, " ", site, " ", q.Extension, " ", q.Function)
			asked.Store(&said)
			return ruleset.Told{Value: hiss.Value{Kind: hiss.Bool, Num: 1}}
		})
		return []settings.Extension{{Name: "Kids", Code: "// @function late(hour: number): boolean"}}
	}
	defer func() { extensionsOf = nil }()
	c, _ := relayFixture(t, "h2", nil, nil, site, "@rules 2.1", "@place mitm", `use late from extension "Kids"`, "example.com", "example.com/games and late(22) -> drop")
	for path, want := range map[string]int{"/a": 200, "/games": 403} {
		resp, err := c.Get("https://example.com" + path)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%s: %s", path, resp.Status)
		}
	}
	if s := asked.Load(); s == nil || *s != "192.168.52.9 example.com Kids late" {
		t.Errorf("asked %v", s)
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
		c, _ := relayFixture(t, proto, nil, nil, site, `header:example.com;set:"User-Agent: Test"`, "replace:example.com;field:user.name;to:Bob",
			`append:*;body:"\n"`, "drop[method=DELETE]:example.com", "slow[delay=100ms]:example.com/slow")
		for path, wait := range map[string]time.Duration{"/": 0, "/slow": 100 * time.Millisecond} {
			begun := time.Now()
			resp, err := c.Get("https://example.com" + path)
			if err != nil {
				t.Fatal(err)
			}
			b, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if want := `{"user":{"name":"Bob"},"agent":"Test"}` + "\n"; err != nil || string(b) != want || time.Since(begun) < wait {
				t.Errorf("%s %s: %q %v", proto, path, b, err)
			}
		}
		req, _ := http.NewRequest("DELETE", "https://example.com/", nil)
		if resp, err := c.Do(req); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Errorf("%s: DELETE: %s", proto, resp.Status)
			}
		}
	}
}
