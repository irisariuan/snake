package inspect

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"

	"github.com/irisariuan/snake-core/shared/inspect"
	"github.com/irisariuan/snake/internal/config"
)

func rule(dir, where, pat, action, repl string, regex bool) config.ContentRule {
	return config.ContentRule{Direction: dir, Where: where, Pattern: pat, Regex: regex, Action: action, Replace: repl}
}

func encode(t *testing.T, enc, text string) []byte {
	t.Helper()
	var b bytes.Buffer
	var w io.WriteCloser
	switch enc {
	case "gzip":
		w = gzip.NewWriter(&b)
	case "br":
		w = brotli.NewWriter(&b)
	case "zstd":
		zw, err := zstd.NewWriter(&b)
		if err != nil {
			t.Fatal(err)
		}
		w = zw
	default:
		return []byte(text)
	}
	_, _ = w.Write([]byte(text))
	_ = w.Close()
	return b.Bytes()
}

func begin(set *Set, hub *Hub, client, dst netip.Addr, host, proto string) *Exchange {
	o := Options{Hub: hub, App: "x", Host: host, Proto: proto}
	if set != nil {
		o.Rules = set.Rules
	}
	set.Describe(&o, client, "", dst)
	return inspect.Begin(o)
}

// oneByte returns its data one byte per Read.
type oneByte struct{ r io.Reader }

func (o oneByte) Read(p []byte) (int, error) { return o.r.Read(p[:1]) }
func (o oneByte) Close() error               { return nil }

func exchange(rules []config.ContentRule, hub *Hub) *Exchange {
	return begin(Compile(7, "Work", rules), hub, netip.MustParseAddr("192.168.52.9"), netip.MustParseAddr("203.0.113.5"), "www.example.com", "h2")
}

// The encodings a router can match in, and what a match does.
func TestResponseBodies(t *testing.T) {
	text := strings.Repeat("<p>Hello World, hello moon.</p>\n", 500)
	for _, enc := range []string{"", "gzip", "br", "zstd"} {
		raw := encode(t, enc, text)
		hub := &Hub{KeepAll: true}
		x := exchange([]config.ContentRule{rule("download", "body", "hello", "record", "", false), rule("download", "body", `World`, "replace", "Moon", false)}, hub)
		resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/html; charset=utf-8"}}, Body: oneByte{bytes.NewReader(raw)}}
		if enc != "" {
			resp.Header.Set("Content-Encoding", enc)
		}
		if x.Response(resp, "www.example.com") {
			t.Fatalf("%q: blocked", enc)
		}
		got, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || string(got) != strings.ReplaceAll(text, "World", "Moon") {
			t.Fatalf("%q: err %v, %d bytes", enc, err, len(got))
		}
		if st := Stats(hub); st.Recorded != 1000 || st.Replaced != 500 {
			t.Errorf("%q: counters %+v", enc, st)
		}
		ev := hub.After(0).Events
		if len(ev) != 1 || !ev[0].Done || ev[0].Client != "192.168.52.9" || ev[0].Recv != int64(len(raw)) || len(ev[0].Matches) != 2 || ev[0].Matches[0].Policy != "Work" {
			t.Errorf("%q: %+v", enc, ev)
		}
	}
}

func TestRequest(t *testing.T) {
	learned := netip.Addr{}
	set := Compile(7, "Work", []config.ContentRule{
		rule("upload", "headers", "x-secret", "block", "", false),
		rule("upload", "body", "password=", "route", "", false),
		{Sites: []string{"other.example"}, Direction: "upload", Where: "url", Pattern: "/", Action: "block"},
	})
	set.Learn = func(a netip.Addr) { learned = a }
	x := begin(set, &Hub{KeepAll: true}, netip.MustParseAddr("192.168.52.9"), netip.MustParseAddr("203.0.113.5"), "www.example.com", "http/1.1")
	req, _ := http.NewRequest("POST", "https://www.example.com/login", strings.NewReader("user=a&password=b"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept-Encoding", "gzip, br, zstd")
	if x.Request(req, "www.example.com") {
		t.Fatal("blocked")
	}
	body, _ := io.ReadAll(req.Body)
	_ = req.Body.Close()
	if string(body) != "user=a&password=b" || learned != netip.MustParseAddr("203.0.113.5") || req.Header.Get("Accept-Encoding") != "gzip, br, zstd" {
		t.Errorf("body %q, learned %v, headers %v", body, learned, req.Header)
	}
	// Without a viewer's hub, and for an address nobody can learn.
	x = begin(set, nil, netip.Addr{}, netip.Addr{}, "www.example.com", "h2")
	req.Header.Set("X-Secret", "1")
	if !x.Request(req, "www.example.com") {
		t.Error("not blocked by the header rule")
	}
	if !set.Covers("api.other.example") || set.Covers("example.org") != true {
		t.Error("which sites the policy has rules for")
	}
}

// What the page and the helper's reports are given.
func TestStats(t *testing.T) {
	h := &Hub{KeepAll: true}
	x := begin(nil, h, netip.MustParseAddr("10.0.0.2"), netip.Addr{}, "a.example", "h2")
	req, _ := http.NewRequest("GET", "https://a.example/x", nil)
	x.Request(req, "a.example")
	v := h.Subscribe()
	defer v.Close()
	if l := v.Events(); len(l) != 1 || l[0].Path != "/x" { // from before it was opened
		t.Errorf("%+v", l)
	}
	h.SetContent(true)
	b, _ := json.Marshal(Stats(h))
	if string(b) != `{"recorded":0,"blocked":0,"replaced":0,"routed":0,"viewers":1,"content":true}` {
		t.Errorf("%s", b)
	}
	h.SetContent(false)
}
