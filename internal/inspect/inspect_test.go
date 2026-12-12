package inspect

import (
	"bytes"
	"compress/gzip"
	"io"
	"math/rand"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"

	"github.com/irisariuan/snake/internal/config"
)

func rule(dir, where, pat, action, repl string, regex bool) config.ContentRule {
	return config.ContentRule{Direction: dir, Where: where, Pattern: pat, Regex: regex, Action: action, Replace: repl}
}

// runChain feeds data in chunks of the given sizes through the rules.
func runChain(t *testing.T, rules []config.ContentRule, data string, chunk int) (string, map[int]int, error) {
	t.Helper()
	set := Compile(1, "p", rules)
	hits := map[int]int{}
	var out bytes.Buffer
	ch := newChain(set.Rules, func(r *Rule) { hits[r.Index]++ }, func(b []byte) error { out.Write(b); return nil })
	for i := 0; i < len(data); i += chunk {
		if err := ch.write([]byte(data[i:min(len(data), i+chunk)])); err != nil {
			return out.String(), hits, err
		}
	}
	err := ch.close()
	return out.String(), hits, err
}

// Whatever the chunk size, the result is that of matching the whole text.
func TestStreamMatchesAcrossChunks(t *testing.T) {
	text := strings.Repeat("lorem ipsum SECRET-12345 dolor sit amet; Secret-9 and more filler text. ", 300)
	rules := []config.ContentRule{
		rule("download", "body", "secret-", "record", "", false),
		rule("download", "body", `(?i)secret-(\d+)`, "replace", "[hidden $1]", true),
		rule("download", "body", "dolor", "replace", "DOLOR", false),
	}
	set := Compile(1, "p", rules)
	want := set.Rules[1].re.ReplaceAllString(text, "[hidden $1]")
	want = strings.ReplaceAll(want, "dolor", "DOLOR")
	for _, chunk := range []int{1, 2, 3, 7, 64, 255, 256, 257, 4095, 4096, 4097, 10000, len(text)} {
		got, hits, err := runChain(t, rules, text, chunk)
		if err != nil {
			t.Fatalf("chunk %d: %v", chunk, err)
		}
		if got != want {
			t.Fatalf("chunk %d: output differs from matching the whole text (len %d, want %d)", chunk, len(got), len(want))
		}
		if hits[1] != 600 || hits[2] != 600 || hits[3] != 300 {
			t.Fatalf("chunk %d: hits %v, want 600, 600, 300", chunk, hits)
		}
	}
}

func TestStreamRandomChunks(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	text := strings.Repeat("abcabcab needle abc NEEDLE xx", 2000)
	rules := []config.ContentRule{rule("upload", "body", "needle", "replace", "pin", false)}
	want := strings.NewReplacer("needle", "pin", "NEEDLE", "pin").Replace(text)
	for round := 0; round < 20; round++ {
		set := Compile(1, "p", rules)
		var out bytes.Buffer
		ch := newChain(set.Rules, func(*Rule) {}, func(b []byte) error { out.Write(b); return nil })
		for i := 0; i < len(text); {
			n := 1 + rng.Intn(700)
			if err := ch.write([]byte(text[i:min(len(text), i+n)])); err != nil {
				t.Fatal(err)
			}
			i += n
		}
		if err := ch.close(); err != nil {
			t.Fatal(err)
		}
		if out.String() != want {
			t.Fatalf("round %d: output differs", round)
		}
	}
}

func TestStreamBlockAndLimit(t *testing.T) {
	out, hits, err := runChain(t, []config.ContentRule{rule("download", "body", "forbidden", "block", "", false)},
		strings.Repeat("x", 5000)+"FORBIDDEN"+strings.Repeat("y", 5000), 100)
	if err != ErrBlocked || hits[1] != 1 {
		t.Fatalf("err %v, hits %v", err, hits)
	}
	if strings.Contains(strings.ToLower(out), "forbidden") || strings.Contains(out, "y") {
		t.Error("the match or what follows it was passed on")
	}
	// Past the scan limit nothing is matched, and nothing is lost.
	text := strings.Repeat("a", ScanLimit+10) + "needle" + strings.Repeat("b", 100)
	got, hits, err := runChain(t, []config.ContentRule{rule("download", "body", "needle", "replace", "X", false)}, text, 8192)
	if err != nil || got != text || hits[1] != 0 {
		t.Fatalf("past the limit: err %v, hits %v, same %v", err, hits, got == text)
	}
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

// oneByte returns its data one byte per Read.
type oneByte struct{ r io.Reader }

func (o oneByte) Read(p []byte) (int, error) { return o.r.Read(p[:1]) }
func (o oneByte) Close() error               { return nil }

func exchange(rules []config.ContentRule, hub *Hub) *Exchange {
	return Begin(Compile(7, "Work", rules), hub, netip.MustParseAddr("192.168.52.9"), netip.MustParseAddr("203.0.113.5"), "www.example.com", "h2")
}

func TestResponseBodies(t *testing.T) {
	text := strings.Repeat("<p>Hello World, hello moon.</p>\n", 500)
	for _, enc := range []string{"", "gzip", "br", "zstd"} {
		raw := encode(t, enc, text)
		// record: the original bytes pass, compressed as they came.
		hub := &Hub{}
		x := exchange([]config.ContentRule{rule("download", "body", "hello", "record", "", false)}, hub)
		resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/html; charset=utf-8"}}, Body: oneByte{bytes.NewReader(raw)}}
		if enc != "" {
			resp.Header.Set("Content-Encoding", enc)
		}
		if x.Response(resp, "www.example.com") {
			t.Fatalf("%q: blocked", enc)
		}
		got, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || !bytes.Equal(got, raw) || resp.Header.Get("Content-Encoding") != enc {
			t.Fatalf("%q record: err %v, bytes kept %v", enc, err, bytes.Equal(got, raw))
		}
		if len(x.ev.Matches) != 1 || x.ev.Matches[0].Count != 1000 || !x.ev.Done || x.ev.Recv != int64(len(raw)) {
			t.Fatalf("%q record: event %+v", enc, x.ev)
		}
		if hub.Stats().Recorded != 1000 {
			t.Errorf("%q: counters %+v", enc, hub.Stats())
		}
		// replace: decompressed and rewritten.
		x = exchange([]config.ContentRule{rule("download", "body", `(?i)hello (\w+)`, "replace", "Bye $1", true)}, nil)
		resp = &http.Response{StatusCode: 200, ContentLength: int64(len(raw)), Header: http.Header{"Content-Type": {"text/html"}, "Content-Length": {"1"}},
			Body: io.NopCloser(bytes.NewReader(raw))}
		if enc != "" {
			resp.Header.Set("Content-Encoding", enc)
		}
		x.Response(resp, "www.example.com")
		got, err = io.ReadAll(resp.Body)
		want := strings.NewReplacer("Hello World", "Bye World", "hello moon", "Bye moon").Replace(text)
		if err != nil || string(got) != want {
			t.Fatalf("%q replace: err %v, ok %v", enc, err, string(got) == want)
		}
		if resp.Header.Get("Content-Encoding") != "" || resp.Header.Get("Content-Length") != "" || resp.ContentLength != -1 || !x.ev.Edited {
			t.Errorf("%q replace: headers %v, length %d", enc, resp.Header, resp.ContentLength)
		}
		// block: the reader fails at the match.
		x = exchange([]config.ContentRule{rule("download", "body", "moon", "block", "", false)}, nil)
		resp = &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/html"}}, Body: io.NopCloser(bytes.NewReader(raw))}
		if enc != "" {
			resp.Header.Set("Content-Encoding", enc)
		}
		x.Response(resp, "www.example.com")
		if _, err = io.ReadAll(resp.Body); err != ErrBlocked || x.ev.Blocked != "download" {
			t.Fatalf("%q block: err %v, event %+v", enc, err, x.ev)
		}
		_ = resp.Body.Close()
	}
}

func TestUntouchedBodies(t *testing.T) {
	rules := []config.ContentRule{rule("download", "body", "a", "replace", "b", false)}
	for name, h := range map[string]http.Header{
		"an image":            {"Content-Type": {"image/png"}},
		"no type":             {},
		"an unknown encoding": {"Content-Type": {"text/html"}, "Content-Encoding": {"compress"}},
		"two encodings":       {"Content-Type": {"text/html"}, "Content-Encoding": {"gzip, br"}},
	} {
		x := exchange(rules, nil)
		resp := &http.Response{StatusCode: 200, Header: h.Clone(), Body: io.NopCloser(strings.NewReader("aaa"))}
		x.Response(resp, "www.example.com")
		got, _ := io.ReadAll(resp.Body)
		if string(got) != "aaa" || len(x.ev.Matches) != 0 {
			t.Errorf("%s: body %q, matches %v", name, got, x.ev.Matches)
		}
	}
}

func TestRequestRules(t *testing.T) {
	learned := netip.Addr{}
	set := Compile(7, "Work", []config.ContentRule{
		rule("upload", "url", `utm_[a-z]+=[^&]*&?`, "replace", "", true),
		rule("upload", "headers", `^user-agent: .*$`, "replace", "user-agent: plain", true),
		rule("upload", "headers", "x-secret", "block", "", false),
		rule("upload", "body", "password=", "route", "", false),
		{Sites: []string{"other.example"}, Direction: "upload", Where: "url", Pattern: "/", Action: "block"},
	})
	set.Learn = func(a netip.Addr) { learned = a }
	hub := &Hub{}
	hub.SetContent(true)
	x := Begin(set, hub, netip.MustParseAddr("192.168.52.9"), netip.MustParseAddr("203.0.113.5"), "www.example.com", "http/1.1")
	req, _ := http.NewRequest("POST", "https://www.example.com/login?utm_source=a&id=5&utm_medium=b", strings.NewReader("user=a&password=b"))
	req.Header.Set("User-Agent", "Browser/1.0")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if x.Request(req, "www.example.com") {
		t.Fatal("blocked")
	}
	if got := req.URL.RequestURI(); got != "/login?id=5&" {
		t.Errorf("address %q", got)
	}
	if got := req.Header.Get("User-Agent"); got != "plain" {
		t.Errorf("user agent %q", got)
	}
	body, _ := io.ReadAll(req.Body)
	_ = req.Body.Close()
	if string(body) != "user=a&password=b" || learned != netip.MustParseAddr("203.0.113.5") {
		t.Errorf("body %q, learned %v", body, learned)
	}
	if x.ev.ReqBody != "user=a&password=b" || len(x.ev.ReqHeaders) == 0 {
		t.Errorf("content not kept for the viewer: %+v", x.ev)
	}
	// A blocking header.
	x = Begin(set, nil, netip.Addr{}, netip.Addr{}, "www.example.com", "h2")
	req, _ = http.NewRequest("GET", "https://www.example.com/", nil)
	req.Header.Set("X-Secret", "1")
	if !x.Request(req, "www.example.com") || x.ev.Blocked != "upload" {
		t.Error("not blocked by the header rule")
	}
	// The site filter.
	if !set.Covers("api.other.example") || set.pick("www.example.com", "/", "upload", "url")[0].Index != 1 || len(set.pick("www.example.com", "/", "upload", "url")) != 1 {
		t.Error("site filter")
	}
}

func TestHub(t *testing.T) {
	h := &Hub{}
	if h.Watching() || h.Content() {
		t.Fatal("a new hub watches")
	}
	h.SetContent(true)
	x := Begin(nil, h, netip.MustParseAddr("10.0.0.2"), netip.Addr{}, "a.example", "h2")
	req, _ := http.NewRequest("GET", "https://a.example/x", nil)
	x.Request(req, "a.example")
	past, ch, cancel := h.Subscribe()
	if len(past) != 1 || past[0].Path != "/x" || past[0].Done || !h.Watching() {
		t.Fatalf("past %+v", past)
	}
	x.Finish(nil)
	if ev := <-ch; !ev.Done || ev.ID != past[0].ID {
		t.Errorf("event %+v", ev)
	}
	cancel()
	h.SetContent(false)
	past, _, cancel = h.Subscribe()
	cancel()
	if len(past) != 1 || len(past[0].ReqHeaders) != 0 {
		t.Errorf("after content off: %+v", past)
	}
}

func BenchmarkScanPlain(b *testing.B) {
	benchScan(b, rule("download", "body", "needle-in-haystack", "record", "", false))
}
func BenchmarkScanRegex(b *testing.B) {
	benchScan(b, rule("download", "body", `needle-[0-9]+`, "record", "", true))
}
func BenchmarkReplacePlain(b *testing.B) {
	benchScan(b, rule("download", "body", "ipsum", "replace", "IPSUM", false))
}

func benchScan(b *testing.B, r config.ContentRule) {
	text := []byte(strings.Repeat("Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor. ", 13000)[:1000000])
	set := Compile(1, "p", []config.ContentRule{r})
	b.SetBytes(int64(len(text)))
	for i := 0; i < b.N; i++ {
		ch := newChain(set.Rules, func(*Rule) {}, func([]byte) error { return nil })
		for j := 0; j < len(text); j += 16 << 10 {
			_ = ch.write(text[j:min(len(text), j+16<<10)])
		}
		_ = ch.close()
	}
}

// Rules limited to a path apply to requests under it only, in both
// directions, and go by the path the device asked for.
func TestRulesByPath(t *testing.T) {
	in := func(site string, r config.ContentRule) config.ContentRule { r.Sites = []string{site}; return r }
	rules := []config.ContentRule{
		in("www.example.com/helloworld", rule("upload", "url", "/helloworld", "replace", "/moved", false)),
		in("www.example.com/helloworld", rule("download", "body", "hello", "replace", "BYE", false)),
		in("www.example.com/admin", rule("upload", "headers", "user-agent", "block", "", false)),
	}
	get := func(path string) (blocked bool, sent, body string, matches int) {
		x := exchange(rules, nil)
		req, _ := http.NewRequest("GET", "https://www.example.com"+path, nil)
		req.Header.Set("User-Agent", "t")
		if x.Request(req, "www.example.com") {
			return true, "", "", len(x.ev.Matches)
		}
		resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/plain"}}, Body: io.NopCloser(strings.NewReader("hello there"))}
		x.Response(resp, "www.example.com")
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return false, req.URL.RequestURI(), string(b), len(x.ev.Matches)
	}
	// Under the path: the address is rewritten, and the answer's rule still
	// applies although the request now goes elsewhere.
	if blocked, sent, body, n := get("/helloworld/page?a=1"); blocked || sent != "/moved/page?a=1" || body != "BYE there" || n != 2 {
		t.Errorf("under the path: blocked %v, sent %q, body %q, %d rules matched", blocked, sent, body, n)
	}
	// Elsewhere on the site: untouched, also where the text would match.
	if blocked, sent, body, n := get("/other?next=/helloworld"); blocked || sent != "/other?next=/helloworld" || body != "hello there" || n != 0 {
		t.Errorf("another path: blocked %v, sent %q, body %q, %d rules matched", blocked, sent, body, n)
	}
	if blocked, _, body, _ := get("/helloworldwide"); blocked || body != "hello there" {
		t.Errorf("a longer name is another path: blocked %v, body %q", blocked, body)
	}
	if blocked, _, _, _ := get("/admin/users"); !blocked {
		t.Error("the rule for /admin did not block")
	}
}
