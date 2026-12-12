package helper

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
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

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/mitm"
)

func TestSeal(t *testing.T) {
	k, other := KeyOf(strings.Repeat("a", 40)), KeyOf(strings.Repeat("b", 40))
	now := time.Now()
	s := sealAt(k, "/x", []byte("hello"), now)
	if got, err := openAt(k, "/x", s, now); err != nil || string(got) != "hello" {
		t.Fatalf("open: %q %v", got, err)
	}
	if _, err := openAt(other, "/x", s, now); err == nil {
		t.Error("opened with another token")
	}
	if _, err := openAt(k, "/y", s, now); err == nil {
		t.Error("opened for another purpose")
	}
	if _, err := openAt(k, "/x", s, now.Add(maxSkew+time.Minute)); err == nil {
		t.Error("opened an old message")
	}
	s[len(s)-1] ^= 1
	if _, err := openAt(k, "/x", s, now); err == nil {
		t.Error("opened a changed message")
	}
	if string(sealAt(k, "/x", []byte("hello"), now)) == string(sealAt(k, "/x", []byte("hello"), now)) {
		t.Error("two seals of one message are the same")
	}
}

func freePorts(t *testing.T) int {
	t.Helper()
	for i := 0; i < 50; i++ {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		p := l.Addr().(*net.TCPAddr).Port
		l2, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p+1))
		_ = l.Close()
		if err == nil {
			_ = l2.Close()
			return p
		}
	}
	t.Fatal("no two free ports")
	return 0
}

// The whole path on one machine: a "router" that only hands out its
// settings, the helper, a site and a device. The device's connection
// arrives at the helper with nothing but its server name to say where it
// was going, is intercepted with the router's authority, and the router
// hears about the device and the request.
func TestHelperIntercepts(t *testing.T) {
	token := strings.Repeat("0123456789abcdef", 3)
	key := KeyOf(token)
	caDir := t.TempDir()
	ca, err := mitm.CreateCA(caDir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "site says hello to %s", r.URL.Path)
	}))
	defer site.Close()
	siteRoots := x509.NewCertPool()
	siteRoots.AddCert(site.Certificate())

	var mu sync.Mutex
	var reports []Report
	var seen Health
	nets := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	bundle := func() Bundle {
		mu.Lock()
		defer mu.Unlock()
		return Bundle{Domains: []string{"*", "!skipped.example.com"}, MaxConns: 16, Plain: true, Nets: nets, Watching: true,
			Content: []ContentPolicy{{ID: 7, Name: "p", Rules: []config.ContentRule{{Sites: []string{"example.com/page"}, Direction: config.ContentDownload, Where: config.ContentBody, Pattern: "hello", Action: config.ContentReplace, Replace: "HELLO"}}}}}
	}
	cert, keyPEM, err := mitm.ReadCAFiles(caDir)
	if err != nil {
		t.Fatal(err)
	}
	rmux := http.NewServeMux()
	paired := func() (Key, bool) { return key, true }
	rmux.HandleFunc("POST "+PathBundle, Serve(paired, PathBundle, func(h Health, _ *http.Request) (any, error) {
		mu.Lock()
		seen = h
		mu.Unlock()
		b := bundle()
		b.CACert, b.CAKey = cert, keyPEM
		return b, nil
	}))
	rmux.HandleFunc("POST "+PathReport, Serve(paired, PathReport, func(r Report, _ *http.Request) (any, error) {
		mu.Lock()
		reports = append(reports, r)
		mu.Unlock()
		return struct{}{}, nil
	}))
	router := httptest.NewServer(rmux)
	defer router.Close()

	port := freePorts(t)
	a := &Agent{Router: strings.TrimPrefix(router.URL, "http://"), Token: token, Port: port, Version: "test", Every: 100 * time.Millisecond,
		testResolve: func(string) (netip.Addr, error) { return netip.MustParseAddr("127.0.0.1"), nil },
		testDial: func(ctx context.Context, _ uint32, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", site.Listener.Addr().String())
		},
		testRoots: siteRoots}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	defer func() { cancel(); <-done }()

	ctl := fmt.Sprintf("127.0.0.1:%d", port+1)
	wait := func(what string, ok func() bool) {
		t.Helper()
		for i := 0; i < 100; i++ {
			if ok() {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s", what)
	}
	wait("the helper to be ready", func() bool {
		h, err := CheckHealth(context.Background(), key, ctl)
		return err == nil && h.Ready
	})

	// The device trusts the router's authority only.
	devRoots := x509.NewCertPool()
	devRoots.AddCert(ca.Cert)
	get := func(name string, roots *x509.CertPool) (string, error) {
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: name, NextProtos: []string{"http/1.1"}},
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
			}}
		defer tr.CloseIdleConnections()
		res, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get("https://" + name + "/page")
		if err != nil {
			return "", err
		}
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		return string(b), err
	}
	body, err := get("example.com", devRoots)
	if err != nil {
		t.Fatalf("through the helper: %v", err)
	}
	// Intercepted with the router's authority, and its content rule applied.
	if body != "site says HELLO to /page" {
		t.Errorf("body %q", body)
	}
	// An excluded site passes through untouched: the device sees the site's own certificate.
	if _, err := get("skipped.example.com", devRoots); err == nil {
		t.Error("an excluded site was intercepted")
	}
	wait("the router to hear about it", func() bool {
		mu.Lock()
		defer mu.Unlock()
		trusted, event := false, false
		for _, r := range reports {
			for _, ip := range r.Trusted {
				trusted = trusted || ip == netip.MustParseAddr("127.0.0.1")
			}
			for _, ev := range r.Events {
				event = event || (ev.Host == "example.com" && ev.Path == "/page")
			}
		}
		return trusted && event
	})
	h, err := CheckHealth(context.Background(), key, ctl)
	if err != nil || h.MITM.Intercepted != 1 || h.Conns < 2 || h.Version != "test" {
		t.Errorf("health %+v %v", h, err)
	}
	mu.Lock()
	if seen.Version != "test" {
		t.Errorf("the router was not told the helper's state: %+v", seen)
	}
	mu.Unlock()
	// The agent's own beat stream carries its state.
	beats := 0
	if err := Watch(context.Background(), key, ctl, func(h Health) bool { beats++; return beats < 3 && h.Ready && h.Version == "test" }); err != nil || beats != 3 {
		t.Errorf("beat stream: %d beats, %v", beats, err)
	}
	// The link test moves the whole download.
	if mbps, err := LinkSpeed(context.Background(), key, ctl, SpeedBytes); err != nil || mbps <= 0 {
		t.Errorf("link speed %v %v", mbps, err)
	}
	// Another token gets nothing.
	if _, err := CheckHealth(context.Background(), KeyOf(strings.Repeat("x", 40)), ctl); err == nil {
		t.Error("health with another token")
	}
	if _, err := LinkSpeed(context.Background(), KeyOf(strings.Repeat("x", 40)), ctl, SpeedBytes); err == nil {
		t.Error("speed test with another token")
	}
	// A device outside the forwarded networks is not served.
	mu.Lock()
	nets = []netip.Prefix{netip.MustParsePrefix("192.168.53.0/24")}
	mu.Unlock()
	wait("the new networks to arrive", func() bool { return !a.allow(netip.MustParseAddr("127.0.0.1")) })
	if _, err := get("example.com", devRoots); err == nil {
		t.Error("a device of another network was served")
	}
}

// The beat stream: beats arrive while the helper lives, a closed
// connection is noticed at once, silence within about a second, and a
// helper without the stream is told apart.
func TestWatch(t *testing.T) {
	key := KeyOf(strings.Repeat("k", 40))
	var mode atomic.Value
	mode.Store("beats")
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != PathWatch || mode.Load() == "old" {
			http.NotFound(w, r)
			return
		}
		b, _ := io.ReadAll(r.Body)
		if _, err := Open(key, PathWatch, b); err != nil {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		rc := http.NewResponseController(w)
		for i := 0; i < 3; i++ {
			_ = WriteBeat(w, key, Health{Ready: true, Conns: uint64(i)})
			_ = rc.Flush()
			time.Sleep(20 * time.Millisecond)
		}
		if mode.Load() == "silent" {
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}
	}))
	defer srv.Close()
	defer close(release)
	ctl := strings.TrimPrefix(srv.URL, "http://")
	run := func() (int, time.Duration, error) {
		n := 0
		start := time.Now()
		err := Watch(context.Background(), key, ctl, func(h Health) bool { n++; return h.Ready })
		return n, time.Since(start), err
	}
	// The helper ends: all its beats were seen, and the end is reported without waiting.
	n, took, err := run()
	if n != 3 || err == nil || !strings.Contains(err.Error(), "closed the connection") || took > 800*time.Millisecond {
		t.Errorf("closed stream: %d beats, %v, %v", n, took, err)
	}
	// The machine goes quiet with the connection open: noticed after BeatSilence.
	mode.Store("silent")
	n, took, err = run()
	if n != 3 || err == nil || !strings.Contains(err.Error(), "no beat") || took < BeatSilence || took > BeatSilence+800*time.Millisecond {
		t.Errorf("silent stream: %d beats, %v, %v", n, took, err)
	}
	// An older helper.
	mode.Store("old")
	if _, _, err := run(); !errors.Is(err, ErrNoWatch) {
		t.Errorf("old helper: %v", err)
	}
	// Another token.
	mode.Store("beats")
	if err := Watch(context.Background(), KeyOf(strings.Repeat("x", 40)), ctl, func(Health) bool { return true }); err == nil || errors.Is(err, ErrNoWatch) {
		t.Errorf("another token: %v", err)
	}
	// Nothing listening.
	if err := Watch(context.Background(), key, "127.0.0.1:1", func(Health) bool { return true }); err == nil {
		t.Error("no helper at all")
	}
}
