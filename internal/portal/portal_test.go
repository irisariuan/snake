package portal

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/irisariuan/snake/internal/mitm"
)

type fakeFW struct {
	mu     sync.Mutex
	passed map[netip.Addr]time.Duration
	resets int
}

func (f *fakeFW) pass(ip netip.Addr, ttl time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.passed == nil {
		f.passed = map[netip.Addr]time.Duration{}
	}
	f.passed[ip] = ttl
	return nil
}

func (f *fakeFW) has(ip string) (time.Duration, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.passed[netip.MustParseAddr(ip)]
	return d, ok
}

func freePort(t *testing.T) int {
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

func start(t *testing.T) (*Server, *fakeFW, *mitm.CA, int) {
	t.Helper()
	dir := t.TempDir()
	ca, err := mitm.CreateCA(dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	fw := &fakeFW{}
	s := &Server{Dir: dir, CA: func() *mitm.CA { return ca }, MAC: func(netip.Addr) string { return "AA:BB:CC:00:00:01" },
		Pass: fw.pass, Reset: func() error { fw.mu.Lock(); fw.resets++; fw.passed = nil; fw.mu.Unlock(); return nil }}
	// Another program (or another package's tests) can take a free port
	// before Start listens on it: take others then.
	port := freePort(t)
	err = s.Start(port)
	for i := 0; i < 10 && errors.Is(err, syscall.EADDRINUSE); i++ {
		port = freePort(t)
		err = s.Start(port)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	return s, fw, ca, port
}

// get sends a request to the portal as if the firewall had redirected a
// request for host there.
func get(t *testing.T, port int, host, path string) *http.Response {
	t.Helper()
	req, err := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d%s", port, path), nil)
	if err != nil {
		t.Fatal(err)
	}
	if host != "" {
		req.Host = host
	}
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = res.Body.Close() })
	return res
}

// wikiProbes are the detection addresses listed in Wikipedia's "Captive
// portal" article (read 2026-12-09): all plain HTTP on port 80, which is
// what the firewall sends here.
var wikiProbes = [][2]string{
	{"captive.apple.com", "/hotspot-detect.html"},      // Apple
	{"www.apple.com", "/library/test/success.html"},    // Apple, older
	{"connectivitycheck.gstatic.com", "/generate_204"}, // Android, ChromeOS
	{"clients3.google.com", "/generate_204"},           // Google, alternate
	{"www.msftconnecttest.com", "/connecttest.txt"},    // Windows 10 1607 and later
	{"www.msftncsi.com", "/ncsi.txt"},                  // Windows, older
	{"nmcheck.gnome.org", "/check_network_status.txt"}, // NetworkManager (GNOME)
	{"networkcheck.kde.org", "/"},                      // NetworkManager (KDE Plasma)
	{"detectportal.firefox.com", "/canonical.html"},    // Firefox
}

func TestProbesAreSentToTheJoinPage(t *testing.T) {
	s, fw, _, port := start(t)
	own := fmt.Sprintf("http://127.0.0.1:%d/", port)
	for _, probe := range append(wikiProbes, [2]string{"example.com", "/anything?x=1"}) {
		res := get(t, port, probe[0], probe[1])
		if res.StatusCode != http.StatusFound || res.Header.Get("Location") != own {
			t.Errorf("%s%s: %d to %q, want 302 to %s", probe[0], probe[1], res.StatusCode, res.Header.Get("Location"), own)
		}
	}
	if _, ok := fw.has("127.0.0.1"); ok {
		t.Error("a device that did nothing was let through")
	}
	if st := s.Stats(); st.Shown != uint64(len(wikiProbes)+1) || !st.Running || st.Port != port {
		t.Errorf("stats %+v", st)
	}
}

func TestPageAndFiles(t *testing.T) {
	_, _, ca, port := start(t)
	res := get(t, port, "", "/")
	b, _ := io.ReadAll(res.Body)
	page := string(b)
	for _, want := range []string{ca.Info().Fingerprint, "/ca.mobileconfig", "/ca.cer", fmt.Sprintf("127.0.0.1:%d/enrolled", port+1), "Not now"} {
		if !strings.Contains(page, want) && !strings.Contains(strings.ReplaceAll(page, `\/`, "/"), want) {
			t.Errorf("page lacks %q", want)
		}
	}
	// The visitor's own system comes first and open.
	req, _ := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d/", port), nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36")
	r2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(r2.Body)
	_ = r2.Body.Close()
	if !strings.Contains(string(b), `<details id="os-android" open>`) || strings.Index(string(b), "os-android") > strings.Index(string(b), "os-ios") {
		t.Error("Android steps are not first and open for an Android browser")
	}
	for path, typ := range map[string]string{"/ca.crt": "application/x-x509-ca-cert", "/ca.cer": "application/x-x509-ca-cert", "/ca.mobileconfig": "application/x-apple-aspen-config"} {
		res := get(t, port, "", path)
		body, _ := io.ReadAll(res.Body)
		if res.StatusCode != 200 || res.Header.Get("Content-Type") != typ || len(body) == 0 {
			t.Errorf("%s: %d %q %d bytes", path, res.StatusCode, res.Header.Get("Content-Type"), len(body))
		}
	}
	if res := get(t, port, "", "/ca.key"); res.StatusCode != 404 {
		t.Errorf("/ca.key: %d", res.StatusCode)
	}
}

func TestSkip(t *testing.T) {
	s, fw, _, port := start(t)
	now := time.Now()
	s.Now = func() time.Time { return now }
	// Another site's page cannot skip for the user.
	req, _ := http.NewRequest("POST", fmt.Sprintf("http://127.0.0.1:%d/skip", port), nil)
	req.Header.Set("Origin", "http://evil.example")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("foreign origin: %d", res.StatusCode)
	}
	res, err = http.Post(fmt.Sprintf("http://127.0.0.1:%d/skip", port), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if ttl, ok := fw.has("127.0.0.1"); !ok || ttl != SkipFor {
		t.Fatalf("after skip: %v %v", ttl, ok)
	}
	if st := s.Stats(); st.Skipped != 1 || st.Enrolled != 0 {
		t.Errorf("stats %+v", st)
	}
	// The firewall forgot the address (restart): the device's next
	// request is let through and repeated, no window.
	fw.mu.Lock()
	fw.passed = nil
	fw.mu.Unlock()
	now = now.Add(time.Hour)
	r := get(t, port, "captive.apple.com", "/hotspot-detect.html")
	if r.StatusCode != http.StatusTemporaryRedirect || r.Header.Get("Location") != "http://captive.apple.com/hotspot-detect.html" {
		t.Errorf("skipped device: %d %q", r.StatusCode, r.Header.Get("Location"))
	}
	if ttl, ok := fw.has("127.0.0.1"); !ok || ttl != SkipFor-time.Hour {
		t.Errorf("let through for %v %v, want the rest of the day", ttl, ok)
	}
	// A day later the window is back.
	now = now.Add(SkipFor)
	if r := get(t, port, "captive.apple.com", "/hotspot-detect.html"); r.StatusCode != http.StatusFound {
		t.Errorf("after the skip ran out: %d", r.StatusCode)
	}
}

// On a network that requires the certificate "Not now" does nothing: the
// page does not offer it, the request is refused, and an earlier "Not
// now" no longer lets the device through. The trust check still does.
func TestStrictNetwork(t *testing.T) {
	s, fw, _, port := start(t)
	// An earlier "Not now", from before the network became strict.
	s.Skip(netip.MustParseAddr("127.0.0.1"))
	fw.mu.Lock()
	fw.passed = nil
	fw.mu.Unlock()
	s.Strict = func(ip netip.Addr) bool { return ip == netip.MustParseAddr("127.0.0.1") }
	if r := get(t, port, "captive.apple.com", "/hotspot-detect.html"); r.StatusCode != http.StatusFound {
		t.Fatalf("a skipped device on a strict network: %d", r.StatusCode)
	}
	res, err := http.Post(fmt.Sprintf("http://127.0.0.1:%d/skip", port), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("skip on a strict network: %d", res.StatusCode)
	}
	s.Skip(netip.MustParseAddr("127.0.0.1"))
	if _, ok := fw.has("127.0.0.1"); ok {
		t.Fatal("let through without the certificate")
	}
	b, _ := io.ReadAll(get(t, port, "", "/").Body)
	if page := string(b); strings.Contains(page, `id="skip"`) || !strings.Contains(page, "requires the certificate") {
		t.Error("the page offers \"Not now\" or does not say the certificate is required")
	}
	b, _ = io.ReadAll(get(t, port, "", "/state").Body)
	if !strings.Contains(string(b), `"required":true`) || !strings.Contains(string(b), `"skipped":false`) {
		t.Errorf("state %s", b)
	}
	if s.EnrolledMAC("aa:bb:cc:00:00:01") {
		t.Error("enrolled before the check")
	}
	s.Trusted(netip.MustParseAddr("127.0.0.1"))
	if ttl, ok := fw.has("127.0.0.1"); !ok || ttl != 0 || !s.EnrolledMAC("AA:BB:CC:00:00:01") || s.EnrolledMAC("") {
		t.Errorf("after the trust check: %v %v", ttl, ok)
	}
	if r := get(t, port, "captive.apple.com", "/hotspot-detect.html"); r.StatusCode != http.StatusTemporaryRedirect {
		t.Errorf("a trusted device: %d", r.StatusCode)
	}
}

func TestTrustCheckEnrolsAndIsRemembered(t *testing.T) {
	s, fw, ca, port := start(t)
	check := fmt.Sprintf("https://127.0.0.1:%d/enrolled", port+1)
	// A device without the authority cannot complete the request.
	if _, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()}}}).Get(check); err == nil {
		t.Fatal("the check succeeded without the authority")
	}
	if st := s.Stats(); st.Enrolled != 0 {
		t.Fatalf("enrolled without trust: %+v", st)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	res, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}).Get(check)
	if err != nil {
		t.Fatalf("with the authority trusted: %v", err)
	}
	var out struct{ Enrolled bool }
	_ = json.NewDecoder(res.Body).Decode(&out)
	_ = res.Body.Close()
	if !out.Enrolled || res.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Errorf("answer %+v, CORS %q", out, res.Header.Get("Access-Control-Allow-Origin"))
	}
	if ttl, ok := fw.has("127.0.0.1"); !ok || ttl != 0 {
		t.Errorf("not let through for good: %v %v", ttl, ok)
	}
	// Remembered across a restart, by MAC address.
	s2 := &Server{Dir: s.Dir, MAC: s.MAC}
	if st := s2.Stats(); st.Enrolled != 1 {
		t.Errorf("after restart: %+v", st)
	}
	if ok, ttl := s2.passed("aa:bb:cc:00:00:01", false); !ok || ttl != 0 {
		t.Error("not found by MAC address")
	}
	s.Forget()
	if st := s.Stats(); st.Enrolled != 0 || fw.resets != 1 {
		t.Errorf("after forget: %+v, resets %d", st, fw.resets)
	}
	if r := get(t, port, "example.com", "/"); r.StatusCode != http.StatusFound {
		t.Errorf("after forget: %d", r.StatusCode)
	}
}

func TestSystem(t *testing.T) {
	for ua, want := range map[string]string{
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15": "ios",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15":        "mac",
		"Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36":                          "android",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64)":                                   "windows",
		"Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0":      "linux",
		"curl/8": "",
	} {
		if got := system(ua); got != want {
			t.Errorf("%q: %q, want %q", ua, got, want)
		}
	}
}
