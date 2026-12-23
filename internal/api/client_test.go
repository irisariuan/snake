package api

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/engine"
	"github.com/irisariuan/snake/internal/system"
)

// The client endpoints need no token, give only the tagged policies, and
// hello is signed with a key that stays the same across restarts.
func TestClientEndpoints(t *testing.T) {
	dir := t.TempDir()
	c := config.Default()
	leak := config.Leak{IPv6: "off", WebRTC: "off"}
	c.Policies = []config.Policy{
		{Name: "Tokyo apps", Enabled: true, Tunnels: []string{"wgc1"}, ClientTag: 27, Leak: leak},
		{Name: "Plain", Enabled: true, Tunnels: []string{"wgc2"}, CIDRs: []string{"203.0.113.0/24"}, Leak: leak},
		{Name: "Off", Tunnels: []string{"wgc2"}, ClientTag: 5, Leak: leak},
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := config.Save(filepath.Join(dir, "config.json"), c); err != nil {
		t.Fatal(err)
	}
	rec := &system.Recorder{}
	e := engine.New(engine.DefaultPaths(dir), rec)
	e.DryRun = true
	if err := e.Load(); err != nil {
		t.Fatal(err)
	}
	e.DetectCaps()
	e.Decide()
	if err := e.Apply("test"); err != nil {
		t.Fatal(err)
	}
	key, err := LoadClientKey(filepath.Join(dir, "client.key"))
	if err != nil {
		t.Fatal(err)
	}
	again, _ := LoadClientKey(filepath.Join(dir, "client.key"))
	if !key.Equal(again) {
		t.Fatal("the client key changed on the second load")
	}
	tok := strings.Repeat("t", 48)
	h := (&Server{E: e, Token: tok, ClientKey: key}).routes(true)
	do := func(method, path, body string, hdr ...string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.RemoteAddr = "192.168.50.23:51000"
		req.Host = "192.168.50.1:8444" // the app asks by address
		for i := 0; i+1 < len(hdr); i += 2 {
			if hdr[i] == "Host" {
				req.Host = hdr[i+1]
				continue
			}
			req.Header.Set(hdr[i], hdr[i+1])
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}
	// Without the key (its file could not be read or written at start)
	// nothing can be signed: the signed endpoints say so. The pass
	// endpoint used to ask the tunnel's server for a pass first and then
	// fail on the missing key.
	noKey := (&Server{E: e, Token: tok}).routes(true)
	for _, c := range [][2]string{
		{"GET", "/api/client/hello?nonce=" + strings.Repeat("ab", 16)},
		{"POST", "/api/client/pass"},
		{"POST", "/api/client/path"},
	} {
		req := httptest.NewRequest(c[0], c[1], strings.NewReader(`{"policy":1,"pin":"x","nonce":"`+strings.Repeat("ab", 16)+`"}`))
		req.RemoteAddr = "192.168.50.23:51000"
		req.Host = "192.168.50.1:8444"
		req.Header.Set("X-Snake-Client", "1")
		rr := httptest.NewRecorder()
		noKey.ServeHTTP(rr, req)
		if rr.Code != 503 || !strings.Contains(rr.Body.String(), "no client key") {
			t.Errorf("%s %s without a client key: %d %s", c[0], c[1], rr.Code, rr.Body)
		}
	}
	// A pass needs a nonce, so its answer can be signed; a policy whose
	// tunnel is not snakey gets none.
	if rr := do("POST", "/api/client/pass", `{"policy":1,"pin":"x"}`, "X-Snake-Client", "1"); rr.Code != 400 || !strings.Contains(rr.Body.String(), "nonce") {
		t.Errorf("pass without a nonce: %d %s", rr.Code, rr.Body)
	}
	if rr := do("POST", "/api/client/pass", `{"policy":1,"pin":"x","nonce":"`+strings.Repeat("ab", 16)+`"}`, "X-Snake-Client", "1"); rr.Code != 409 {
		t.Errorf("pass for a WireGuard policy: %d %s", rr.Code, rr.Body)
	}
	// The way behind a policy, signed like the rest.
	if rr := do("POST", "/api/client/path", `{"policy":1}`, "X-Snake-Client", "1"); rr.Code != 400 {
		t.Errorf("path without a nonce: %d %s", rr.Code, rr.Body)
	}
	if rr := do("POST", "/api/client/path", `{"policy":1,"nonce":"`+strings.Repeat("ab", 16)+`"}`); rr.Code != 403 {
		t.Errorf("path without the header: %d", rr.Code)
	}
	var way SignedPath
	rr0 := do("POST", "/api/client/path", `{"policy":1,"nonce":"`+strings.Repeat("ab", 16)+`"}`, "X-Snake-Client", "1")
	if err := json.Unmarshal(rr0.Body.Bytes(), &way); rr0.Code != 200 || err != nil {
		t.Fatalf("path: %d %s", rr0.Code, rr0.Body)
	}
	wayKey, _ := base64.StdEncoding.DecodeString(way.Key)
	waySig, _ := base64.StdEncoding.DecodeString(way.Sig)
	if !ed25519.Verify(wayKey, pathMessage(strings.Repeat("ab", 16), way.Path), waySig) || !strings.Contains(way.Path, `"why":`) {
		t.Errorf("path: %+v", way)
	}
	if rr := do("GET", "/api/status", ""); rr.Code != 401 {
		t.Fatalf("status without a token: %d, want 401", rr.Code)
	}
	if rr := do("GET", "/api/client/hello?nonce=abcd", ""); rr.Code != 400 {
		t.Fatalf("short nonce: %d, want 400", rr.Code)
	}
	nonce := strings.Repeat("ab", 16)
	rr := do("GET", "/api/client/hello?nonce="+nonce, "")
	if rr.Code != 200 {
		t.Fatalf("hello: %d %s", rr.Code, rr.Body)
	}
	var hello Hello
	if err := json.Unmarshal(rr.Body.Bytes(), &hello); err != nil {
		t.Fatal(err)
	}
	pub, err := VerifyHello(hello, nonce)
	if err != nil || !pub.Equal(key.Public()) {
		t.Fatalf("hello does not verify: %v", err)
	}
	if _, err := VerifyHello(hello, strings.Repeat("cd", 16)); err == nil {
		t.Error("hello verified against another nonce")
	}
	forged := hello
	forged.Info = strings.Replace(hello.Info, "Tokyo", "Osaka", 1)
	if _, err := VerifyHello(forged, nonce); err == nil {
		t.Error("changed hello verified")
	}
	if hello.SeenDSCP != -1 {
		t.Errorf("seen DSCP without a connection: %d", hello.SeenDSCP)
	}
	forged = hello
	forged.SeenDSCP = 27
	if _, err := VerifyHello(forged, nonce); err == nil {
		t.Error("hello with another seen DSCP verified")
	}
	var info engine.ClientInfo
	if err := json.Unmarshal([]byte(hello.Info), &info); err != nil {
		t.Fatal(err)
	}
	if len(info.Policies) != 1 || info.Policies[0].Name != "Tokyo apps" || info.Policies[0].Tag != 27 || info.Policies[0].Restricted {
		t.Fatalf("offered policies: %+v", info.Policies)
	}
	for _, secret := range []string{"private", "PrivateKey", "token", "endpoint"} {
		if strings.Contains(strings.ToLower(hello.Info), strings.ToLower(secret)) {
			t.Errorf("hello mentions %q", secret)
		}
	}

	// Policies to copy: refused until the owner opens copying with the
	// token, and refused to a name (DNS rebinding) even while open.
	if rr := do("GET", "/api/client/policies?nonce="+nonce, ""); rr.Code != 403 || !strings.Contains(rr.Body.String(), "Let a device copy") {
		t.Fatalf("policies while closed: %d %s, want 403", rr.Code, rr.Body)
	}
	if rr := do("POST", "/api/copy-window", `{"minutes":10}`); rr.Code != 401 {
		t.Fatalf("opening copying without the token: %d, want 401", rr.Code)
	}
	bearer := "Bearer " + tok
	if rr := do("POST", "/api/copy-window", `{"minutes":61}`, "Authorization", bearer); rr.Code != 400 {
		t.Fatalf("61 minutes: %d, want 400", rr.Code)
	}
	if rr := do("POST", "/api/copy-window", `{"minutes":10}`, "Authorization", bearer); rr.Code != 200 || !strings.Contains(rr.Body.String(), `"open":true`) {
		t.Fatalf("open copying: %d %s", rr.Code, rr.Body)
	}
	if rr := do("GET", "/api/copy-window", "", "Authorization", bearer); !strings.Contains(rr.Body.String(), `"until":"`) {
		t.Fatalf("copy window: %s", rr.Body)
	}
	icons := func() string {
		t.Helper()
		var win CopyWindow
		if err := json.Unmarshal(do("GET", "/api/copy-window", "", "Authorization", bearer).Body.Bytes(), &win); err != nil || len(win.Icons) != 4 {
			t.Fatalf("the page's icons: %+v %v", win, err)
		}
		var ns []int
		for _, ic := range win.Icons {
			if ic.SVG == "" || ic.Name == "" {
				t.Errorf("icon without a picture: %+v", ic)
			}
			ns = append(ns, ic.N)
		}
		b, _ := json.Marshal(ns)
		return string(b)
	}
	enter := func(icons string, headers ...string) *httptest.ResponseRecorder {
		return do("POST", "/api/client/policies", `{"nonce":"`+nonce+`","icons":`+icons+`}`, append([]string{"X-Snake-Client", "1"}, headers...)...)
	}
	// Open, but without icons: told to enter four, never the policies.
	if rr := do("GET", "/api/client/policies?nonce="+nonce, ""); rr.Code != 403 || !strings.Contains(rr.Body.String(), `"icons":4`) || !strings.Contains(rr.Body.String(), "update it") {
		t.Fatalf("policies without icons: %d %s", rr.Code, rr.Body)
	}
	right := icons()
	for _, host := range []string{"rebind.example.com", "rebind.example.com:8444", "router.asus.com"} {
		if rr := enter(right, "Host", host); rr.Code != 403 {
			t.Errorf("policies with Host %s: %d, want 403", host, rr.Code)
		}
	}
	if rr := do("POST", "/api/client/policies", `{"nonce":"`+nonce+`","icons":`+right+`}`); rr.Code != 403 {
		t.Errorf("policies without the header: %d, want 403", rr.Code)
	}
	if rr := do("POST", "/api/client/policies", `{"nonce":"ab","icons":`+right+`}`, "X-Snake-Client", "1"); rr.Code != 400 {
		t.Errorf("short nonce: %d", rr.Code)
	}
	for _, host := range []string{"192.168.50.1", "[fe80::1%25br0]:8444", "[2001:db8::1]:8444"} {
		if rr := enter(right, "Host", host); rr.Code != 200 {
			t.Errorf("policies with Host %s: %d %s, want 200", host, rr.Code, rr.Body)
		}
		// The icons are good for one device.
		if rr := enter(right, "Host", host); rr.Code != 403 || !strings.Contains(rr.Body.String(), "copying is closed") {
			t.Errorf("the same icons again: %d %s", rr.Code, rr.Body)
		}
		if rr := do("GET", "/api/copy-window", "", "Authorization", bearer); !strings.Contains(rr.Body.String(), `"ended":"copied"`) {
			t.Errorf("the page is not told: %s", rr.Body)
		}
		do("POST", "/api/copy-window", `{"minutes":10}`, "Authorization", bearer)
		right = icons()
	}
	// Signed, rules and options only.
	rr = enter(right)
	if rr.Code != 200 {
		t.Fatalf("policies: %d %s", rr.Code, rr.Body)
	}
	var pols Policies
	if err := json.Unmarshal(rr.Body.Bytes(), &pols); err != nil {
		t.Fatal(err)
	}
	sig, _ := base64.StdEncoding.DecodeString(pols.Sig)
	if !ed25519.Verify(key.Public().(ed25519.PublicKey), policiesMessage(nonce, pols.Policies), sig) || pols.Key != hello.Key {
		t.Error("policies do not verify")
	}
	if ed25519.Verify(key.Public().(ed25519.PublicKey), helloMessage(nonce, -1, pols.Policies), sig) {
		t.Error("a policies signature passes as a hello one")
	}
	var copies []engine.CopyPolicy
	if err := json.Unmarshal([]byte(pols.Policies), &copies); err != nil {
		t.Fatal(err)
	}
	// "Tokyo apps" and "Off" are reachable by tag only: left out.
	if len(copies) != 1 || copies[0].Name != "Plain" || copies[0].CIDRs[0] != "203.0.113.0/24" || copies[0].Tunnels[0] != "wgc2" {
		t.Fatalf("copies: %+v", copies)
	}
	do("POST", "/api/copy-window", `{"minutes":10}`, "Authorization", bearer)
	right = icons()
	if rr := do("POST", "/api/copy-window", `{"minutes":0}`, "Authorization", bearer); rr.Code != 200 || strings.Contains(rr.Body.String(), `"open":true`) {
		t.Fatalf("close copying: %d %s", rr.Code, rr.Body)
	}
	if rr := enter(right); rr.Code != 403 {
		t.Errorf("policies after closing: %d, want 403", rr.Code)
	}

	flow := `{"flows":[{"policy":1,"proto":"tcp","port":51234,"dst":"203.0.113.9"}]}`
	if rr := do("POST", "/api/client/flows", flow); rr.Code != 403 {
		t.Fatalf("flows without the header: %d, want 403", rr.Code)
	}
	if info.Flows {
		if rr := do("POST", "/api/client/flows", flow, "X-Snake-Client", "1"); rr.Code != 200 {
			t.Fatalf("flows: %d %s", rr.Code, rr.Body)
		}
		found := false
		for _, cmd := range strings.Split(rec.Joined(), "\n") {
			if strings.Contains(cmd, "SNK_1_c4") && strings.Contains(cmd, "192.168.50.23,tcp:51234,203.0.113.9") {
				found = true
			}
		}
		if !found {
			t.Errorf("the connection was not added to the policy's set; commands:\n%s", strings.Join(strings.Split(rec.Joined(), "\n"), "\n"))
		}
	}
	for _, bad := range []string{
		`{"flows":[{"policy":2,"proto":"tcp","port":51234,"dst":"203.0.113.9"}]}`, // no tag
		`{"flows":[{"policy":3,"proto":"tcp","port":51234,"dst":"203.0.113.9"}]}`, // off
		`{"flows":[{"policy":1,"proto":"icmp","port":51234,"dst":"203.0.113.9"}]}`,
		`{"flows":[{"policy":1,"proto":"tcp","port":0,"dst":"203.0.113.9"}]}`,
		`{"flows":[{"policy":1,"proto":"tcp","port":51234,"dst":"2001:db8::1"}]}`, // other family than the caller
		`{"flows":[]}`,
	} {
		if rr := do("POST", "/api/client/flows", bad, "X-Snake-Client", "1"); rr.Code != 400 {
			t.Errorf("%s: %d, want 400", bad, rr.Code)
		}
	}
}

func TestHeaderDSCP(t *testing.T) {
	for _, tc := range []struct {
		b    []byte
		want int
	}{
		{[]byte{0x45, 27 << 2, 0, 60}, 27},
		{[]byte{0x45, 27<<2 | 1}, 27}, // ECN bits are not part of it
		{[]byte{0x45}, 0},             // cut at the zero TOS byte
		{[]byte{0x60 | 27>>2, (27 & 3) << 6}, 27},
		{[]byte{0x60}, 0},
		{[]byte{0x61, 0x40}, 5},
		{nil, -1},
	} {
		if got := headerDSCP(tc.b); got != tc.want {
			t.Errorf("%x: %d, want %d", tc.b, got, tc.want)
		}
	}
}

// Over a real connection the router tells which DSCP value the request's
// first packet carried (Linux only).
func TestHelloSeesTheTag(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs TCP_SAVE_SYN")
	}
	dir := t.TempDir()
	e := engine.New(engine.DefaultPaths(dir), &system.Recorder{})
	e.DryRun = true
	key, _ := LoadClientKey(filepath.Join(dir, "client.key"))
	l, err := listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: (&Server{E: e, ClientKey: key}).routes(true), ConnContext: connDSCP}
	go srv.Serve(l)
	defer srv.Close()
	for _, tag := range []int{0, 27, 5} {
		d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
			return c.Control(func(fd uintptr) { _ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TOS, tag<<2) })
		}}
		cl := &http.Client{Transport: &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true}}
		nonce := strings.Repeat("ab", 16)
		resp, err := cl.Get("http://" + l.Addr().String() + "/api/client/hello?nonce=" + nonce)
		if err != nil {
			t.Fatal(err)
		}
		var hello Hello
		err = json.NewDecoder(resp.Body).Decode(&hello)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyHello(hello, nonce); err != nil {
			t.Fatal(err)
		}
		if hello.SeenDSCP != tag {
			t.Errorf("sent DSCP %d, the router saw %d", tag, hello.SeenDSCP)
		}
	}
}

// The signed form of hello is shared with the client app (snake-core,
// package router, has the same vector): a change here breaks every app
// that is already installed.
func TestHelloWireFormat(t *testing.T) {
	h := Hello{
		Info:     `{"version":"v1.4.0","policies":[{"id":4,"name":"Tokyo apps","tag":27,"tunnels":["wgc1"],"restricted":false}],"flows":true,"flow_seconds":30}`,
		SeenDSCP: 27,
		Key:      "O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik=",
		Sig:      "DQc6ClGlGR4NZXFbVxmn0zlu3RuARKrZsuybou8HrEN6NmcPJcfkSlqEkgC5Orue3diMC6kxwbsBatn8qOMjBA==",
	}
	if _, err := VerifyHello(h, "abababababababababababababababab"); err != nil {
		t.Fatal(err)
	}
	var info engine.ClientInfo
	if err := json.Unmarshal([]byte(h.Info), &info); err != nil || len(info.Policies) != 1 || info.Policies[0].Tag != 27 || !info.Flows {
		t.Fatalf("info: %+v %v", info, err)
	}
	b, _ := json.Marshal(info)
	if string(b) != h.Info {
		t.Errorf("the fields of the info changed:\n%s\nwant\n%s", b, h.Info)
	}
}

// A key that could not be loaded when the daemon started is loaded when an
// app asks later: apps used to get "no client key" until a restart.
func TestClientKeyLoadedLater(t *testing.T) {
	old := keyRetry
	keyRetry = 0
	defer func() { keyRetry = old }()
	dir := t.TempDir()
	e := engine.New(engine.DefaultPaths(dir), &system.Recorder{})
	e.DryRun = true
	// The key's folder is not there yet, as storage that mounts late.
	path := filepath.Join(dir, "late", "client.key")
	s := &Server{E: e, ClientKeyPath: path}
	h := s.routes(true)
	hello := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "/api/client/hello?nonce="+strings.Repeat("ab", 16), nil)
		req.RemoteAddr = "192.168.50.23:51000"
		req.Host = "192.168.50.1:8444"
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}
	if rr := hello(); rr.Code != 503 {
		t.Fatalf("hello without the key's folder: %d %s", rr.Code, rr.Body)
	}
	if err := os.Mkdir(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	rr := hello()
	if rr.Code != 200 {
		t.Fatalf("hello once the folder is there: %d %s", rr.Code, rr.Body)
	}
	var first Hello
	if err := json.Unmarshal(rr.Body.Bytes(), &first); err != nil || first.Key == "" {
		t.Fatalf("hello: %v %s", err, rr.Body)
	}
	// The same key from then on, and it is the one in the file.
	var again Hello
	_ = json.Unmarshal(hello().Body.Bytes(), &again)
	saved, err := LoadClientKey(path)
	if err != nil || again.Key != first.Key || base64.StdEncoding.EncodeToString(saved.Public().(ed25519.PublicKey)) != first.Key {
		t.Fatalf("the key changed: %q then %q, file error %v", first.Key, again.Key, err)
	}

	// Between tries the file is left alone.
	keyRetry = time.Hour
	s2 := &Server{E: e, ClientKeyPath: filepath.Join(dir, "never", "client.key")}
	h = s2.routes(true)
	if rr := hello(); rr.Code != 503 {
		t.Fatalf("hello: %d", rr.Code)
	}
	if err := os.Mkdir(filepath.Join(dir, "never"), 0o700); err != nil {
		t.Fatal(err)
	}
	if rr := hello(); rr.Code != 503 {
		t.Fatalf("the key was tried again before the retry time: %d", rr.Code)
	}
}

// A key file that is there but cannot be read is kept: a new key would end
// the trust of every app that saw the old one. Only a missing file, or one
// that holds no key, gets a new key, and the file is replaced in one step.
func TestLoadClientKeyKeepsUnreadableFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "client.key")
	first, err := LoadClientKey(path)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)

	readKeyFile = func(string) ([]byte, error) {
		return nil, &os.PathError{Op: "read", Path: path, Err: syscall.EIO}
	}
	key, err := LoadClientKey(path)
	readKeyFile = os.ReadFile
	if err == nil || key != nil {
		t.Fatalf("a key file that cannot be read: key %v, error %v", key != nil, err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(after, before) {
		t.Fatalf("the key file changed although it could not be read:\n%q\nwas\n%q", after, before)
	}
	again, err := LoadClientKey(path)
	if err != nil || !again.Equal(first) {
		t.Fatalf("the key after the read worked again: same %v, error %v", again.Equal(first), err)
	}

	// Part of a key (as a write the power cut short used to leave) is
	// no key to keep: a whole new one takes its place.
	if err := os.WriteFile(path, before[:30], 0o600); err != nil {
		t.Fatal(err)
	}
	fresh, err := LoadClientKey(path)
	if err != nil || fresh.Equal(first) {
		t.Fatalf("part of a key in the file: error %v, old key %v", err, fresh.Equal(first))
	}
	if saved, err := LoadClientKey(path); err != nil || !saved.Equal(fresh) {
		t.Fatalf("the new key is not the one in the file: %v", err)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode: %v %v", st.Mode(), err)
	}
	if names, _ := filepath.Glob(filepath.Join(dir, "*.tmp")); len(names) != 0 {
		t.Fatalf("left behind: %v", names)
	}
}

// A try that fails on a file that cannot be read leaves the key alone and
// answers "no client key"; the next try, when the file reads, has the old key.
func TestClientKeyRetryKeepsKey(t *testing.T) {
	old := keyRetry
	keyRetry = 0
	defer func() { keyRetry, readKeyFile = old, os.ReadFile }()
	dir := t.TempDir()
	path := filepath.Join(dir, "client.key")
	first, err := LoadClientKey(path)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{ClientKeyPath: path}
	readKeyFile = func(string) ([]byte, error) { return nil, syscall.EIO }
	for range 3 {
		if s.clientKey() != nil {
			t.Fatal("a key although the file could not be read")
		}
	}
	readKeyFile = os.ReadFile
	if key := s.clientKey(); !key.Equal(first) {
		t.Fatal("the key changed after a failed read")
	}
}
