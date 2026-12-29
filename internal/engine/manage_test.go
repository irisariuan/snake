package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/control"
	"github.com/irisariuan/snake-core/shared/snakeypair"
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/fwnet"
	"github.com/irisariuan/snake/internal/snakey"
	"github.com/irisariuan/snake/internal/system"
)

// A device pairs by the icons, sees the router's state and switches a
// policy; it reaches nothing else, and nothing once it is removed.
func TestManage(t *testing.T) {
	oldV, oldL := Version, pairListen
	defer func() { Version, pairListen = oldV, oldL }()
	Version, pairListen = "v2.1.0-exp.1", "127.0.0.1:0"
	dir := t.TempDir()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	os.WriteFile(filepath.Join(dir, "control.json"), fmt.Appendf(nil, `{"port":%d}`, port), 0o600)

	e := New(DefaultPaths(dir), &system.Recorder{Responses: map[string]string{"nvram get lan_ifname": "lo", "nvram get lan_ipaddr": "127.0.0.1"}})
	main := netip.MustParsePrefix("127.0.0.0/8")
	e.ifaces = func() []fwnet.Iface {
		return []fwnet.Iface{{Name: "lo", Prefixes: []netip.Prefix{main}}, {Name: "br52", Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.52.0/24")}}}
	}
	defer e.stopManage()
	e.AppKey = func() string { return "its key" }
	cert, key, pin, _ := snakey.NewIdentity("server")
	cfg := config.Default()
	cfg.SnakeyServer.Cert, cfg.SnakeyServer.Key = cert, key
	cfg.Policies = []config.Policy{
		{ID: 1, Name: "TV", Enabled: true, Tunnels: []string{"wgc1"}, Domains: []string{"example.com"}, KillSwitch: true},
		{ID: 2, Name: "Work", Tunnels: []string{"wgc1"}, Domains: []string{"example.org"}},
	}
	if err := e.setConfig(cfg); err != nil {
		t.Fatal(err)
	}
	e.daemon = true
	e.configureManage(cfg)
	if e.Manage() != nil {
		t.Fatal("on without its flag")
	}
	if _, err := e.DevicePair(ForManage); err != errManageOff {
		t.Fatalf("pairs while off: %v", err)
	}
	cfg.Experiments = map[string]config.FlagScope{config.FlagManage: {Router: true}}
	e.configureManage(cfg)
	if in := e.Manage(); in == nil || !in.Status.Running || in.Port != port {
		t.Fatalf("on: %+v", in)
	}
	e.daemon = false // what follows applies without the kernel
	for a, ok := range map[string]bool{"127.0.0.1": true, "::ffff:127.0.0.9": true, "192.168.52.7": false, "203.0.113.1": false} {
		if e.onMainNetwork(netip.MustParseAddr(a)) != ok {
			t.Errorf("%s let in: %v", a, !ok)
		}
	}

	// The bridge was made anew: the socket is too.
	e.manage.net.Store(&mainNet{iface: "lo", index: 99, nets: e.manage.net.Load().nets})
	e.followMainNet()
	if in := e.Manage(); !in.Status.Running || e.manage.net.Load().index == 99 {
		t.Errorf("after a new bridge: %+v", in)
	}

	w, err := e.DevicePair(ForManage)
	if err != nil || len(w.Enter) != 5 || w.QR == "" || len(w.Addresses) != 1 {
		t.Fatalf("waiting: %+v %v", w, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	j, err := snakeypair.JoinControl(ctx, w.Addresses[0], snakeypair.JoinOptions{Name: "Phone", Enter: true})
	if err != nil {
		t.Fatal(err)
	}
	v := snakeypair.Verdict{}
	for _, i := range w.Enter {
		v.Entered = append(v.Entered, snakeypair.ColorIcon{N: i.N, Color: i.Color})
	}
	p, err := j.AnswerControl(v)
	if err != nil {
		t.Fatal(err)
	}
	tk, err := control.ParseTicket(p.Ticket)
	if err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if st, _ := e.DevicePairStatus(ForManage, w.ID); st.State == snakey.PairDone && st.Device == "Phone" {
			break
		} else if time.Now().After(end) {
			t.Fatalf("pairing: %+v", st)
		}
	}

	c := control.NewComputer(tk, p.Host, p.Cert, p.Key)
	conf, err := c.TLS()
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: conf, DisableKeepAlives: true}}
	call := func(method, path, body string) (int, string) {
		req, _ := http.NewRequest(method, "https://"+c.Addr+path, strings.NewReader(body))
		r, err := client.Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return r.StatusCode, string(b)
	}
	code, b := call("GET", "/v1/status", "")
	var st managedStatus
	if json.Unmarshal([]byte(b), &st); code != 200 || !st.Router || !st.Running || len(st.Tunnels) != 1 || len(st.Policies) != 2 ||
		st.Policies[0].Text != "Blocked: no tunnel is up" || st.Policies[1].Text != "Off" || !strings.Contains(b, `"DNS":0`) || strings.Contains(b, "config_revision") {
		t.Fatalf("status: %d %s", code, b)
	}
	if st.RouterKey != "its key" || st.ServerPin != pin || st.System != runtime.GOOS {
		t.Errorf("who it is: %s", b)
	}
	if code, b := call("POST", "/v1/policies/1", `{"on":false}`); code != 200 || !strings.Contains(b, `"on":false`) || e.Config().Policies[0].Enabled {
		t.Errorf("switch: %d %s", code, b)
	}
	if code, b := call("POST", "/v1/policies/7", `{"on":false}`); code != 404 {
		t.Errorf("no such policy: %d %s", code, b)
	}
	for _, x := range []string{"GET /v1/config", "PUT /v1/config", "GET /v1/control", "PUT /v1/control", "GET /api/config", "GET /v1/logs", "GET /"} {
		method, path, _ := strings.Cut(x, " ")
		if code, b := call(method, path, ""); code != 403 {
			t.Errorf("%s: %d %s", x, code, b)
		}
	}

	// Off counts at once, also when it could not be saved.
	e.manage.on.Store(false)
	if code, b := call("POST", "/v1/policies/1", `{"on":true}`); code == 200 || e.Config().Policies[0].Enabled {
		t.Errorf("switches while off: %d %s", code, b)
	}
	e.manage.on.Store(true)

	if err := e.DeviceRemove(ForManage, "Phone"); err != nil {
		t.Fatal(err)
	}
	if code, _ := call("GET", "/v1/status", ""); code == 200 {
		t.Error("a removed device still gets in")
	}
	e.daemon = true
	cfg.Experiments = nil
	e.configureManage(cfg)
	if e.Manage() != nil || e.manager().View().Status.Running {
		t.Error("still on")
	}
}

// The port belongs to one pairing at a time.
func TestManagePairsAlone(t *testing.T) {
	old := pairListen
	defer func() { pairListen = old }()
	pairListen = "127.0.0.1:0"
	oldV := Version
	defer func() { Version = oldV }()
	Version = "v2.1.0-exp.1"
	e := New(DefaultPaths(t.TempDir()), &system.Recorder{Responses: map[string]string{"nvram get lan_ifname": "lo"}})
	defer e.stopManage()
	cfg := config.Default()
	cfg.Experiments = map[string]config.FlagScope{config.FlagManage: {Router: true}}
	e.cfg, e.rt, e.daemon = cfg, cfg, true
	os.WriteFile(e.P.Base+"/control.json", []byte(`{"port":1}`), 0o600)
	e.configureManage(cfg)
	if in := e.Manage(); in == nil || !in.On {
		t.Fatalf("on: %+v", in)
	}
	w, err := snakey.WaitForDevice(pairListen, "", nil, e.addPairedDevice)
	if err != nil {
		t.Fatal(err)
	}
	e.pair.wait = w
	if _, err := e.DevicePair(ForManage); err == nil || !strings.Contains(err.Error(), "stop that first") {
		t.Errorf("beside the snakey server's: %v", err)
	}
	w.Cancel()
	w.Wait()
	st, err := e.DevicePair(ForManage)
	if err != nil || !e.devicePairs() {
		t.Fatalf("after it: %v", err)
	}
	if st, err := e.DevicePairCancel(ForManage, st.ID); err != nil || st.State != snakey.PairCanceled || e.devicePairs() {
		t.Errorf("stopped: %+v %v", st, err)
	}
}

// What keeps it off is on the page, and only while it should be on.
func TestManageSaysWhy(t *testing.T) {
	old := Version
	defer func() { Version = old }()
	Version = "v2.1.0-exp.1"
	for file, want := range map[string]string{`{"port":7445}`: "where devices pair", "{": ""} {
		e := New(DefaultPaths(t.TempDir()), &system.Recorder{Responses: map[string]string{"nvram get lan_ifname": "lo"}})
		defer e.stopManage()
		cfg := config.Default()
		cfg.Experiments = map[string]config.FlagScope{config.FlagManage: {Router: true}}
		e.cfg, e.rt, e.daemon = cfg, cfg, true
		os.WriteFile(filepath.Join(e.P.Base, "control.json"), []byte(file), 0o600)
		e.configureManage(cfg)
		in := e.Manage()
		if in == nil || in.On || want != "" && !strings.Contains(in.Status.Error, want) || want == "" && in.FileError == "" {
			t.Errorf("%s: %+v", file, in)
		}
		if _, err := e.DevicePair(ForManage); err == nil || err == errManageOff {
			t.Errorf("%s: pairing: %v", file, err)
		}
		cfg.Experiments = nil
		if e.configureManage(cfg); e.Manage() != nil {
			t.Errorf("%s: still told while off", file)
		}
	}
}

// Switched off while a device pairs and the file cannot be written: the wait
// ends all the same.
func TestManageOffEndsPairing(t *testing.T) {
	oldV, oldL := Version, pairListen
	defer func() { Version, pairListen = oldV, oldL }()
	Version, pairListen = "v2.1.0-exp.1", "127.0.0.1:0"
	e := New(DefaultPaths(t.TempDir()), &system.Recorder{Responses: map[string]string{"nvram get lan_ifname": "lo"}})
	defer e.stopManage()
	cfg := config.Default()
	cfg.Experiments = map[string]config.FlagScope{config.FlagManage: {Router: true}}
	e.cfg, e.rt, e.daemon = cfg, cfg, true
	file := filepath.Join(e.P.Base, "control.json")
	os.WriteFile(file, []byte(`{"port":1}`), 0o600)
	e.configureManage(cfg)
	if _, err := e.DevicePair(ForManage); err != nil || !e.devicePairs() {
		t.Fatal(err)
	}
	os.Remove(file)
	os.MkdirAll(filepath.Join(file, "in the way"), 0o700)
	cfg.Experiments = nil
	e.configureManage(cfg)
	if !e.manager().Config().On {
		t.Fatal("it could be saved")
	}
	if e.devicePairs() || e.Manage() != nil || e.onMainNetwork(netip.MustParseAddr("127.0.0.1")) {
		t.Error("still on")
	}
}
