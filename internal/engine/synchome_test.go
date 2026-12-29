package engine

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/control"
	"github.com/irisariuan/snake-core/shared/synchome"
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/fwnet"
	"github.com/irisariuan/snake/internal/snakey"
	"github.com/irisariuan/snake/internal/system"
	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

func homeEngine(t *testing.T, dir string) (*Engine, *config.Config) {
	t.Helper()
	oldV, oldL := Version, pairListen
	t.Cleanup(func() { Version, pairListen = oldV, oldL })
	Version, pairListen = "v2.3.0-exp.1", "127.0.0.1:0"
	e := New(DefaultPaths(dir), &system.Recorder{Responses: map[string]string{"nvram get lan_ifname": "lo", "nvram get lan_ipaddr": "127.0.0.1"}})
	e.ifaces = func() []fwnet.Iface {
		return []fwnet.Iface{{Name: "lo", Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}}
	}
	t.Cleanup(e.stopSync)
	cfg := config.Default()
	e.cfg, e.rt, e.daemon = cfg, cfg, true
	return e, cfg
}

func sealedDoc(text string) json.RawMessage {
	return fmt.Appendf(nil, `{"format":9,"sealed":{"key":"k","data":%q}}`, base64.StdEncoding.EncodeToString([]byte(text)))
}

// Two devices share a document through the router, which saves it as it stops.
func TestSyncHome(t *testing.T) {
	dir := t.TempDir()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	file := filepath.Join(dir, "sync-home.json")
	os.WriteFile(file, fmt.Appendf(nil, `{"port":%d}`, port), 0o600)
	e, cfg := homeEngine(t, dir)

	e.configureSync(cfg)
	if e.Sync() != nil {
		t.Fatal("on without its flag")
	}
	if _, err := e.DevicePair(ForSync); err != errManageOff {
		t.Fatalf("pairs while off: %v", err)
	}
	if offered(e) {
		t.Error("the page offers it")
	}
	cfg.Experiments = map[string]config.FlagScope{config.FlagSync: {Router: true}}
	e.configureSync(cfg)
	in := e.Sync()
	if in == nil || !in.On || in.Port != port || !in.Status.Running || in.Status.Error != "" || in.Trouble != "" {
		t.Fatalf("on: %+v", in)
	}
	if !offered(e) {
		t.Error("the page does not show that it is on")
	}
	for a, ok := range map[string]bool{"127.0.0.1": true, "192.168.52.7": false, "203.0.113.1": false} {
		if e.maySync(netip.MustParseAddr(a)) != ok {
			t.Errorf("%s let in: %v", a, !ok)
		}
	}
	// It has nothing to do with managing.
	if e.onMainNetwork(netip.MustParseAddr("127.0.0.1")) || e.Manage() != nil {
		t.Error("devices may manage the router")
	}

	join := func(name string) *synchome.Client {
		t.Helper()
		cert, key, pin, err := auth.GenerateIdentity("snakey-client")
		if err != nil {
			t.Fatal(err)
		}
		got, ticket, _, err := e.syncHome().Add(pair.Device{Name: name, Pin: pin}, "")
		if err != nil || got != name {
			t.Fatalf("%s: %v", got, err)
		}
		tk, err := control.ParseTicket(ticket)
		if err != nil {
			t.Fatal(err)
		}
		c := control.NewComputer(tk, "127.0.0.1", string(cert), string(key))
		conf, err := c.TLS()
		if err != nil {
			t.Fatal(err)
		}
		return synchome.NewClient(conf, func(ctx context.Context) (net.Conn, error) { return new(net.Dialer).DialContext(ctx, "tcp", c.Addr) })
	}
	pc, phone := join("PC"), join("Phone")
	ctx := context.Background()
	one, err := pc.Put(ctx, "", sealedDoc("one"), false)
	if err != nil {
		t.Fatal(err)
	}
	two, err := phone.Put(ctx, one.Tag, sealedDoc("two"), false)
	if err != nil {
		t.Fatal(err)
	}
	if a, err := pc.Get(ctx, "", 0); err != nil || a.Tag != two.Tag || a.By != "Phone" {
		t.Errorf("%+v %v", a, err)
	}
	if in = e.Sync(); in.Doc.Tag != two.Tag || len(in.Devices) != 2 || len(in.Copies) != 1 {
		t.Errorf("shown: %+v", in)
	}
	if err := e.DeviceRemove(ForSync, "Phone"); err != nil {
		t.Fatal(err)
	}
	if _, err := phone.Get(ctx, "", 0); err == nil {
		t.Error("a removed device still gets in")
	}
	if err := e.SyncRestore(one.Tag); err != nil {
		t.Error(err)
	}
	if a, err := pc.Get(ctx, "", 0); err != nil || a.Line == one.Line {
		t.Errorf("put back: %+v %v", a, err)
	}

	// The router starts anew: nothing is lost, and the devices are still known.
	last, err := pc.Put(ctx, e.Sync().Doc.Tag, sealedDoc("last"), false)
	if err != nil {
		t.Fatal(err)
	}
	e.stopSync()
	e, cfg = homeEngine(t, dir)
	cfg.Experiments = map[string]config.FlagScope{config.FlagSync: {Router: true}}
	e.configureSync(cfg)
	if a, err := pc.Get(ctx, "", 0); err != nil || a.Info != last {
		t.Errorf("after a restart: %+v %v", a, err)
	}

	// Off, also when that cannot be saved.
	os.Remove(file)
	os.MkdirAll(filepath.Join(file, "in the way"), 0o700)
	cfg.Experiments = nil
	e.configureSync(cfg)
	if _, err := pc.Get(ctx, "", 0); err == nil || e.Sync() != nil || e.SyncClear() == nil {
		t.Error("still on")
	}
}

func offered(e *Engine) bool {
	for _, f := range e.shownFlags() {
		if f.Name == config.FlagSync {
			return true
		}
	}
	return false
}

// One wait at a time, whatever the device is for, and each has its own port.
func TestSyncHomePairsAlone(t *testing.T) {
	dir := t.TempDir()
	e, cfg := homeEngine(t, dir)
	t.Cleanup(e.stopManage)
	os.WriteFile(filepath.Join(dir, "control.json"), []byte(`{"port":1}`), 0o600)
	os.WriteFile(filepath.Join(dir, "sync-home.json"), []byte(`{"port":1}`), 0o600)
	cfg.Experiments = map[string]config.FlagScope{config.FlagManage: {Router: true}, config.FlagSync: {Router: true}}
	e.configureManage(cfg)
	e.configureSync(cfg)
	if in := e.Sync(); in == nil || in.On || !strings.Contains(in.Status.Error, "in use by") {
		t.Errorf("the same port: %+v", in)
	}
	if _, err := e.DevicePair(ForSync); err == nil {
		t.Error("pairs though it could not be switched on")
	}
	cfg.Experiments = map[string]config.FlagScope{config.FlagManage: {Router: true}}
	e.configureSync(cfg)
	os.WriteFile(filepath.Join(dir, "sync-home.json"), []byte(`{"port":2}`), 0o600)
	cfg.Experiments = map[string]config.FlagScope{config.FlagManage: {Router: true}, config.FlagSync: {Router: true}}
	e.configureSync(cfg)
	if _, err := e.DevicePair(ForManage); err != nil {
		t.Fatal(err)
	}
	st, err := e.DevicePair(ForSync)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := e.DevicePairStatus(ForManage, ""); st.State == snakey.PairWaiting {
		t.Error("two wait")
	}
	if in := e.Sync(); in.Pairing == nil || in.Pairing.ID != st.ID || !e.devicePairs() {
		t.Errorf("%+v", in)
	}
	cfg.Experiments = map[string]config.FlagScope{config.FlagManage: {Router: true}}
	e.configureSync(cfg)
	if e.devicePairs() {
		t.Error("still waits though it is off")
	}
}
