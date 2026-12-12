package engine

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/sniproxy"
	"github.com/irisariuan/snake/internal/system"
)

func TestStopIdleTunnels(t *testing.T) {
	k := func(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
	wgConf := func(b byte) string {
		return "[Interface]\nPrivateKey = " + k(b) + "\nAddress = 10.64.1.2/32\n[Peer]\nPublicKey = " + k(b+100) + "\nEndpoint = vpn.example.net:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 15\n"
	}
	dir := t.TempDir()
	c := config.Default()
	c.Settings.PreResolve = false
	c.Settings.IdleStopAfter = 60
	c.WireGuard = []config.WireGuard{
		{ID: "wgx1", Enabled: true, Conf: wgConf(1)},
		{ID: "wgx2", Enabled: true, Conf: wgConf(2)},
	}
	leak := config.Leak{IPv6: "off", WebRTC: "off"}
	c.Policies = []config.Policy{
		{Name: "p", Enabled: true, StopIdle: true, Tunnels: []string{"wgx1", "wgc1"}, Domains: []string{"example.com"}, Leak: leak},
		{Name: "q", Enabled: true, StopIdle: true, Tunnels: []string{"wgx2"}, Domains: []string{"example.org"}, Leak: leak},
		{Name: "r", Enabled: true, Tunnels: []string{"wgx2"}, Domains: []string{"example.net"}, Leak: leak}, // keeps wgx2 connected
	}
	c.Normalize()
	if err := config.Save(filepath.Join(dir, "config.json"), c); err != nil {
		t.Fatal(err)
	}
	rec := &system.Recorder{Fail: map[string]bool{"ip link show dev": true}}
	e := New(DefaultPaths(dir), rec)
	if err := e.Load(); err != nil {
		t.Fatal(err)
	}
	if err := e.Apply("test"); err != nil {
		t.Fatal(err)
	}
	cfg := e.runtime()
	if got := idleTunnels(cfg); len(got) != 1 || len(got["wgx1"]) != 1 {
		t.Fatalf("tunnels that may disconnect: %v", got)
	}
	pid := cfg.Policies[0].ID
	tx := uint64(1000)
	e.ifaceTx = func(string) (uint64, bool) { return tx, true }
	conn := fmt.Sprintf("ipv4     2 tcp      6 300 ESTABLISHED src=192.168.50.23 dst=93.184.216.34 sport=5000 dport=443 src=93.184.216.34 dst=10.64.1.2 sport=443 dport=5000 [ASSURED] mark=%d use=2\n", cfg.Settings.ConnMark(pid))
	table := conn
	readable := true
	ct := func() (io.ReadCloser, bool) { return io.NopCloser(strings.NewReader(table)), readable }
	keepalive := func(n string) string {
		return "wg set wgx1 peer " + k(101) + " persistent-keepalive " + n
	}
	now := time.Now()
	step := func(d time.Duration) string {
		now = now.Add(d)
		rec.Commands = nil
		e.idleCheck(now, ct)
		return rec.Joined()
	}

	// A connection of the policy: stays connected however long.
	for i := 0; i < 5; i++ {
		if out := step(30 * time.Second); out != "" || len(e.IdleTunnels()) != 0 {
			t.Fatalf("disconnected a tunnel in use: %q", out)
		}
	}
	// The table cannot be read: stays connected.
	table, readable = "", false
	step(30 * time.Second)
	step(90 * time.Second)
	if len(e.IdleTunnels()) != 0 {
		t.Fatal("disconnected without knowing the connections")
	}
	// A connection the SNI proxy relays has no conntrack mark: it keeps
	// the tunnel connected for as long as it is open.
	readable = true
	open := map[int]int{pid: 1}
	e.sniStats = func() sniproxy.Stats { return sniproxy.Stats{OpenByPolicy: open} }
	step(30 * time.Second)
	if out := step(90 * time.Second); out != "" || len(e.IdleTunnels()) != 0 {
		t.Fatalf("disconnected under an open proxied connection: %q", out)
	}
	open = nil
	// No connection: disconnected after the grace period, not before.
	if out := step(30 * time.Second); out != "" {
		t.Fatalf("disconnected before the grace period: %q", out)
	}
	if out := step(40 * time.Second); out != keepalive("0") {
		t.Fatalf("idle: got %q", out)
	}
	if got := e.IdleTunnels(); len(got) != 1 || got[0] != "wgx1" || !e.tunnelIdle("wgx1") || e.tunnelIdle("wgx2") {
		t.Fatalf("idle tunnels %v", got)
	}
	// The last probe's bytes are not traffic; silence keeps it idle.
	tx = 1200
	if out := step(25 * time.Second); out != "" { // WireGuard's own keepalive after the last probe
		t.Fatalf("woke while settling: %q", out)
	}
	step(5 * time.Second)
	if out := step(5 * time.Second); out != "" || !e.tunnelIdle("wgx1") {
		t.Fatalf("woke without traffic: %q", out)
	}
	// A packet into the tunnel: keepalive and health checks resume.
	tx = 1348
	if out := step(5 * time.Second); out != keepalive("15") || e.tunnelIdle("wgx1") {
		t.Fatalf("wake: got %q", out)
	}
	// Idle again after another grace period; switching the policy's
	// switch off reconnects.
	step(30 * time.Second)
	if out := step(60 * time.Second); out != keepalive("0") {
		t.Fatalf("idle again: got %q", out)
	}
	// A restart creates the interface again, connected: no longer idle.
	if _, err := e.RestartTunnels([]string{"wgx1"}); err != nil {
		t.Fatal(err)
	}
	if e.tunnelIdle("wgx1") {
		t.Fatal("still idle after a restart")
	}
	if out := step(30*time.Second) + step(60*time.Second); out != keepalive("0") {
		t.Fatalf("idle after the restart: got %q", out)
	}
	step(30 * time.Second)
	c2 := e.Config()
	c2.Policies[0].StopIdle = false
	if err := e.SetConfig(c2); err != nil {
		t.Fatal(err)
	}
	if out := step(5 * time.Second); out != keepalive("15") || len(e.IdleTunnels()) != 0 {
		t.Fatalf("switch off: got %q", out)
	}
}
