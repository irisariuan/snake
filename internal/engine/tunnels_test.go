package engine

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/health"
	"github.com/irisariuan/snake/internal/system"
)

const testOVPN = "client\nremote vpn.example.net 1194 udp\nauth-user-pass\n<ca>\nCERT\n</ca>\n"

func TestApplyRunsNeededTunnelsOnly(t *testing.T) {
	k := func(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
	conf := "[Interface]\nPrivateKey = " + k(1) + "\nAddress = 10.64.1.2/32\n[Peer]\nPublicKey = " + k(2) + "\nEndpoint = vpn.example.net:51820\nAllowedIPs = 0.0.0.0/0\n"
	dir := t.TempDir()
	c := config.Default()
	c.Settings.PreResolve = false
	c.WireGuard = []config.WireGuard{
		{ID: "wgx1", Name: "Tokyo", Enabled: true, Conf: conf},
		{ID: "wgx2", Name: "saved", Enabled: true, Conf: conf},  // no policy uses it
		{ID: "wgx3", Name: "off", Enabled: false, Conf: conf},   // disabled, used by a policy
		{ID: "wgx4", Name: "unused", Enabled: true, Conf: conf}, // only in a disabled policy
	}
	c.OpenVPN = []config.OpenVPN{
		{ID: "ovx1", Name: "Paris", Enabled: true, Conf: testOVPN, Username: "u", Password: "p"},
		{ID: "ovx2", Name: "saved", Enabled: true, Conf: testOVPN, Username: "u", Password: "p"},
	}
	c.Policies = []config.Policy{
		{Name: "p", Enabled: true, Tunnels: []string{"wgx1", "ovx1", "wgx3", "wgc1"}, KillSwitch: true, Domains: []string{"example.com"}, Leak: config.Leak{IPv6: "off", WebRTC: "off"}},
		{Name: "q", Enabled: false, Tunnels: []string{"wgx4", "ovx2"}, Domains: []string{"example.org"}, Leak: config.Leak{IPv6: "off", WebRTC: "off"}},
	}
	c.Normalize()
	if err := config.Save(filepath.Join(dir, "config.json"), c); err != nil {
		t.Fatal(err)
	}
	rec := &system.Recorder{
		Responses: map[string]string{"ip -o link show": "5: wgx2: <POINTOPOINT,UP> mtu 1420\n"},
		Fail:      map[string]bool{"ip link show dev": true},
	}
	e := New(DefaultPaths(dir), rec)
	e.ovpn.Dir = filepath.Join(dir, "ovpn")
	e.ovpn.Alive = func(int, string) bool { return false }
	if err := e.Load(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(usedTunnels(e.runtime()), ","); got != "ovx1,wgc1,wgx1,wgx3" {
		t.Fatalf("used tunnels %s", got)
	}
	if err := e.Apply("test"); err != nil {
		t.Fatal(err)
	}
	out := rec.Joined()
	for _, s := range []string{"ip link add dev wgx1 type wireguard", "ip link del dev wgx2",
		"openvpn --config " + filepath.Join(dir, "ovpn", "ovx1.conf") + " --daemon snake-ovx1",
		"ip -4 rule add pref 5401 fwmark 0xf40000/0xc0ff0000 lookup 1311",   // wgx1 probe
		"ip -4 rule add pref 5421 fwmark 0xe00000/0xc0ff0000 lookup 1331"} { // ovx1 probe
		if !strings.Contains(out, s) {
			t.Errorf("missing %q", s)
		}
	}
	for _, s := range []string{"dev wgx3 type", "dev wgx4 type", "ovx2"} {
		if strings.Contains(out, s) {
			t.Errorf("started %q although no enabled policy needs it", s)
		}
	}
	// The interface exists before routes point at it.
	if strings.Index(out, "ip link add dev wgx1") > strings.Index(out, "route replace") {
		t.Error("routes before the interface")
	}
	if b, err := os.ReadFile(filepath.Join(dir, "ovpn", "ovx1.auth")); err != nil || string(b) != "u\np\n" {
		t.Fatalf("credentials %q %v", b, err)
	}

	// The policy stops using ovx1: its client is stopped and its files go.
	c2 := e.Config()
	c2.Policies[0].Tunnels = []string{"wgx1"}
	if err := e.SetConfig(c2); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "ovpn", "ovx1.auth")); !os.IsNotExist(err) {
		t.Fatal("credentials of a stopped client left behind")
	}

	// Switching the policy from wgx1 to a second WireGuard server wgx2
	// drops wgx1 from active before Apply removes wgx1, so routing never
	// points at the deleted wgx1 interface.
	e.mon.Set(health.Status{Tunnel: "wgx1", Exists: true, Up: true, LinkOK: true, ProbeOK: true, Healthy: true})
	e.Decide()
	rec.Commands = nil
	c3 := e.Config()
	c3.Policies[0].Tunnels = []string{"wgx2"}
	if err := e.SetConfig(c3); err != nil {
		t.Fatalf("switch to wgx2: %v", err)
	}
	out3 := rec.Joined()
	if strings.Contains(out3, "default dev wgx1 table 1001") {
		t.Fatalf("kept routing policy table through removed wgx1:\n%s", out3)
	}
	if !strings.Contains(out3, "ip link add dev wgx2 type wireguard") {
		t.Fatalf("wgx2 not created:\n%s", out3)
	}
}

func TestAlwaysStartAndRestartTunnels(t *testing.T) {
	k := func(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
	wgConf := func(b byte) string {
		return "[Interface]\nPrivateKey = " + k(b) + "\nAddress = 10.64.1.2/32\n[Peer]\nPublicKey = " + k(b+100) + "\nEndpoint = vpn.example.net:51820\nAllowedIPs = 0.0.0.0/0\n"
	}
	dir := t.TempDir()
	c := config.Default()
	c.Settings.PreResolve = false
	c.Settings.AlwaysStartTunnels = true
	c.WireGuard = []config.WireGuard{
		{ID: "wgx1", Enabled: true, Conf: wgConf(1)},
		{ID: "wgx2", Enabled: true, Conf: wgConf(2)},  // no policy uses it
		{ID: "wgx3", Enabled: false, Conf: wgConf(3)}, // disabled
	}
	c.OpenVPN = []config.OpenVPN{{ID: "ovx1", Enabled: true, Conf: testOVPN, Username: "u", Password: "p"}} // no policy uses it
	c.Policies = []config.Policy{{Name: "p", Enabled: true, Tunnels: []string{"wgx1"}, Domains: []string{"example.com"}, Leak: config.Leak{IPv6: "off", WebRTC: "off"}}}
	c.Normalize()
	if err := config.Save(filepath.Join(dir, "config.json"), c); err != nil {
		t.Fatal(err)
	}
	rec := &system.Recorder{Fail: map[string]bool{"ip link show dev": true}}
	e := New(DefaultPaths(dir), rec)
	e.ovpn.Dir = filepath.Join(dir, "ovpn")
	e.ovpn.Alive = func(int, string) bool { return false }
	if err := e.Load(); err != nil {
		t.Fatal(err)
	}
	if err := e.Apply("test"); err != nil {
		t.Fatal(err)
	}
	out := rec.Joined()
	for _, s := range []string{"ip link add dev wgx1 type wireguard", "ip link add dev wgx2 type wireguard", "--daemon snake-ovx1"} {
		if !strings.Contains(out, s) {
			t.Errorf("missing %q", s)
		}
	}
	if strings.Contains(out, "dev wgx3 type") {
		t.Error("started a disabled tunnel")
	}
	// Unused tunnels are not monitored or routed.
	if got := strings.Join(usedTunnels(e.runtime()), ","); got != "wgx1" {
		t.Fatalf("used tunnels %s", got)
	}

	// Restart one tunnel, then all.
	rec.Commands = nil
	got, err := e.RestartTunnels([]string{"wgx2"})
	if err != nil || strings.Join(got, ",") != "wgx2" {
		t.Fatalf("restart wgx2: %v %v", got, err)
	}
	out = rec.Joined()
	if d, a := strings.Index(out, "ip link del dev wgx2"), strings.LastIndex(out, "ip link add dev wgx2 type wireguard"); d < 0 || a < d {
		t.Fatalf("wgx2 not removed and created again:\n%s", out)
	}
	if strings.Contains(out, "ip link del dev wgx1") || strings.Contains(out, "snake-ovx1") {
		t.Fatalf("restarted more than wgx2:\n%s", out)
	}
	rec.Commands = nil
	got, err = e.RestartTunnels(nil)
	if err != nil || strings.Join(got, ",") != "ovx1,wgx1,wgx2" {
		t.Fatalf("restart all: %v %v", got, err)
	}
	out = rec.Joined()
	for _, s := range []string{"ip link del dev wgx1", "ip link del dev wgx2", "--daemon snake-ovx1"} { // ovx1 inside its restart delay
		if !strings.Contains(out, s) {
			t.Errorf("restart all: missing %q", s)
		}
	}
	for _, id := range []string{"wgx3", "wgc1", "nope"} {
		if _, err := e.RestartTunnels([]string{id}); err == nil {
			t.Errorf("restart %s: no error", id)
		}
	}

	// Setting off: the unused tunnels stop.
	rec.Commands = nil
	rec.Responses = map[string]string{"ip -o link show": "5: wgx1: <POINTOPOINT,UP> mtu 1420\n6: wgx2: <POINTOPOINT,UP> mtu 1420\n"}
	c2 := e.Config()
	c2.Settings.AlwaysStartTunnels = false
	if err := e.SetConfig(c2); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rec.Joined(), "ip link del dev wgx2") {
		t.Error("wgx2 not removed after the setting was turned off")
	}
	if _, err := os.Stat(filepath.Join(dir, "ovpn", "ovx1.conf")); !os.IsNotExist(err) {
		t.Error("ovx1 not stopped after the setting was turned off")
	}
}
