package engine

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/fwvpn"
	"github.com/irisariuan/snake/internal/system"
)

func TestTakeOver(t *testing.T) {
	const key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	dir := t.TempDir()
	c := config.Default()
	leak := config.Leak{IPv6: "off", WebRTC: "off"}
	c.Policies = []config.Policy{
		{Name: "tv", Enabled: true, Tunnels: []string{"wgc1", "ovpnc1"}, Domains: []string{"example.tv"}, Leak: leak},
		{Name: "work", Enabled: true, Tunnels: []string{"wgc2"}, Domains: []string{"example.org"}, Leak: leak},
	}
	c.Policies[0].Exit = "e1"
	c.Exits = []config.Exit{{ID: "e1", Name: "Home", Tunnels: []string{"wgc1", "ovpnc1"}, Leak: leak}}
	c.WireGuard = []config.WireGuard{{ID: "wgx1", Name: "mine", Enabled: true,
		Conf: "[Interface]\nPrivateKey = " + key + "\nAddress = 10.9.0.2/32\n[Peer]\nPublicKey = " + key + "\nEndpoint = 192.0.2.9:51820\nAllowedIPs = 0.0.0.0/0\n"}}
	c.Settings.PreResolve = false
	c.Normalize()
	if err := config.Save(filepath.Join(dir, "config.json"), c); err != nil {
		t.Fatal(err)
	}
	nv := strings.Join([]string{
		"wgc1_enable=1", "wgc1_desc=Tokyo", "wgc1_priv=" + key, "wgc1_addr=10.2.0.2/32", "wgc1_ppub=" + key, "wgc1_aips=0.0.0.0/0", "wgc1_ep_addr=192.0.2.1", "wgc1_ep_port=51820",
		"vpn_client1_addr=192.0.2.2", "vpn_client1_port=1194", "vpn_clientx_eas=1,2,", "vpn_client1_enable=1",
	}, "\n")
	rec := &system.Recorder{Responses: map[string]string{"sh -c exec nvram show": nv}}
	old, poll := takeOverReadFile, takeOverPoll
	defer func() { takeOverReadFile, takeOverPoll = old, poll }()
	takeOverPoll = 0
	// ovpnc1 is not running; wgc1 never stops when asked.
	rec.Fail = map[string]bool{"ip link show dev tun11": true}
	takeOverReadFile = func(p string) ([]byte, error) {
		if p == "/etc/openvpn/client1/config.ovpn" {
			return []byte("client\ndev tun11\nremote 192.0.2.2 1194\nca ca.crt\n"), nil
		}
		if p == "/etc/openvpn/client1/ca.crt" {
			return []byte("CA"), nil
		}
		return nil, errors.New("no such file")
	}
	e := New(DefaultPaths(dir), rec)
	if err := e.Load(); err != nil {
		t.Fatal(err)
	}

	pre, err := e.TakeOverPreview()
	if err != nil || pre.Applied || len(pre.Clients) != 2 || strings.Join(pre.Clients[0].UsedBy, ",") != "tv" {
		t.Fatalf("preview: %+v %v", pre, err)
	}
	if countCmds(rec, "service") != 0 || countCmds(rec, "nvram set") != 0 {
		t.Fatalf("preview changed the firmware: %v", rec.Commands)
	}
	if _, err := e.TakeOverClients([]string{"wgc2"}); err == nil {
		t.Fatal("wgc2 is not set up: want an error")
	}

	// "tv" runs on ovpnc1, "work" on wgc2 (not taken over).
	tv, work := e.Config().Policies[0].ID, e.Config().Policies[1].ID
	e.active[tv], e.active[work] = "ovpnc1", "wgc2"
	res, err := e.TakeOverClients(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Applied || len(res.Clients) != 2 || res.Clients[0].Into != "wgx2" || res.Clients[1].Into != "ovx1" {
		t.Fatalf("result: %+v", res)
	}
	got := e.Config()
	if x := got.Exits[0].Tunnels; strings.Join(x, ",") != "wgx2,ovx1" || strings.Join(got.Policies[0].Tunnels, ",") != "wgx2,ovx1" || got.Policies[0].Exit != "e1" {
		t.Errorf("exit %v, its policy %v", x, got.Policies[0])
	}
	if strings.Join(got.Policies[0].Tunnels, ",") != "wgx2,ovx1" || strings.Join(got.Policies[1].Tunnels, ",") != "wgc2" {
		t.Fatalf("policies: %v %v", got.Policies[0].Tunnels, got.Policies[1].Tunnels)
	}
	w, ok := got.WireGuardTunnel("wgx2")
	if !ok || w.Name != "wgc1 Tokyo" || !strings.Contains(w.Conf, "Endpoint = 192.0.2.1:51820") {
		t.Fatalf("wgx2: %+v", w)
	}
	if o, ok := got.OpenVPNTunnel("ovx1"); !ok || !strings.Contains(o.Conf, "<ca>\nCA\n</ca>") {
		t.Fatalf("ovx1: %+v", o)
	}
	all := rec.Joined()
	for _, want := range []string{"nvram set wgc1_enable=0", "service stop_wgc 1", "nvram set wgc_unit=1", "service stop_wgc\n", "ip link del dev wgc1", "nvram set vpn_client1_enable=0", "nvram set vpn_clientx_eas=2,", "nvram commit"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q", want)
		}
	}
	if e.active[tv] != "ovx1" || e.active[work] != "wgc2" {
		t.Errorf("active tunnels: %v", e.active)
	}
	if strings.Contains(all, "dev tun11 table") {
		t.Errorf("routed to the stopped firmware client:\n%s", all)
	}
	if strings.Contains(all, "service stop_vpnclient1") {
		t.Error("stopped an OpenVPN client that was not running")
	}
	if len(res.Warnings) == 0 || !strings.Contains(strings.Join(res.Warnings, "\n"), "wgc1 did not stop") {
		t.Errorf("warnings: %v", res.Warnings)
	}
	// The firmware clients stop before the copies start.
	if stop, start := strings.Index(all, "service stop_wgc 1"), strings.Index(all, "wgx2"); start >= 0 && start < stop {
		t.Error("the copy was started before the firmware client stopped")
	}
	// Taken over: nothing left to do for them, and nothing is copied twice.
	if _, err := e.TakeOverClients([]string{"wgc1"}); err != nil {
		t.Fatal(err)
	}
	if n := len(e.Config().WireGuard); n != 2 {
		t.Errorf("a second take-over of the same client made another copy (%d tunnels)", n)
	}
}

// stoppingRunner is a router whose firmware clients stop on request.
type stoppingRunner struct {
	system.Recorder
	up map[string]bool
}

func (r *stoppingRunner) Run(name string, args ...string) (string, error) {
	line := strings.Join(append([]string{name}, args...), " ")
	switch {
	case line == "service stop_wgc 2":
		r.up["wgc2"] = false
	case line == "service stop_vpnclient3":
		r.up["tun13"] = false
	case strings.HasPrefix(line, "ip link show dev "):
		if !r.up[args[3]] {
			_, _ = r.Recorder.Run(name, args...)
			return "", errors.New("no such device")
		}
	}
	return r.Recorder.Run(name, args...)
}

func TestStopFirmwareClients(t *testing.T) {
	poll := takeOverPoll
	defer func() { takeOverPoll = poll }()
	takeOverPoll = 0
	r := &stoppingRunner{up: map[string]bool{"wgc2": true, "tun13": true}}
	e := New(DefaultPaths(t.TempDir()), r)
	warns := e.stopFirmwareClients([]fwvpn.Client{{ID: "wgc2", Kind: fwvpn.WireGuard, Num: 2}, {ID: "ovpnc3", Kind: fwvpn.OpenVPN, Num: 3}}, map[string]string{})
	if len(warns) != 0 {
		t.Errorf("warnings: %v", warns)
	}
	all := r.Joined()
	for _, want := range []string{"nvram set wgc2_enable=0", "nvram commit", "service stop_wgc 2", "service stop_vpnclient3"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in\n%s", want, all)
		}
	}
	if strings.Contains(all, "link del") || strings.Contains(all, "wgc_unit") {
		t.Errorf("fallback used for a client that stopped:\n%s", all)
	}
	// Switched off and saved before stopping, so nothing starts it again.
	if strings.Index(all, "nvram commit") > strings.Index(all, "service stop_wgc 2") {
		t.Errorf("stopped before saving:\n%s", all)
	}
}
