package routing

import (
	"errors"
	"strings"
	"testing"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/system"
)

func TestSyncReconciles(t *testing.T) {
	rec := &system.Recorder{Responses: map[string]string{
		"ip -4 rule show": "0:\tfrom all lookup local\n" +
			"5201:\tfrom all fwmark 0x10000/0xc0ff0000 lookup 1001\n" + // keep
			"5209:\tfrom all fwmark 0x90000/0xc0ff0000 lookup 1009\n" + // stale
			"32766:\tfrom all lookup main\n",
	}}
	m := Manager{R: rec}
	s := config.DefaultSettings()
	err := m.Sync(s, []PolicyRoute{
		{ID: 1, Iface: "wgc1", Kill: true, DNSServer: "9.9.9.9", DNSTunnel: "wgc1"},
		{ID: 2, Iface: "", Kill: true},
		{ID: 3, Iface: "", Kill: false},
	}, []ProbeRoute{{Tunnel: "wgc1", Iface: "wgc1", Up: true}}, false)
	if err != nil {
		t.Fatal(err)
	}
	out := rec.Joined()
	for _, s := range []string{
		"ip -4 route replace default dev wgc1 table 1001",
		// The guard keeps a kill-switch table blocked when the kernel
		// removes the tunnel route with its interface.
		"ip -4 route replace unreachable default metric 4294967295 table 1001",
		"ip -4 route replace unreachable default metric 4294967295 table 1301",
		"ip -4 route replace unreachable default table 1002",
		"ip -4 route flush table 1003",
		"ip -4 rule add pref 5202 fwmark 0x20000/0xc0ff0000 lookup 1002",
		"ip -4 rule add pref 5001 iif lo oif wgc1 to 9.9.9.9/32 lookup 1301",
		"ip -4 rule add pref 4981 fwmark 0xf60000/0xc0ff0000 lookup 1301",
		"ip -4 route replace default dev wgc1 table 1301",
		"ip -4 rule del pref 5209 from all fwmark 0x90000/0xc0ff0000 lookup 1009",
	} {
		if !strings.Contains(out, s) {
			t.Errorf("missing %q in\n%s", s, out)
		}
	}
	if strings.Contains(out, "rule add pref 5201") {
		t.Error("existing rule re-added")
	}
	if strings.Contains(out, "route flush table 1001") || strings.Contains(out, "route flush table 1002") {
		t.Error("active table flushed (would open a leak window)")
	}
	// adds happen before deletes
	if strings.Index(out, "rule add pref 5202") > strings.Index(out, "rule del pref 5209") {
		t.Error("delete before add")
	}
}

// A policy without kill switch falls back to WAN when its tunnel goes
// away, so its table must not keep a guard from an earlier configuration.
func TestSyncNoGuardWithoutKillSwitch(t *testing.T) {
	rec := &system.Recorder{}
	err := Manager{R: rec}.Sync(config.DefaultSettings(), []PolicyRoute{{ID: 1, Iface: "wgc1"}}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	out := rec.Joined()
	if strings.Contains(out, "route replace unreachable default metric 4294967295 table 1001") {
		t.Errorf("guard installed without kill switch:\n%s", out)
	}
	if !strings.Contains(out, "ip -4 route del unreachable default metric 4294967295 table 1001") {
		t.Errorf("stale guard not removed:\n%s", out)
	}
}

func TestSyncWireGuardProbe(t *testing.T) {
	rec := &system.Recorder{}
	s := config.DefaultSettings()
	err := Manager{R: rec}.Sync(s, []PolicyRoute{{ID: 1, Iface: "wgx20", DNSServer: "9.9.9.9", DNSTunnel: "wgx20"}},
		[]ProbeRoute{{Tunnel: "wgx1", Iface: "wgx1", Up: true}, {Tunnel: "wgx20", Iface: "wgx20", Up: false}}, false)
	if err != nil {
		t.Fatal(err)
	}
	out := rec.Joined()
	for _, s := range []string{
		"ip -4 rule add pref 5401 fwmark 0xf40000/0xc0ff0000 lookup 1311",
		"ip -4 route replace default dev wgx1 table 1311",
		"ip -4 rule add pref 5420 fwmark 0xe10000/0xc0ff0000 lookup 1330",
		"ip -4 route replace unreachable default table 1330",
		"ip -4 rule add pref 5001 iif lo oif wgx20 to 9.9.9.9/32 lookup 1330",
	} {
		if !strings.Contains(out, s) {
			t.Errorf("missing %q in\n%s", s, out)
		}
	}
}

// noDevice is a router on which some interfaces do not exist.
type noDevice struct {
	system.Recorder
	missing string
	// msg is what ip answers (default: the device cannot be found).
	msg string
}

func (r *noDevice) Run(name string, args ...string) (string, error) {
	out, _ := r.Recorder.Run(name, args...)
	line := strings.Join(args, " ")
	if strings.Contains(line, "route replace default dev "+r.missing+" ") {
		if r.msg != "" {
			return "", errors.New(r.msg)
		}
		return "", errors.New("exit status 1: Cannot find device \"" + r.missing + "\"")
	}
	return out, nil
}

func (r *noDevice) RunInput(in, name string, args ...string) (string, error) {
	return r.Run(name, args...)
}

// A policy whose tunnel has no interface (not up yet, or just stopped) is
// blocked until it appears, not routed to WAN, and that is not an error.
func TestSyncMissingDevice(t *testing.T) {
	rec := &noDevice{missing: "ovx1"}
	m := Manager{R: rec}
	err := m.Sync(config.DefaultSettings(), []PolicyRoute{{ID: 2, Iface: "ovx1", Kill: false}}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if out := rec.Joined(); !strings.Contains(out, "ip -4 route replace unreachable default table 1002") {
		t.Errorf("not blocked:\n%s", out)
	}
}

// A snakey tunnel's interface exists but is down until its first session
// (right after a start or a changed configuration): that blocks the
// policy until the tunnel is up, and is not an error either.
func TestSyncDeviceDown(t *testing.T) {
	for _, msg := range []string{"exit status 2: RTNETLINK answers: Network is down", "exit status 2: Error: Device for nexthop is not up."} {
		rec := &noDevice{missing: "skx1", msg: msg}
		m := Manager{R: rec}
		if err := m.Sync(config.DefaultSettings(), []PolicyRoute{{ID: 2, Iface: "skx1", Kill: false}}, nil, false); err != nil {
			t.Fatalf("%s: %v", msg, err)
		}
		if out := rec.Joined(); !strings.Contains(out, "ip -4 route replace unreachable default table 1002") {
			t.Errorf("%s: not blocked:\n%s", msg, out)
		}
	}
}

// A rule is matched by whole words: the resolver 1.1.1.1 is not the
// 1.1.1.10 of a rule that is already there.
func TestRuleMatchesWholeWords(t *testing.T) {
	r := rule{pref: 5001, spec: []string{"iif", "lo", "oif", "wgc1", "to", "1.1.1.1/32"}, table: 1301}
	if r.matches(existingRule{pref: 5001, text: "from all to 1.1.1.10 iif lo oif wgc1 lookup 1301"}) {
		t.Error("to 1.1.1.1 matched a rule to 1.1.1.10")
	}
	if r.matches(existingRule{pref: 5001, text: "from all to 1.1.1.1 iif lo oif wgc11 lookup 1301"}) {
		t.Error("oif wgc1 matched a rule for wgc11")
	}
	if !r.matches(existingRule{pref: 5001, text: "from all to 1.1.1.1 iif lo oif wgc1 lookup 1301"}) {
		t.Error("the rule itself did not match")
	}
}

// Unused tables are flushed only when they hold a route: one listing, not
// a flush per table number.
func TestSyncFlushesOnlyTablesWithRoutes(t *testing.T) {
	rec := &system.Recorder{Responses: map[string]string{
		"ip -4 route show table all": "default dev wgc1 table 1001 scope link\n" +
			"unreachable default table 1001 metric 4294967295\n" +
			"default dev wgc5 table 1007 scope link\n" + // policy 7 is gone
			"unreachable default table 1305 metric 4294967295\n" + // so is its probe table
			"default via 10.0.0.1 dev eth0 table 200\n" + // not snake's
			"local 127.0.0.1 dev lo table local scope host\n",
	}}
	err := Manager{R: rec}.Sync(config.DefaultSettings(), []PolicyRoute{{ID: 1, Iface: "wgc1", Kill: true}}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	var flushes []string
	for _, c := range rec.Commands {
		if strings.Contains(c, "route flush") {
			flushes = append(flushes, c)
		}
	}
	if got, want := strings.Join(flushes, "\n"), "ip -4 route flush table 1007\nip -4 route flush table 1305"; got != want {
		t.Errorf("flushes:\n%s\nwant:\n%s", got, want)
	}
}

// Without a readable listing every table is flushed, as before.
func TestSyncFlushesAllTablesWithoutListing(t *testing.T) {
	for _, rec := range []*system.Recorder{
		{Fail: map[string]bool{"ip -4 route show table all": true}},
		{Responses: map[string]string{"ip -4 route show table all": "default dev eth0\n"}},
	} {
		if err := (Manager{R: rec}).Sync(config.DefaultSettings(), []PolicyRoute{{ID: 1, Iface: "wgc1"}}, nil, false); err != nil {
			t.Fatal(err)
		}
		n := strings.Count(rec.Joined(), "route flush table")
		if want := config.MaxTunnels + 300; n != want {
			t.Errorf("%d flushes, want %d", n, want)
		}
		if strings.Contains(rec.Joined(), "route flush table 1001") {
			t.Error("active table flushed")
		}
	}
}

func TestTeardownFlushesTablesWithRoutes(t *testing.T) {
	rec := &system.Recorder{Responses: map[string]string{
		"ip -4 route show table all": "default dev wgc1 table 1001 scope link\nlocal 127.0.0.1 dev lo table local scope host\n",
	}}
	Manager{R: rec}.Teardown(false)
	if out := rec.Joined(); !strings.Contains(out, "ip -4 route flush table 1001") || strings.Count(out, "route flush") != 1 {
		t.Errorf("teardown:\n%s", out)
	}
}
