package engine

import (
	"errors"
	"net"
	"strings"
	"syscall"
	"testing"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/health"
	"github.com/irisariuan/snake/internal/system"
)

func TestParseTestIP(t *testing.T) {
	for in, want := range map[string]string{"1.2.3.4": "1.2.3.4", " 2001:db8::1 ": "2001:db8::1", "[2001:db8::1]": "2001:db8::1", "::ffff:10.0.0.1": "10.0.0.1"} {
		a, ok := ParseTestIP(in)
		if !ok || a.String() != want {
			t.Errorf("ParseTestIP(%q) = %v, %v; want %s", in, a, ok, want)
		}
	}
	for _, in := range []string{"netflix.com", "1.2.3", "fe80::1%eth0", "", "1.2.3.4/24"} {
		if _, ok := ParseTestIP(in); ok {
			t.Errorf("ParseTestIP(%q) took it as an address", in)
		}
	}
}

func ipTestEngine(t *testing.T, fail map[string]bool) *Engine {
	t.Helper()
	rec := &system.Recorder{Fail: fail}
	e := New(DefaultPaths(t.TempDir()), rec)
	c := config.Default()
	c.Policies = []config.Policy{
		{ID: 1, Name: "TV", Enabled: true, Tunnels: []string{"wgc1"}, Devices: []string{"aa:bb:cc:00:00:02"}},
		{ID: 2, Name: "Work", Enabled: true, Tunnels: []string{"wgc2"}, CIDRs: []string{"203.0.113.0/24"}, KillSwitch: true},
		{ID: 3, Name: "Streaming", Enabled: true, Tunnels: []string{"wgc1"}, Domains: []string{"netflix.com"}},
	}
	e.cfg, e.rt = c, c.Runtime()
	e.mon = health.NewMonitor(rec)
	e.mon.Set(health.Status{Tunnel: "wgc2", Healthy: true, Country: "GB"})
	e.active = map[int]string{2: "wgc2"}
	return e
}

func TestTestIPMatchesFirstPolicyWithTheAddress(t *testing.T) {
	// Only policy 2's address list holds it (every other ipset test fails).
	e := ipTestEngine(t, map[string]bool{"ipset test SNK_1_": true, "ipset test SNK_2_d": true, "ipset test SNK_3_": true})
	r := e.TestTarget("203.0.113.7", 0)
	if !r.IP || r.Policy != "Work" || r.Matched != "SNK_2_n4" || r.Tunnel != "wgc2" || r.Country != "GB" {
		t.Fatalf("result %+v", r)
	}
	notes := strings.Join(r.Notes, "\n")
	for _, want := range []string{"address list", "route every address for their devices and come first for those devices: TV"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q:\n%s", want, notes)
		}
	}
	if len(r.Addrs) != 1 || r.Addrs[0].InSet != "SNK_2_n4" || len(r.Probes) != 0 {
		t.Errorf("addrs %+v probes %+v", r.Addrs, r.Probes)
	}

	// Kill switch without a tunnel: the connection is not tried.
	e.active = map[int]string{}
	r = e.TestTarget("203.0.113.7", 443)
	if len(r.Probes) != 1 || r.Probes[0].Result != "skipped" || !strings.Contains(r.Probes[0].Detail, "kill switch") {
		t.Errorf("probes %+v", r.Probes)
	}
}

func TestTestIPWithoutPolicyProbesViaWAN(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	e := ipTestEngine(t, map[string]bool{"ipset test": true})
	r := e.TestTarget("127.0.0.1", port)
	if r.Policy != "" || !strings.Contains(strings.Join(r.Notes, "\n"), "goes via WAN") {
		t.Fatalf("result %+v", r)
	}
	if len(r.Probes) != 1 || r.Probes[0].Result != "connected" || r.Probes[0].Path != "wan" || r.Probes[0].Port != port {
		t.Fatalf("probes %+v", r.Probes)
	}

	// A closed port is refused.
	ln2, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := ln2.Addr().(*net.TCPAddr).Port
	ln2.Close()
	r = e.TestTarget("127.0.0.1", closed)
	if len(r.Probes) != 1 || r.Probes[0].Result != "refused" {
		t.Fatalf("closed port %d: %+v", closed, r.Probes)
	}
}

func TestClassifyDial(t *testing.T) {
	op := func(err error) error { return &net.OpError{Op: "dial", Net: "tcp", Err: err} }
	for err, want := range map[error]string{
		op(syscall.ECONNREFUSED): "refused",
		op(syscall.EHOSTUNREACH): "unreachable",
		op(syscall.ENETUNREACH):  "unreachable",
		errors.New("odd"):        "error",
	} {
		if got, _ := classifyDial(err); got != want {
			t.Errorf("classifyDial(%v) = %s, want %s", err, got, want)
		}
	}
}
