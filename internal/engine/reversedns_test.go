package engine

import (
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/system"
)

func reverseEngine(t *testing.T, rules ...string) *Engine {
	t.Helper()
	dir := t.TempDir()
	c := config.Default()
	c.Settings.PreResolve = false
	c.Policies = []config.Policy{{Name: "p", Enabled: true, Tunnels: []string{"wgc1"}, Domains: rules, Leak: config.Leak{IPv6: "off", WebRTC: "off"}}}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := config.Save(filepath.Join(dir, "config.json"), c); err != nil {
		t.Fatal(err)
	}
	e := New(DefaultPaths(dir), &system.Recorder{})
	e.conntrackPath = filepath.Join(dir, "conntrack")
	if err := e.Load(); err != nil {
		t.Fatal(err)
	}
	if err := e.Apply("test"); err != nil {
		t.Fatal(err)
	}
	return e
}

// Only actions with matchreversedns=1 take a reverse DNS name, and the
// session is for the device that connects.
func TestReverseAction(t *testing.T) {
	e := reverseEngine(t,
		"plain.example", "drop:drop.example", "session:session.example", "route:route.example",
		"route[matchReverseDNS=true]:**.site.example",
		"if:never.example;then:route[matchreversedns=1]:then.example;else:route:then.example",
		"if:never.example;then:route:else.example;else:route[matchreversedns=1]:else.example")
	const dev, addr = "192.168.50.23", "203.0.113.80"
	for _, n := range []string{"plain.example", "drop.example", "session.example", "route.example", "then.example"} {
		if ok, err := e.reverseAction(1, dev, addr, []string{n}); ok || err != nil {
			t.Errorf("%s: %v, %v", n, ok, err)
		}
	}
	if s := e.Sessions(1); len(s) > 0 {
		t.Fatalf("sessions %+v", s)
	}
	if ok, err := e.reverseAction(1, dev, "203.0.113.81", []string{"else.example"}); !ok || err != nil {
		t.Errorf("else: action: %v, %v", ok, err)
	}
	if ok, err := e.reverseAction(1, dev, addr, []string{"other.example", "a.site.example"}); !ok || err != nil {
		t.Errorf("option rule: %v, %v", ok, err)
	}
	s := e.Sessions(1)
	if len(s) != 2 {
		t.Fatalf("sessions %+v", s)
	}
	for _, x := range s {
		if x.Client != dev || x.Source != SessionRule || x.Addr == addr && x.Name != "a.site.example" {
			t.Errorf("session %+v", x)
		}
	}
	if ok, _ := e.reverseAction(2, dev, addr, []string{"a.site.example"}); ok {
		t.Error("a policy that is not there")
	}
}

func TestRepliedFlow(t *testing.T) {
	k, ok := repliedFlow("ipv4     2 udp      17 175 src=192.168.50.23 dst=203.0.113.80 sport=5000 dport=6000 src=203.0.113.80 dst=10.2.0.2 sport=6000 dport=5000 [ASSURED] mark=0 use=1")
	if !ok || !k.UDP || k.Src.String() != "192.168.50.23:5000" || k.Dst.String() != "203.0.113.80:6000" {
		t.Errorf("%+v %v", k, ok)
	}
	if k, ok := repliedFlow("ipv6     10 udp      17 175 src=2001:db8:0000:0000:0000:0000:0000:0023 dst=2001:db8:1::80 sport=5000 dport=6000 src=2001:db8:1::80 dst=2001:db8::23 sport=6000 dport=5000"); !ok || k.Src.String() != "[2001:db8::23]:5000" {
		t.Errorf("%+v %v", k, ok)
	}
	for _, l := range []string{"", conn("192.168.50.23", "203.0.113.80"),
		"ipv4     2 udp      17 20 src=192.168.50.23 dst=203.0.113.80 sport=5000 dport=6000 [UNREPLIED] src=203.0.113.80 dst=10.2.0.2 sport=6000 dport=5000"} {
		if k, ok := repliedFlow(l); ok {
			t.Errorf("%q: %+v", l, k)
		}
	}
}

func TestLocalNets(t *testing.T) {
	var l localNets
	if !l.has(netip.MustParseAddr("127.0.0.9")) || l.has(netip.MustParseAddr("203.0.113.80")) {
		t.Errorf("%v", l.nets)
	}
}

func TestTestIPSaysReverseNamesAreLeftOut(t *testing.T) {
	const note = "does not look up the address's reverse DNS name"
	e := ipTestEngine(t, map[string]bool{"ipset test": true})
	if n := strings.Join(e.TestTarget("203.0.113.7", 0).Notes, "\n"); strings.Contains(n, "reverse") {
		t.Errorf("no such rule: %s", n)
	}
	e.cfg.Policies[2].Domains = []string{"route[matchreversedns=1]:netflix.com"}
	e.rt = e.cfg.Runtime()
	if n := strings.Join(e.TestTarget("203.0.113.7", 0).Notes, "\n"); !strings.Contains(n, note) || !strings.Contains(n, "Streaming") {
		t.Errorf("notes: %s", n)
	}
	e.reverseNote = "no queue"
	if n := strings.Join(e.TestTarget("203.0.113.7", 0).Notes, "\n"); !strings.Contains(n, "does not work on this router") {
		t.Errorf("notes: %s", n)
	}
}
