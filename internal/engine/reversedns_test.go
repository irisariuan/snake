package engine

import (
	"errors"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/match"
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

// failRestore counts the chain writes of each family, and fails some.
type failRestore struct {
	system.Recorder
	mu     sync.Mutex
	writes map[string]int
	last   string // the last IPv4 write
	fail   string
}

func (f *failRestore) RunInput(in, name string, args ...string) (string, error) {
	time.Sleep(time.Millisecond)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes[name]++
	if name == "iptables-restore" {
		f.last = in
	}
	if name == f.fail {
		return "", errors.New("no")
	}
	return "", nil
}

// A connection goes on only when its session is in the kernel, as it is now.
func TestReverseActionWaitsForTheChain(t *testing.T) {
	e := reverseEngine(t, "route[matchreversedns=1;share=192.168.50.30]:a.example", "route[matchreversedns=1;share=192.168.50.31]:a.example")
	for i := range 100 {
		r := &failRestore{writes: map[string]int{}}
		e.R = r
		addr := "203.0.113." + strconv.Itoa(i+1)
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				if ok, err := e.reverseAction(1, "192.168.50.23", addr, []string{"a.example"}); !ok || err != nil {
					t.Errorf("%v %v", ok, err)
				}
			})
		}
		wg.Wait()
		if !strings.Contains(r.last, "-s 192.168.50.31 -d "+addr+" ") || strings.Contains(r.last, "-s 192.168.50.30 -d "+addr+" ") {
			t.Fatalf("round %d: the chain is not what the session says:\n%s", i, r.last)
		}
	}

	// The other family's failure is not this session's.
	r := &failRestore{writes: map[string]int{}, fail: "ip6tables-restore"}
	e.R = r
	e.sess.mu.Lock()
	ch := e.sess.active[1]
	ch.Route = [2]bool{true, true}
	e.sess.active[1] = ch
	e.sess.mu.Unlock()
	if ok, _ := e.reverseAction(1, "192.168.50.23", "203.0.113.200", []string{"a.example"}); !ok || !e.sessionLoaded(1, "192.168.50.23", "203.0.113.200") {
		t.Error("IPv6 failed: the IPv4 session does not count")
	}
	r.fail = "iptables-restore"
	if ok, err := e.reverseAction(1, "192.168.50.23", "203.0.113.201", []string{"a.example"}); ok || err == nil {
		t.Error("a session that is not in the kernel counts")
	}
}

// A timed rule changes nothing about a permanent session.
func TestPermanentSessionStaysLoaded(t *testing.T) {
	e := reverseEngine(t, "a.example")
	for _, o := range []match.Opts{{TTL: -1}, {Share: []string{"192.168.50.30"}}} {
		if err := e.AddSessions(1, "192.168.50.23", []string{"203.0.113.80"}, SessionRule, "r", "a.example", o); err != nil {
			t.Fatal(err)
		}
		if !e.sessionLoaded(1, "192.168.50.23", "203.0.113.80") {
			t.Errorf("not loaded after %+v", o)
		}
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
