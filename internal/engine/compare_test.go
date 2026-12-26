package engine

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	shared "github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake-core/shared/ruleset"
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/fwnet"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/system"
)

func TestConfigureCompare(t *testing.T) {
	old := Version
	defer func() { Version = old }()
	Version = "v2.1.0-exp.1"
	e := New(DefaultPaths(t.TempDir()), &system.Recorder{})
	e.daemon = true
	e.ifaces = func() []fwnet.Iface {
		return []fwnet.Iface{
			{Name: "br0", Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")}, Addrs: []netip.Addr{netip.MustParseAddr("192.168.50.1")}},
			{Name: "eth0", Prefixes: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, Addrs: []netip.Addr{netip.MustParseAddr("203.0.113.7")}},
		}
	}
	cfg := config.Default()
	cfg.Policies = []config.Policy{
		{ID: 1, Name: "tv", Enabled: true, Devices: []string{"192.168.50.20"}},
		{ID: 2, Name: "net", Enabled: true, CIDRs: []string{"198.51.100.0/24"}},
	}
	states := e.states(cfg, Caps{})
	apply := func() { e.configureCompare(cfg, states, []string{"203.0.113.7"}, true, true) }
	apply()
	if e.compare.On() || e.Experiments().Compare != nil {
		t.Fatal("on without its flag")
	}
	cfg.Experiments = map[string]config.FlagScope{config.FlagCompare: {Policies: []int{1}}}
	if apply(); e.compare.On() {
		t.Fatal("on for a part of the router")
	}
	cfg.Experiments = map[string]config.FlagScope{config.FlagCompare: {Router: true}}
	apply()
	e.compare.Scan(strings.NewReader(""))
	line := func(src, dst string, port string, policy string) string {
		return "ipv4 2 tcp 6 99 ESTABLISHED src=" + src + " dst=" + dst + " sport=" + port + " dport=443 src=" + dst + " dst=10.0.0.2 sport=443 dport=" + port + " mark=" + policy + " use=1\n"
	}
	s := cfg.Settings
	mark := func(id int) string { return strconv.Itoa(int(uint32(id) << s.ConnMarkShift())) }
	e.compare.Scan(strings.NewReader(line("192.168.50.20", "192.0.2.1", "1", mark(1)) + line("192.168.50.10", "198.51.100.1", "2", mark(2)) +
		line("192.168.50.10", "192.0.2.1", "3", "0") + line("203.0.113.7", "198.51.100.1", "4", "0")))
	if st := e.Experiments().Compare; st == nil || st.Same != 3 || st.Differ+st.NoName != 0 || st.Devices != 2 || st.DevicesDiffer != nil || st.Order != 3 || st.OrderDiffer != 0 {
		t.Fatalf("compared: %+v", st)
	}

	// Another apply takes the compiled rules over; changed ones are new.
	r1, r2 := e.comparing.rules[1].rules, e.comparing.rules[2].rules
	cfg.Policies[1].CIDRs = []string{"198.51.100.0/25"}
	states = e.states(cfg, Caps{})
	apply()
	if e.comparing.rules[1].rules != r1 || e.comparing.rules[2].rules == r2 {
		t.Error("rules not kept, or kept after a change")
	}
	// The decide experiment goes by snake-core's word for the devices.
	cfg.Experiments, e.decides = nil, true
	cfg.Policies = append(cfg.Policies, config.Policy{ID: 3, Name: "some of tv", Enabled: true, Devices: []string{"192.168.50.20"}, CIDRs: []string{"198.51.100.0/24"}})
	states = e.states(cfg, Caps{})
	states[0].IPv6Mode, states[1].IPv6Mode = netfilter.V6Off, netfilter.V6Route
	apply()
	in := e.decider.InForce()
	if in == nil || len(in.Policies) != 3 {
		t.Fatalf("decides by %+v", in)
	}
	for addr, want := range map[string][]int{"192.168.50.20": {1, 2, 3}, "192.168.50.10": {2}} {
		var got []int
		for _, x := range in.Candidates(netip.MustParseAddr(addr), "") {
			got = append(got, x.ID)
			dst := netip.MustParseAddr("198.51.100.1") // the range of policies 2 and 3; 1 takes all
			if a := x.Takes(shared.Flow{Dst: dst, NoSteps: true}); a.What != ruleset.Route {
				t.Errorf("policy %d does not take what its rules say: %+v", x.ID, a)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("policies for %s: %v, want %v", addr, got, want)
		}
	}
	if !in.Policies[0].Whole || in.Policies[1].Whole || in.Policies[2].Whole {
		t.Error("the policy for all of a device is not told apart")
	}
	for i, st := range states {
		if in.Policies[i].NoIPv6 != (st.IPv6Mode == netfilter.V6Off) {
			t.Errorf("policy %d: IPv6 is not as its policy says", i)
		}
	}
	e.decides = false
	// A release has the experiment too, and only with its flag.
	Version = "v2.2.0"
	if apply(); e.compare.On() || e.comparing.rules != nil {
		t.Error("a release compares without the flag")
	}
	cfg.Experiments = map[string]config.FlagScope{config.FlagCompare: {Router: true}}
	if apply(); !e.compare.On() {
		t.Error("a release does not compare")
	}
}

// A shared session holds for devices that never looked the site up, also when
// its rule is gone: such a policy is the firewall's to decide.
func TestSharesSessions(t *testing.T) {
	e := New(DefaultPaths(t.TempDir()), &system.Recorder{})
	e.DryRun = true
	for id, share := range map[int][]string{1: nil, 2: {"global"}} {
		if _, err := e.putSessions(id, "192.168.1.2", []string{"203.0.113.1"}, SessionRule, "r", "example.com", match.Opts{Share: share}); err != nil {
			t.Fatal(err)
		}
	}
	if e.sharesSessions(1) || !e.sharesSessions(2) || e.sharesSessions(3) {
		t.Error("the policy with a shared session is not told apart")
	}
}
