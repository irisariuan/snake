package engine

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/extension"
	hiss "github.com/irisariuan/snake-hiss"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/fwnet"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/sniproxy"
	"github.com/irisariuan/snake/internal/system"
	"github.com/irisariuan/snake/internal/testport"
)

// The mitm experiment runs in experimental builds only: with the same
// configuration a release leaves it off and creates no authority.
func TestMITMOnlyInExperimentalBuilds(t *testing.T) {
	old := Version
	defer func() { Version = old }()
	cfg := config.Default()
	cfg.Policies = []config.Policy{{ID: 3, Name: "p", Enabled: true}}
	cfg.Experiments = map[string]config.FlagScope{config.FlagMITM: {Policies: []int{3}}}
	cfg.MITM.Domains = []string{"example.com"}

	// A release does not run an experiment that has not been released.
	was := config.Flags[0].Stable
	config.Flags[0].Stable = ""
	defer func() { config.Flags[0].Stable = was }()
	Version = "v1.3.25"
	e := New(DefaultPaths(t.TempDir()), &system.Recorder{})
	e.configureMITM(cfg, nil)
	if st := e.MITM().Stats(); st.Enabled || st.CA != nil {
		t.Fatalf("a release ran the experiment: %+v", st)
	}
	if in := e.Experiments(); in.Available || in.Experimental || in.MITM != nil || len(in.Flags) == 0 {
		t.Fatalf("release: %+v", in)
	}
	if _, ok := e.HelperKey(); ok {
		t.Fatal("a release pairs with a helper for an experiment it does not run")
	}

	Version = "v1.3.25-exp.1"
	e.configureMITM(cfg, nil)
	st := e.MITM().Stats()
	if !st.Enabled || st.CA == nil {
		t.Fatalf("experimental build: %+v", st)
	}
	if in := e.Experiments(); !in.Available || in.MITM == nil || in.MITM.CA == nil {
		t.Fatalf("experimental build: %+v", in)
	}
	// No domains listed, or the flag off: nothing is intercepted.
	cfg.MITM.Domains = nil
	e.configureMITM(cfg, nil)
	if e.MITM().Stats().Enabled {
		t.Fatal("enabled without domains")
	}
	cfg.MITM.Domains = []string{"example.com"}
	cfg.Experiments = nil
	e.configureMITM(cfg, nil)
	if e.MITM().Stats().Enabled {
		t.Fatal("enabled without the flag")
	}
}

// A MITM tab in version 2 of the rules gets the policy's rules as they were written.
func TestMITMInHiss(t *testing.T) {
	old := Version
	defer func() { Version = old }()
	Version = "v1.3.25-exp.1"
	cfg := config.Default()
	cfg.Policies = []config.Policy{{ID: 3, Name: "p", Enabled: true, Domains: []string{"@rules 2", "a.example", "b.example -> redirect(new.example)"},
		MITM: []string{"@rules 2", "* and method == GET -> record", "!no.a.example"}, MITMAuto: true}}
	cfg.Experiments = map[string]config.FlagScope{config.FlagMITM: {Policies: []int{3}}}
	cfg.MITM.ECHOnly = false
	e := New(DefaultPaths(t.TempDir()), &system.Recorder{})
	if !e.configureMITM(cfg.Runtime(), nil) {
		t.Fatal("it is off")
	}
	for name, want := range map[string]bool{"www.a.example": true, "no.a.example": false, "c.example": false} {
		if e.MITM().Wants(netip.MustParseAddr("192.168.50.9"), []int{3}, 3, name) != want {
			t.Errorf("%s: want %v", name, want)
		}
	}
}

// The rules of a MITM tab ask the functions of the saved extensions, about the device
// and the site.
func TestMITMAsksFunctions(t *testing.T) {
	old := Version
	defer func() { Version = old }()
	Version = "v1.3.25-exp.1"
	cfg := config.Default()
	cfg.Policies = []config.Policy{{ID: 3, Name: "p", Enabled: true, Domains: []string{"@rules 2.1", "a.example"},
		MITM: []string{"@rules 2.1", "@place mitm", `use late from extension "Kids"`, "a.example and late(22) -> drop"}}}
	cfg.Extensions = []config.Extension{{Name: "Kids", Code: "// @function late(hour: number): boolean"}}
	cfg.Experiments = map[string]config.FlagScope{config.FlagMITM: {Policies: []int{3}}}
	cfg.MITM.ECHOnly = false
	e := New(DefaultPaths(t.TempDir()), &system.Recorder{})
	defer e.Extensions().Close()
	wants := func() bool {
		return e.MITM().Wants(netip.MustParseAddr("192.168.50.9"), []int{3}, 3, "www.a.example")
	}
	if !e.configureMITM(cfg.Runtime(), nil) {
		t.Fatal("it is off")
	}
	if wants() {
		t.Error("opened by a function that may not run")
	}
	var asked []string
	e.asks.SetFunctions(func(name, function string, c extension.Connection, args []extension.Given) (extension.Called, error) {
		asked = append(asked, fmt.Sprint(name, " ", function, " ", c.Names, " ", c.Port, " ", c.Protocol, " ", c.Device, " ", len(args)))
		return extension.Called{Value: hiss.Yes(true)}, nil
	})
	if !wants() {
		t.Error("the answer does not count")
	}
	if want := "Kids late [www.a.example] 443 tcp 192.168.50.9 1"; len(asked) != 1 || asked[0] != want {
		t.Errorf("asked %q, want %q", asked, want)
	}
}

// The mitm experiment on for one network: that bridge's HTTPS is sent to
// the proxy with no policy involved, and no other interface is.
func TestMITMNetworkRedirect(t *testing.T) {
	old := Version
	defer func() { Version = old }()
	Version = "v1.3.25-exp.1"
	live := []fwnet.Iface{
		{Name: "br0", Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")}},
		{Name: "br52", Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.52.0/24")}, Prefixes6: []netip.Prefix{netip.MustParsePrefix("fd00:52::/64")}},
	}
	cfg := config.Default()
	cfg.MITM.Domains = []string{"example.com"}
	cfg.Experiments = map[string]config.FlagScope{config.FlagMITM: {Networks: []string{"br52", "br77"}}}
	if got := mitmIfaces(cfg, live); len(got) != 1 || got[0] != "br52" {
		t.Fatalf("interfaces %v (br77 is not up)", got)
	}
	e := New(DefaultPaths(t.TempDir()), &system.Recorder{})
	if !e.configureMITM(cfg, live) {
		t.Fatal("the experiment cannot intercept")
	}
	m := e.MITM()
	for addr, want := range map[string]bool{"192.168.52.9": true, "fd00:52::9": true, "192.168.50.9": false, "fd00:50::9": false} {
		if got := m.Wants(netip.MustParseAddr(addr), nil, 0, "www.example.com"); got != want {
			t.Errorf("Wants(%s) = %v, want %v", addr, got, want)
		}
	}
	// The heartbeat sets the redirect depends on exist without a sniffing policy.
	found := false
	for _, sp := range setSpecs(cfg, nil, false) {
		found = found || sp.Name == netfilter.SNIAliveSet4
	}
	if !found {
		t.Fatal("no heartbeat set for the redirected network")
	}
	// Whole router, a policy, a release build, or no domains: no network is redirected.
	for name, change := range map[string]func(c *config.Config){
		"router scope": func(c *config.Config) { c.Experiments[config.FlagMITM] = config.FlagScope{Router: true} },
		"no domains":   func(c *config.Config) { c.MITM.Domains = nil },

		"flag off": func(c *config.Config) { c.Experiments = nil },
	} {
		c2 := config.Default()
		c2.MITM.Domains = []string{"example.com"}
		c2.Experiments = map[string]config.FlagScope{config.FlagMITM: {Networks: []string{"br52"}}}
		change(c2)
		if got := mitmIfaces(c2, live); len(got) != 0 {
			t.Errorf("%s: redirected %v", name, got)
		}
	}
	// Sites that a policy opens by itself: the join page is there, for the
	// certificate, but not the network's whole HTTPS.
	c3 := config.Default()
	c3.Policies = []config.Policy{{ID: 1, Enabled: true, Domains: []string{"redirect:a.example;to:b.example"}, MITMAuto: true}}
	c3.Experiments = cfg.Experiments
	if got := mitmIfaces(c3, live); len(got) != 1 || wholeIfaces(c3, got) != nil || len(wholeIfaces(cfg, got)) != 1 {
		t.Errorf("by itself: %v", got)
	}
	was := config.Flags[0].Stable
	config.Flags[0].Stable = ""
	Version = "v1.3.25"
	if got := mitmIfaces(cfg, live); len(got) != 0 {
		t.Errorf("a release redirected %v for an experiment that is not released", got)
	}
	config.Flags[0].Stable = was
}

// The join page is shown on the networks the experiment redirects, unless
// it is turned off; its set exists whenever it can be shown.
func TestPortalPlan(t *testing.T) {
	old := Version
	defer func() { Version = old }()
	Version = "v2.0.0-exp.3"
	cfg := config.Default()
	cfg.MITM.Domains = []string{"*"}
	cfg.Experiments = map[string]config.FlagScope{config.FlagMITM: {Networks: []string{"br52"}}}
	e := New(DefaultPaths(t.TempDir()), &system.Recorder{})
	e.DryRun = true
	port, ifaces := e.configurePortal(cfg, 5340, []string{"br52"})
	if port != cfg.Settings.APIPort+2 || len(ifaces) != 1 || ifaces[0] != "br52" {
		t.Fatalf("join page on port %d for %v", port, ifaces)
	}
	has := func(c *config.Config) bool {
		for _, sp := range setSpecs(c, nil, false) {
			if sp.Name == netfilter.PortalSet4 {
				return sp.Type == "hash:ip" && sp.Timeout > 0
			}
		}
		return false
	}
	if !has(cfg) {
		t.Error("no set for the devices that passed the join page")
	}
	// No proxy (it could not listen), no redirected network, or turned off.
	if p, _ := e.configurePortal(cfg, 0, []string{"br52"}); p != 0 {
		t.Error("join page without the proxy")
	}
	if p, _ := e.configurePortal(cfg, 5340, nil); p != 0 {
		t.Error("join page without a network")
	}
	cfg.MITM.PortalOff = true
	if p, _ := e.configurePortal(cfg, 5340, []string{"br52"}); p != 0 || has(cfg) {
		t.Error("join page although turned off")
	}
	// A one-shot apply (no daemon) has nothing to serve the page.
	cfg.MITM.PortalOff = false
	e.DryRun = false
	if p, _ := e.configurePortal(cfg, 5340, []string{"br52"}); p != 0 {
		t.Error("join page rules without a daemon")
	}
}

// On a network that requires the certificate, every address of a device
// that trusts the authority is let through, and an address is taken out
// again when another device has it. Other interfaces are not looked at.
func TestStrictSync(t *testing.T) {
	old := Version
	defer func() { Version = old }()
	Version = "v2.0.0-exp.4"
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip("no loopback interface")
	}
	rec := &system.Recorder{}
	e := New(DefaultPaths(t.TempDir()), rec)
	e.portal.MAC = func(ip netip.Addr) string {
		if ip == netip.MustParseAddr("192.168.53.10") {
			return "AA:BB:CC:00:00:01"
		}
		return ""
	}
	if err := e.portal.Start(testport.Free(t, 2)); err != nil {
		t.Fatal(err)
	}
	defer e.portal.Stop()
	e.portal.Trusted(netip.MustParseAddr("192.168.53.10"))

	cfg := config.Default()
	cfg.MITM.Domains = []string{"*"}
	cfg.MITM.StrictNetworks = []string{"lo"}
	cfg.Experiments = map[string]config.FlagScope{config.FlagMITM: {Networks: []string{"lo"}}}
	e.ifaces = func() []fwnet.Iface {
		return []fwnet.Iface{{Name: "lo", Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.53.0/24")}, Prefixes6: []netip.Prefix{netip.MustParsePrefix("2001:db8:53::/64")}}}
	}
	neigh := []sniproxy.Neighbor{
		{IP: netip.MustParseAddr("192.168.53.10"), MAC: "aa:bb:cc:00:00:01", Ifindex: lo.Index},
		{IP: netip.MustParseAddr("2001:db8:53::10"), MAC: "aa:bb:cc:00:00:01", Ifindex: lo.Index},
		{IP: netip.MustParseAddr("fe80::10"), MAC: "aa:bb:cc:00:00:01", Ifindex: lo.Index},
		{IP: netip.MustParseAddr("192.168.53.20"), MAC: "aa:bb:cc:00:00:02", Ifindex: lo.Index},
		{IP: netip.MustParseAddr("192.168.9.10"), MAC: "aa:bb:cc:00:00:01", Ifindex: lo.Index + 1000},
	}
	e.neighbors = func() ([]sniproxy.Neighbor, error) { return neigh, nil }
	if got := e.configureStrict(cfg, []string{"lo"}, Caps{}); len(got) != 1 || got[0] != "lo" {
		t.Fatalf("strict networks %v", got)
	}
	if !e.strictOn() || !e.portalStrict(netip.MustParseAddr("192.168.53.77")) || !e.portalStrict(netip.MustParseAddr("2001:db8:53::1")) || e.portalStrict(netip.MustParseAddr("192.168.1.5")) {
		t.Error("which clients are on the strict network")
	}
	cmds := rec.Joined()
	for _, want := range []string{"ipset flush SNK_PK4", "ipset -exist add SNK_PK4 192.168.53.10 timeout 0", "ipset -exist add SNK_PK6 2001:db8:53::10 timeout 0"} {
		if !strings.Contains(cmds, want) {
			t.Errorf("missing %q in:\n%s", want, cmds)
		}
	}
	for _, not := range []string{"fe80::10", "192.168.53.20", "192.168.9.10"} {
		if strings.Contains(cmds, not) {
			t.Errorf("%s was let through:\n%s", not, cmds)
		}
	}
	// Nothing to do the second time.
	n := len(rec.Commands)
	e.strictSync()
	if len(rec.Commands) != n {
		t.Errorf("repeated commands: %v", rec.Commands[n:])
	}
	// Another device takes the address over: out it goes.
	neigh[0].MAC = "aa:bb:cc:00:00:02"
	e.strictSync()
	if got := strings.Join(rec.Commands[n:], "\n"); !strings.Contains(got, "del SNK_PK4 192.168.53.10") {
		t.Errorf("a taken-over address stays through: %q", got)
	}
	// The list of strict networks changes: the set starts empty again.
	n = len(rec.Commands)
	cfg.MITM.StrictNetworks = nil
	if got := e.configureStrict(cfg, []string{"lo"}, Caps{}); len(got) != 0 || e.strictOn() {
		t.Fatalf("still strict: %v", got)
	}
	if got := strings.Join(rec.Commands[n:], "\n"); !strings.Contains(got, "ipset flush SNK_PK4") {
		t.Errorf("set kept: %q", got)
	}
}

// Interception was released with 2.0.0: a release runs it where its flag
// turns it on, and nowhere without the flag.
func TestMITMInReleases(t *testing.T) {
	old := Version
	defer func() { Version = old }()
	Version = "v2.0.0"
	if Experimental() || !Available(config.FlagMITM) {
		t.Fatal("v2.0.0 is a release that has interception")
	}
	cfg := config.Default()
	cfg.MITM.Domains = []string{"example.com"}
	e := New(DefaultPaths(t.TempDir()), &system.Recorder{})
	// Off by default: no flag, nothing runs and no authority is made.
	e.configureMITM(cfg, nil)
	if st := e.MITM().Stats(); st.Enabled || st.CA != nil {
		t.Fatalf("on without its flag: %+v", st)
	}
	if _, on := mitmScope(cfg); on {
		t.Fatal("in use without its flag")
	}
	if in := e.Experiments(); !in.Available || in.Experimental || in.MITM == nil {
		t.Fatalf("what the UI is told: %+v", in)
	}
	cfg.Experiments = map[string]config.FlagScope{config.FlagMITM: {Router: true}}
	e.configureMITM(cfg, nil)
	if st := e.MITM().Stats(); !st.Enabled || st.CA == nil {
		t.Fatalf("off with its flag: %+v", st)
	}
}
