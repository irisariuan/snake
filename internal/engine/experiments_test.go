package engine

import (
	"net/netip"
	"testing"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/fwnet"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/system"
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

	Version = "v1.3.25"
	e := New(DefaultPaths(t.TempDir()), &system.Recorder{})
	e.configureMITM(cfg, nil)
	if st := e.MITM().Stats(); st.Enabled || st.CA != nil {
		t.Fatalf("a release ran the experiment: %+v", st)
	}
	if in := e.Experiments(); in.Available || in.MITM != nil || len(in.Flags) == 0 {
		t.Fatalf("release: %+v", in)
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
		if got := m.Wants(netip.MustParseAddr(addr), nil, "www.example.com"); got != want {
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
		"flag off":     func(c *config.Config) { c.Experiments = nil },
	} {
		c2 := config.Default()
		c2.MITM.Domains = []string{"example.com"}
		c2.Experiments = map[string]config.FlagScope{config.FlagMITM: {Networks: []string{"br52"}}}
		change(c2)
		if got := mitmIfaces(c2, live); len(got) != 0 {
			t.Errorf("%s: redirected %v", name, got)
		}
	}
	Version = "v1.3.25"
	if got := mitmIfaces(cfg, live); len(got) != 0 {
		t.Errorf("a release redirected %v", got)
	}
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
