package engine

import (
	"net/netip"
	"testing"

	"github.com/irisariuan/snakey-protocol/snakey/pass"

	"github.com/irisariuan/snake/internal/config"
)

func TestWholeWay(t *testing.T) {
	const dev = "10.99.0.2"
	all := config.Policy{ID: 1, Enabled: true, Devices: []string{dev}}
	with := func(f func(*config.Policy)) config.Policy {
		p := config.Policy{ID: 2, Enabled: true}
		f(&p)
		return p
	}
	sites := with(func(p *config.Policy) { p.Domains = []string{"example.com"} })
	drops := with(func(p *config.Policy) { p.Domains = []string{"drop:example.com"} })
	listed := all
	listed.MITM = []string{"example.com"}
	was := Version
	Version = "v2.0.0-exp.1"
	defer func() { Version = was }()
	for name, c := range map[string]struct {
		ps   []config.Policy
		s    config.Settings
		m    bool // interception is on
		want pass.Why
	}{
		"nothing":                       {want: pass.WhyLast},
		"everything":                    {ps: []config.Policy{all}},
		"by network and group":          {ps: []config.Policy{with(func(p *config.Policy) { p.Devices = []string{"group:g"} })}},
		"another device":                {ps: []config.Policy{with(func(p *config.Policy) { p.Devices = []string{"10.99.0.3", "AA:BB:CC:DD:EE:FF"} })}, want: pass.WhyLast},
		"left out":                      {ps: []config.Policy{with(func(p *config.Policy) { p.Devices, p.ExcludeDevices = []string{"10.99.0.0/24"}, []string{dev} })}, want: pass.WhyLast},
		"off":                           {ps: []config.Policy{with(func(p *config.Policy) { p.Devices, p.Enabled = []string{dev}, false })}, want: pass.WhyLast},
		"only sites":                    {ps: []config.Policy{sites}, want: pass.WhyMixed},
		"sites first":                   {ps: []config.Policy{sites, all}, want: pass.WhyMixed},
		"sites after, never reached":    {ps: []config.Policy{all, sites}},
		"sites blocked":                 {ps: []config.Policy{all, drops}, want: pass.WhyMixed},
		"only blocked sites":            {ps: []config.Policy{drops}, want: pass.WhyMixed},
		"apps choose, not the router":   {ps: []config.Policy{with(func(p *config.Policy) { p.ClientTag = 3 }), all}},
		"leak protection of the policy": {ps: []config.Policy{with(func(p *config.Policy) { p.Devices, p.Leak = []string{dev}, config.DefaultLeak() })}},
		"content rules":                 {ps: []config.Policy{all, with(func(p *config.Policy) { p.Content = []config.ContentRule{{}} })}, want: pass.WhyMixed},
		"sites to intercept":            {ps: []config.Policy{listed}, m: true, want: pass.WhyMixed},
		"sites, but no experiment":      {ps: []config.Policy{listed}},
		"a tunnel apps may pick":        {ps: []config.Policy{with(func(p *config.Policy) { p.ChoiceOf, p.Devices = 1, []string{dev} }), all}},
		"DoH blocked for everybody":     {ps: []config.Policy{all}, s: config.Settings{BlockDoH: config.BlockAlways}, want: pass.WhyMixed},
	} {
		cfg := &config.Config{Policies: c.ps, Settings: c.s, Groups: []config.Group{{Name: "g", MACs: []string{"10.99.0.0/24"}}}}
		if c.m {
			cfg.Experiments = map[string]config.FlagScope{config.FlagMITM: {Policies: []int{1}}}
		}
		if p, why := wholeWay(cfg, netip.MustParseAddr(dev)); why != c.want || why == "" && p.ID == 0 {
			t.Errorf("%s: %q, want %q", name, why, c.want)
		}
	}
}

func TestClientPath(t *testing.T) {
	e := syncEngine(t)
	ask := func() ClientPath {
		t.Helper()
		p, err := e.ClientPath(t.Context(), 1)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if p := ask(); p.Tunnel != "wgc1" || p.Kind != "wireguard" || p.Why != PathOther {
		t.Errorf("%+v", p)
	}
	connected(e, 1e12)
	e.decide()
	if p := ask(); p.Tunnel != "skx1" || p.Kind != "snakey" || p.Why != PathDown || p.Servers != nil {
		t.Errorf("%+v", p)
	}
	changeRuntime(e, func(rt *config.Config) { rt.Policies[0].Devices = []string{"AA:BB:CC:DD:EE:FF"} })
	if p := ask(); p.Why != PathDevices {
		t.Errorf("%+v", p)
	}
	if _, err := e.ClientPath(t.Context(), 9); err == nil {
		t.Error("a policy that is not offered")
	}
}
