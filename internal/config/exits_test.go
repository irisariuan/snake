package config

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func withExits(t *testing.T) *Config {
	c := Default()
	way := Policy{Tunnels: []string{"WGC1", "ovpnc2"}, KillSwitch: true, ExpectedCountry: "jp", Leak: DefaultLeak()}
	c.Exits = []Exit{ExitFrom("e1", " Japan ", way), ExitFrom("e2", "Spare", Policy{Tunnels: []string{"wgc3"}, Leak: DefaultLeak()})}
	c.Policies = []Policy{
		{Name: "A", Enabled: true, Exit: "e1", Domains: []string{"example.com"}},
		{Name: "B", Enabled: true, Exit: "e1", Domains: []string{"example.net"}, ClientTag: ClientTags[0], ClientTunnels: []ClientTunnel{{Tunnel: "ovpnc2"}}},
		{Name: "C", Enabled: true, Tunnels: []string{"wgc2"}, Domains: []string{"example.org"}, Leak: DefaultLeak()},
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c
}

func copyOf(t *testing.T, c *Config) *Config {
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	out := &Config{}
	if err := json.Unmarshal(b, out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestExits(t *testing.T) {
	was := withExits(t)
	for _, p := range was.Policies[:2] {
		if !slices.Equal(p.Tunnels, []string{"wgc1", "ovpnc2"}) || !p.KillSwitch || p.ExpectedCountry != "JP" {
			t.Errorf("%s has not what its exit says: %+v", p.Name, p)
		}
	}
	if b := was.Policies[1]; len(b.ClientTunnels) != 1 {
		t.Errorf("a tunnel of the exit that devices may pick is gone: %+v", b.ClientTunnels)
	}
	if c := was.Policies[2]; c.Exit != "" || !slices.Equal(c.Tunnels, []string{"wgc2"}) {
		t.Errorf("C changed: %+v", c)
	}

	// The exit changes: so do its policies.
	c := copyOf(t, was)
	c.Exits[0].Tunnels = []string{"wgc4"}
	c.NormalizeAfter(was)
	for _, p := range c.Policies[:2] {
		if p.Exit != "e1" || !slices.Equal(p.Tunnels, []string{"wgc4"}) {
			t.Errorf("%s did not follow its exit: %q %v", p.Name, p.Exit, p.Tunnels)
		}
	}
	if n := len(c.Policies[1].ClientTunnels); n != 0 {
		t.Errorf("%d tunnels to pick that the policy does not have", n)
	}

	// Another exit is chosen for a policy.
	c = copyOf(t, was)
	c.Policies[0].Exit = "e2"
	c.NormalizeAfter(was)
	if p := c.Policies[0]; p.Exit != "e2" || p.KillSwitch || !slices.Equal(p.Tunnels, []string{"wgc3"}) {
		t.Errorf("A did not take its new exit: %+v", p)
	}

	// Something that knows no exits changes one policy's protection: what it
	// says counts, for that policy only.
	c = copyOf(t, was)
	c.Policies[0].Leak.BlockQUIC = !c.Policies[0].Leak.BlockQUIC
	c.NormalizeAfter(was)
	if p := c.Policies[0]; p.Exit != "" || p.Leak.BlockQUIC == was.Policies[0].Leak.BlockQUIC || !p.KillSwitch {
		t.Errorf("the change of A is lost: %+v", p)
	}
	if c.Policies[1].Exit != "e1" {
		t.Error("B lost its exit")
	}

	// The exit goes, or an older version saves without exits: the policies stay
	// protected as they were.
	c = copyOf(t, was)
	c.Exits = nil
	c.NormalizeAfter(was)
	if p := c.Policies[0]; p.Exit != "" || !p.KillSwitch || !slices.Equal(p.Tunnels, was.Policies[0].Tunnels) || p.Leak != was.Policies[0].Leak {
		t.Errorf("A lost its way: %+v", p)
	}
}

func TestValidateExits(t *testing.T) {
	for want, change := range map[string]func(c *Config){
		"two exits are called":                func(c *Config) { c.Exits[1].Name = "japan" },
		"used twice":                          func(c *Config) { c.Exits[1].ID = "e1" },
		"the exit \"Spare\": at least one":    func(c *Config) { c.Exits[1].Tunnels = nil },
		"the exit \"Spare\": tunnel \"wgx1\"": func(c *Config) { c.Exits[1].Tunnels = []string{"wgx1"} },
		"the exit \"Spare\": ipv6 mode":       func(c *Config) { c.Exits[1].Leak.IPv6 = "maybe" },
		"exit name \"\" invalid (1-40":        func(c *Config) { c.Exits[1].Name = "" },
	} {
		c := withExits(t)
		change(c)
		c.Normalize()
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
}

// Exits written by hand need not say everything, as policies need not.
func TestExitDefaults(t *testing.T) {
	c := Default()
	c.Exits = []Exit{{ID: "e1", Name: "X", Tunnels: []string{"wgc1"}}}
	c.Policies = []Policy{{Name: "A", Exit: "e1", Domains: []string{"a.example"}}}
	c.ApplyDefaults()
	c.Normalize()
	if err := c.Validate(); err != nil || c.Exits[0].Leak.IPv6 != IPv6Tunnel || c.Policies[0].Leak != c.Exits[0].Leak {
		t.Error(err, c.Exits, c.Policies)
	}
}
