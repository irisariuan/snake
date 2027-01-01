package config

import (
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Rules that an older Snake took and this one finds a mistake in do not keep the
// settings from being used or changed: the policy blocks, and only what is new has to
// be right.
func TestKeepsRefusedHiss(t *testing.T) {
	list := func(name, rules string) RuleList { return RuleList{Name: name, Domains: []string{"@rules 2", rules}} }
	tab := func(c *Config, rules string) *Config { c.Policies[0].MITM = []string{"@rules 2", rules}; return c }
	for name, x := range map[string]struct {
		was, now *Config
		ok       bool
	}{
		"rules":                    {hissConfig("a.example -> dorp"), hissConfig("a.example -> dorp"), true},
		"rules the router lacks":   {hissConfig("a.example and port == 443 -> drop"), hissConfig("a.example and port == 443 -> drop"), true},
		"tab":                      {tab(hissConfig("a.example"), "a.example -> dorp"), tab(hissConfig("b.example"), "a.example -> dorp"), true},
		"list":                     {hissConfig("a.example", list("l", "b.example -> dorp")), hissConfig("c.example", list("l", "b.example -> dorp")), true},
		"the policy, not its list": {hissConfig("a.example -> dorp", list("l", "b.example -> dorp")), hissConfig("a.example", list("l", "b.example -> dorp")), true},
		"the list, not the policy": {hissConfig("a.example -> dorp", list("l", "b.example -> dorp")), hissConfig("a.example -> dorp", list("l", "b.example")), true},
		"new rules":                {hissConfig("a.example"), hissConfig("a.example -> dorp"), false},
		"another mistake":          {hissConfig("a.example -> dorp"), hissConfig("a.example -> dorp\nb.example -> dorp"), false},
		"from the rules to the tab": {hissConfig("a.example and port == 443 -> drop"),
			tab(hissConfig("a.example and port == 443 -> drop"), "a.example and port == 443 -> drop"), false},
	} {
		if x.was.Policies[0].Name = "p"; x.now.Validate() == nil {
			t.Errorf("%s: taken as new", name)
		}
		if err := x.now.ValidateAfter(x.was); (err == nil) != x.ok {
			t.Errorf("%s: %v", name, err)
		}
		if err := x.now.ValidateSaved(); err != nil {
			t.Errorf("%s: saved: %v", name, err)
		}
	}
	c := hissConfig("a.example -> dorp", list("l", "b.example"), RuleList{Name: "old", Domains: []string{"c.example"}})
	p := c.Runtime().Policies[0]
	if !slices.Equal(p.Domains, blockAll) || len(p.Lists)+len(p.CIDRs)+len(p.ASNs) > 0 || p.RulesMistake == "" || p.TabMistake != "" {
		t.Errorf("%+v", p)
	}
	if errs := compileErrs(blockAll); len(errs) > 0 {
		t.Error(errs)
	}
	blocked := func(ip string) bool {
		return slices.ContainsFunc(blockAll, func(r string) bool {
			n, err := netip.ParsePrefix(strings.TrimPrefix(r, "drop:cidr:"))
			return err == nil && n.Contains(netip.MustParseAddr(ip))
		})
	}
	for ip, want := range map[string]bool{"1.1.1.1": true, "9.255.255.255": true, "11.0.0.0": true, "126.1.2.3": true, "172.32.0.1": true, "193.0.0.1": true,
		"223.255.255.255": true, "2606:4700::1": true, "64:ff9b::1": true,
		"192.168.1.1": false, "10.8.0.2": false, "172.16.0.1": false, "127.0.0.1": false, "224.0.0.251": false, "fd00::1": false, "fe80::1": false} {
		if blocked(ip) != want {
			t.Errorf("%s: blocked is %v", ip, !want)
		}
	}
	p = tab(hissConfig("a.example"), "a.example -> dorp").Runtime().Policies[0]
	if p.RulesMistake != "" || p.TabMistake == "" || !slices.Equal(p.Domains, []string{"a.example"}) {
		t.Errorf("%+v", p)
	}
	// Other mistakes still count.
	c.Policies[0].Name = "?"
	if c.ValidateSaved() == nil || c.ValidateAfter(c) == nil {
		t.Error("a wrong name is taken")
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := Save(path, hissConfig("a.example -> dorp")); err != nil {
		t.Fatal(err)
	}
	if c, err := Load(path); err != nil || c.ValidateSaved() != nil || !strings.Contains(c.Policies[0].Domains[1], "dorp") {
		t.Error(err)
	}
}
