package config

import (
	"strings"
	"testing"
)

// Rules in version 2.2: an app block is off on a router, and rule lists are named in the text.
func TestHiss22(t *testing.T) {
	c := Default()
	c.RuleLists = []RuleList{{Name: "New", Domains: []string{"@rules 2.1", "new.example"}}, {Name: "Old", Domains: []string{"old.example", "session:s.example"}}, {Name: "Other", Domains: []string{"other.example"}}}
	for text, want := range map[string]string{
		"a.example":                                                         "a.example",
		"@place app {\napp('Slack')\n}":                                     NoSite,
		"@place app {\na.example -> drop\n}":                                "", // a mistake: it names no app
		"@place app {\napp('Slack') and a.example\n}\nb.example":            "b.example",
		"@place app {\napp('Slack') and a.example -> drop\n!app('Mail')\n}": NoSite,
		"use list \"New\"":                                                  "new.example",
		"use list \"Old\"\na.example":                                       "a.example old.example route[ttl=10m]:s.example",
		"use list \"New\"\nuse list \"Other\"":                              "new.example other.example",
		"use list \"Gone\"":                                                 "",
		"!a.example\nuse list \"Other\"":                                    "!a.example other.example",
		"if device('tv') {\nuse list \"Other\"\n}":                          "",
		"@place app {\nif app('Slack') {\na.example\n}\n}\nif app('Slack') {\nuse list \"Other\"\n}": "",
		"a.example -> cut":                                 NoSite,
		"on time(08:00) -> cut(a.example)":                 NoSite,
		"a.example -> drop, cut(b.example)":                "drop:a.example",
		"a.example -> drop(cut: false)":                    "drop:a.example",
		"a.example -> drop(cut: false)\nb.example -> drop": "", // the kernel has one set for both
		"a.example -> drop(cut: true)":                     "drop:a.example",
		"@place app {\napp('Slack') -> cut\n}\na.example":  "a.example",
	} {
		p := Policy{ID: 1, Name: "p", Domains: strings.Split("@rules 2.2\n"+text, "\n"), Lists: []string{"Other"}}
		rules, errs := c.CheckRules(p.Domains, p.Lists)
		if want == "" {
			if len(errs) == 0 {
				t.Errorf("%s: %q", text, rules)
			}
			continue
		}
		if got := strings.Join(rules, " "); got != want || len(errs) > 0 {
			t.Errorf("%s: %q %v", text, rules, errs)
		}
	}

	// "*" in the MITM rules stands for what the policy takes here.
	set, err := c.HissSet(Policy{Domains: []string{"@rules 2.2", "@place app {", "app('S') and a.example", "!(app('T') and b.example)", "}", "b.example"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Rules) != 1 {
		t.Error(len(set.Rules))
	}

	// The lists of a saved policy are those of its text.
	c.Policies = []Policy{{ID: 1, Name: "p", Domains: []string{"@rules 2.2", "use list \"Old\""}, Lists: []string{"Other"}}}
	c.Normalize()
	if got := c.Policies[0].Lists; len(got) != 1 || got[0] != "Old" {
		t.Error(got)
	}
	if got := c.RuleSource(c.Policies[0])["old.example"]; got != "list: Old" {
		t.Errorf("%q", got)
	}
}

// What ends open connections.
func TestHiss22Cut(t *testing.T) {
	for text, want := range map[string][2]bool{ // KeepsOpen, Ends
		"a.example -> drop":                                                               {},
		"a.example -> drop(cut: false)":                                                   {true, false},
		"a.example -> drop(cut: false)\nb.example":                                        {true, false},
		"time in 08:00..09:00 and a.example -> drop(cut: false)":                          {true, false},
		"var w = false\na.example -> set($w, true)\n$w and b.example -> drop(cut: false)": {true, false},
		"a.example\nconnected(a.example) and b.example -> drop(cut: false)":               {true, false},
		"a.example -> cut(b.example)":                                                     {false, true},
		"on time(08:00) -> cut(b.example)":                                                {false, true},
		"var x = false\na.example -> set($x, true)":                                       {},
	} {
		c := Default()
		c.Policies = []Policy{{ID: 1, Name: "p", Enabled: true, Domains: strings.Split("@rules 2.2\n"+text, "\n")}}
		c.Normalize()
		p := c.Runtime().Policies[0]
		if p.RulesMistake != "" || p.KeepsOpen != want[0] || p.Ends() != want[1] {
			t.Errorf("%s: %q keeps %v ends %v", text, p.RulesMistake, p.KeepsOpen, p.Ends())
		}
	}
}

// Both kinds of drop in one policy are a mistake, whose block ends what is open.
func TestHiss22Keeps(t *testing.T) {
	keep := RuleList{Name: "K", Domains: []string{"@rules 2.2", "k.example -> drop(cut: false)"}}
	for _, x := range []struct {
		text  string
		lists []RuleList
	}{
		{"@rules 2.2\na.example -> drop(cut: false)\nb.example -> drop", nil},
		{"@rules 2.2\nvar w = false\na.example -> set($w, true)\n$w and b.example -> drop\nc.example -> drop(cut: false)", nil},
		{"@rules 2.2\nvar w = false\na.example -> set($w, true)\n$w and b.example -> drop(cut: false)\nc.example -> drop", nil},
		{"@rules 2.1\na.example", []RuleList{keep, {Name: "V1", Domains: []string{"drop:v.example"}}}},
		{"@rules 2.1\na.example", []RuleList{keep, {Name: "V1", Domains: []string{"@rules 2.1", "v.example -> drop"}}}},
	} {
		c := Default()
		c.RuleLists = x.lists
		p := Policy{ID: 1, Name: "p", Enabled: true, Domains: strings.Split(x.text, "\n")}
		for _, l := range x.lists {
			p.Lists = append(p.Lists, l.Name)
		}
		c.Policies = []Policy{p}
		c.Normalize()
		if p := c.Runtime().Policies[0]; !strings.Contains(p.RulesMistake, "either all lines with drop") || p.KeepsOpen {
			t.Errorf("%s: %q keeps %v", x.text, p.RulesMistake, p.KeepsOpen)
		}
	}
	// Lists without drop go with it.
	c := Default()
	c.RuleLists = []RuleList{keep, {Name: "V1", Domains: []string{"v.example"}}}
	c.Policies = []Policy{{ID: 1, Name: "p", Enabled: true, Domains: []string{"@rules 2.1", "a.example"}, Lists: []string{"K", "V1"}}}
	c.Normalize()
	if p := c.Runtime().Policies[0]; p.RulesMistake != "" || !p.KeepsOpen || strings.Join(p.Domains, " ") != "a.example drop:k.example v.example" && len(p.Domains) != 3 {
		t.Errorf("%q %v %q", p.RulesMistake, p.KeepsOpen, p.Domains)
	}
}
