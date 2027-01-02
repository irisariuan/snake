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
		// Not yet, and never read as something else.
		"a.example -> cut":                                "",
		"a.example -> drop, cut(b.example)":               "",
		"a.example -> drop(cut: false)":                   "",
		"a.example -> drop(cut: true)":                    "drop:a.example",
		"@place app {\napp('Slack') -> cut\n}\na.example": "a.example",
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

	// A list that no policy uses keeps nobody from saving.
	if errs := checkHissList(RuleList{Name: "L", Domains: []string{"@rules 2.2", "a.example -> cut"}}); len(errs) > 0 {
		t.Error(errs)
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
