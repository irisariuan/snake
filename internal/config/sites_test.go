package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A file from before the policies had lists: only a policy whose connections
// the experiment got already takes lines over, once.
func TestShareSites(t *testing.T) {
	c := Default()
	p := func(name string, sniff bool, edit func(*Policy), domains ...string) {
		q := Policy{ID: len(c.Policies) + 1, Name: name, Enabled: true, Tunnels: []string{"wgc1"}, Domains: domains,
			Leak: Leak{SniffSNI: sniff, IPv6: IPv6Tunnel, WebRTC: WebRTCOff}}
		if edit != nil {
			edit(&q)
		}
		c.Policies = append(c.Policies, q)
	}
	c.RuleLists = []RuleList{{Name: "L", Domains: []string{"a.films.test"}}}
	p("films", true, nil, "films.test", "!shop.test", "# bank.test", "drop:bank.test")
	p("other", true, nil, "other.test")
	p("not by name", false, nil, "films.test")
	p("address", true, func(q *Policy) { q.CIDRs = []string{"203.0.113.0/24"} }, "films.test", "!shop.test")
	p("tag", true, func(q *Policy) { q.ClientTag = 3 }, "films.test")
	p("word", true, func(q *Policy) { q.Enabled = false }, "~film")
	p("list", true, func(q *Policy) { q.Lists = []string{"L"} }, "www.bank.test")
	p("own", true, func(q *Policy) { q.MITM = []string{"own.test"} }, "films.test")
	list := []string{"films.test", "bank.test", "!shop.test", "record:*;text:x", "drop:films.test/ads"}
	c.MITM.SiteRules, c.MITM.QuotedSites = slices.Clone(list), true
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	films, all := "films.test !shop.test record:*;text:x drop:films.test/ads", strings.Join(list, " ")
	want := []string{films, "", "", films, films, all, all, "own.test"}
	for range 2 {
		if c, err = Load(path); err != nil {
			t.Fatal(err)
		}
		c.Normalize()
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		for i, w := range want {
			if got := strings.Join(c.Policies[i].MITM, " "); got != w {
				t.Errorf("%s: %q, want %q", c.Policies[i].Name, got, w)
			}
		}
		if strings.Join(c.MITM.SiteRules, " ") != all || !c.MITM.PerPolicy {
			t.Errorf("the list for the rest: %+v", c.MITM)
		}
		// What the person takes out later stays out.
		c.Policies[0].MITM, want[0] = nil, ""
		if err := Save(path, c); err != nil {
			t.Fatal(err)
		}
	}
	// What the old field took for a name with all below it still is one.
	if err := os.WriteFile(path, []byte(`{"mitm":{"domains":["*","!*.Bank.test"]},"policies":[{"id":1,"domains":["www.bank.test"],"leak":{"sniff_sni":true}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if o, err := Load(path); err != nil || strings.Join(o.Policies[0].MITM, " ") != "* !bank.test" {
		t.Errorf("%+v %v", o, err)
	}
	// Without a proxy by name, only sites that a rule leads elsewhere count.
	if err := os.WriteFile(path, []byte(`{"mitm":{"domains":["old.test","other.test"]},"policies":[{"id":1,"domains":["other.test","redirect:old.test;to:new.test"]},{"id":2,"domains":["other.test"]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if o, err := Load(path); err != nil || strings.Join(o.Policies[0].MITM, " ") != "old.test" || o.Policies[1].MITM != nil {
		t.Errorf("%+v %v", o, err)
	}
	// A list that opens nothing is shared with nobody, and says nothing when
	// it is empty.
	c.MITM = MITM{Domains: []string{"!films.test"}}
	c.Policies[7].MITM = nil
	c.Normalize()
	if c.Policies[0].MITM != nil || !c.MITM.PerPolicy {
		t.Errorf("%+v %+v", c.Policies[0].MITM, c.MITM)
	}
	if c = Default(); c.MITM.PerPolicy {
		t.Error("set without a list")
	}
}

func TestPolicySites(t *testing.T) {
	c := Default()
	c.Policies = []Policy{{Name: "p", Enabled: true, Tunnels: []string{"wgc1"}, Domains: []string{"a.example"}, MITM: []string{" a.example ", "", "# why", "!~bank"}}}
	c.Normalize()
	c.Policies[0].Leak.IPv6, c.Policies[0].Leak.WebRTC = IPv6Tunnel, WebRTCOff
	if err := c.Validate(); err != nil || strings.Join(c.Policies[0].MITM, "|") != "a.example|# why|!~bank" || !c.Intercepts() {
		t.Fatalf("%v %q", err, c.Policies[0].MITM)
	}
	c.Policies[0].Enabled = false
	if c.Intercepts() {
		t.Error("a policy that is off opens sites")
	}
	for line, want := range map[string]string{"!*": "every site", `drop[app="name:x"]:a.example`: ErrSiteApp.Error(), "session:a.example": "policy p: interception rules",
		"extension:a.example;run:x": ErrExtension, "!Extension[in=": ErrExtension} {
		c.Policies[0].MITM = []string{line}
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", line, err)
		}
	}
	for _, l := range []string{"extension:a.example;run:x", "extension:a.example"} {
		if _, _, err := (MITM{SiteRules: []string{"b.example", l}}).foldSites(); err == nil || err.Error() != ErrExtension {
			t.Errorf("%q: %v", l, err)
		}
	}
	// Names that rules do not take keep their meaning.
	if got := (MITM{Domains: []string{"*", "!192.0.2.1", "b.example"}}).SiteLines(); strings.Join(got, " ") != `* !re:(^|\.)192\.0\.2\.1$ b.example` {
		t.Errorf("%q", got)
	}
}
