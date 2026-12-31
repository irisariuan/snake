package config

import (
	"encoding/json"
	"fmt"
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
	if o, err := Load(path); err != nil || strings.Join(o.Policies[0].MITM, " ") != "** !bank.test" {
		t.Errorf("%+v %v", o, err)
	}
	// A policy that also takes connections by address: those were left alone,
	// so a line for more than the policy's names becomes these names.
	for _, x := range []struct{ policy, want string }{
		{`"domains":["films.test"]`, "** !bank.test"},
		{`"domains":["films.test","!no.films.test","drop:ads.test"],"cidrs":["203.0.113.0/24"]`, "films.test !bank.test !no.films.test"},
		{`"domains":["films.test","www.video.test","=video.test","a.www.video.test"],"asns":[64500]`, "films.test www.video.test =video.test a.www.video.test !bank.test"},
		{`"domains":["test.example","live.video.test","# note"],"client_tag":3`, "test.example live.video.test !bank.test"},
		{`"domains":["~film","*.cdn.test","/^a[0-9]\\.test$/"],"cidrs":["203.0.113.0/24"]`, `~film *.cdn.test re:^a[0-9]\.test$ !bank.test`},
		{`"domains":["session:films.test"]`, "films.test !bank.test"},
		{`"domains":["films.test"],"lists":["L"]`, "films.test !bank.test"},
	} {
		if err := os.WriteFile(path, []byte(`{"mitm":{"domains":["*","video.test","!bank.test"]},"rule_lists":[{"name":"L","cidrs":["203.0.113.0/24"]}],"policies":[{"id":1,`+x.policy+`,"leak":{"sniff_sni":true}}]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if o, err := Load(path); err != nil || strings.Join(o.Policies[0].MITM, " ") != x.want {
			t.Errorf("%s: %+v %v", x.policy, o.Policies[0].MITM, err)
		}
	}
	// So does a policy that takes its sites by looked-up address, without a
	// proxy by name: only what its redirect: rules lead elsewhere counted.
	if got := Default().linesFor(Policy{Domains: []string{"films.test", "redirect:old.test;to:new.test"}}, []string{"*"}); strings.Join(got, " ") != "old.test" {
		t.Errorf("%q", got)
	}
	// More names than a list may have: none, and the settings still load.
	many := Policy{CIDRs: []string{"203.0.113.0/24"}, Leak: Leak{SniffSNI: true}}
	for i := range 10001 {
		many.Domains = append(many.Domains, fmt.Sprintf("a%d.test", i))
	}
	if got := Default().linesFor(many, []string{"*"}); got != nil {
		t.Errorf("%d lines", len(got))
	}
	// Names only: those of sites that a pattern with a fixed end or an address
	// rule cannot take stay out.
	for _, x := range [][3]string{
		{"*.cdn.test", "bank.test a.cdn.test", "a.cdn.test"},
		{"*.a.cdn.test", "cdn.test", "*.a.cdn.test"},
		{"redirect:203.0.113.9;to:new.test films.test", "bank.test films.test", "films.test"},
		{"~film", "bank.test", "bank.test"},
		{"films.test !/^www[.;]films/", "*", ""}, // no line can leave that out
	} {
		if got := Default().linesFor(Policy{Domains: strings.Fields(x[0]), ClientTag: 3, Leak: Leak{SniffSNI: true}}, strings.Fields(x[1])); strings.Join(got, " ") != x[2] {
			t.Errorf("%s: %q, want %q", x[0], got, x[2])
		}
	}
	// An older list could be of any length: the settings load all the same.
	long := []string{"*"}
	for _, d := range many.Domains {
		long = append(long, strings.TrimSpace(d))
	}
	for list, want := range map[int]string{0: "**", 1: "a7.test"} {
		o := Default()
		o.MITM.Domains = long[list:]
		o.Policies = []Policy{{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"wgc1"}, Domains: []string{"a7.test"},
			Leak: Leak{SniffSNI: true, IPv6: IPv6Tunnel, WebRTC: WebRTCOff}}, {ID: 2, Name: "w", Enabled: true, Tunnels: []string{"wgc1"}, Domains: []string{"~a"},
			Leak: Leak{SniffSNI: true, IPv6: IPv6Tunnel, WebRTC: WebRTCOff}}}
		o.shareSites()
		if got := strings.Join(o.Policies[0].MITM, " "); got != want {
			t.Errorf("%q, want %q", got, want)
		}
		for _, p := range o.Policies {
			if err := checkSiteLines(p.MITM); err != nil {
				t.Errorf("policy %s: %v", p.Name, err)
			}
		}
	}
	// Commands for sites that such a policy does not name stay out.
	if got := Default().linesFor(Policy{Domains: []string{"films.test"}, ASNs: []int{64500}, Leak: Leak{SniffSNI: true}},
		[]string{"films.test", "drop:bank.test/x", "drop:films.test/ads", "record:*;text:x"}); strings.Join(got, " ") != "films.test drop:films.test/ads record:*;text:x" {
		t.Errorf("%q", got)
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
		"extension:a.example": "run:", "!Extension[in=": "policy p"} {
		c.Policies[0].MITM = []string{line}
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", line, err)
		}
	}
	// Names that rules do not take keep their meaning.
	if got := (MITM{Domains: []string{"*", "!192.0.2.1", "b.example"}}).SiteLines(); strings.Join(got, " ") != `** !re:(^|\.)192\.0\.2\.1$ b.example` {
		t.Errorf("%q", got)
	}
}
