package config

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func hissConfig(rules string, lists ...RuleList) *Config {
	c := Default()
	p := Policy{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"wgc1"}, Domains: strings.Split("@rules 2\n"+rules, "\n"), Leak: Leak{IPv6: IPv6Tunnel, WebRTC: WebRTCOff}}
	for _, l := range lists {
		p.Lists = append(p.Lists, l.Name)
	}
	c.RuleLists, c.Policies = lists, []Policy{p}
	c.Normalize()
	return c
}

// Rules in version 2 stay as they were written, and the router works with what
// they say in version 1.
func TestHissPolicy(t *testing.T) {
	v1 := RuleList{Name: "Old", Domains: []string{"old.example", "drop:ads.example"}, CIDRs: []string{"203.0.113.0/24"}, ASNs: []int{64500}}
	v2 := RuleList{Name: "New", Domains: []string{"@rules 2", "new.example"}}
	text := "const ads = ads.example\n\n  # ours\n!ok.example\n$ads -> drop\n$ads -> drop\nAS13335\n192.0.2.0/24 -> route\n198.51.100.7 -> redirect(1.1.1.1)"
	c := hissConfig(text+"\r\n\n", v1, v2)
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.Policies[0].Domains, "\n"); got != "@rules 2\n"+text {
		t.Errorf("saved as %q", got)
	}
	p := c.Runtime().Policies[0]
	want := "!ok.example drop:ads.example redirect:cidr:198.51.100.7;to:1.1.1.1 new.example old.example"
	if got := strings.Join(p.Domains, " "); got != want {
		t.Errorf("rules %s, want %s", got, want)
	}
	if fmt.Sprint(p.ASNs, p.CIDRs) != "[13335 64500] [192.0.2.0/24 203.0.113.0/24 198.51.100.7/32]" {
		t.Error(p.ASNs, p.CIDRs)
	}
	if !p.HasDomains() || !p.HasDrops() || p.TagOnly() {
		t.Error("what the policy does is not seen")
	}
	from := c.RuleSource(c.Policies[0])
	for r, w := range map[string]string{"!ok.example": "policy", "new.example": "list: New", "old.example": "list: Old"} {
		if from[r] != w {
			t.Errorf("%s is from %q, want %q", r, from[r], w)
		}
	}
	again := *c
	again.Normalize()
	if !slices.Equal(again.Policies[0].Domains, c.Policies[0].Domains) {
		t.Error("another save changes the rules")
	}
}

func TestHissErrors(t *testing.T) {
	list := func(name string, lines ...string) RuleList { return RuleList{Name: name, Domains: lines} }
	for rules, want := range map[string]string{
		"a.example\nb.example ->":                        "policy p: line 3: ",
		"a.example\n\nc.example and port == 443 -> drop": "policy p: line 4: a router takes and blocks by address, so a rule cannot ask for the port",
		"192.168.1.2 -> redirect(1.1.1.1)":               "policy p: line 2: on the router a redirect from an address works between internet",
		"a.example -> route(for: 1h, share: \"nobody\")": "policy p: share=nobody: no device group",
		"*": "policy p: line 2: ",
		"on time(22:00) -> turn_off(\"p\")\na.example":                      "",
		"on time(22:00) -> turn_on(\"q\")":                                  "",
		"a.example\nb.example and port == 443 and time > 08:00 -> drop":     "policy p: line 3: ",
		"time in 22:00..07:00 -> drop":                                      "names the sites",
		"# nothing":                                                         "policy p: needs at least one domain",
		"connected(a.example) and b.example -> route\na.example\nc.example": "",
		"connected(old.example) and b.example -> route":                     "needs", // no line of its own
		"extension(\"pick\") == \"work\" -> route\n!bank.example":           "",
	} {
		err := hissConfig(rules).Validate()
		if want == "" && err != nil || want != "" && (err == nil || want != "needs" && !strings.Contains(err.Error(), want)) {
			t.Errorf("%q: %v, want %q", rules, err, want)
		}
	}
	for _, x := range []struct {
		list RuleList
		want string
	}{
		{list("L", "@rules 2", "a.example", "b.example and port == 1 -> drop"), "rule list L: line 4: a router takes and blocks by address, so a rule cannot ask for the port"}, // with the line that has its name
		{list("L", "@rules 2", "a.example", "", "c.example ->"), "rule list L: line 5: "},
		{list("L", "@rules 2", "a.example -> redirect(b.example)"), "rule list L: line 3: "},
		{list("L", "@rules 2", `extension("x") -> route`), "rule list L: line 3: "},
		{RuleList{Name: "L", Domains: []string{"@rules 2", "a.example"}, ASNs: []int{1}}, "rule list L: in version 2 addresses"},
	} {
		if err := hissConfig("x.example", x.list).Validate(); err == nil || !strings.Contains(err.Error(), x.want) || strings.Count(err.Error(), "rule list L") != 1 {
			t.Errorf("%v: %v, want %s", x.list, err, x.want)
		}
	}
	c := hissConfig("a.example", list("L", "@rules 2", "b.example"))
	c.Policies[0].Domains = []string{"a.example"}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "change the policy to version 2 first") {
		t.Error(err)
	}
	c = hissConfig("a.example")
	c.Policies[0].CIDRs = []string{"192.0.2.0/24"}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "stand among the rules") {
		t.Error(err)
	}
}

// What was before decides together with the lists in version 1: they are looked at
// as one then.
func TestHissWithOldSessions(t *testing.T) {
	plain := RuleList{Name: "Old", Domains: []string{"a.example"}}
	c := hissConfig("connected(a.example) and b.example -> route(for: 1h)", plain)
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	got := c.Expand(c.Policies[0]).Domains
	if len(got) != 2 || !slices.Contains(got, "a.example") {
		t.Error(got)
	}
	// A block goes before what a list routes for a time.
	c = hissConfig("on lookup(b.example) -> drop(for: 1h)\nx.example", RuleList{Name: "Old", Domains: []string{"session[ttl=1h]:b.example"}})
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "end this block too early") {
		t.Error(err)
	}
	c = hissConfig("x.example", RuleList{Name: "Old", Domains: []string{"session[ttl=1h]:b.example"}})
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := c.Expand(c.Policies[0]).Domains; len(got) != 2 || got[0] != "x.example" || got[1] != "route[ttl=1h]:b.example" {
		t.Error(got)
	}
}

// Only what is in use stays in memory.
func TestHissKept(t *testing.T) {
	c := hissConfig("a.example", RuleList{Name: "L", Domains: []string{"@rules 2", "connected(a.example) and b.example -> route", "a.example"}})
	c.Runtime()
	for i := range 40 {
		o := hissConfig(fmt.Sprintf("x%d.example", i))
		if err := o.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(lately.made); n > 1+2+8 {
		t.Errorf("%d are kept", n)
	}
	h := c.carry(c.Policies[0])
	if c.Runtime(); len(lately.made) != 1 || c.carry(c.Policies[0]) != h {
		t.Errorf("%d are kept, or what is in use was made again", len(lately.made))
	}
	if n := len(lately.made); n != 1 {
		t.Error(n)
	}
	if _, errs := c.CheckRules([]string{"@rules 2", "y.example"}, []string{"L"}); len(errs) > 0 || len(lately.made) != 1 {
		t.Error("a check is kept", errs)
	}
}

// With many policies too: what was checked is what is used then. A list that needs a
// line of its policy can outlive it.
func TestHissKeptOfMany(t *testing.T) {
	l := RuleList{Name: "L", Domains: []string{"@rules 2", "connected(a.example) and b.example -> route"}}
	for round := range 3 {
		c := hissConfig("a.example", l)
		for i := range 20 {
			p := c.Policies[0]
			p.ID, p.Name, p.Domains = i+2, fmt.Sprint("q", i), []string{"@rules 2", "a.example", fmt.Sprintf("x%d-%d.example", round, i)}
			c.Policies = append(c.Policies, p)
		}
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		h := c.carry(c.Policies[1])
		if c.Runtime(); len(lately.made) != 21 || c.carry(c.Policies[1]) != h {
			t.Errorf("%d are kept", len(lately.made))
		}
		if c.Policies = nil; c.Validate() != nil {
			t.Error("the list cannot be there alone")
		}
	}
}

// A long list in version 1 is used as it is, and one in version 2 is translated once.
func TestHissLongLists(t *testing.T) {
	old, now := RuleList{Name: "Old"}, RuleList{Name: "New", Domains: []string{"@rules 2"}}
	for i := range 20000 {
		old.Domains = append(old.Domains, fmt.Sprintf("a%d.example", i))
		now.Domains = append(now.Domains, fmt.Sprintf("b%d.example -> drop", i))
	}
	c := hissConfig("x.example", old, now)
	for range 2 {
		began := time.Now()
		if n := len(c.Expand(c.Policies[0]).Domains); n != 40001 {
			t.Fatal(n)
		}
		t.Log(time.Since(began))
	}
}
