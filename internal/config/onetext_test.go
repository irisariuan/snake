package config

import (
	"slices"
	"strings"
	"testing"
)

const listWithMITM = "@rules 2.1\nads.example -> drop\n@place mitm {\n  list.example/x -> drop\n}"

func lines(s string) []string { return strings.Split(s, "\n") }

func TestOneText(t *testing.T) {
	c := hissConfig("")
	c.RuleLists = []RuleList{{Name: "L", Domains: lines(listWithMITM)}}
	p := &c.Policies[0]
	p.Domains = lines("@rules 2.1\na.example\n@place mitm {\n  *.a.example/x -> drop\n}")
	p.Lists = []string{"L"}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if !c.InterceptsFor(*p) || !c.MITM.PerPolicy {
		t.Error("the policy's own text opens nothing")
	}
	// Those of the list wait.
	q := c.Runtime().Policies[0]
	if len(q.MITMTexts) != 1 || !strings.Contains(q.MITMTexts[0], "*.a.example") || len(q.StarTexts.All) != 2 || q.TabMistake != "" {
		t.Errorf("%q %q %s", q.MITMTexts, q.StarTexts, q.TabMistake)
	}
	if !slices.Contains(q.Domains, "a.example") || !slices.ContainsFunc(q.Domains, func(r string) bool { return strings.Contains(r, "ads.example") }) || slices.ContainsFunc(q.Domains, func(r string) bool { return strings.Contains(r, "list.example") }) {
		t.Errorf("rules: %q", q.Domains)
	}
	w := c.WaitingFor("L")
	if len(w) != 1 || w[0].Policy != p.ID || w[0].Mark == "" {
		t.Fatal(w)
	}
	// Nothing but a yes to what was seen brings them in.
	p.ListMarks = []string{"other"}
	c.Normalize()
	if len(p.ListMarks) > 0 || c.TakeListMITM("L", "other", p.ID) == nil || c.TakeListMITM("No", w[0].Mark, p.ID) == nil || c.TakeListMITM("L", w[0].Mark, 77) == nil {
		t.Error("taken", p.ListMarks)
	}
	before := c.TabRules(*p)
	if err := c.TakeListMITM("L", w[0].Mark, p.ID); err != nil {
		t.Fatal(err)
	}
	c.Normalize()
	if q = c.Runtime().Policies[0]; len(q.MITMTexts) != 2 || len(c.WaitingFor("L")) > 0 || before == c.TabRules(*p) {
		t.Errorf("after a yes: %q", q.MITMTexts)
	}
	// A new name or comment is no change, another rule is.
	c.RuleLists[0].Name, p.Lists = "M", []string{"M"}
	c.RuleLists[0].Domains = lines(strings.Replace(listWithMITM, "drop\n}", "drop # why\n}", 1))
	c.Normalize()
	if len(c.Runtime().Policies[0].MITMTexts) != 2 {
		t.Error("a comment took the yes away")
	}
	c.RuleLists[0].Domains = lines(strings.Replace(listWithMITM, "/x", "/y", 1))
	c.Normalize()
	if len(c.Runtime().Policies[0].MITMTexts) != 1 || len(p.ListMarks) > 0 {
		t.Error("other rules are used without a yes")
	}
	// Only the list has some.
	p.Domains = lines("@rules 2.1\na.example")
	if c.InterceptsFor(*p) || c.Runtime().Policies[0].MITMTexts != nil {
		t.Error("opens sites")
	}
}

func TestOneTextErrors(t *testing.T) {
	block := func(rule string) string { return "@rules 2.1\na.example\n@place mitm {\n" + rule + "\n}" }
	for _, x := range []struct{ rules, tab, list, want string }{
		{block("b.example/x -> drop"), "@rules 2\na.example", "", "has one text"},
		{"@rules 2.1\na.example", "a.example", "", "has one text"},
		{"@rules 2\na.example", "@rules 2.1\n@place mitm\na.example", "", "has one text"},
		{block("b.example -> route"), "", "", "line 4: "},
		{block("b.example and port == 1 -> drop"), "", "", "line 4: do not ask for the port"},
		{"@rules 2.1\na.example", "", block("b.example and app('x') -> drop"), "rule list L: line 5: the router does not know which app"},
		{"a.example", "", block("b.example and app('x') -> drop"), "rule list L: line 5: the router does not know which app"},
	} {
		c := hissConfig("")
		p := &c.Policies[0]
		p.Domains = lines(x.rules)
		if x.tab != "" {
			p.MITM = lines(x.tab)
		}
		if x.list != "" {
			c.RuleLists = []RuleList{{Name: "L", Domains: lines(x.list)}}
			if IsHiss(p.Domains) {
				p.Lists = []string{"L"}
			}
		}
		err := c.Validate()
		if err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%q %q: %v", x.rules, x.list, err)
			continue
		}
		if strings.Count(err.Error(), x.want) > 1 {
			t.Errorf("told twice: %v", err)
		}
		// Saved settings with it are used, but the text with the mistake opens nothing.
		if err := c.ValidateSaved(); err != nil {
			t.Error(err)
		}
		if !strings.Contains(x.want, "one text") {
			if err := c.ValidateSaved(); err != nil {
				t.Error(err)
			}
			if err := c.ValidateAfter(c); err != nil {
				t.Error(err)
			}
			if x.list == "" && c.Runtime().Policies[0].TabMistake == "" {
				t.Errorf("%q: no mistake is told", x.rules)
			}
		}
	}
}

// A version that took two texts could have saved them: they go on, until one is changed.
func TestTwoTexts(t *testing.T) {
	two := func(rule string) *Config {
		c := hissConfig("")
		c.Policies[0].Domains, c.Policies[0].MITM = lines("@rules 2.1\na.example"), lines("@rules 2.1\n@place mitm\n"+rule)
		c.Normalize()
		return c
	}
	was, now := two("a.example"), two("b.example")
	if err := was.ValidateAfter(was); err != nil {
		t.Error(err)
	}
	if now.ValidateAfter(was) == nil {
		t.Error("another tab was taken")
	}
	if q := was.Runtime().Policies[0]; len(q.MITMTexts) != 1 || q.TabMistake != "" {
		t.Errorf("%q %s", q.MITMTexts, q.TabMistake)
	}
}

// Rules of a policy and of its list that say different things are refused for a person who
// saves them, and used when they were there before.
func TestClashesAtSave(t *testing.T) {
	c := hissConfig("")
	c.RuleLists = []RuleList{{Name: "L", Domains: lines("@rules 2.1\n@place mitm {\nb.example/x -> fake('1')\n}")}}
	p := &c.Policies[0]
	p.Domains, p.Lists = lines("@rules 2.1\na.example\n@place mitm {\nb.example/x -> fake('2')\n}"), []string{"L"}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	was := hissConfig("")
	if err := c.ValidateAfter(was); err != nil {
		t.Errorf("the list waits: %v", err)
	}
	if err := c.TakeListMITM("L", c.WaitingFor("L")[0].Mark, p.ID); err != nil {
		t.Fatal(err)
	}
	if err := c.ValidateAfter(was); err == nil || !strings.Contains(err.Error(), "say different things") {
		t.Error(err)
	}
	if err := c.ValidateAfter(c); err != nil {
		t.Error(err)
	}
}

func TestWithoutMITM(t *testing.T) {
	own := lines("@rules 2.1\na.example\n@place mitm {\n  a.example -> set(header: 'Authorization', 's3cret')\n}")
	if got := strings.Join(WithoutMITM(own), "\n"); strings.Contains(got, "s3cret") || !strings.Contains(got, "a.example") || !HasMITM(own) {
		t.Errorf("%q", got)
	}
	for _, l := range [][]string{{"a.example"}, {"@rules 2", "a.example"}, {"@rules 2.1", "a.example"}} {
		if HasMITM(l) || !slices.Equal(WithoutMITM(l), l) {
			t.Errorf("%q", l)
		}
	}
}

// A yes to rules for "*" is one for the connections that the policy takes then.
func TestYesToStar(t *testing.T) {
	c := hissConfig("")
	c.RuleLists = []RuleList{{Name: "L", Domains: lines("@rules 2.1\n@place mitm {\n* -> record\n}")}, {Name: "M", Domains: []string{"m.example"}}}
	p := &c.Policies[0]
	p.Domains, p.Lists = lines("@rules 2.1\na.example"), []string{"L", "M"}
	c.Normalize()
	if err := c.TakeListMITM("L", c.WaitingFor("L")[0].Mark, p.ID); err != nil {
		t.Fatal(err)
	}
	copied := func() *Config {
		n := *c
		n.Policies, n.RuleLists = slices.Clone(c.Policies), slices.Clone(c.RuleLists)
		return &n
	}
	n := copied()
	n.Policies[0].Domains = lines("@rules 2.1\na.example # the same")
	if len(n.WaitingFor("L")) > 0 {
		t.Error("a comment took the yes away")
	}
	for name, change := range map[string]func(n *Config){
		"its rules":    func(n *Config) { n.Policies[0].Domains = lines("@rules 2.1\na.example\nbank.example") },
		"another list": func(n *Config) { n.RuleLists[1].Domains = []string{"m.example", "bank.example"} },
	} {
		n := copied()
		change(n)
		if len(n.WaitingFor("L")) != 1 {
			t.Errorf("%s: the yes still counts", name)
		}
		if n.KeepYes(c); len(n.WaitingFor("L")) > 0 {
			t.Errorf("%s, by the person: the yes is gone", name)
		}
	}
	n = copied()
	n.RuleLists[0].Domains = lines("@rules 2.1\n@place mitm {\n* -> drop\n}")
	if n.KeepYes(c); len(n.WaitingFor("L")) != 1 {
		t.Error("other rules got the yes")
	}
}

// Another order of a rule list's MITM rules asks for a yes too.
func TestListMITMOrder(t *testing.T) {
	const two = "a.example -> replace(\"a\", \"b\")\na.example -> replace(\"b\", \"c\")\n"
	mark := func(rules string) string {
		return ListMITMRules(RuleList{Name: "l", Domains: strings.Split("@rules 2.1\n@place mitm {\n"+rules+"}", "\n")})
	}
	if free, ordered := mark(two), mark("sequence {\n"+two+"}\n"); free == "" || free == ordered {
		t.Errorf("%q %q", free, ordered)
	}
	if mark("sequence {\n"+two+"}\n") != mark("# a word\nsequence {\n"+two+"}\n") {
		t.Error("a comment asks")
	}
}
