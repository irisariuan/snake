package config

import (
	"slices"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

func TestHissTab(t *testing.T) {
	c := hissConfig("a.example\nb.example -> redirect(new.example)", RuleList{Name: "Old", Domains: []string{"old.example"}})
	p := &c.Policies[0]
	p.MITM, p.MITMAuto = strings.Split("@rules 2\r\n\n# mine\nif method == GET {\n  * -> record\n}\n!=x.example\n\n", "\n"), true
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if want := "@rules 2\n\n# mine\nif method == GET {\n  * -> record\n}\n!=x.example"; strings.Join(p.MITM, "\n") != want {
		t.Errorf("saved as %q", p.MITM)
	}
	if !c.InterceptsFor(*p) || !c.MITM.PerPolicy || c.MITM.NamedStars {
		t.Error(c.InterceptsFor(*p), c.MITM)
	}
	q := c.Runtime().Policies[0]
	if IsHiss(q.Domains) || !slices.Equal(q.MITM, p.MITM) || len(q.StarTexts.All) != 2 || !strings.Contains(q.StarTexts.All[1], "old.example") {
		t.Errorf("%q %q", q.Domains, q.StarTexts)
	}
	if got := c.LedLines(q); !slices.Equal(got, []string{"b.example"}) {
		t.Errorf("by itself: %q", got)
	}
	needs, err := c.MITMNeeds(*p, true)
	if err != nil || len(needs) != 1 || needs[0].Site != "b.example" || needs[0].State != config.NeedListed {
		t.Error(needs, err)
	}
	p.MITM = []string{"@rules 2", "const x = a.example", "", "!a.example"}
	if q := c.Expand(*p); c.InterceptsFor(*p) && len(c.LedLines(q)) == 0 || q.StarTexts.All != nil {
		t.Error(q.StarTexts)
	}
	if got := TabExtensions([]string{"@rules 2", "a.example -> run('Mine')"}); !slices.Equal(got, []string{"Mine"}) {
		t.Error(got)
	}
}

func TestHissTabErrors(t *testing.T) {
	if errs := CheckTab([]string{"@rules 2", "const day = time in 08:00..20:00 and weekday == sat", "a.example and $day -> drop"}, nil); errs != nil {
		t.Error(errs)
	}
	for _, x := range []struct{ rules, tab, want string }{
		{"@rules 2", "a.example", "its MITM tab is in version 1"},
		{"a.example", "@rules 2\na.example", "rules are in version 1: change them"},
		{"@rules 2", "@rules 2\n\na.example -> route", "line 3: "},
		{"@rules 2", "@rules 2\na.example and app('Mail') -> drop", "line 2: the router does not know which app"},
		{"@rules 2", "@rules 2\nif network('Home') {\n  a.example\n}", "which network"},
		{"@rules 2", "@rules 2\na.example and connected(b.example) -> drop", "connected(...) does not work"},
		{"@rules 2", "@rules 2\na.example and device('TV') -> drop", "choose the devices in the policy"},
		{"@rules 2", "@rules 2\na.example and port == 443", "do not ask for the port"},
	} {
		c := hissConfig("")
		p := &c.Policies[0]
		p.Domains, p.MITM = strings.Split(x.rules, "\n"), strings.Split(x.tab, "\n")
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%q: %v", x.tab, err)
		}
	}
	c := hissConfig("a.example")
	c.MITMLists = []MITMList{{Name: "L", Lines: []string{"a.example"}}}
	c.Policies[0].MITMLists = []string{"L"}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "lists of MITM rules are in version 1") {
		t.Error(err)
	}
	c = hissConfig("")
	c.MITMLists = []MITMList{{Name: "L", Lines: []string{"@rules 2", "a.example"}}}
	if c.Validate() == nil {
		t.Error("a MITM list in version 2 was taken")
	}
	c = hissConfig("")
	c.Policies[0].Domains, c.Policies[0].Devices = nil, []string{"192.168.50.9"}
	c.Policies[0].MITM = []string{"@rules 2", "*"} // no rules yet
	if err := c.Validate(); err != nil {
		t.Error(err)
	}
}
