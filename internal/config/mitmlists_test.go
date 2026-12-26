package config

import (
	"slices"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

func TestLedLines(t *testing.T) {
	c := Default()
	p := Policy{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"wgc1"}, Domains: []string{"x.example", "redirect:a.example;to:new.example", "redirect:c.example;to:192.0.2.1", "redirect:=b.example;to:new.example"},
		MITM: []string{"!bank.example"}}
	c.Policies = []Policy{p}
	if c.LedLines(p) != nil || c.Intercepts() {
		t.Error("the switch is off")
	}
	p.MITMAuto = true
	c.Policies[0] = p
	want := []string{"!bank.example", "a.example", "=b.example"}
	if got := c.LedLines(p); !slices.Equal(got, want) || !slices.Equal(c.Runtime().LedLines(c.Runtime().Policies[0]), want) {
		t.Errorf("%q", got)
	}
	// All connections of the policy pass the proxy only for a list of its own.
	if !c.Intercepts() || c.InterceptsFor(p) {
		t.Error("what it opens by itself")
	}
	c.Policies[0].Enabled = false
	if c.Intercepts() {
		t.Error("a policy that is off")
	}
}

func TestMITMLists(t *testing.T) {
	c := Default()
	c.Policies = []Policy{{ID: 1, Name: "Video", Enabled: true, Tunnels: []string{"wgc1"}, Domains: []string{"a.example"}, MITM: []string{"own.example"}, MITMLists: []string{" Shared ", "Shared"}, Leak: Leak{IPv6: IPv6Off, WebRTC: WebRTCOff}}}
	c.MITMLists = []MITMList{{Name: "Shared", Source: "https://x.example/l", Lines: []string{"site.example", "!bank.example"}}, {Name: "Unused", Lines: []string{"u.example"}}}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	want := []string{"own.example", "site.example", "!bank.example"}
	if p := c.Runtime().Policies[0]; !slices.Equal(p.MITM, want) || len(p.MITMLists) != 0 || !slices.Equal(c.SiteLines(c.Policies[0]), want) {
		t.Errorf("lines %q", p.MITM)
	}
	c.Policies[0].MITM = nil
	if !c.Intercepts() || !c.InterceptsFor(c.Policies[0]) {
		t.Error("the list's sites are not seen")
	}
	c.Policies[0].Enabled = false
	if c.Intercepts() {
		t.Error("a policy that is off opens sites")
	}

	for what, bad := range map[string]func(*Config){
		"unknown":  func(c *Config) { c.Policies[0].MITMLists = []string{"Gone"} },
		"twice":    func(c *Config) { c.MITMLists[1].Name = "Shared" },
		"an app":   func(c *Config) { c.MITMLists[1].Lines = []string{"drop[app=com.x]:x.example"} },
		"a script": func(c *Config) { c.MITMLists[1].Lines = []string{"extension:x.example;run:mine"} },
	} {
		x := *c
		x.Policies, x.MITMLists = slices.Clone(c.Policies), slices.Clone(c.MITMLists)
		bad(&x)
		if x.Validate() == nil {
			t.Errorf("%s: taken", what)
		}
	}
	// What is for one app only is left out of a list from elsewhere.
	if got, err := ReadMITMList("site.example\ndrop[app=com.x]:x.example\n"); err != nil || got.LeftOutCount != 1 || len(got.List.Lines) != 1 {
		t.Errorf("read %+v %v", got, err)
	}
}

func TestChangeMITMLists(t *testing.T) {
	c := Default()
	c.Policies = []Policy{{ID: 1, Name: "Video", MITMLists: []string{"A"}}}
	c.MITMLists = []MITMList{{Name: "A", Source: "https://x.example/l", Lines: []string{"a.example"}}, {Name: "B"}}
	l := &c.MITMLists[0]
	news := []string{"a.example", "new.example"}
	l.Offer(news)
	mark := config.LinesMark(news)

	if err := c.AnswerMITMList("A", "other", true); err == nil || len(l.Lines) != 1 {
		t.Errorf("a version nobody saw was taken: %v", err)
	}
	// Another name keeps what waits, another address does not.
	if err := c.SaveMITMList(MITMList{Name: "B"}, "A"); err == nil {
		t.Error("two lists with one name")
	}
	if err := c.SaveMITMList(MITMList{Name: "C", Source: l.Source, Lines: l.Lines}, "A"); err != nil || c.Policies[0].MITMLists[0] != "C" || c.MITMLists[0].Waiting == nil {
		t.Errorf("%v %+v", err, c)
	}
	d := *c
	d.MITMLists = slices.Clone(c.MITMLists)
	if err := d.SaveMITMList(MITMList{Name: "C", Source: "https://y.example/l", Lines: l.Lines}, "C"); err != nil || d.MITMLists[0].Waiting != nil {
		t.Errorf("%v %+v", err, d.MITMLists[0])
	}
	if err := c.AnswerMITMList("C", mark, false); err != nil || l.Waiting != nil || l.Skipped != mark || l.Offer(news) {
		t.Errorf("%v %+v", err, *l)
	}
	l.Skipped = ""
	l.Offer(news)
	if err := c.AnswerMITMList("C", mark, true); err != nil || !slices.Equal(l.Lines, news) || l.Waiting != nil {
		t.Errorf("%v %+v", err, *l)
	}
	if err := c.DeleteMITMList("C"); err == nil || !strings.Contains(err.Error(), "Video") {
		t.Errorf("deleted while used: %v", err)
	}
	if err := c.DeleteMITMList("B"); err != nil || len(c.MITMLists) != 1 {
		t.Error(err)
	}
	if err := c.SaveMITMList(MITMList{Name: "B"}, "B"); err != ErrNoMITMList {
		t.Errorf("a deleted list came back: %v", err)
	}
}

func TestMITMListsSize(t *testing.T) {
	c := Default()
	c.MITMLists = []MITMList{{Name: "A", Lines: []string{strings.Repeat("a", maxMITMLists/2)}}}
	if err := c.CheckMITMSize(); err != nil {
		t.Error(err)
	}
	c.MITMLists[0].Offer([]string{strings.Repeat("b", maxMITMLists/2)})
	if c.CheckMITMSize() == nil {
		t.Error("what waits is not counted")
	}
}
