package config

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func newer(rules string) *Config {
	c := hissConfig("")
	c.Policies[0].Domains = strings.Split("@rules 2.1\n"+rules, "\n")
	return c
}

func TestRuntimeAt(t *testing.T) {
	at := func(s string) Clock {
		x, err := time.Parse("2006-01-02 15:04", "2027-01-01 "+s)
		if err != nil {
			t.Fatal(err)
		}
		return Clock{x, true}
	}
	for _, x := range []struct {
		rules             string
		list              []string
		day, night, unset string
	}{
		{"a.example\nb.example and time >= 22:00 -> drop", nil, "a.example", "a.example drop:b.example", "a.example drop:b.example"},
		// Without a destination the policy would be for all that its devices do.
		{"b.example and time >= 22:00", nil, NoSite, "b.example", "b.example"},
		{"b.example and time >= 22:00", []string{"c.example"}, NoSite + " c.example", "b.example c.example", "b.example c.example"},
		// A list in version 1 that has to be looked at together with them.
		{"b.example and time >= 22:00 -> route(for: 1h)", []string{"session[ttl=2h]:c.example"}, "route[ttl=2h]:c.example", "route[ttl=1h]:b.example route[ttl=2h]:c.example", "b.example route[ttl=2h]:c.example"},
	} {
		c := newer(x.rules)
		c.Policies[0].Devices = []string{"192.168.1.5"}
		if x.list != nil {
			c.RuleLists = []RuleList{{Name: "L", Domains: x.list}}
			c.Policies[0].Lists = []string{"L"}
		}
		if err := c.Validate(); err != nil {
			t.Errorf("%s: %v", x.rules, err)
			continue
		}
		for _, w := range []struct {
			c    Clock
			want string
		}{{at("12:00"), x.day}, {at("22:00"), x.night}, {Clock{}, x.unset}, {at("23:59"), x.night}} {
			rt := c.RuntimeAt(w.c)
			got := slices.DeleteFunc(slices.Clone(rt.Policies[0].Domains), func(l string) bool { return strings.HasPrefix(l, "@") })
			slices.Sort(got)
			want := strings.Fields(w.want)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("%s at %v: %q, want %q", x.rules, w.c, got, want)
			}
			if rt.Stale(w.c) || rt.Stale(at("12:00")) != (!w.c.Set || w.c.Now.Hour() != 12) {
				t.Errorf("%s at %v: whether others count", x.rules, w.c)
			}
			for _, l := range got {
				if !slices.Contains(rt.Policies[0].Timely.Ever, l) && l != NoSite {
					t.Errorf("%s: %s is not among those of any time: %q", x.rules, l, rt.Policies[0].Timely.Ever)
				}
			}
		}
		if !c.AsksTime(c.Policies[0]) {
			t.Errorf("%s: does not ask for the time", x.rules)
		}
	}
	// Lines for different times that cannot count together: saved, and until the clock is set
	// the policy blocks.
	c := newer("a.example and time < 03:00 -> drop, prioritize(-1)\n203.0.113.1 and time > 04:00 -> route, prioritize(1)\n203.0.113.0/24 and time < 03:00 -> drop")
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if p := c.RuntimeAt(Clock{}).Policies[0]; p.NoClock && p.RulesMistake != "" {
		t.Error("a mistake")
	}
	if p := c.RuntimeAt(at("12:00")).Policies[0]; p.NoClock || p.RulesMistake != "" {
		t.Errorf("%+v", p)
	}
}

func TestTurnInList(t *testing.T) {
	c := newer("a.example")
	c.RuleLists = []RuleList{{Name: "L", Domains: []string{"@rules 2.1", `on time(08:00) -> turn_on("p")`}}}
	c.Policies[0].Lists = []string{"L"}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), errTurnInList) {
		t.Error(err)
	}
}
