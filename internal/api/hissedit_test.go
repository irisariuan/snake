package api

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/irisariuan/snake/internal/config"
)

func TestColours(t *testing.T) {
	got := fmt.Sprint(colours("@rules 2\n# 😀 \r\n\na.example and é -> drop # 😀x", false))
	if want := "[[[0 8 keyword]] [[0 6 comment]] [] [[0 9 site] [10 3 keyword] [14 1 site] [16 2 sign] [19 4 action] [24 5 comment]]]"; got != want {
		t.Errorf("%s\nwant %s", got, want)
	}
}

func TestSuggestHiss(t *testing.T) {
	texts := func(text string, sites bool) []string {
		var out []string
		for _, i := range suggestHiss(text, len(text), sites, []config.Extension{{Name: "Guard", Code: "// @function late(hour: number): boolean"}}).Items {
			out = append(out, i.Text)
		}
		return out
	}
	for _, x := range []struct {
		text      string
		sites     bool
		has, lack []string
	}{
		{"@rules 2\n", false, []string{"if", "connected", "extension", "**", "time", "var"}, []string{"port", "app", "join"}},
		{"@rules 2\non ", false, []string{"lookup", "time"}, []string{"join"}},
		{"@rules 2\na.example -> ", false, []string{"drop", "route", "set"}, []string{"turn_off"}},
		{"@rules 2\n", true, []string{"var", "method"}, []string{"port", "connected"}},
		{"a.example -> ", true, []string{"record", "set"}, nil},
		{"extension(\"", false, []string{`"Guard"`}, nil},
		{"@rules 2.1\n@place mitm\n", true, []string{"use"}, nil},
		{"@rules 2.1\n", false, []string{"if"}, []string{"use"}},
		{"@rules 2.1\n@place mitm {\n", false, []string{"use", "var", "method"}, []string{"port", "connected"}},
		{"@rules 2.1\n@place mitm\nuse late from extension \"Guard\"\na.example and ", true, []string{"late"}, nil},
	} {
		got := texts(x.text, x.sites)
		for _, w := range x.has {
			if !slices.Contains(got, w) {
				t.Errorf("%q lacks %s: %q", x.text, w, got)
			}
		}
		for _, w := range x.lack {
			if slices.Contains(got, w) {
				t.Errorf("%q offers %s", x.text, w)
			}
		}
	}
	if c := suggestHiss("# 😀\na.ex", 8, false, nil); c.Items == nil {
		t.Errorf("%+v", c)
	}
}

func TestToHiss(t *testing.T) {
	c := config.Default()
	got, err := toHiss(c, "a.example\ndrop:ads.example\nasn:13335\ncidr:192.0.2.0/24", "a.example\ndrop:a.example/ads", false, nil)
	if err != nil || got.Rules != "@rules 2\na.example\nads.example -> drop\nAS13335\n192.0.2.0/24\n" || got.Sites != "@rules 2\na.example\na.example/ads -> drop\n" || got.Lost+len(got.Errors) != 0 {
		t.Errorf("%+v %v", got, err)
	}
	if got, err = toHiss(c, "# snake rules v1\n@name N\n\n# why\na.example\n", "", true, nil); err != nil || got.Rules != "@rules 2\n# @name N\n\n# why\na.example\n" {
		t.Errorf("%q %v", got.Rules, err)
	}
	if got, err = toHiss(c, "", "", false, nil); err != nil || got.Rules != "@rules 2\n" || got.Sites != "" {
		t.Errorf("%+v %v", got, err)
	}
	if _, err = toHiss(c, "a.example\n)", "", false, nil); err == nil || !strings.Contains(err.Error(), "first") {
		t.Error(err)
	}
	if _, err = toHiss(c, "", "nonsense:x", false, nil); err == nil {
		t.Error("a wrong MITM rule was converted")
	}
	// What is lost is told with the rule.
	if got, err = toHiss(c, "a.example\ndrop[ttl=-1;set=0]:b.example", "", false, nil); err != nil || got.Lost != 1 || !got.Notes[0].Lost || got.Notes[0].Rule != "drop[ttl=-1;set=0]:b.example" {
		t.Errorf("%+v", got)
	}
}

// Version 2.1: a policy has one text.
func TestToOne(t *testing.T) {
	c := config.Default()
	for _, x := range []struct{ rules, sites, want string }{
		{"a.example\ndrop:ads.example", "a.example\ndrop:a.example/ads", "@rules 2.1\na.example\nads.example -> drop\n\n@place mitm {\n  a.example\n  a.example/ads -> drop\n}"},
		{"@rules 2\na.example", "", "@rules 2.1\na.example"},
		{"@rules 2.1\na.example", "", "@rules 2.1\na.example"},
		{"", "", "@rules 2.1"},
	} {
		v2, err := toHiss(c, x.rules, x.sites, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		got := toOne(c, v2, false, nil)
		if strings.TrimSpace(got.Rules) != x.want || got.Sites != "" || got.Lost+len(got.Errors) != 0 {
			t.Errorf("%q: %+v", x.rules, got)
		}
	}
	v2, err := toHiss(c, "@name N\n\n# why\na.example\n", "", true, nil)
	if got := toOne(c, v2, true, nil); err != nil || readHiss(got.Rules).Name != "N" {
		t.Errorf("%q %v", got.Rules, err)
	}
}

// Version 2.2: the text names the rule lists too.
func TestToNewest(t *testing.T) {
	c := config.Default()
	c.RuleLists = []config.RuleList{{Name: "Ads", Domains: []string{"ads.example"}}}
	lists := []string{"Ads"}
	convert := func(rules, sites string, list bool) converted {
		v2, err := toHiss(c, rules, sites, list, lists)
		if err != nil {
			t.Fatal(err)
		}
		return toNewest(c, toOne(c, v2, list, lists), list, lists)
	}
	for _, x := range []struct{ rules, sites, want string }{
		{"a.example", "a.example", "@rules 2.2\na.example\n\n@place mitm {\n  a.example\n}\nuse list \"Ads\""},
		{"@rules 2.1\na.example\n!b.example", "", "@rules 2.2\na.example\n!b.example\nuse list \"Ads\""},
		{"", "", "@rules 2.2\nuse list \"Ads\""},
		{"@rules 2.2\na.example", "", "@rules 2.2\na.example"},
		// Someone typed the first line: the MITM rules still stand beside the text.
		{"@rules 2.1\na.example", "b.example", "@rules 2.2\na.example\n\n@place mitm {\n  b.example\n}\nuse list \"Ads\""},
		{"@rules 2.1\n@place policy # all\n\na.example", "@rules 2\nb.example", "@rules 2.2\n@place policy {  # all\n\n  a.example\n}\n\n@place mitm {\n  b.example\n}\nuse list \"Ads\""},
	} {
		if got := convert(x.rules, x.sites, false); strings.TrimSpace(got.Rules) != x.want || got.Sites != "" || got.Stays || got.Lost+len(got.Errors) != 0 {
			t.Errorf("%q: %+v", x.rules, got)
		}
	}
	// A rule list names no others, and what is told about it stays.
	if got := convert("# snake rules v1\n@name N\n\na.example\n", "", true); readHiss(got.Rules).Name != "N" || strings.Contains(got.Rules, "use list") || !strings.HasPrefix(got.Rules, "@rules 2.2\n") {
		t.Errorf("%+v", got)
	}
	// What the change cannot keep: no new text, and why.
	if got := convert("@rules 2.1\n)", "", false); !got.Stays || len(got.Notes) == 0 || !got.Notes[0].Lost {
		t.Errorf("%+v", got)
	}
	// A drop ends open connections from now on.
	if got := convert("@rules 2.1\na.example -> drop", "", false); got.Stays || len(got.Notes) != 1 || got.Notes[0].Lost {
		t.Errorf("%+v", got)
	}
}
