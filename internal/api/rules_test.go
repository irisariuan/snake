package api

import (
	"github.com/irisariuan/snake-core/shared/rulefile"
	"strings"
	"testing"

	"github.com/irisariuan/snake/internal/config"
)

func TestSaveList(t *testing.T) {
	c := config.Default()
	c.Policies = []config.Policy{{ID: 1, Name: "p", Lists: []string{"Old"}}}
	c.RuleLists = []config.RuleList{{Name: "Old", Domains: []string{"a.com"}}, {Name: "Other"}}

	// rename via @name updates policy references
	if _, err := SaveList(c, "Old", "@name New\nb.com\nasn:2906\n", false); err != nil {
		t.Fatal(err)
	}
	if c.RuleLists[0].Name != "New" || c.RuleLists[0].Domains[0] != "b.com" || c.Policies[0].Lists[0] != "New" {
		t.Fatalf("after rename: %+v %+v", c.RuleLists[0], c.Policies[0].Lists)
	}
	// new list without @name needs a name
	if _, err := SaveList(c, "", "x.com\n", false); err == nil {
		t.Fatal("expected name error")
	}
	// name clash
	if _, err := SaveList(c, "", "@name Other\nx.com\n", false); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("err = %v", err)
	}
	// errors carry line numbers
	_, err := SaveList(c, "New", "@name New\nok.com\nbad domain\n", false)
	if err == nil || !strings.Contains(err.Error(), "line 3") {
		t.Fatalf("err = %v", err)
	}
	// import with conversion
	if _, err := SaveList(c, "", "@name Ads\n||ads.example.com^\n", true); err != nil {
		t.Fatal(err)
	}
	l, _ := c.List("Ads")
	if len(l.Domains) != 1 || l.Domains[0] != "ads.example.com" {
		t.Fatalf("converted: %+v", l)
	}
	// export round-trips
	if out := ExportList(l); !strings.Contains(out, "@name Ads\n") || !strings.Contains(out, "\nads.example.com\n") {
		t.Fatalf("export:\n%s", out)
	}
	if FileName("Disney+ UK") != "Disney__UK.rules" {
		t.Fatal(FileName("Disney+ UK"))
	}
}

// The old route:...;if:... form: converted on import, rejected (with the
// new form) in typed rules and in a saved configuration.
func TestLegacyRouteRules(t *testing.T) {
	c := config.Default()
	if _, err := SaveList(c, "", "@name A\nroute:a.example;if:b.example\n", false); err == nil || !strings.Contains(err.Error(), "if:b.example;then:route:a.example") {
		t.Fatalf("typed: %v", err)
	}
	if _, err := SaveList(c, "", "@name A\nroute:a.example;if:b.example\n", true); err != nil {
		t.Fatal(err)
	}
	if l, _ := c.List("A"); len(l.Domains) != 1 || l.Domains[0] != "if:b.example;then:route:a.example" {
		t.Fatalf("imported %q", l.Domains)
	}
	c.Policies = []config.Policy{{Name: "p", Domains: []string{"route[ttl=1m]:x.example;", "if:y.example"}}}
	if err := legacyRoutes(c); err == nil || !strings.Contains(err.Error(), "if:y.example; then:route[ttl=1m]:x.example") {
		t.Fatalf("save: %v", err)
	}
	c.Policies[0].Domains = []string{"if:y.example;", "then:route:x.example;", "else:drop:x.example"}
	if err := legacyRoutes(c); err != nil {
		t.Fatal(err)
	}
}

func TestWrongDrop(t *testing.T) {
	for text, want := range map[string]string{
		"x.example\ndrop:or:(\na.example,\nb.example\ndrop:c.example\ny.example": "line 2",
		"drop:or(\na.example,\nb.example\n)":                                     "line 1",
		"!drop:or(\na.example,\nb.example\n)":                                    "line 1",
		"drop:~or:(\na.example,\nb.example\n)":                                   "line 1",
		"session:drop:or:(\na.example,\nb.example\n)":                            "line 1",
		"dropbox.com (files)":                                                    "",
		"drop:a.com (old)":                                                       "",
		"drop:a.com (old":                                                        "",
		"drop:/(?=x)a/":                                                          "",
		"drop:bad name # (x)":                                                    "",
		"drop:re:(ads|trk":                                                       "",
		"drop:re:(?:a|\\()x":                                                     "",
		"x.example\ndrop:or:(\na.example,\nb.example\n)\nnot a rule":             "",
	} {
		err := wrongDrop(rulefile.Parse(text, true).Errors)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%q: %v, want %q", text, err, want)
		}
	}
}

func TestSuggestions(t *testing.T) {
	texts := func(text string, list bool) string {
		var out []string
		for _, it := range suggestions(text, len(text), list, []string{"kids", "Living room"}).Items {
			out = append(out, it.Text)
		}
		return strings.Join(out, " ")
	}
	for _, c := range []struct {
		text string
		list bool
		want string
	}{
		{"example.com\ndr", false, "drop: drop[ drop[blockDNS=true]:"},
		{"drop[", false, "type= blockDNS= ttl= onlookup= share="},
		{"route[ttl=", false, "10m 1h 24h -1"},
		{"session[share=", false, "global kids Living room"},
		{"@", false, ""},
		{"@", true, "@name  @description  @source "},
		{"asn:29", false, ""},
	} {
		if got := texts(c.text, c.list); got != c.want {
			t.Errorf("%q: %q, want %q", c.text, got, c.want)
		}
	}
}
