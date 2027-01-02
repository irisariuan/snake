package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/irisariuan/snake-hiss/rulefile"
	"github.com/irisariuan/snake-hiss/suggest"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/engine"
	"github.com/irisariuan/snake/internal/system"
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
		"x.example\n Drop:**:443":                                                "line 2",
		"drop[blockDNS=true]:https://**":                                         "line 1",
		"drop:**\n**/":                                                           "",
		"dropbox.com (files)":                                                    "",
		"drop:a.com (old)":                                                       "",
		"drop:a.com (old":                                                        "",
		"drop:/(?=x)a/":                                                          "",
		"drop:bad name # (x)":                                                    "",
		"drop:re:(ads|trk":                                                       "",
		"drop:re:(?:a|\\()x":                                                     "",
		"@rule 2\nx.example\nads.x.example -> drop":                              "line 3",
		"x.example\ndrop:or:(\na.example,\nb.example\n)\nnot a rule":             "",
	} {
		err := wrongDrop(rulefile.Parse(text, true).Errors)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%q: %v, want %q", text, err, want)
		}
	}
}

func TestRefreshList(t *testing.T) {
	text := ""
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, text) }))
	defer src.Close()
	dir := t.TempDir()
	e := engine.New(engine.Paths{Base: dir, Config: filepath.Join(dir, "config.json"), DNSMasq: filepath.Join(dir, "dnsmasq")}, &system.Recorder{})
	c := config.Default()
	c.RuleLists = []config.RuleList{{Name: "L", Source: src.URL, Domains: []string{"old.example"}}}
	if err := config.Save(filepath.Join(dir, "config.json"), c); err != nil {
		t.Fatal(err)
	}
	if err := e.Load(); err != nil {
		t.Fatal(err)
	}
	refresh := func() (int, string) {
		mux := http.NewServeMux()
		(&Server{E: e}).ruleRoutes(mux)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("POST", "/api/lists/L/refresh", nil))
		return rec.Code, rec.Body.String()
	}
	// Lines that were left out are counted.
	text = "new.example\nbad domain name\n"
	if code, body := refresh(); code != 200 || !strings.Contains(body, `"skipped":1`) {
		t.Errorf("refresh: %d %s", code, body)
	}
	// The end of a comment is no rule for every name.
	text = "/*\n * Ads\n */\nnew.example\n**/\n"
	if code, body := refresh(); code != 200 || !strings.Contains(body, `"skipped":4`) {
		t.Errorf("refresh with a comment: %d %s", code, body)
	}
	if l, _ := e.Config().List("L"); len(l.Domains) != 1 || l.Domains[0] != "new.example" {
		t.Errorf("the list with a comment has %q", l.Domains)
	}
	text = "# Ads\n@rules 2\nnew.example\nads.example -> drop\n"
	if code, body := refresh(); code != 400 || !strings.Contains(body, "line 2") {
		t.Errorf("refresh with version 2 below a comment: %d %s", code, body)
	}
	// A page instead of a list does not empty it.
	for page, want := range map[string]string{
		"\ufeff\n<!doctype html>\n<style>\n/*\n * Theme\n */\n#login { color: red }\n</style>\nwindow.location\n": "a web page",
		"Not found, sorry\n": "no rules",
		"# Not found\n":      "no rules",
		"":                   "no rules",
	} {
		text = page
		if code, body := refresh(); code != 400 || !strings.Contains(body, want) {
			t.Errorf("refresh with %q: %d %s", text, code, body)
		}
	}
	if l, _ := e.Config().List("L"); len(l.Domains) != 1 || l.Domains[0] != "new.example" {
		t.Errorf("the list has %q", l.Domains)
	}
}

func TestSuggestions(t *testing.T) {
	texts := func(text string, list bool) string {
		var out []string
		for _, it := range suggestions(text, len(text), list, []string{"kids", "Living room"}, nil).Items {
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

func TestParseSites(t *testing.T) {
	r := parseSites("a.example\n!~bank\ndrop:b.example/ads\ndrop[app=name:x]:a.example\nsession:a.example\n*", false, nil)
	if n := len(r["errors"].([]rulefile.Issue)); n != 2 {
		t.Errorf("%+v", r["errors"])
	}
	if n := len(r["warnings"].([]rulefile.Issue)); n != 1 || r["kinds"].(map[string]int)["drop"] != 1 {
		t.Errorf("%+v", r)
	}
}

func TestFakeSites(t *testing.T) {
	out := parseSites("fake[status=404]:a.example/api;body:\"not here\"\nfake[app=name:x]:a.example", false, nil)
	if errs := out["errors"].([]rulefile.Issue); len(errs) != 1 || errs[0].Line != 2 {
		t.Errorf("%+v", errs)
	}
	if out["kinds"].(map[string]int)["fake"] != 1 {
		t.Errorf("%+v", out)
	}
	c := config.Default()
	c.MITM.SiteRules = []string{"fake:a.example;body:x"}
	c.Normalize()
	if err := c.Validate(); err != nil || !c.MITM.Intercepts() || !slices.Equal(c.MITM.SiteRules, []string{"fake:a.example;body:x"}) {
		t.Errorf("saved: %+v %v", c.MITM, err)
	}
}

// Rule lists, which may come from elsewhere, cannot ask extensions.
func TestExtensionRules(t *testing.T) {
	const mine, other = rulefile.ErrExtension, ""
	for _, c := range []struct {
		text    string
		convert bool
		list    bool
		lines   []int // with an error
		says    string
	}{
		{"a.example\nextension:guard # mine\nextension[x]:\n!extension:y", false, false, []int{3, 4}, other},
		{"\ufeffextension:guard\na.example\nextension[x]:", false, true, []int{1, 3}, other},
		{"\ufeffextension:guard\na.example\nextension:guard", false, true, []int{1, 3}, mine},
		{"a.example\n ! Extension: uBlock\nextension:guard", true, true, []int{3}, mine},
		{"a.example\n ! Extension: uBlock\nextension:guard", true, false, []int{3}, mine},
	} {
		parse := ParseRules
		if c.list {
			parse = ParseList
		}
		res := parse(c.text, c.convert)
		var lines []int
		for _, e := range res.Errors {
			lines = append(lines, e.Line)
			if c.says != "" && e.Message != c.says {
				t.Errorf("%q: %+v", c.text, e)
			}
		}
		if !slices.Equal(lines, c.lines) {
			t.Errorf("%q: %+v", c.text, res)
		}
		if _, err := SaveList(config.Default(), "", "@name x\n"+c.text, c.convert); err == nil {
			t.Errorf("%q: saved", c.text)
		}
	}
	c := config.Default()
	c.Policies = []config.Policy{{ID: 1, Name: "p", Domains: []string{"extension:guard;is:x"}, Tunnels: []string{"wgc1"}, Leak: config.Leak{IPv6: config.IPv6Tunnel, WebRTC: config.WebRTCOff}, MITM: []string{"extension:a.example;run:guard"}}}
	if err := c.Validate(); err != nil {
		t.Error(err)
	}
	c.RuleLists = []config.RuleList{{Name: "l", Domains: []string{"extension:guard"}}}
	if err := c.Validate(); err == nil || strings.Count(err.Error(), rulefile.ErrExtension) != 1 {
		t.Error(err)
	}
	for list, want := range map[bool]bool{false: true, true: false} {
		got := slices.ContainsFunc(suggestions("ext", 3, list, nil, []string{"guard"}).Items, func(i suggest.Item) bool { return i.Text == "extension:" })
		if got != want {
			t.Errorf("list %v: suggested %v", list, got)
		}
	}
	if out := parseSites("extension:a.example;run:guard\nextension:a.example;run:gone", true, []string{"Guard"}); len(out["warnings"].([]rulefile.Issue)) != 1 {
		t.Errorf("%+v", out)
	}
}

// A list in version 2 is saved as it is written; what is told about it are comments.
func TestHissList(t *testing.T) {
	c := config.Default()
	text := "@rules 2\n# @name Ads\n# @source https://example.com/a.rules\n# all of them\n\nads.example -> drop\n"
	if _, err := SaveList(c, "", text, true); err != nil {
		t.Fatal(err)
	}
	l := c.RuleLists[0]
	if l.Name != "Ads" || l.Source != "https://example.com/a.rules" || l.Domains[1] != "# all of them" {
		t.Errorf("%+v", l)
	}
	if got := ExportList(l); got != text {
		t.Errorf("exported as %q", got)
	}
	if _, err := SaveList(c, "Ads", "@rules 2\na.example\nb.example -> nothing\n", false); err == nil || !strings.HasPrefix(err.Error(), "line 3: ") {
		t.Error(err)
	}
	// Read as version 1 its blocks would be lost.
	if res := ParseList("# Ads by someone\n@rules 2\nsite.example\nads.site.example -> drop\n", true); len(res.Errors) != 1 || res.Errors[0].Line != 2 || HasRules(res.File) {
		t.Errorf("%+v", res)
	}
	p := config.Policy{Name: "p", Domains: []string{"@rules 2", "a.example"}, Lists: []string{"Ads"}}
	if got := ExportPolicy(c, p, false, config.Clock{}); got != "@rules 2\n# @name p\na.example\n\n# also uses rule lists: Ads\n" {
		t.Errorf("%q", got)
	}
	v := config.Policy{Name: "v", Domains: []string{"@rules 2.1", "var x = false", "s.example -> set($x, true)", "b.example and $x -> drop"}}
	if got := ExportPolicy(c, v, true, config.Clock{}); !strings.Contains(got, "\n# if:$x;then:drop:b.example\n") {
		t.Errorf("%q", got)
	}
	if got := ExportPolicy(c, p, true, config.Clock{}); !strings.Contains(got, "\na.example\ndrop:ads.example\n") {
		t.Errorf("%q", got)
	}
}

func TestParseHiss(t *testing.T) {
	dir := t.TempDir()
	e := engine.New(engine.Paths{Base: dir, Config: filepath.Join(dir, "config.json"), DNSMasq: filepath.Join(dir, "dnsmasq")}, &system.Recorder{})
	c := config.Default()
	c.RuleLists = []config.RuleList{{Name: "L", Domains: []string{"a.example"}}, {Name: "M", Domains: []string{"@rules 2.1", "@place mitm {", "a.example/y -> drop", "}"}}}
	if err := config.Save(filepath.Join(dir, "config.json"), c); err != nil {
		t.Fatal(err)
	}
	if err := e.Load(); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	(&Server{E: e}).ruleRoutes(mux)
	for body, want := range map[string][]string{
		`{"text":"@rules 2\nb.example->drop","name":"x.b.example"}`:                                              {`"version":2`, `"formatted":"@rules 2\nb.example -\u003e drop\n"`, `"rule":"drop:b.example"`, `"drop suffix":1`},
		`{"text":"@rules 2\nb.example and port == 1 -> drop"}`:                                                   {`"line":2`, "a router takes"},
		`{"text":"@rules 2\nconnected(a.example) and b.example -> route"}`:                                       {`"line":2`},
		`{"text":"@rules 2\nconnected(a.example) and b.example -> route","lists":["L"]}`:                         {`"errors":[]`, `"kinds":{`},
		`{"text":"@rules 2\n# @name N\nb.example -> redirect(a.example)","list":true}`:                           {`"line":3`, `"name":"N"`},
		`{"text":"@rules 2.1\na.example\n@place mitm {\na.example/x -> run('No')\n}","lists":["M"]}`:             {`"newer":true`, `"mitm":1`, `"errors":[]`, `"list":"M"`, `"mark":"`, `there is no extension`, `"line":4`},
		`{"text":"@rules 2.1\na.example -> route\na.example -> drop\n@place mitm {\na.example/x -> nothing\n}"}`: {`"line":5`},
		`{"text":"@rules 2.1\n**.a.example -> route\nb.a.example -> drop"}`:                                      {`"notes":[{"line":`},
		`{"text":"b.example","name":"b.example"}`:                                                                {`"version":1`, `"suffix":1`},
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("POST", "/api/rulefile/parse", strings.NewReader(body)))
		for _, w := range want {
			if !strings.Contains(rec.Body.String(), w) {
				t.Errorf("%s: %s, want %s", body, rec.Body, w)
			}
		}
	}
}

// What the page asks for before it uses the MITM rules of a rule list.
func TestRulesState(t *testing.T) {
	dir := t.TempDir()
	e := engine.New(engine.Paths{Base: dir, Config: filepath.Join(dir, "config.json"), DNSMasq: filepath.Join(dir, "dnsmasq")}, &system.Recorder{})
	c := config.Default()
	c.RuleLists = []config.RuleList{{Name: "M", Domains: []string{"@rules 2.1", "const a = x.example", "@place mitm {", "$a/y -> drop", "}"}}, {Name: "L", Domains: []string{"a.example"}}}
	c.Policies = []config.Policy{{ID: 3, Name: "p", Enabled: true, Tunnels: []string{"wgc1"}, Domains: []string{"@rules 2", "b.example"}, Lists: []string{"M", "L"}}}
	if err := config.Save(filepath.Join(dir, "config.json"), c); err != nil {
		t.Fatal(err)
	}
	if err := e.Load(); err != nil {
		t.Fatal(err)
	}
	e.DryRun = true
	mux := http.NewServeMux()
	(&Server{E: e}).ruleRoutes(mux)
	call := func(method, path, body string, out any) int {
		t.Helper()
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			t.Fatal(err, rec.Body)
		}
		return rec.Code
	}
	type state struct {
		Offer   bool
		Waiting []struct {
			List, Name, Mark string
			Policy           int
		}
	}
	var s state
	call("GET", "/api/rulefile/state", "", &s)
	if !s.Offer || len(s.Waiting) != 1 || s.Waiting[0].List != "M" || s.Waiting[0].Policy != 3 || s.Waiting[0].Name != "p" {
		t.Fatalf("%+v", s)
	}
	var l struct {
		Rules string
		Lines []string
	}
	if code := call("GET", "/api/lists/M/mitm", "", &l); code != 200 || l.Rules == "" || !strings.HasPrefix(s.Waiting[0].Mark, l.Rules) || len(l.Lines) != 5 {
		t.Fatalf("%d %+v", code, l)
	}
	if code := call("GET", "/api/lists/L/mitm", "", &l); code != 404 {
		t.Errorf("a list without MITM rules: %d", code)
	}
	// A policy in version 2 uses such a list too, so its editor is told of it.
	var p struct {
		Lists []config.ListMITM `json:"mitm_lists"`
	}
	call("POST", "/api/rulefile/parse", `{"text":"@rules 2\nb.example","lists":["M","L"]}`, &p)
	if len(p.Lists) != 1 || p.Lists[0].Mark != s.Waiting[0].Mark || p.Lists[0].Yes {
		t.Errorf("%+v", p)
	}
	call("POST", "/api/lists/M/mitm", `{"policy":3,"mark":"`+s.Waiting[0].Mark+`"}`, &struct{}{})
	s = state{}
	if call("GET", "/api/rulefile/state", "", &s); len(s.Waiting) != 0 || s.Waiting == nil {
		t.Errorf("%+v", s)
	}
	// The name to test is tried on the MITM rules too.
	var r struct {
		MITM struct{ Matched bool } `json:"mitm_result"`
	}
	for name, opened := range map[string]bool{"www.a.example": true, "b.example": false} {
		if call("POST", "/api/rulefile/parse", `{"text":"@rules 2.1\na.example\n@place mitm {\na.example\n}","name":"`+name+`"}`, &r); r.MITM.Matched != opened {
			t.Errorf("%s: %+v", name, r)
		}
	}
}
