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

func TestExperimentalVersion(t *testing.T) {
	for v, want := range map[string]bool{
		"v1.3.25-exp.1": true, "v1.3.25-exp.12-3-gabc1234": true, "dev": true, "": true, "abc1234": true,
		"v1.3.25": false, "v1.3.25-3-gabc1234": false, "v1.3.25-rc1": false, "v1.3.25-dirty": false,
	} {
		if got := ExperimentalVersion(v); got != want {
			t.Errorf("ExperimentalVersion(%q) = %v, want %v", v, got, want)
		}
	}
}

func TestExperimentsConfig(t *testing.T) {
	c := Default()
	c.Policies = []Policy{{ID: 1, Name: "a", Enabled: true}, {ID: 2, Name: "b", Enabled: true}}
	c.Experiments = map[string]FlagScope{
		FlagMITM:  {Policies: []int{2, 2, 1}, Networks: []string{" br52 ", "br52"}},
		"empty":   {},
		"unknown": {Router: true}, // a flag of another build: kept
	}
	c.MITM.Domains = []string{"*.Example.com", "https://example.org/path", "example.com"}
	c.Normalize()
	// (The bare test policies have their own complaints.)
	if err := c.Validate(); err != nil && (strings.Contains(err.Error(), "experiments") || strings.Contains(err.Error(), "mitm")) {
		t.Fatal(err)
	}
	sc := c.Experiments[FlagMITM]
	if len(sc.Policies) != 2 || sc.Policies[0] != 1 || len(sc.Networks) != 1 || sc.Networks[0] != "br52" {
		t.Fatalf("scope %+v", sc)
	}
	if _, ok := c.Experiments["empty"]; ok {
		t.Fatal("empty scope kept")
	}
	if got := strings.Join(c.MITM.Domains, " "); got != "example.com example.org" {
		t.Fatalf("domains %q", got)
	}
	if !c.MITM.Sites().Covers("a.b.example.com") || !c.MITM.Sites().Covers("example.org") || c.MITM.Sites().Covers("notexample.com") {
		t.Fatal("Covers")
	}

	// Scopes.
	if !sc.ForPolicy(1) || sc.ForPolicy(3) || !sc.ForNetwork("br52") || sc.ForNetwork("br0") || !sc.Any() {
		t.Fatal("scope checks")
	}
	if r := (FlagScope{Router: true}); !r.ForPolicy(9) || !r.ForNetwork("br9") {
		t.Fatal("router scope covers everything")
	}

	// A stable build runs the experiments that were released and ignores
	// the flags of those that were not; an experimental build ignores
	// flags it does not know.
	if !c.Experiment(FlagMITM, false).Any() || !FlagAvailable(FlagMITM, false) {
		t.Fatal("a stable build does not run a released experiment")
	}
	for _, f := range Flags {
		if !f.Hidden && !FlagAvailable(f.Name, false) {
			t.Errorf("a release shows %s and does not run it", f.Name)
		}
	}
	was := Flags[0].Stable
	Flags[0].Stable = ""
	if c.Experiment(FlagMITM, false).Any() || FlagAvailable(FlagMITM, false) || !FlagAvailable(FlagMITM, true) {
		t.Fatal("a stable build ran an experiment that is not released")
	}
	Flags[0].Stable = was
	if FlagAvailable("unknown", false) || FlagAvailable("unknown", true) {
		t.Fatal("an unknown flag is available")
	}
	if !c.Experiment(FlagMITM, true).Any() || c.Experiment("unknown", true).Any() {
		t.Fatal("experimental build")
	}

	// The flags survive a save and load (and so a rollback to a stable
	// build and back).
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var back Config
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if !back.Experiments["unknown"].Router || len(back.MITM.Domains) != 2 {
		t.Fatalf("round trip: %s", b)
	}
	// A configuration without experiments has no trace of them.
	d, _ := json.Marshal(Default())
	if strings.Contains(string(d), "experiments") || strings.Contains(string(d), "mitm") {
		t.Fatalf("default config mentions experiments: %s", d)
	}

	// Validation.
	bad := Default()
	bad.Experiments = map[string]FlagScope{FlagMITM: {Policies: []int{5}, Networks: []string{"br 0;rm"}}}
	bad.MITM = MITM{Domains: []string{"not a domain"}, MaxConns: 99999}
	err = bad.Validate()
	for _, want := range []string{"no policy with id 5", "not a network interface name", "not a domain name", "max_conns"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("validation misses %q: %v", want, err)
		}
	}
}

func TestMITMWildcardAndExclusions(t *testing.T) {
	c := Default()
	c.MITM.Domains = []string{" * ", "!*.Bank.example", "! https://login.example.org/x", "shop.example", "*"}
	c.Normalize()
	if got := strings.Join(c.MITM.Domains, " "); got != "* !bank.example !login.example.org shop.example" {
		t.Fatalf("normalized %q", got)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{
		"anything.test": true, "shop.example": true, "example.org": true,
		"bank.example": false, "www.bank.example": false, "login.example.org": false, "a.login.example.org": false,
		"notbank.example": true,
	} {
		if got := c.MITM.Sites().Covers(name); got != want {
			t.Errorf("Covers(%q) = %v, want %v", name, got, want)
		}
	}
	// An exclusion wins wherever it stands, and also over a named domain.
	covers := func(domains []string, name string) bool { return MITM{Domains: domains}.Sites().Covers(name) }
	if covers([]string{"!pay.shop.example", "shop.example"}, "pay.shop.example") || !covers([]string{"!pay.shop.example", "shop.example"}, "www.shop.example") {
		t.Error("exclusion under a listed domain")
	}
	// Without "*" nothing unlisted is covered; exclusions alone intercept nothing.
	if covers([]string{"shop.example"}, "other.test") || covers([]string{"!a.example"}, "b.example") {
		t.Error("unlisted names covered")
	}
	if opensSites([]string{"!a.example"}) || opensSites([]string{"# why", "", "!~a"}) || !opensSites([]string{"!a.example", "*"}) || !opensSites([]string{"~a"}) {
		t.Error("Intercepts")
	}
	// Other wildcard shapes are refused rather than guessed at.
	for _, bad := range []string{"*.com.*", "ex*ample.com", "!", "!*", "com"} {
		b := Default()
		b.MITM.Domains = []string{bad}
		b.Normalize()
		if err := b.Validate(); err == nil || !strings.Contains(err.Error(), "mitm.domains") {
			t.Errorf("%q accepted (%v): %v", bad, b.MITM.Domains, err)
		}
	}
}

func TestContentRules(t *testing.T) {
	c := Default()
	c.Policies = []Policy{{ID: 1, Name: "Work", Enabled: true, Tunnels: []string{"wgc1"}, Domains: []string{"example.com"}, Content: []ContentRule{
		{Sites: []string{" Example.COM ", "!cdn.example.com"}, Direction: "Download", Where: "body", Pattern: "Secret", Action: "replace", Replace: "x"},
		{Direction: "upload", Where: "url", Pattern: `id=(\d+)`, Regex: true}, // action defaults to record
		{Direction: "upload", Where: "body", Pattern: "x", Action: "route"},
	}}}
	c.Normalize()
	r := c.Policies[0].Content
	if r[0].Direction != "download" || r[0].Sites[0] != "example.com" || r[1].Action != ContentRecord {
		t.Fatalf("normalized: %+v", r)
	}
	if !r[0].Covers("www.example.com") || r[0].Covers("cdn.example.com") || r[0].Covers("other.org") || !r[1].Covers("anything.test") {
		t.Error("site filter")
	}
	only := ContentRule{Sites: []string{"!bank.example"}}
	if !only.Covers("a.test") || only.Covers("www.bank.example") {
		t.Error("a filter of exclusions covers every other site")
	}
	if errs := contentErrors(c); len(errs) != 0 {
		t.Fatalf("valid rules refused: %v", errs)
	}
	bad := map[string]ContentRule{
		"direction":             {Direction: "both", Where: "body", Pattern: "x", Action: "record"},
		"where":                 {Direction: "upload", Where: "cookie", Pattern: "x", Action: "record"},
		"address of a download": {Direction: "download", Where: "url", Pattern: "x", Action: "record"},
		"action":                {Direction: "upload", Where: "body", Pattern: "x", Action: "delete"},
		"empty pattern":         {Direction: "upload", Where: "body", Pattern: "", Action: "record"},
		"bad regex":             {Direction: "upload", Where: "body", Pattern: "(", Regex: true, Action: "record"},
		"matches nothing":       {Direction: "upload", Where: "body", Pattern: "a*", Regex: true, Action: "record"},
		"site":                  {Sites: []string{"not a name"}, Direction: "upload", Where: "body", Pattern: "x", Action: "record"},
	}
	for name, rule := range bad {
		c2 := Default()
		c2.Policies = []Policy{{ID: 1, Name: "Work", Enabled: true, Content: []ContentRule{rule}}}
		if errs := contentErrors(c2); len(errs) != 1 {
			t.Errorf("%s: %v", name, errs)
		}
	}
	// route needs somewhere to route to.
	c3 := Default()
	c3.Policies = []Policy{{ID: 1, Name: "Work", Enabled: true, Content: []ContentRule{{Direction: "upload", Where: "body", Pattern: "x", Action: "route"}}}}
	if errs := contentErrors(c3); len(errs) != 1 {
		t.Errorf("route without a tunnel: %v", errs)
	}
}

func contentErrors(c *Config) []string {
	var errs []string
	c.validateContent(func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) })
	return errs
}

func TestStrictNetworks(t *testing.T) {
	mk := func() *Config {
		c := Default()
		c.Experiments = map[string]FlagScope{FlagMITM: {Networks: []string{"br52", "br53"}}}
		c.MITM.Domains = []string{"*"}
		return c
	}
	c := mk()
	c.MITM.StrictNetworks = []string{" br53", "br52", "br53"}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.MITM.StrictNetworks, ","); got != "br52,br53" || !c.MITM.Strict("br52") || c.MITM.Strict("br0") {
		t.Fatalf("strict networks %q", got)
	}
	// Only a network the experiment is on for can require the certificate.
	c = mk()
	c.MITM.StrictNetworks = []string{"br54"}
	c.Normalize()
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "strict_networks") {
		t.Fatalf("a network outside the experiment: %v", err)
	}
	// Without the join page no device could ever pass.
	c = mk()
	c.MITM.StrictNetworks = []string{"br52"}
	c.MITM.PortalOff = true
	c.Normalize()
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "join page") {
		t.Fatalf("strict without the join page: %v", err)
	}
}

// A content rule's sites may carry a path.
func TestContentRulePaths(t *testing.T) {
	c := Default()
	c.Policies = []Policy{{ID: 1, Name: "Work", Enabled: true, Content: []ContentRule{{Direction: "upload", Where: "url", Pattern: "x",
		Sites: []string{" https://WWW.Example.com/HelloWorld/?q=1#top ", "example.org/", "/api", "!shop.example/Private", "*.cdn.example/img*", "plain.example"}}}}}
	c.Normalize()
	if err := c.Validate(); err != nil && strings.Contains(err.Error(), "site ") {
		t.Fatal(err)
	}
	got := c.Policies[0].Content[0].Sites
	want := []string{"www.example.com/HelloWorld", "example.org", "*/api", "!shop.example/Private", "cdn.example/img*", "plain.example"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("normalized %q, want %q", got, want)
	}
	r := ContentRule{Sites: []string{"www.example.com/helloworld", "!www.example.com/helloworld/secret", "*/api", "cdn.example/img*"}}
	for _, tc := range []struct {
		host, path string
		want       bool
	}{
		{"www.example.com", "/helloworld", true},
		{"www.example.com", "/helloworld/page", true},
		{"sub.www.example.com", "/helloworld", true}, // a name covers its subdomains, as everywhere
		{"www.example.com", "/helloworldwide", false},
		{"www.example.com", "/HelloWorld", false}, // paths are case-sensitive
		{"www.example.com", "/", false},
		{"www.example.com", "/helloworld/secret", false},
		{"www.example.com", "/helloworld/secret/x", false},
		{"www.example.com", "/api/v1", true}, // */api: every site
		{"other.example", "/api", true},
		{"other.example", "/apis", false},
		{"cdn.example", "/img", true},
		{"cdn.example", "/img-large/a.png", true}, // trailing *: every path starting so
		{"cdn.example", "/css", false},
	} {
		if got := r.CoversPath(tc.host, tc.path); got != tc.want {
			t.Errorf("%s%s: %v, want %v", tc.host, tc.path, got, tc.want)
		}
	}
	// Before decryption only the name is known: the rule may apply.
	if !r.Covers("www.example.com") || !r.Covers("anything.example") {
		t.Error("a rule with paths must be considered for its sites")
	}
	// Only an exclusion with a path: the rest of that site, and every other site.
	only := ContentRule{Sites: []string{"!bank.example/login"}}
	if !only.Covers("bank.example") || only.CoversPath("bank.example", "/login/step2") || !only.CoversPath("bank.example", "/news") || !only.CoversPath("x.example", "/login") {
		t.Error("an exclusion with a path")
	}
	// No path: as before.
	plain := ContentRule{Sites: []string{"example.com", "!bank.example.com"}}
	if !plain.CoversPath("a.example.com", "/x") || plain.CoversPath("bank.example.com", "/x") || plain.Covers("bank.example.com") || plain.Covers("other.org") {
		t.Error("sites without paths changed")
	}
	// What is refused.
	for _, bad := range []string{"exa mple.com/x", "!*", "example.com/a b"} {
		c := Default()
		c.Policies = []Policy{{ID: 1, Name: "Work", Enabled: true, Content: []ContentRule{{Direction: "upload", Where: "url", Pattern: "x", Sites: []string{bad}}}}}
		c.Normalize()
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "site ") {
			t.Errorf("%q accepted as %q", bad, c.Policies[0].Content[0].Sites)
		}
	}
}

func TestMITMSiteRules(t *testing.T) {
	c := Default()
	// What older versions can read stays where they read it.
	c.MITM.SiteRules = []string{"Shop.example", "!bank.example"}
	c.Normalize()
	if err := c.Validate(); err != nil || strings.Join(c.MITM.Domains, " ") != "shop.example !bank.example" || c.MITM.SiteRules != nil {
		t.Fatalf("%+v %v", c.MITM, err)
	}
	// A list with more goes to the other place as a whole.
	c.MITM.SiteRules = []string{"!~bank", "=one.example"}
	c.Normalize()
	if err := c.Validate(); err != nil || c.MITM.Domains != nil || strings.Join(c.MITM.SiteRules, " ") != "shop.example !bank.example !~bank =one.example" {
		t.Fatalf("%+v %v", c.MITM, err)
	}
	for name, want := range map[string]bool{"www.shop.example": true, "mybank.shop.example": false, "one.example": true, "a.one.example": false} {
		if c.MITM.Sites().Covers(name) != want {
			t.Errorf("%s: want %v", name, want)
		}
	}
	c.MITM.SiteRules = []string{"drop:*;text:x", "!a.example"}
	if err := c.Validate(); err != nil || c.Intercepts() {
		t.Errorf("a list that opens nothing: %v", err)
	}
	c.MITM.SiteRules = []string{`drop[app="name:x"]:a.example`}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), ErrSiteApp.Error()) {
		t.Errorf("app= was taken: %v", err)
	}
	c.MITM.SiteRules = []string{"~shop", "session:a.example"}
	c.Normalize()
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "mitm.site_rules") {
		t.Errorf("session: was taken: %v", err)
	}
}

func TestLoadQuotesSavedValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(path, []byte(`{"mitm":{"site_rules":["replace:a.example;text:a b;to:\"x\""]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	want := `replace:a.example;text:"a b";to:"\"x\""`
	for range 2 { // the second time the file has the new form
		c, err := Load(path)
		if err != nil || len(c.MITM.SiteRules) != 1 || c.MITM.SiteRules[0] != want {
			t.Fatalf("%+v %v", c, err)
		}
		c.Normalize()
		if err := Save(path, c); err != nil || !c.MITM.QuotedSites {
			t.Fatal(err)
		}
	}
}

// A file from before "*" and "**" differed keeps its meaning, once.
func TestLoadStars(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(path, []byte(`{"mitm":{"per_policy":true,"domains":["*"],"site_rules":["drop:**/x"]},
		"mitm_lists":[{"name":"L","lines":["* # all"]}],
		"policies":[{"id":1,"name":"p","domains":["a.example"],"lists":["R"],"mitm":["*","drop:**/x","b.example"]}],
		"rule_lists":[{"name":"R","domains":["c.example"]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := range 3 { // the third time with lines written now
		c, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"**", "drop:*/x", "b.example"}
		if i == 2 {
			want = []string{"*", "drop:**/x"}
		}
		if p := c.Policies[0]; !slices.Equal(p.MITM, want) || i < 2 && c.MITMLists[0].Lines[0] != "** # all" {
			t.Fatalf("%d: %+v %+v", i, p.MITM, c.MITMLists)
		}
		if l := c.MITM.Sites(); !l.Match("any.example").Matched || slices.Contains(c.MITM.SiteLines(), "drop:**/x") {
			t.Errorf("%d: the list for the rest: %q", i, c.MITM.SiteLines())
		}
		if i == 1 {
			c.Policies[0].MITM = []string{"*", "drop:**/x"}
		}
		c.Normalize()
		if !c.MITM.NamedStars { // also for * in the list for the rest
			t.Errorf("%d: %+v", i, c.MITM)
		}
		if err := Save(path, c); err != nil {
			t.Fatal(err)
		}
		if got := c.NamedSites(c.Policies[0]); !slices.Contains(got, "a.example") || !slices.Contains(got, "c.example") {
			t.Errorf("%q", got)
		}
	}
}

func TestCheckQuoted(t *testing.T) {
	for _, c := range []struct {
		m    MITM
		want error
	}{
		{MITM{SiteRules: []string{"~a", "drop:a.example;text:x"}}, nil},
		{MITM{SiteRules: []string{`drop:a.example;text:"x"`}}, ErrOldSites},
		{MITM{SiteRules: []string{"drop:a.example;text:a b"}}, ErrOldSites},
		{MITM{SiteRules: []string{`drop:a.example;text:"a b"`}, QuotedSites: true}, nil},
		{MITM{SiteRules: []string{"*", "**", "drop:*/ads"}, QuotedSites: true}, nil},
		{MITM{SiteRules: []string{"a.example", "drop:**/ads"}, QuotedSites: true}, ErrOldSites},
		{MITM{SiteRules: []string{"a.example", "drop:**/ads"}, QuotedSites: true, NamedStars: true}, nil},
	} {
		if err := c.m.CheckQuoted(); err != c.want {
			t.Errorf("%+v: %v", c.m, err)
		}
	}
}
