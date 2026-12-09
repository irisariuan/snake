package config

import (
	"encoding/json"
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
	if !c.MITM.Covers("a.b.example.com") || !c.MITM.Covers("example.org") || c.MITM.Covers("notexample.com") {
		t.Fatal("Covers")
	}

	// Scopes.
	if !sc.ForPolicy(1) || sc.ForPolicy(3) || !sc.ForNetwork("br52") || sc.ForNetwork("br0") || !sc.Any() {
		t.Fatal("scope checks")
	}
	if r := (FlagScope{Router: true}); !r.ForPolicy(9) || !r.ForNetwork("br9") {
		t.Fatal("router scope covers everything")
	}

	// A stable build ignores every flag; an experimental build ignores
	// flags it does not know.
	if c.Experiment(FlagMITM, false).Any() {
		t.Fatal("a stable build ran an experiment")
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
		if got := c.MITM.Covers(name); got != want {
			t.Errorf("Covers(%q) = %v, want %v", name, got, want)
		}
	}
	// An exclusion wins wherever it stands, and also over a named domain.
	if MITMCovers([]string{"!pay.shop.example", "shop.example"}, "pay.shop.example") || !MITMCovers([]string{"!pay.shop.example", "shop.example"}, "www.shop.example") {
		t.Error("exclusion under a listed domain")
	}
	// Without "*" nothing unlisted is covered; exclusions alone intercept nothing.
	if MITMCovers([]string{"shop.example"}, "other.test") || MITMCovers([]string{"!a.example"}, "b.example") {
		t.Error("unlisted names covered")
	}
	if MITMIncludes([]string{"!a.example"}) || MITMIncludes(nil) || !MITMIncludes([]string{"!a.example", "*"}) {
		t.Error("MITMIncludes")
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
