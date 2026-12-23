package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/system"
)

// An apply that was running when the configuration changed still asks for
// the rules of its own (old) policies. Those must not be cached as the
// rules of the new configuration's policy with the same id.
func TestDomainSetNotStaleAfterConfigChange(t *testing.T) {
	e := New(DefaultPaths(t.TempDir()), &system.Recorder{})
	oldP := config.Policy{ID: 1, Domains: []string{"old.example"}}
	newP := config.Policy{ID: 1, Domains: []string{"new.example"}}
	if !e.domainSet(oldP).MatchAny("old.example").Matched {
		t.Fatal("old rules do not match")
	}
	// The configuration changes; a caller with the old policy comes after.
	e.mu.Lock()
	e.rt = &config.Config{Policies: []config.Policy{newP}}
	e.mu.Unlock()
	e.domainSet(oldP)
	s := e.domainSet(newP)
	if !s.MatchAny("new.example").Matched || s.MatchAny("old.example").Matched {
		t.Fatal("the new policy got the old policy's rules")
	}
	// Copies of one policy share the compiled rules.
	if cp := newP; e.domainSet(cp) != s {
		t.Fatal("rules compiled again for the same policy")
	}
}

// The status document is asked for every ten seconds while the web UI is
// open, and the leak checks build on it. Both used to compile every
// policy's domain rules again on each call (47 ms and 18 MB for a policy
// of 20,000 rules); they must take the rules the engine already compiled.
func TestStatusUsesCompiledRules(t *testing.T) {
	e, rec := learnEngine(t)
	rec.Fail = nil
	var p config.Policy
	for _, c := range e.runtime().Policies {
		if c.Name == "Disney UK TV" {
			p = c
		}
	}
	if p.ID == 0 || !p.HasDomains() || p.DomainRules().NeedsInspector() {
		t.Fatalf("test policy: %+v", p)
	}
	mode := func() string {
		for _, ps := range e.Status().Policies {
			if ps.ID == p.ID {
				return ps.DomainMode
			}
		}
		t.Fatal("the policy is not in the status")
		return ""
	}
	if got := mode(); got != "dnsmasq" {
		t.Fatalf("domain mode %q, want dnsmasq", got)
	}
	// Other rules stand in the cache for the policy's own: a status that
	// compiles the policy's rules itself does not see them.
	e.mu.Lock()
	e.compiled[p.ID] = compiledRules{domains: p.Domains, set: match.MustCompile([]string{"~marker"})}
	e.mu.Unlock()
	if got := mode(); got != "degraded: plain rules only" {
		t.Errorf("status compiled the rules again: domain mode %q", got)
	}
	found := false
	for _, lc := range e.LeakChecks() {
		if lc.Policy != p.Name {
			continue
		}
		for _, w := range lc.Warn {
			found = found || strings.Contains(w, "need NFQUEUE")
		}
	}
	if !found {
		t.Error("the leak checks compiled the rules again")
	}
}

// The lookup tool's route through dnsmasq takes the compiled rules too.
func TestRouterRouteUsesCompiledRules(t *testing.T) {
	e, _ := lookupEngine(t)
	old := resolvDnsmasq
	resolvDnsmasq = filepath.Join(t.TempDir(), "resolv.dnsmasq")
	defer func() { resolvDnsmasq = old }()
	_ = os.WriteFile(resolvDnsmasq, []byte("server=1.1.1.1\n"), 0o600)
	e.active = map[int]string{1: "wgc1"}

	cfg := e.runtime()
	p := cfg.Policies[0]
	if got := hops(e.routerRoute(cfg, "www.netflix.com")); !strings.Contains(got, "resolves netflix.com") {
		t.Fatalf("test policy %q does not resolve its domains through its tunnel:\n%s", p.Name, got)
	}
	e.mu.Lock()
	e.compiled, e.compiledFor = map[int]compiledRules{
		p.ID: {domains: p.Domains, set: match.MustCompile([]string{"marker.example"})},
	}, e.rt
	e.mu.Unlock()
	if got := hops(e.routerRoute(cfg, "www.marker.example")); !strings.Contains(got, "resolves marker.example") {
		t.Errorf("the route compiled the rules again:\n%s", got)
	}
}

// A policy with nothing but drop: rules says too when the kernel cannot do
// them all.
func TestDropOnlyNeedsInspector(t *testing.T) {
	e, rec := learnEngine(t)
	rec.Fail = nil
	p := e.runtime().Policies[0]
	for rule, want := range map[string]string{
		"drop:~ads":              "degraded: plain rules only",
		"drop:ads.example":       "dnsmasq",
		"drop:asn:64500":         "",
		"drop:cidr:192.0.2.0/24": "",
	} {
		cfg := *e.runtime()
		q := p
		q.Domains, q.ASNs, q.CIDRs, q.Lists = []string{rule}, nil, nil, nil
		cfg.Policies = []config.Policy{q}
		e.mu.Lock()
		e.cfg, e.rt, e.compiled = &cfg, &cfg, nil
		e.mu.Unlock()
		if got := e.Status().Policies[0].DomainMode; got != want {
			t.Errorf("%s: domain mode %q, want %q", rule, got, want)
		}
		warned := strings.Contains(strings.Join(e.LeakChecks()[0].Warn, "\n"), "need NFQUEUE")
		if warned != strings.HasPrefix(want, "degraded") {
			t.Errorf("%s: warned %v", rule, warned)
		}
	}
}
