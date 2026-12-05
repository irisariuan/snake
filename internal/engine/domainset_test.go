package engine

import (
	"testing"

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
