package engine

import (
	"os"
	"strings"
	"testing"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/system"
)

// Settings with a rule in Hiss that this version finds a mistake in are used, and a
// warning says what the policy does. They can be changed elsewhere.
func TestLoadsRefusedHiss(t *testing.T) {
	paths := DefaultPaths(t.TempDir())
	e := New(paths, &system.Recorder{})
	e.DryRun = true
	cfg := config.Default()
	cfg.Policies = []config.Policy{{ID: 1, Name: "Work", Enabled: true, Tunnels: []string{"wgc1"},
		Domains: []string{"@rules 2", "a.example -> dorp"}, MITM: []string{"@rules 2", "b.example -> dorp"}}}
	if err := config.Save(paths.Config, cfg); err != nil {
		t.Fatal(err)
	}
	if err := e.Load(); err != nil {
		t.Fatal(err)
	}
	w := strings.Join(e.Warnings(), "\n")
	if !strings.Contains(w, `policy "Work" blocks the whole internet`) || !strings.Contains(w, `the MITM rules of policy "Work" open no site`) {
		t.Error(w)
	}
	change := func(f func(c *config.Config)) error {
		c, err := config.Load(paths.Config)
		if err != nil {
			t.Fatal(err)
		}
		f(c)
		return e.setConfig(c)
	}
	if err := change(func(c *config.Config) { c.Policies[0].Name = "Home" }); err != nil {
		t.Error(err)
	}
	if err := change(func(c *config.Config) { c.Policies[0].Domains[1] = "c.example -> dorp" }); err == nil {
		t.Error("a new mistake is taken")
	}
	if b, err := os.ReadFile(paths.Config); err != nil || !strings.Contains(string(b), "dorp") {
		t.Error("the rules are not as they were", err)
	}
}
