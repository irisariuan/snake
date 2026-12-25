package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/system"
)

func TestBadMarkMaskMigratedBack(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"version":2,"settings":{"mark_mask":1069547520}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	rec := &system.Recorder{Responses: map[string]string{"nvram get qos_enable": "1", "nvram get qos_type": "1"}}
	e := New(DefaultPaths(dir), rec)
	if err := e.Load(); err != nil {
		t.Fatal(err)
	}
	e.DetectCaps()
	if !e.Caps().AdaptiveQoS {
		t.Fatal("Adaptive QoS not detected")
	}
	saved, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Version != config.CurrentVersion || saved.Settings.MarkMask != config.DefaultMarkMask || saved.MigratedMarkMask() != 0 {
		t.Fatalf("migration not saved: version %d mask %#x", saved.Version, saved.Settings.MarkMask)
	}

	// The separate connection mask is safe with Adaptive QoS enabled.
	if w := e.Warnings(); len(w) != 0 {
		t.Fatalf("warnings %v", w)
	}
}

// A policy for a group without devices takes every device's traffic: the page
// says so.
func TestWarnsOfEmptyGroups(t *testing.T) {
	e := New(DefaultPaths(t.TempDir()), &system.Recorder{})
	cfg := config.Default()
	cfg.Groups = []config.Group{{Name: "Kids"}, {Name: "TVs", MACs: []string{"02:00:00:00:00:01"}}}
	pol := func(id int, name string, on bool, domains []string, devices ...string) config.Policy {
		return config.Policy{ID: id, Name: name, Enabled: on, Domains: domains, Devices: devices}
	}
	site := []string{"example.com"}
	cfg.Policies = []config.Policy{
		pol(1, "empty", true, site, "group:Kids"),
		pol(2, "off", false, site, "group:Kids"),
		pol(3, "one", true, site, "group:Kids", "group:TVs"),
		pol(4, "all", true, site),
		pol(5, "nothing", true, nil, "group:Kids"), // routes nothing
	}
	e.cfg, e.rt = cfg, cfg.Runtime()
	w := e.Warnings()
	if len(w) != 1 || !strings.HasPrefix(w[0], `policy "empty" applies to every device`) {
		t.Errorf("warnings: %q", w)
	}
}
