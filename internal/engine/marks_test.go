package engine

import (
	"fmt"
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
	tag := pol(6, "tag", true, nil, "group:Kids")
	tag.ClientTag = config.ClientTags[0]
	cfg.Policies = append(cfg.Policies, tag)
	for i, leak := range []config.Leak{{HijackDNS: true}, {BlockQUIC: true}, {BlockDoT: true}, {BlockDoH: true}} {
		p := pol(7+i, fmt.Sprint("leak", i), true, nil, "group:Kids")
		p.Leak = leak
		cfg.Policies = append(cfg.Policies, p)
	}
	content := pol(11, "content", true, nil, "group:Kids")
	content.Content = []config.ContentRule{{Action: "block"}}
	cfg.Policies = append(cfg.Policies, content)
	check := func(want string) {
		t.Helper()
		e.cfg, e.rt = cfg, cfg.Runtime()
		var got []string
		for _, w := range e.Warnings() {
			name, _, ok := strings.Cut(strings.TrimPrefix(w, `policy "`), `" is not limited to any devices`)
			if !ok {
				t.Errorf("warning: %q", w)
			}
			got = append(got, name)
		}
		if g := strings.Join(got, " "); g != want {
			t.Errorf("warned of %q, want %q", g, want)
		}
	}
	check("empty tag leak0 leak1 leak2 leak3")
	// Then it is not the policies that decide about encrypted DNS.
	cfg.Settings.BlockDoT, cfg.Settings.BlockDoH = config.BlockAlways, config.BlockNever
	check("empty tag leak0 leak1")
	cfg.MITM.Domains = []string{"example.com"}
	cfg.Experiments = map[string]config.FlagScope{config.FlagMITM: {Router: true}}
	check("empty tag leak0 leak1 content")
	e.disabled.Store(true) // no rules are in force
	check("")
}
