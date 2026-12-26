package engine

import (
	"os"
	"path/filepath"
	"slices"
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

// A policy for groups without devices is for nobody: it is off for the engine,
// and the page says why.
func TestEmptyGroups(t *testing.T) {
	e := New(DefaultPaths(t.TempDir()), &system.Recorder{})
	cfg := config.Default()
	cfg.Groups = []config.Group{{Name: "Kids"}, {Name: "TVs", MACs: []string{"02:00:00:00:00:01"}}}
	pol := func(id int, name string, on bool, devices ...string) config.Policy {
		return config.Policy{ID: id, Name: name, Enabled: on, Domains: []string{"example.com"}, Devices: devices, Tunnels: []string{"wgc1"}}
	}
	cfg.Policies = []config.Policy{
		pol(1, "empty", true, "group:Kids"),
		pol(2, "off", false, "group:Kids"),
		pol(3, "one", true, "group:Kids", "group:TVs"),
		pol(4, "all", true),
		pol(5, "gone", true, "group:Guests"), // no such group
	}
	cfg.Policies[0].Leak.BlockDoH = true
	cfg.Policies[0].ClientTag = config.ClientTags[0]
	cfg.Policies[0].ClientTunnels = []config.ClientTunnel{{Tunnel: "wgc1", ID: 9}}
	warned := func() string {
		var got []string
		for _, w := range e.Warnings() {
			name, _, ok := strings.Cut(strings.TrimPrefix(w, `policy "`), `" does nothing now`)
			if !ok {
				t.Errorf("warning: %q", w)
			}
			got = append(got, name)
		}
		return strings.Join(got, " ")
	}
	inForce := func() (ids []int) {
		for _, st := range e.states(e.rt, Caps{}) {
			ids = append(ids, st.Policy.ID)
		}
		return ids
	}
	e.cfg, e.rt = cfg, cfg.Runtime()
	if got := inForce(); !slices.Equal(got, []int{3, 4}) {
		t.Errorf("in force: %v", got)
	}
	if got := warned(); got != "empty gone" {
		t.Errorf("warned of %q", got)
	}
	if cfg.DoHBlockedLANWide() || e.rt.DoHBlockedLANWide() {
		t.Error("a policy for nobody blocks DNS over HTTPS for all")
	}
	if !cfg.Policies[0].Enabled {
		t.Error("the person's own settings were changed")
	}
	if err := e.SetOverride(1, "wgc1", 0, true); err == nil || !strings.Contains(err.Error(), "groups are empty") {
		t.Errorf("a tunnel by hand: %v", err)
	}
	// An app that manages the router still sees it switched on, and why it does nothing.
	if s := e.policySwitches(); len(s) != 5 || !s[0].On || !strings.Contains(s[0].Text, "groups are empty") || s[1].On || s[1].Text != "Off" {
		t.Errorf("switches %+v", s)
	}
	// With a device in the group it works again.
	cfg.Groups[0].MACs = []string{"02:00:00:00:00:02"}
	e.rt = cfg.Runtime()
	if got := inForce(); !slices.Equal(got, []int{1, 3, 4, 9}) || warned() != "gone" {
		t.Errorf("in force with a device: %v, warned of %q", got, warned())
	}
	cfg.Groups[0].MACs = nil
	e.rt = cfg.Runtime()
	e.disabled.Store(true)
	if got := warned(); got != "" {
		t.Errorf("warned while off: %q", got)
	}
}
