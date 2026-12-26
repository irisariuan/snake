package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/asn"
	"github.com/irisariuan/snake/internal/system"
)

// A policy keeps the networks of its AS numbers when the USB drive with the
// lists is pulled out: without them their traffic would leave by WAN.
func TestNetworksOutliveTheDrive(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "AS64500.json")
	if err := os.WriteFile(f, []byte(`{"fetched":"2026-12-01T00:00:00Z","prefixes":["203.0.113.0/24"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	e := &Engine{asnCache: &asn.Cache{Dir: dir}}
	for _, step := range []string{"with", "without"} {
		if got := e.netEntriesOf([]int{64500}, nil); len(got) != 1 || got[0] != "203.0.113.0/24" {
			t.Errorf("%s the file: %v", step, got)
		}
		_ = os.Remove(f)
	}
}

func TestSetEntries(t *testing.T) {
	in := "create SNK_1_d4 hash:ip family inet hashsize 1024 maxelem 65536 timeout 60\nadd SNK_1_d4 203.0.113.9 timeout 33\nadd SNK_1_d4 203.0.113.1 timeout 5\n"
	if got := strings.Join(setEntries(in), " "); got != "203.0.113.1 203.0.113.9" {
		t.Errorf("%q", got)
	}
	if !passing("SNK_1_c4") || !passing("SNK_12_s6") || passing("SNK_1_d4") {
		t.Error("passing")
	}
}

// Without its settings on the drive the daemon must not run with none: that
// would be without the kill switches, and write that to flash as well.
func TestNoSettingsOnTheDrive(t *testing.T) {
	dir := t.TempDir()
	p := DefaultPaths(filepath.Join(dir, "base"))
	e := New(p, &system.Recorder{})
	if err := e.Load(); err != nil {
		t.Errorf("in flash: %v", err)
	}
	p.Guard = filepath.Join(dir, "guard")
	if err := New(p, &system.Recorder{}).Load(); err == nil {
		t.Error("loaded")
	}
}
