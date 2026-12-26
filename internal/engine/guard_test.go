package engine

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/irisariuan/snake-core/shared/asn"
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

func TestSavedSet(t *testing.T) {
	in := "create SNK_1_d4 hash:ip family inet hashsize 1024 maxelem 65536 timeout 60\nadd SNK_1_d4 203.0.113.9 timeout 33\nadd SNK_1_d4 203.0.113.1 timeout 5\n"
	want := "create SNK_1_d4 hash:ip family inet hashsize 1024 maxelem 65536 timeout 60\nadd SNK_1_d4 203.0.113.1\nadd SNK_1_d4 203.0.113.9\n"
	if got := savedSet("SNK_1_d4", in); got != want {
		t.Errorf("%q", got)
	}
	if got := savedSet("SNK_1_c4", "create SNK_1_c4 hash:ip,port,ip timeout 60\nadd SNK_1_c4 1.2.3.4,5,6.7.8.9 timeout 3\n"); got != "create SNK_1_c4 hash:ip,port,ip timeout 60\n" {
		t.Errorf("connections are kept: %q", got)
	}
}
