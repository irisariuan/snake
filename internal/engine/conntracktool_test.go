package engine

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/irisariuan/snake/internal/system"
)

// The conntrack tool says on stderr how many entries it listed while the
// last ones are still in its buffer: that must not cut an entry in two. A
// registered connection that is missed is not remembered, and could leave
// its policy.
func TestConntrackToolSummary(t *testing.T) {
	dir := t.TempDir()
	tool := "#!/bin/sh\nprintf 'ipv4 2 udp 17 29 src=192.168.1.2 dst=203.'\necho 'conntrack v1.4.8 (conntrack-tools): 1 flow entries have been shown.' >&2\necho '0.113.80'\n"
	if err := os.WriteFile(filepath.Join(dir, "conntrack"), []byte(tool), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	e, _ := routeEngine(t)
	e.R, e.conntrackPath = system.Exec{}, filepath.Join(dir, "no-procfs")
	f, ok := e.conntrackTable()
	if !ok {
		t.Fatal("no table")
	}
	defer f.Close()
	b, _ := io.ReadAll(f)
	if !strings.Contains(string(b), "dst=203.0.113.80\n") {
		t.Errorf("an entry was cut in two: %q", b)
	}
}
