package engine

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/irisariuan/snake/internal/system"
)

// The size that nvram gives on stderr must not get into a setting.
func TestNVRAMSize(t *testing.T) {
	dir := t.TempDir()
	tool := "#!/bin/sh\nprintf 'wgs1_enable=1\\nwgs1_c1_enable=1\\nwgs1_c1_name=Phone\\nwgs1_c1_addr=10.6.'\necho 'size: 65210 bytes (65862 left)' >&2\necho '0.2/32'\n"
	if err := os.WriteFile(filepath.Join(dir, "nvram"), []byte(tool), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	e, _ := routeEngine(t)
	e.R = system.Exec{}
	if out := e.VPNClients(); len(out) != 1 || out[0].MAC != "10.6.0.2" {
		t.Errorf("%+v", out)
	}
	if _, kv, err := e.firmwareClients(); err != nil || kv["wgs1_c1_addr"] != "10.6.0.2/32" {
		t.Errorf("%v %q", err, kv["wgs1_c1_addr"])
	}
}
