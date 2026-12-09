package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/irisariuan/snake/internal/logx"
)

func TestReportCrash(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "crash.log")
	logged := func() string {
		var b strings.Builder
		for _, e := range logx.Recent() {
			b.WriteString(e.Msg + "\n")
		}
		return b.String()
	}
	// Nothing to report: no file, an empty one, plain log lines.
	reportCrash(path)
	for _, content := range []string{"", "12:00:00 [INFO] applied (startup): 2 policies\n"} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		reportCrash(path)
	}
	if strings.Contains(logged(), "previous daemon") {
		t.Fatalf("reported without a crash:\n%s", logged())
	}
	// A panic is reported once and moved aside.
	trace := "12:00:00 [INFO] noise\npanic: assignment to entry in nil map\n\ngoroutine 42 [running]:\nmain.boom()\n"
	if err := os.WriteFile(path, []byte(trace), 0o600); err != nil {
		t.Fatal(err)
	}
	reportCrash(path)
	got := logged()
	if !strings.Contains(got, "previous daemon") || !strings.Contains(got, "panic: assignment to entry in nil map") || !strings.Contains(got, "main.boom()") {
		t.Errorf("crash not reported:\n%s", got)
	}
	if strings.Contains(got, "noise") {
		t.Errorf("log lines before the panic reported:\n%s", got)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("crash log not moved aside")
	}
	if b, _ := os.ReadFile(path + ".1"); string(b) != trace {
		t.Errorf("kept copy: %q", b)
	}
}
