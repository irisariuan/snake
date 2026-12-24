package engine

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/settings"
	"github.com/irisariuan/snake/internal/system"
)

func settingsEngine(t *testing.T) *Engine {
	t.Helper()
	p := DefaultPaths(t.TempDir())
	e := New(p, &system.Recorder{})
	c := config.Default()
	c.Policies = []config.Policy{{Name: "p", Tunnels: []string{"wgc1"}, Domains: []string{"example.com"}, Devices: []string{"02:00:00:00:00:01"}}}
	c.ApplyDefaults()
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := config.Save(p.Config, c); err != nil {
		t.Fatal(err)
	}
	e.cfg = c
	return e
}

func TestWriteSettings(t *testing.T) {
	e := settingsEngine(t)
	path := settingsPath(e.P.Config)
	before, _ := os.ReadFile(e.P.Config)
	if err := e.writeSettings(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := settings.Decode(b); err != nil || c.Policies[0].Devices[0] != "02:00:00:00:00:01" {
		t.Errorf("read back: %v", err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Errorf("others can read the keys: %v", st.Mode())
	}
	if after, _ := os.ReadFile(e.P.Config); string(after) != string(before) {
		t.Error("config.json was changed")
	}

	// An older version changed config.json meanwhile: it counts.
	c, err := config.Load(e.P.Config)
	if err != nil {
		t.Fatal(err)
	}
	c.Policies[0].Name = "older"
	if err := config.Save(e.P.Config, c); err != nil {
		t.Fatal(err)
	}
	c, _ = config.Load(e.P.Config)
	c.Normalize()
	e.cfg = c
	if err := e.writeSettings(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); !strings.Contains(string(b), `"older"`) {
		t.Error("the file is still the one from before")
	}

	// Nothing is left that does not fit config.json.
	bad := config.Default()
	bad.Normalize()
	bad.Policies = []config.Policy{{ID: 1, Name: "p", Tunnels: []string{"wgx3"}}}
	e.cfg = bad
	if err := e.writeSettings(); err == nil {
		t.Error("a tunnel that is not there was taken")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("the old file is still there: %v", err)
	}

	e.cfg, e.DryRun = c, true
	if err := e.writeSettings(); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("a dry run wrote the file")
	}
}

// What cannot be written is said once, not at each change.
func TestKeepSettings(t *testing.T) {
	e := settingsEngine(t)
	e.cfg.Policies[0].Tunnels = []string{"wgx3"}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); e.keepSettings(ctx) }()
	said := func() (n int) {
		e.mu.Lock()
		defer e.mu.Unlock()
		for _, ev := range e.events {
			if strings.Contains(ev.Msg, "format of the Snake Apps") {
				n++
			}
		}
		return n
	}
	// One is taken, one waits, and a third says that the first is done.
	for range 3 {
		e.sharedKick <- struct{}{}
	}
	for end := time.Now().Add(5 * time.Second); said() == 0 && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	stop()
	<-done
	if n := said(); n != 1 {
		t.Errorf("said %d times", n)
	}
}
