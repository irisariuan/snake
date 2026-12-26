package engine

import (
	"context"
	"encoding/json"
	"fmt"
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
	if cannot, err := e.writeSettings(); cannot != nil || err != nil {
		t.Fatal(cannot, err)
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
	if cannot, err := e.writeSettings(); cannot != nil || err != nil {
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
	if cannot, _ := e.writeSettings(); cannot == nil {
		t.Error("a tunnel that is not there was taken")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("the old file is still there: %v", err)
	}

	// Too large for the router's flash: checked, not kept.
	if _, err := os.Create(path); err != nil {
		t.Fatal(err)
	}
	big := c.Policies[0]
	big.ID, big.Name, big.Domains = 2, "big", nil
	for i := range 20000 {
		big.Domains = append(big.Domains, fmt.Sprintf("site-%d.example.com", i))
	}
	e.cfg = config.Default()
	e.cfg.Policies = []config.Policy{big}
	e.cfg.Normalize()
	if cannot, err := e.writeSettings(); cannot != nil || err != nil {
		t.Error(cannot, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("a large file was kept")
	}

	// A fault in the conversion stops nothing.
	e.cfg = nil
	if cannot, _ := e.writeSettings(); cannot == nil {
		t.Error("a fault was not said")
	}

	e.cfg, e.DryRun = c, true
	if cannot, err := e.writeSettings(); cannot != nil || err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("a dry run wrote the file")
	}
}

// What cannot be written is said once, not at each change.
func TestKeepSettings(t *testing.T) {
	defer func(d time.Duration) { settingsDelay = d }(settingsDelay)
	settingsDelay = time.Millisecond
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

// With the experiment on, the other file is read, and only while it holds
// the same settings as config.json.
func TestReadSettings(t *testing.T) {
	e := settingsEngine(t)
	e.cfg.Experiments = map[string]config.FlagScope{config.FlagSettings: {Router: true}}
	if err := config.Save(e.P.Config, e.cfg); err != nil {
		t.Fatal(err)
	}
	if cannot, err := e.writeSettings(); cannot != nil || err != nil {
		t.Fatal(cannot, err)
	}
	// start loads as a new start of the daemon does; from the other file?
	start := func() (*config.Config, bool) {
		t.Helper()
		n := New(e.P, &system.Recorder{})
		if err := n.Load(); err != nil {
			t.Fatal(err)
		}
		other := false
		for _, ev := range n.events {
			other = other || strings.Contains(ev.Msg, "read from the file in the format of the Snake Apps")
		}
		return n.Config(), other
	}
	want, _ := json.Marshal(e.Config())
	if c, other := start(); !other {
		t.Error("the other file was not read")
	} else if got, _ := json.Marshal(c); string(got) != string(want) {
		t.Errorf("read\n%s\nwant\n%s", got, want)
	}

	// Both hold the same, so only the pointer shows whose settings these are.
	if own := e.Config(); e.readSettings(own) == own {
		t.Error("said that it read the other file, and did not")
	}

	path := settingsPath(e.P.Config)
	good, _ := os.ReadFile(path)
	for name, b := range map[string][]byte{
		"broken": good[:len(good)/2], "empty": {}, "no router's": []byte(`{"version":1}`), "null": []byte("null"),
	} {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if c, other := start(); other || c.Policies[0].Name != "p" {
			t.Errorf("%s: read it", name)
		}
	}
	if err := os.WriteFile(path, good, 0o600); err != nil {
		t.Fatal(err)
	}

	// An older version, the snake command or a restored backup changed
	// config.json.
	c, _ := config.Load(e.P.Config)
	c.Policies[0].Name = "older"
	if err := config.Save(e.P.Config, c); err != nil {
		t.Fatal(err)
	}
	if c, other := start(); other || c.Policies[0].Name != "older" {
		t.Error("read the file from before the change")
	}
	// Off: config.json, though the other one fits again.
	c.Experiments = nil
	if err := config.Save(e.P.Config, c); err != nil {
		t.Fatal(err)
	}
	c.Normalize()
	e.cfg = c
	if cannot, err := e.writeSettings(); cannot != nil || err != nil {
		t.Fatal(cannot, err)
	}
	if _, other := start(); other {
		t.Error("read it with the experiment off")
	}
}
