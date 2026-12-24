package engine

import (
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/health"
	"github.com/irisariuan/snake/internal/system"
)

func overrideEngine(t *testing.T) *Engine {
	t.Helper()
	e := New(DefaultPaths(t.TempDir()), &system.Recorder{})
	c := config.Default()
	c.Policies = []config.Policy{{ID: 1, Name: "TV", Enabled: true, KillSwitch: true, Tunnels: []string{"wgc1", "wgc2", "wgc3"}, Domains: []string{"example.com"}, Leak: config.DefaultLeak()}}
	c.Settings.AutoFailback = false // the hardest case: nothing moves a policy back
	c.ApplyDefaults()
	c.Normalize()
	if err := config.Save(e.P.Config, c); err != nil {
		t.Fatal(err)
	}
	if err := e.Load(); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"wgc1", "wgc2", "wgc3"} {
		setHealth(e, n, true, time.Hour)
	}
	e.decide()
	wantActive(t, e, "wgc1")
	return e
}

func setHealth(e *Engine, tunnel string, ok bool, since time.Duration) {
	st := health.Status{Tunnel: tunnel, Exists: true, Healthy: ok, Reason: "down"}
	if ok {
		st.Reason, st.HealthySince = "", time.Now().Add(-since)
	}
	e.mon.Set(st)
}

func wantActive(t *testing.T, e *Engine, want string) {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	if got := e.active[1]; got != want {
		t.Fatalf("active = %q, want %q", got, want)
	}
}

func expire(e *Engine) {
	e.mu.Lock()
	defer e.mu.Unlock()
	o := e.overrides[1]
	past := time.Now().Add(-time.Second)
	o.Until = &past
	e.overrides[1] = o
}

func TestOverrideTemporary(t *testing.T) {
	e := overrideEngine(t)
	if err := e.SetOverride(1, "wgc2", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	wantActive(t, e, "wgc2")
	e.decide() // the regular check does not undo it
	wantActive(t, e, "wgc2")
	expire(e)
	e.decide()
	wantActive(t, e, "wgc1")
	if _, err := os.Stat(e.P.Overrides); !os.IsNotExist(err) {
		t.Fatalf("an ended choice is still saved: %v", err)
	}
}

// 0 seconds: one health interval.
func TestOverrideOnePeriod(t *testing.T) {
	e := overrideEngine(t)
	if err := e.SetOverride(1, "wgc3", 0, false); err != nil {
		t.Fatal(err)
	}
	h, _ := e.intervals()
	e.mu.Lock()
	left := time.Until(*e.overrides[1].Until)
	e.mu.Unlock()
	if left > h || left < h-5*time.Second {
		t.Fatalf("lasts %s, want about %s", left, h)
	}
}

// While the chosen tunnel is down the policy uses its others, and returns
// only after the tunnel has been healthy for failback_hold.
func TestOverrideTunnelDown(t *testing.T) {
	e := overrideEngine(t)
	if err := e.SetOverride(1, "wgc3", 0, true); err != nil {
		t.Fatal(err)
	}
	wantActive(t, e, "wgc3")
	setHealth(e, "wgc3", false, 0)
	e.decide()
	wantActive(t, e, "wgc1")
	setHealth(e, "wgc3", true, time.Second)
	e.decide()
	wantActive(t, e, "wgc1")
	setHealth(e, "wgc3", true, time.Hour)
	e.decide()
	wantActive(t, e, "wgc3")
	for _, n := range []string{"wgc1", "wgc2", "wgc3"} {
		setHealth(e, n, false, 0)
	}
	e.decide()
	wantActive(t, e, "") // the kill switch takes over, as without a choice
	setHealth(e, "wgc3", true, time.Second)
	e.decide()
	wantActive(t, e, "wgc3") // nothing better: no waiting
}

func TestOverrideWrongCountry(t *testing.T) {
	e := overrideEngine(t)
	e.mu.Lock()
	e.rt.Policies[0].ExpectedCountry = "US"
	e.mu.Unlock()
	st, _ := e.mon.Get("wgc2")
	st.Country = "CA"
	e.mon.Set(st)
	if err := e.SetOverride(1, "wgc2", 0, true); err != nil {
		t.Fatal(err)
	}
	wantActive(t, e, "wgc1")
}

func TestOverrideSurvivesRestart(t *testing.T) {
	e := overrideEngine(t)
	if err := e.SetOverride(1, "wgc2", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	again := New(e.P, &system.Recorder{})
	if err := again.Load(); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"wgc1", "wgc2"} {
		setHealth(again, n, true, time.Hour)
	}
	again.decide()
	wantActive(t, again, "wgc2")
	if o := again.Status().Policies[0].Override; o == nil || o.Tunnel != "wgc2" || o.Until == nil {
		t.Fatalf("status shows %+v", o)
	}
}

func TestOverrideAndConfigSave(t *testing.T) {
	e := overrideEngine(t)
	if err := e.SetOverride(1, "wgc2", 0, true); err != nil {
		t.Fatal(err)
	}
	has := func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		_, ok := e.overrides[1]
		return ok
	}
	save := func(fn func(c *config.Config)) {
		t.Helper()
		c := e.Config()
		fn(c)
		_ = e.SetConfig(c) // applying needs a router
	}
	save(func(c *config.Config) { c.Policies[0].Name = "Television" })
	if !has() {
		t.Fatal("an unrelated save ended the choice")
	}
	save(func(c *config.Config) { c.Policies[0].Tunnels = []string{"wgc1", "wgc3"} })
	if has() {
		t.Fatal("the choice outlived its tunnel's place in the policy")
	}
	// A new policy that gets a deleted one's id does not inherit its choice.
	if err := e.SetOverride(1, "wgc3", 0, true); err != nil {
		t.Fatal(err)
	}
	save(func(c *config.Config) { c.Policies[0].ID, c.Policies[0].Name = 0, "Other" })
	if e.Config().Policies[0].ID != 1 {
		t.Fatal("test needs the id to be used again")
	}
	if has() {
		t.Fatal("a new policy inherited the choice")
	}
}

func TestOverrideRefused(t *testing.T) {
	e := overrideEngine(t)
	for _, c := range []struct {
		id  int
		tun string
		d   time.Duration
	}{{2, "wgc1", 0}, {1, "wgc5", 0}, {1, "", 0}, {1, "wgc2", MaxOverride + 1}, {1, "wgc2", -1}} {
		if err := e.SetOverride(c.id, c.tun, c.d, false); err == nil {
			t.Errorf("%+v was accepted", c)
		}
	}
	e.disabled.Store(true)
	if e.SetOverride(1, "wgc2", 0, true) == nil || e.Reconsider(0) == nil {
		t.Error("accepted while snake is disabled")
	}
}

// A choice that cannot be saved is not made.
func TestOverrideNotSaved(t *testing.T) {
	e := overrideEngine(t)
	e.P.Overrides = t.TempDir() + "/missing/overrides.json"
	if err := e.SetOverride(1, "wgc2", 0, true); err == nil || !strings.Contains(err.Error(), "could not be saved") {
		t.Fatalf("err = %v", err)
	}
	e.decide()
	wantActive(t, e, "wgc1")
}

func TestReconsider(t *testing.T) {
	e := overrideEngine(t)
	setHealth(e, "wgc1", false, 0)
	e.decide()
	wantActive(t, e, "wgc2")
	setHealth(e, "wgc1", true, time.Second)
	e.decide()
	wantActive(t, e, "wgc2") // auto fail-back is off
	if err := e.Reconsider(1); err != nil {
		t.Fatal(err)
	}
	wantActive(t, e, "wgc1")
	if e.Reconsider(9) == nil {
		t.Error("an unknown policy was accepted")
	}
	// A manual choice stays.
	if err := e.SetOverride(1, "wgc3", 0, true); err != nil {
		t.Fatal(err)
	}
	if err := e.Reconsider(0); err != nil {
		t.Fatal(err)
	}
	wantActive(t, e, "wgc3")
	if err := e.ClearOverride(1); err != nil {
		t.Fatal(err)
	}
	wantActive(t, e, "wgc1")
}

// In the daemon the choice waits for the health check that Reconsider
// starts, and is handed to one check only.
func TestReconsiderWaitsForCheck(t *testing.T) {
	e := overrideEngine(t)
	e.daemon = true
	if err := e.Reconsider(0); err != nil {
		t.Fatal(err)
	}
	if len(e.kick) != 1 {
		t.Fatal("no health check was asked for")
	}
	if got := e.takeReconsider(); !got[1] {
		t.Fatalf("got %v", got)
	}
	if got := e.takeReconsider(); got != nil {
		t.Fatalf("handed out twice: %v", got)
	}
}

// Automatic selection: a small gain does not move a policy, being asked does.
func TestReconsiderAutoSelect(t *testing.T) {
	s := config.DefaultSettings()
	now := time.Now()
	p := config.Policy{Tunnels: []string{"wgc1", "wgc2"}, Selection: config.SelectLatency}
	st := map[string]health.Status{
		"wgc1": {Healthy: true, RTTMs: 50, HealthySince: now.Add(-time.Second)},
		"wgc2": {Healthy: true, RTTMs: 45, HealthySince: now.Add(-time.Second)},
	}
	if got, _ := chooseTunnel(p, "wgc1", "", false, now, st, s, now); got != "wgc1" {
		t.Fatalf("moved to %s by itself", got)
	}
	if got, _ := chooseTunnel(p, "wgc1", "", true, now, st, s, now); got != "wgc2" {
		t.Fatalf("stayed on %s when asked", got)
	}
}

// The web page's requests, the timers and the health check decide, apply
// and read the state at the same time.
func TestOverrideParallel(t *testing.T) {
	e := overrideEngine(t)
	stop := time.Now().Add(1500 * time.Millisecond)
	var wg sync.WaitGroup
	loop := func(f func(i int)) {
		wg.Go(func() {
			for i := 0; time.Now().Before(stop); i++ {
				f(i)
			}
		})
	}
	loop(func(i int) { _ = e.SetOverride(1, []string{"wgc2", "wgc3"}[i%2], time.Millisecond, i%3 == 0) })
	loop(func(int) { _ = e.ClearOverride(1) })
	loop(func(int) { _ = e.Reconsider(0) })
	loop(func(i int) { setHealth(e, "wgc1", i%2 == 0, time.Hour); _ = e.choose(nil, "test") })
	loop(func(int) { _ = e.Status() })
	loop(func(int) { _ = e.SetConfig(e.Config()) })
	wg.Wait()
	if err := e.ClearOverride(1); err != nil {
		t.Fatal(err)
	}
	setHealth(e, "wgc1", true, time.Hour)
	_ = e.choose(map[int]bool{1: true}, "test")
	wantActive(t, e, "wgc1")
}
