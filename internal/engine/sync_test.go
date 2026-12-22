package engine

import (
	"slices"
	"testing"
	"time"

	"github.com/irisariuan/snake/internal/config"
)

func syncEngine(t *testing.T) *Engine {
	t.Helper()
	e := overrideEngine(t)
	if _, err := e.UpdateConfig(func(c *config.Config) error {
		p := &c.Policies[0]
		p.ClientTag, p.ClientSync = 3, true
		p.ClientTunnels = []config.ClientTunnel{{Tunnel: "wgc2"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// The snakey tunnels are put in at run time only: a saved one needs
	// keys and a server.
	changeRuntime(e, func(rt *config.Config) {
		rt.Snakey = []config.Snakey{{ID: "skx1", Enabled: true}, {ID: "skx2", Enabled: true}}
		rt.Policies[0].Tunnels = []string{"wgc1", "wgc2", "skx1", "skx2"}
	})
	setHealth(e, "skx1", true, time.Hour)
	setHealth(e, "skx2", true, time.Hour)
	e.decide()
	wantActive(t, e, "wgc1")
	return e
}

// changeRuntime puts a changed copy in place, as saving does: the engine
// reads the current one without the lock.
func changeRuntime(e *Engine, f func(rt *config.Config)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	rt := *e.rt
	rt.Policies = slices.Clone(rt.Policies)
	f(&rt)
	e.rt = &rt
}

// connected does what a held pass does; 0 lets the hold run out.
func connected(e *Engine, d time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.sync = map[int]time.Time{1: time.Now().Add(d)}
}

// While a device is connected the policy uses a snakey tunnel, moves only
// among those, and returns to its order (auto fail-back is off here) when
// no device is left.
func TestSync(t *testing.T) {
	e := syncEngine(t)
	if n := len(e.runtime().Policies); n != 1 {
		t.Errorf("%d runtime policies: devices must have nothing to pick", n)
	}
	connected(e, time.Minute)
	e.decide()
	wantActive(t, e, "skx1")
	if st := e.Status().Policies[0]; !st.Synced {
		t.Error("the status does not say why")
	}
	if err := e.Reconsider(0); err != nil {
		t.Fatal(err)
	}
	wantActive(t, e, "skx1")
	setHealth(e, "skx1", false, 0)
	e.decide()
	wantActive(t, e, "skx2")
	setHealth(e, "skx2", false, 0)
	e.decide()
	wantActive(t, e, "wgc1")
	setHealth(e, "skx2", true, time.Hour)
	e.decide()
	wantActive(t, e, "skx2")
	connected(e, 0)
	e.decide()
	wantActive(t, e, "wgc1")
	if e.Status().Policies[0].Synced {
		t.Error("still synced after the last device left")
	}
}

// A usable manual choice stands above the connected devices.
func TestSyncAndOverride(t *testing.T) {
	e := syncEngine(t)
	connected(e, time.Minute)
	if err := e.SetOverride(1, "wgc2", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	wantActive(t, e, "wgc2")
	if got := e.syncTarget(e.runtime(), e.runtime().Policies[0]); got != "" {
		t.Errorf("a pass would move the policy to %s from a manual choice", got)
	}
	setHealth(e, "wgc2", false, 0)
	e.decide()
	wantActive(t, e, "skx1")
	setHealth(e, "wgc2", true, time.Hour)
	if err := e.ClearOverride(1); err != nil {
		t.Fatal(err)
	}
	wantActive(t, e, "skx1")
}

// Only an offered policy with the switch on and no device list does this.
func TestSyncOnlyWhenAsked(t *testing.T) {
	for name, change := range map[string]func(p *config.Policy){
		"off":     func(p *config.Policy) { p.ClientSync = false },
		"devices": func(p *config.Policy) { p.Devices = []string{"192.168.1.5"} },
		"offer":   func(p *config.Policy) { p.ClientTag = 0 },
	} {
		e := syncEngine(t)
		changeRuntime(e, func(rt *config.Config) { change(&rt.Policies[0]) })
		connected(e, time.Minute)
		e.decide()
		wantActive(t, e, "wgc1")
		if got := e.syncTarget(e.runtime(), e.runtime().Policies[0]); got != "" {
			t.Errorf("%s: a pass would move the policy to %s", name, got)
		}
	}
}

// A snakey tunnel that comes and goes does not take the policy along each
// time, neither for the devices connected now nor for a new one.
func TestSyncFlapping(t *testing.T) {
	e := syncEngine(t)
	connected(e, time.Minute)
	setHealth(e, "skx2", false, 0)
	e.decide()
	wantActive(t, e, "skx1")
	for range 3 {
		setHealth(e, "skx1", false, 0)
		e.decide()
		wantActive(t, e, "wgc1")
		setHealth(e, "skx1", true, time.Second)
		e.decide()
		wantActive(t, e, "wgc1")
		if got := syncChoose(e.runtime(), e.runtime().Policies[0], "wgc1", false, time.Time{}, e.mon.Snapshot(), time.Now()); got != "" {
			t.Fatalf("a new pass would move the policy to %s", got)
		}
	}
	// Nothing else works: at once.
	setHealth(e, "wgc1", false, 0)
	setHealth(e, "wgc2", false, 0)
	e.decide()
	wantActive(t, e, "skx1")
	setHealth(e, "wgc1", true, time.Hour)
	e.decide()
	wantActive(t, e, "skx1")
}

// The hold counts from the end of the last pass, however long ago the last
// decision was.
func TestSyncHoldFromEnd(t *testing.T) {
	e := syncEngine(t)
	p, now := e.runtime().Policies[0], time.Now()
	step := func(held bool, left, at time.Duration, on, ended bool) {
		t.Helper()
		e.mu.Lock()
		defer e.mu.Unlock()
		if gotOn, gotEnded := e.syncLocked(p, held, now.Add(left), now.Add(at)); gotOn != on || gotEnded != ended {
			t.Errorf("at %v: on %v, ended %v", at, gotOn, gotEnded)
		}
	}
	step(false, -time.Second, 0, false, false) // a pass from before
	step(true, -time.Hour, 0, true, false)
	step(false, 10*time.Minute, 11*time.Minute, true, false)
	step(false, 10*time.Minute, 14*time.Minute, true, false)
	step(false, 10*time.Minute, 15*time.Minute, false, true)
	step(false, 10*time.Minute, 16*time.Minute, false, false)
}
