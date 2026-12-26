package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"time"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/system"
)

// Manual choice of a policy's tunnel, and choosing again on request.
//
// A manual choice stands above the normal one (priority or automatic
// selection) for a while or until it is taken back. The periodic checks go
// on as usual underneath. While the chosen tunnel is not usable (down, or
// the wrong exit country) the policy uses its others, by the normal rules,
// and returns once the chosen one has been healthy for FailbackHold. With
// no usable tunnel at all the kill switch decides, as without a choice.
//
// The choices are kept beside the configuration, not in it: the web page
// saves the whole configuration it loaded, which would bring back or undo
// a choice made since.

// Override is a manual choice of a policy's tunnel.
type Override struct {
	Tunnel string `json:"tunnel"`
	// Until is when a temporary choice ends; nil: when it is taken back.
	Until *time.Time `json:"until,omitempty"`
}

func (o Override) over(now time.Time) bool { return o.Until != nil && !now.Before(*o.Until) }

// MaxOverride is the longest a temporary choice may last.
const MaxOverride = 30 * 24 * time.Hour

// SetOverride chooses a policy's tunnel by hand: for d, or until
// ClearOverride when permanent. d 0 means until the next regular health
// check would run (Settings.HealthInterval).
func (e *Engine) SetOverride(policy int, tunnel string, d time.Duration, permanent bool) error {
	if e.Disabled() {
		return errors.New("snake is disabled: enable it first")
	}
	if d < 0 || d > MaxOverride {
		return fmt.Errorf("a temporary choice lasts at most %d days", int(MaxOverride/(24*time.Hour)))
	}
	// Not while the configuration changes: the choice would be checked
	// against a policy that is being replaced.
	e.cfgMu.Lock()
	cfg := e.runtime()
	i := slices.IndexFunc(cfg.Policies, func(p config.Policy) bool { return p.ID == policy })
	var err error
	switch {
	case i < 0 || cfg.Policies[i].ChoiceOf != 0:
		err = fmt.Errorf("policy %d does not exist", policy)
	case cfg.Policies[i].ForNobody:
		err = errors.New("this policy does nothing now: its device groups are empty")
	case !cfg.Policies[i].Enabled:
		err = errors.New("this policy is off")
	case !slices.Contains(cfg.Policies[i].Tunnels, tunnel):
		err = fmt.Errorf("tunnel %q is not one of this policy's tunnels: add it to the policy first", tunnel)
	}
	if err != nil {
		e.cfgMu.Unlock()
		return err
	}
	o := Override{Tunnel: tunnel}
	how := "until it is taken back"
	if !permanent {
		if d == 0 {
			d, _ = e.intervals()
		}
		t := time.Now().Add(d)
		o.Until = &t
		how = "for " + d.Round(time.Second).String()
	}
	err = e.putOverride(policy, &o)
	e.cfgMu.Unlock()
	if err != nil {
		return err
	}
	e.event(cfg.Policies[i].Name, "failover", "tunnel %s chosen by hand, %s", tunnel, how)
	e.overrideTimer(o)
	return e.choose(map[int]bool{policy: true}, "manual tunnel choice")
}

// ClearOverride takes a manual choice back; the policy chooses again at once.
func (e *Engine) ClearOverride(policy int) error {
	e.cfgMu.Lock()
	e.mu.Lock()
	_, ok := e.overrides[policy]
	e.mu.Unlock()
	var err error
	if ok {
		err = e.putOverride(policy, nil)
	}
	e.cfgMu.Unlock()
	if !ok || err != nil {
		return err
	}
	name := ""
	for _, p := range e.runtime().Policies {
		if p.ID == policy {
			name = p.Name
		}
	}
	e.event(name, "failover", "manual tunnel choice taken back")
	return e.choose(map[int]bool{policy: true}, "manual tunnel choice taken back")
}

// putOverride stores (nil: removes) a choice. One that cannot be saved is
// not made: it would be gone after a restart without a word. cfgMu is held.
func (e *Engine) putOverride(policy int, o *Override) error {
	e.overrideMu.Lock()
	defer e.overrideMu.Unlock()
	e.mu.Lock()
	next := maps.Clone(e.overrides)
	e.mu.Unlock()
	if next == nil {
		next = map[int]Override{}
	}
	if o == nil {
		delete(next, policy)
	} else {
		next[policy] = *o
	}
	if err := e.writeOverrides(next); err != nil {
		return fmt.Errorf("the choice could not be saved: %w", err)
	}
	// Only this policy's: another choice may have run out meanwhile.
	e.mu.Lock()
	defer e.mu.Unlock()
	if o == nil {
		delete(e.overrides, policy)
		return nil
	}
	if e.overrides == nil {
		e.overrides = map[int]Override{}
	}
	e.overrides[policy] = *o
	return nil
}

func (e *Engine) saveOverrides() {
	e.overrideMu.Lock()
	defer e.overrideMu.Unlock()
	e.mu.Lock()
	m := maps.Clone(e.overrides)
	e.mu.Unlock()
	if err := e.writeOverrides(m); err != nil {
		logx.Warnf("save manual tunnel choices: %v", err)
	}
}

// writeOverrides writes the choices file. overrideMu is held.
func (e *Engine) writeOverrides(m map[int]Override) error {
	if e.DryRun || e.P.Overrides == "" {
		return nil
	}
	if len(m) == 0 {
		if err := os.Remove(e.P.Overrides); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return system.WriteFile(e.P.Overrides, append(b, '\n'), 0o600)
}

// loadOverrides reads the saved choices, once: later the ones in memory
// are the newer ones.
func (e *Engine) loadOverrides() {
	e.mu.Lock()
	loaded := e.overrides != nil
	if !loaded {
		e.overrides = map[int]Override{}
	}
	e.mu.Unlock()
	if loaded || e.P.Overrides == "" {
		return
	}
	b, err := os.ReadFile(e.P.Overrides)
	if err != nil {
		if !os.IsNotExist(err) {
			logx.Warnf("manual tunnel choices: %v", err)
		}
		return
	}
	m := map[int]Override{}
	if err := json.Unmarshal(b, &m); err != nil {
		logx.Warnf("manual tunnel choices: %s: %v", e.P.Overrides, err)
		return
	}
	e.mu.Lock()
	for id, o := range m {
		e.overrides[id] = o
	}
	e.mu.Unlock()
}

// startOverrideTimers times the saved temporary choices. Called once the
// daemon has applied its rules: before, there is nothing to choose for.
func (e *Engine) startOverrideTimers() {
	e.mu.Lock()
	var os []Override
	for _, o := range e.overrides {
		os = append(os, o)
	}
	e.mu.Unlock()
	for _, o := range os {
		e.overrideTimer(o)
	}
}

// pruneOverrides drops the choices a new configuration has no use for: the
// policy is gone (or its id went to a new one: added lists those), or no
// longer has the tunnel.
func (e *Engine) pruneOverrides(c *config.Config, added map[int]bool) {
	var gone []string
	e.mu.Lock()
	for id, o := range e.overrides {
		keep := false
		for _, p := range c.Policies {
			keep = keep || p.ID == id && !added[id] && slices.Contains(p.Tunnels, o.Tunnel)
		}
		if !keep {
			delete(e.overrides, id)
			gone = append(gone, o.Tunnel)
		}
	}
	e.mu.Unlock()
	if len(gone) == 0 {
		return
	}
	e.saveOverrides()
	for _, t := range gone {
		e.event("", "failover", "manual choice of tunnel %s ended: its policy was removed or no longer uses it", t)
	}
}

// overrideTimer chooses again when a temporary choice ends, instead of at
// the next health check.
func (e *Engine) overrideTimer(o Override) {
	if o.Until == nil || !e.isDaemon() {
		return
	}
	time.AfterFunc(max(time.Until(*o.Until), 0)+10*time.Millisecond, func() {
		if !e.Disabled() {
			_ = e.choose(nil, "manual tunnel choice ended")
		}
	})
}

// Reconsider chooses the tunnel of a policy (0: of every policy) again
// after a health check that starts now, without the waits that keep a
// policy on a working tunnel (fail-back and auto-switch hold, margin). A
// manual choice stays.
func (e *Engine) Reconsider(policy int) error {
	if e.Disabled() {
		return errors.New("snake is disabled: enable it first")
	}
	ids := map[int]bool{}
	for _, p := range e.runtime().Policies {
		if p.Enabled && p.ChoiceOf == 0 && (policy == 0 || p.ID == policy) {
			ids[p.ID] = true
		}
	}
	if len(ids) == 0 {
		return errors.New("no such policy, or it is off")
	}
	if !e.isDaemon() {
		return e.choose(ids, "tunnels reconsidered")
	}
	e.mu.Lock()
	if e.reconsider == nil {
		e.reconsider = map[int]bool{}
	}
	for id := range ids {
		e.reconsider[id] = true
	}
	e.mu.Unlock()
	e.Kick()
	return nil
}

// takeReconsider returns the policies waiting for Reconsider. A health
// check takes them as it starts, so it decides on fresh results.
func (e *Engine) takeReconsider() map[int]bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	r := e.reconsider
	e.reconsider = nil
	return r
}

// noteReconsidered says what came of Reconsider where nothing changed (a
// change is an event of its own).
func (e *Engine) noteReconsidered(asked map[int]bool, changed []int) {
	for _, p := range e.runtime().Policies {
		if !asked[p.ID] || slices.Contains(changed, p.ID) {
			continue
		}
		e.mu.Lock()
		active := e.active[p.ID]
		o, byHand := e.overrides[p.ID]
		e.mu.Unlock()
		switch {
		case active == "":
			e.event(p.Name, "failover", "tunnels reconsidered: still none usable")
		case byHand && o.Tunnel == active:
			e.event(p.Name, "failover", "tunnels reconsidered: stays on %s (chosen by hand)", active)
		default:
			e.event(p.Name, "failover", "tunnels reconsidered: stays on %s", active)
		}
	}
}

// choose decides now, on the last health results, and applies what
// changed. fresh: see decideFresh.
func (e *Engine) choose(fresh map[int]bool, reason string) error {
	changed := e.decideFresh(fresh)
	if len(changed) == 0 {
		return nil
	}
	err := e.Apply(reason)
	for _, id := range changed {
		e.flushConntrack(id)
	}
	return err
}
