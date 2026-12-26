package engine

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/health"
	"github.com/irisariuan/snake/internal/snakey"
)

// Policies that keep the router and the devices together (ClientSync).
//
// While a device holds a pass of the policy (it is connected straight to a
// snakey server), the policy itself uses that snakey tunnel, so the router
// and every device leave from one place. The first pass moves the policy;
// syncHold after the last one ended it chooses anew by its normal order. A
// usable manual choice stands above this, and with no usable snakey tunnel
// the policy uses its others as always.

// syncHold is how long a policy stays on its snakey tunnel without a pass:
// a device that changes network or restarts its app asks for a new one well
// within it. An app that got a pass but could not reach the server tries
// again after at most 2 minutes, which must not move the policy each time.
var syncHold = 5 * time.Minute // changed only by a test

// syncs reports whether a policy keeps the router and its devices
// together. A policy limited to devices gives no passes.
func syncs(p config.Policy) bool {
	return p.ClientSync && p.ClientTag != 0 && len(p.Devices) == 0
}

// snakeyOnly is the policy with only its snakey tunnels.
func snakeyOnly(cfg *config.Config, p config.Policy) config.Policy {
	var ts []string
	for _, t := range p.Tunnels {
		if _, ok := cfg.SnakeyTunnel(t); ok {
			ts = append(ts, t)
		}
	}
	p.Tunnels = ts
	return p
}

// syncChoose is the snakey tunnel a policy kept on one uses, "" for none.
// From another tunnel that works it goes only to one that has been healthy
// for FailbackHold: a tunnel that comes and goes would break everybody's
// connections each time.
func syncChoose(cfg *config.Config, p config.Policy, cur string, fresh bool, since time.Time, st map[string]health.Status, now time.Time) string {
	only := snakeyOnly(cfg, p)
	if !fresh && slices.Contains(p.Tunnels, cur) && !slices.Contains(only.Tunnels, cur) {
		if ok, _ := health.PolicyOK(st[cur], p, cfg.Settings.GeoStrict); ok {
			only.Tunnels = slices.DeleteFunc(only.Tunnels, func(t string) bool {
				return !heldHealthy(st[t], cfg.Settings, now)
			})
		}
	}
	t, _ := chooseTunnel(only, cur, "", fresh, since, st, cfg.Settings, now)
	return t
}

// syncLocked notes whether devices hold passes of a policy (left: when one
// last ended), and returns
// whether it is kept on a snakey tunnel now and whether that just ended.
// e.mu is held.
func (e *Engine) syncLocked(p config.Policy, held bool, left, now time.Time) (on, ended bool) {
	until, was := e.sync[p.ID]
	if end := left.Add(syncHold); was && end.After(until) {
		until = end // it ended after the last decision
	}
	switch {
	case syncs(p) && held:
		if e.sync == nil {
			e.sync = map[int]time.Time{}
		}
		e.sync[p.ID] = now.Add(syncHold)
		return true, false
	case syncs(p) && was && now.Before(until):
		e.sync[p.ID] = until
		return true, false
	}
	delete(e.sync, p.ID)
	return false, was
}

// syncTarget is the connected snakey tunnel a policy would move to for a
// device that asks for a pass, "" when it would not move.
func (e *Engine) syncTarget(cfg *config.Config, p config.Policy) string {
	if !syncs(p) {
		return ""
	}
	snap, now := e.mon.Snapshot(), time.Now()
	e.mu.Lock()
	cur, since := e.activeTunnel(p), e.activeSince[p.ID]
	o, byHand := e.overrides[p.ID]
	e.mu.Unlock()
	if byHand && !o.over(now) {
		if ok, _ := health.PolicyOK(snap[o.Tunnel], p, cfg.Settings.GeoStrict); ok {
			return ""
		}
	}
	t := syncChoose(cfg, p, cur, false, since, snap, now)
	if t == "" {
		return ""
	}
	if up, _ := e.sk.Up(t); !up {
		return ""
	}
	return t
}

// syncPass gets a pass through the snakey tunnel a policy would move to,
// and then moves the policy. In this order a server that gives no pass
// moves nothing.
func (e *Engine) syncPass(ctx context.Context, p config.Policy, tunnel string, req snakey.PassRequest) (snakey.PassAnswer, error) {
	ans, err := e.sk.IssuePass(ctx, tunnel, req)
	if err != nil {
		return ans, err
	}
	// The pass is held now, which is what decide goes by.
	err = e.choose(nil, "a device connected")
	e.mu.Lock()
	active := e.active[p.ID]
	e.mu.Unlock()
	if err == nil && active != tunnel {
		err = fmt.Errorf("the policy moved to tunnel %s meanwhile; ask again", orNone(active))
	}
	if err != nil {
		e.sk.CancelPass(ans.ID)
		return snakey.PassAnswer{}, err
	}
	return ans, nil
}
