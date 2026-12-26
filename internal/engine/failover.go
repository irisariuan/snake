package engine

import (
	"math"
	"time"

	"github.com/irisariuan/snake-core/shared/choose"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/health"
)

// Candidate is a failover candidate with its verdict.
type Candidate struct {
	Tunnel string `json:"tunnel"`
	OK     bool   `json:"ok"`
	Reason string `json:"reason,omitempty"`
	// Score is the candidate's cost relative to the best measured one
	// (1 = best, 1.5 = 50% worse) under automatic selection; 0 = not
	// scored (priority selection, unusable, or not measured yet).
	Score float64 `json:"score,omitempty"`
}

// Select picks the active tunnel for a policy. since is when current
// became active.
//
// Priority selection (the default):
//   - If the current tunnel is unusable, switch immediately to the
//     highest-priority usable tunnel (or none).
//   - If a higher-priority tunnel is usable again and auto fail-back is on,
//     switch back only after it has been healthy for FailbackHold seconds.
//
// Automatic selection (latency, speed, balanced) ranks the usable tunnels
// by score instead of list order (list order breaks ties, and is used
// while no tunnel has been measured):
//   - If the current tunnel is unusable, switch immediately to the best.
//   - Otherwise switch only when the best is AutoSwitchMargin percent
//     better, has been healthy for FailbackHold seconds, and current has
//     been active for AutoSwitchHold seconds.
func Select(p config.Policy, current string, since time.Time, st map[string]health.Status, s config.Settings, now time.Time) (string, []Candidate) {
	cands := make([]Candidate, 0, len(p.Tunnels))
	tunnels := make([]choose.Tunnel, 0, len(p.Tunnels))
	cur := -1
	for i, t := range p.Tunnels {
		h := st[t]
		ok, why := health.PolicyOK(h, p, s.GeoStrict)
		cands = append(cands, Candidate{Tunnel: t, OK: ok, Reason: why})
		tunnels = append(tunnels, choose.Tunnel{Usable: ok, UsableSince: h.HealthySince, RTT: h.RTTMs, Loss: h.Loss, Mbps: h.ThroughputMbps})
		if t == current {
			cur = i
		}
	}
	next, costs := choose.Next(tunnels, cur, since, choose.Rules{
		By: p.Selection, Back: s.AutoFailback, Hold: time.Duration(s.FailbackHold) * time.Second,
		Margin: s.AutoSwitchMargin, Stay: time.Duration(s.AutoSwitchHold) * time.Second,
	}, now)
	if best := choose.Best(costs); best >= 0 {
		for i, c := range costs {
			cands[i].Score = math.Round(c/costs[best]*100) / 100
		}
	}
	if next < 0 {
		return "", cands
	}
	return p.Tunnels[next], cands
}

// chooseTunnel is Select under a manual choice (pin, "" for none) and on
// request (fresh). fresh drops the waits that keep a policy on a working
// tunnel. pin wins while it is usable; a policy that had to leave it
// returns once it has been healthy for FailbackHold, or at once when the
// policy has nothing better than a dead tunnel.
func chooseTunnel(p config.Policy, current, pin string, fresh bool, since time.Time, st map[string]health.Status, s config.Settings, now time.Time) (string, []Candidate) {
	if fresh {
		s.AutoFailback, s.FailbackHold, s.AutoSwitchMargin, s.AutoSwitchHold = true, 0, 0, 0
	}
	next, cands := Select(p, current, since, st, s, now)
	usable := func(t string) bool {
		for _, c := range cands {
			if c.Tunnel == t {
				return c.OK
			}
		}
		return false
	}
	if pin == "" || !usable(pin) {
		return next, cands
	}
	if current == pin || fresh || !usable(current) || heldHealthy(st[pin], s, now) {
		return pin, cands
	}
	return next, cands
}

// heldHealthy reports whether a tunnel has been healthy for FailbackHold.
func heldHealthy(h health.Status, s config.Settings, now time.Time) bool {
	return choose.Held(choose.Tunnel{UsableSince: h.HealthySince}, time.Duration(s.FailbackHold)*time.Second, now)
}
