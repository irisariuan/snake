package engine

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/ruleset"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/system"
)

// Rules in Hiss that ask what time it is go by the clock of the router:
//
//	clock (ntp_ready, /etc/TZ) ---> other rules count ---> Runtime anew, Apply, startShift, endShift
//	                           \--> on time(22:00)    ---> a policy is turned on or off
//
// Without a battery the clock of a router starts at some day long ago, until it has asked a
// time server. Until then the time is not known.

const (
	clockEvery = 2 * time.Second
	// clockBack: a clock that is put back by less waits until it is where it was.
	clockBack = 10 * time.Minute
	// zoneEvery is how often the time zone is read, and clockAgain how soon a policy that
	// could not be turned on or off is tried again.
	zoneEvery, clockAgain = time.Minute, 30 * time.Second
	// firstYear is from when on a clock can be right.
	firstYear = 2025
)

// routerClock is the clock of the router.
type routerClock struct {
	mu     sync.Mutex
	set    bool // it was; it does not become wrong again
	zone   *time.Location
	text   string // the zone as it was read
	looked time.Time

	test func() config.Clock // in tests
}

// zonePath is where the firmware has the time zone, as TZ of POSIX has it.
var zonePath = "/etc/TZ"

func (c *routerClock) now(r system.Runner) config.Clock {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.test != nil {
		return c.test()
	}
	now := time.Now()
	if !c.set && now.Year() >= firstYear {
		// "" is a firmware that does not say, or no router.
		ready := strings.TrimSpace(system.NVRAM{R: r}.Get("ntp_ready"))
		c.set = ready != "0"
	}
	if c.zone == nil || now.Sub(c.looked).Abs() >= zoneEvery {
		c.looked = now
		text := os.Getenv("TZ")
		if b, err := os.ReadFile(zonePath); err == nil {
			text = strings.TrimSpace(string(b))
		}
		if c.zone == nil || text != c.text {
			c.text, c.zone = text, time.Local
			if z := zoneOf(text); z != nil {
				c.zone = z
			} else if text != "" {
				logx.Warnf("rules that ask for the time go by %s: the time zone of the router cannot be read", time.Local)
			}
		}
	}
	return config.Clock{Now: now.In(c.zone), Set: c.set}
}

// zoneNumber is what some firmware has behind the name of a zone, as in "UTC4DST_2".
var zoneNumber = regexp.MustCompile(`_[0-9]+`)

// zoneOf reads a time zone as TZ has it, as in "CET-1CEST,M3.5.0,M10.5.0/3". nil: it is
// none.
func zoneOf(tz string) *time.Location {
	tz = zoneNumber.ReplaceAllString(strings.TrimPrefix(strings.TrimSpace(tz), ":"), "")
	if tz == "" || strings.ContainsAny(tz, "\n\x00") {
		return nil
	}
	// A file of the time zone database (RFC 9636) that says nothing but this. Its own
	// only zone is for when Go cannot read it.
	head := func(types, chars byte) string {
		return "TZif2" + strings.Repeat("\x00", 15) + strings.Repeat("\x00", 16) + "\x00\x00\x00" + string(types) + "\x00\x00\x00" + string(chars)
	}
	body := "\x00\x00\x00\x00\x00\x00-?-\x00"
	z, err := time.LoadLocationFromTZData("router", []byte(head(1, 4)+body+head(1, 4)+body+"\n"+tz+"\n"))
	if err != nil {
		return nil
	}
	if name, _ := time.Date(2026, 1, 1, 0, 0, 0, 0, z).Zone(); name == "-?-" {
		return nil
	}
	return z
}

// clockWatch is how far the clock was followed.
type clockWatch struct {
	from  time.Time // what is due until then was done; zero: the clock was not set
	turns []ruleset.Turn
	again time.Time
}

// look says what time went by.
func (w *clockWatch) look(c config.Clock) (from, to time.Time, ok bool) {
	now := c.Now.Round(0)
	if !c.Set {
		w.from = time.Time{}
		return from, to, false
	}
	if w.from.IsZero() { // what was due before is not known
		w.from = now
		return from, to, false
	}
	if back := w.from.Sub(now); back > 0 && back < clockBack {
		return from, to, false // the clock was corrected: what was done is not done again
	}
	from, w.from = w.from, now
	return from, now, true
}

// wait adds turns to those that are not done. The newer one counts.
func (w *clockWatch) wait(turns []ruleset.Turn) {
	if len(turns) == 0 {
		return
	}
	w.turns = slices.DeleteFunc(w.turns, func(o ruleset.Turn) bool {
		return slices.ContainsFunc(turns, func(t ruleset.Turn) bool { return t.Policy == o.Policy })
	})
	w.turns, w.again = append(w.turns, turns...), time.Time{}
}

// clockLoop has the rules follow the clock.
func (e *Engine) clockLoop(ctx context.Context) {
	tick := time.NewTicker(clockEvery)
	defer tick.Stop()
	w := &clockWatch{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			e.followClock(w)
			e.settleShift(time.Now())
		}
	}
}

// Clock is the clock of the router, in its time zone.
func (e *Engine) Clock() config.Clock { return e.clock.now(e.R) }

func (e *Engine) followClock(w *clockWatch) {
	if !e.asksTime() {
		w.from, w.turns = time.Time{}, nil
		return
	}
	c := e.clock.now(e.R)
	if from, to, ok := w.look(c); ok {
		w.wait(e.due(from, to))
	}
	if len(w.turns) > 0 && !time.Now().Before(w.again) {
		if err := e.turnPolicies(w.turns); err != nil {
			logx.Warnf("rules that start by the clock could not turn policies on or off, and try again: %v", err)
			w.again = time.Now().Add(clockAgain)
		} else {
			w.turns = nil
		}
	}
	if e.runtime().Stale(c) {
		e.followTime(c)
	}
}

// asksTime reports whether some rule has to do with the time.
func (e *Engine) asksTime() bool {
	return slices.ContainsFunc(e.runtime().Policies, func(p config.Policy) bool { return p.Enabled && p.Timely != nil })
}

// followTime has the rules count that do now.
func (e *Engine) followTime(c config.Clock) {
	e.cfgMu.Lock()
	defer e.cfgMu.Unlock()
	e.mu.Lock()
	cfg, was := e.cfg, e.rt
	e.mu.Unlock()
	rt := cfg.RuntimeAt(c)
	e.applyMu.Lock()
	e.mu.Lock()
	e.rt = rt
	e.mu.Unlock()
	e.applyMu.Unlock()
	if c.Set {
		e.event("", "time", "other rules count from now on, by the time of day")
	} else {
		e.event("", "time", "the clock is not set: rules that ask for the time block until it is")
	}
	if err := e.Apply("the time"); err != nil {
		logx.Warnf("rules for this time: %v", err)
	}
	e.flushLeads(was, rt)
	go e.PreResolve()
}

// due are the policies that rules turn on and off from then till now, each once.
func (e *Engine) due(from, to time.Time) (out []ruleset.Turn) {
	type one struct {
		ruleset.Moment
		policy int
		rules  *ruleset.Rules
	}
	var all []one
	for _, p := range e.runtime().Policies {
		if p.Enabled && p.ChoiceOf == 0 && p.Timely != nil && p.RulesMistake == "" {
			for _, m := range p.Timely.Starts.Due(from, to) {
				all = append(all, one{m, p.ID, p.Timely.Starts})
			}
		}
	}
	slices.SortStableFunc(all, func(a, b one) int { return a.Compare(b.Moment) })
	nothing := func(string, map[string]*hiss.Node) (v hiss.Value, ok bool) { return v, false }
	for i := 0; i < len(all); {
		// Those of one moment count together: if one of them turns a policy on, it is.
		var now []ruleset.Turn
		j := i
		for ; j < len(all) && all[j].Compare(all[i].Moment) == 0; j++ {
			for _, t := range all[j].rules.Clock(nil, all[j].policy, all[j].Moment, nothing) {
				if k := slices.IndexFunc(now, func(o ruleset.Turn) bool { return o.Policy == t.Policy }); k >= 0 {
					now[k].On = now[k].On || t.On
				} else {
					now = append(now, t)
				}
			}
		}
		i = j
		for _, t := range now {
			if k := slices.IndexFunc(out, func(o ruleset.Turn) bool { return o.Policy == t.Policy }); k >= 0 {
				out[k] = t
			} else {
				out = append(out, t)
			}
		}
	}
	return out
}

// turnPolicies turns policies on and off, as the person could.
func (e *Engine) turnPolicies(turns []ruleset.Turn) error {
	which := func(c *config.Config) (out map[int]bool) {
		out = map[int]bool{}
		for _, t := range turns {
			id, n := c.PolicyNamed(t.Policy)
			if i := slices.IndexFunc(c.Policies, func(p config.Policy) bool { return p.ID == id }); n == 1 && c.Policies[i].Enabled != t.On {
				out[id] = t.On
			}
		}
		return out
	}
	if len(which(e.runtime())) == 0 {
		return nil
	}
	var said []func()
	_, err := e.UpdateConfig(func(c *config.Config) error {
		said = nil
		for id, on := range which(c) {
			i := slices.IndexFunc(c.Policies, func(p config.Policy) bool { return p.ID == id })
			c.Policies[i].Enabled = on
			name := c.Policies[i].Name
			if on {
				said = append(said, func() { e.event("", "time", "policy %q was turned on by a rule that goes by the clock", name) })
			} else {
				said = append(said, func() { e.event("", "time", "policy %q was turned off by a rule that goes by the clock", name) })
			}
		}
		return nil
	})
	if err == nil {
		for _, say := range said {
			say()
		}
	}
	return err
}

// timeWarnings are what is wrong with rules that ask for the time. cfg is what runs.
func (e *Engine) timeWarnings(cfg *config.Config) (out []string) {
	if e.Disabled() || !e.asksTime() {
		return nil
	}
	unset := !e.clock.now(e.R).Set
	for _, p := range cfg.Policies {
		if !p.Enabled || p.ChoiceOf != 0 || p.Timely == nil {
			continue
		}
		if p.Timely.Depends() && !e.Caps().NFQueue {
			out = append(out, fmt.Sprintf("policy %q has rules that ask for the time, and this router's kernel cannot show Snake the lookups (NFQUEUE): an address that was looked up before such a rule starts or ends can go on by the other one", p.Name))
		}
		switch {
		case p.NoClock:
			out = append(out, fmt.Sprintf("policy %q blocks the whole internet for its devices until the router knows what time it is, because its rules ask for it", p.Name))
		case unset:
			out = append(out, fmt.Sprintf("the router does not know yet what time it is: until then the rules of policy %q that block at some time always do", p.Name))
		}
		if p.Timely.Starts == nil {
			continue
		}
		for _, name := range ruleset.Turns(p.Timely.Starts.Set()) {
			switch _, n := cfg.PolicyNamed(name); {
			case n == 0:
				out = append(out, fmt.Sprintf("policy %q turns the policy %q on or off, and no policy has this name", p.Name, name))
			case n > 1:
				out = append(out, fmt.Sprintf("policy %q turns the policy %q on or off, and several policies have this name, so none is", p.Name, name))
			}
		}
	}
	return out
}

// restingRules are the rules that count at another time, by policy.
func (e *Engine) restingRules() map[int]map[string]bool {
	out := map[int]map[string]bool{}
	for _, p := range e.runtime().Policies {
		if p.Enabled && p.ChoiceOf == 0 {
			if r := p.Timely.Resting(); len(r) > 0 {
				out[p.ID] = r
			}
		}
	}
	return out
}
