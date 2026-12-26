package config

import (
	"fmt"
	"slices"
	"strings"
)

// Exit is a named way out that policies share: its tunnels and how their
// traffic is protected. A policy says what it catches, its exit (Policy.Exit)
// where that goes.
//
// The same settings of a policy with an exit are a copy of the exit's
// (NormalizeAfter), so whatever routes, and versions from before exits, reads
// the policy alone.
type Exit struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Tunnels         []string `json:"tunnels"`
	Selection       string   `json:"selection"`
	KillSwitch      bool     `json:"kill_switch"`
	StopIdle        bool     `json:"stop_idle"`
	ExpectedCountry string   `json:"expected_country"`
	Leak            Leak     `json:"leak"`
}

// exitOf is the way out that the policy's own settings describe.
func exitOf(p Policy) Exit {
	return Exit{Tunnels: p.Tunnels, Selection: p.Selection, KillSwitch: p.KillSwitch, StopIdle: p.StopIdle, ExpectedCountry: p.ExpectedCountry, Leak: p.Leak}
}

// AsPolicy is a policy that has nothing but what the exit says.
func (x Exit) AsPolicy() Policy {
	return Policy{Tunnels: slices.Clone(x.Tunnels), Selection: x.Selection, KillSwitch: x.KillSwitch, StopIdle: x.StopIdle, ExpectedCountry: x.ExpectedCountry, Leak: x.Leak}
}

// ExitFrom is the reverse of AsPolicy.
func ExitFrom(id, name string, p Policy) Exit {
	x := exitOf(p)
	x.ID, x.Name = id, name
	return x
}

// same reports whether both lead to the same tunnels with the same protection.
func (x Exit) same(y Exit) bool {
	return slices.Equal(x.Tunnels, y.Tunnels) && x.Selection == y.Selection && x.KillSwitch == y.KillSwitch &&
		x.StopIdle == y.StopIdle && x.ExpectedCountry == y.ExpectedCountry && x.Leak == y.Leak
}

func (c *Config) exit(id string) (Exit, bool) {
	i := slices.IndexFunc(c.Exits, func(x Exit) bool { return x.ID == id })
	if id == "" || i < 0 {
		return Exit{}, false
	}
	return c.Exits[i], true
}

// normalizeExits cleans the exits and copies them to the policies that have
// them. The policies must be normalized, and running be nil or be too.
//
// A policy that was changed although its exit was not is from something that
// knows no exits (an app that may change policies, an older page): it keeps
// what it says now and has no exit any more. So does one whose exit is gone.
func (c *Config) normalizeExits(running *Config) {
	for i := range c.Exits {
		x := &c.Exits[i]
		p := x.AsPolicy()
		normalizeWay(&p)
		*x = ExitFrom(strings.TrimSpace(x.ID), strings.TrimSpace(x.Name), p)
	}
	for i := range c.Policies {
		p := &c.Policies[i]
		x, ok := c.exit(p.Exit)
		if !ok {
			p.Exit = ""
			continue
		}
		if own := exitOf(*p); running != nil && !own.same(x) {
			was, had := running.exit(p.Exit)
			j := slices.IndexFunc(running.Policies, func(o Policy) bool { return o.ID == p.ID })
			if had && was.same(x) && j >= 0 && running.Policies[j].Exit == p.Exit {
				p.Exit = ""
				continue
			}
		}
		way := x.AsPolicy()
		p.Tunnels, p.Selection, p.KillSwitch, p.StopIdle, p.ExpectedCountry, p.Leak = way.Tunnels, way.Selection, way.KillSwitch, way.StopIdle, way.ExpectedCountry, way.Leak
	}
}

// validateExits checks the exits. way checks what a policy or an exit says
// about its way out.
func (c *Config) validateExits(add func(string, ...any), way func(pre string, p Policy)) {
	ids, names := map[string]bool{}, map[string]bool{}
	for _, x := range c.Exits {
		if !nameRe.MatchString(x.Name) {
			add("exit name %q invalid (1-40 chars: letters, digits, space, _.-+)", x.Name)
			continue
		}
		key := strings.ToLower(x.Name)
		if names[key] {
			add("two exits are called %q", x.Name)
		}
		if x.ID == "" || ids[x.ID] {
			add("the exit %q: id %q is missing or used twice", x.Name, x.ID)
		}
		ids[x.ID], names[key] = true, true
		way(fmt.Sprintf("the exit %q: ", x.Name), x.AsPolicy())
	}
}
