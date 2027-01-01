package config

import (
	"slices"
	"time"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/convert"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// Rules in Hiss can ask what time it is. The policy is then written for the moment
// (RuntimeAt), and again when another of its rules counts (Policy.Way).

// Clock is the time of the router. Until it is Set, what blocks does block, see
// convert.Unset.
type Clock struct {
	Now time.Time
	Set bool
}

func (c Clock) way(t *convert.Times) string {
	if !c.Set {
		return convert.Unset
	}
	return t.Way(c.Now)
}

// NoSite is a rule for a site that there is not (RFC 6761).
const NoSite = "=nothing.invalid"

const (
	errNoClock    = "the clock of the router is not set yet, and until then these rules cannot all be kept"
	errTurnInList = "a rule list cannot turn policies on or off: put this rule into a policy"
)

// Timely is what a policy's rules have to do with the time.
type Timely struct {
	times *convert.Times
	way   string
	// Ever are its rules of every time, as Policy.Domains.
	Ever []string
	// Starts are the rules that start by the clock; nil: none.
	Starts *ruleset.Rules
	// resting are those of Ever that do not count now.
	resting map[string]bool
}

// Resting are the rules that count at another time.
func (t *Timely) Resting() map[string]bool {
	if t == nil {
		return nil
	}
	return t.resting
}

// rest notes the rules that count now.
func (t *Timely) rest(now []string) {
	counts := map[string]bool{}
	for _, l := range now {
		counts[l] = true
	}
	t.resting = map[string]bool{}
	for _, l := range t.Ever {
		if !counts[l] {
			t.resting[l] = true
		}
	}
}

// Depends reports whether what the rules do depends on the time.
func (t *Timely) Depends() bool { return t != nil && t.times != nil }

// Changed reports whether other rules count than with o.
func (t *Timely) Changed(o *Timely) bool {
	return t.Depends() != o.Depends() || t.Depends() && (t.way != o.way || !slices.Equal(t.Ever, o.Ever))
}

// Stale reports whether other rules count now.
func (t *Timely) Stale(c Clock) bool { return t.Depends() && c.way(t.times) != t.way }

// ExpandAt is Expand, with the rules that count at a moment.
func (c *Config) ExpandAt(p Policy, clock Clock) Policy {
	var h *carried
	if IsHiss(p.Domains) {
		h = c.translateAt(p, &clock, lately.get)
	}
	return c.merge(p, h)
}

// AsksTime reports whether what the policy's rules do depends on the time.
func (c *Config) AsksTime(p Policy) bool { return IsHiss(p.Domains) && c.carry(p).times != nil }

// Stale reports whether RuntimeAt would have other rules now. c is what it gave.
func (c *Config) Stale(now Clock) bool {
	for _, p := range c.Policies {
		if p.Timely.Stale(now) {
			return true
		}
	}
	return false
}

// PolicyNamed is the policy that turn_on and turn_off mean, and how many have this name.
func (c *Config) PolicyNamed(name string) (id, n int) {
	for _, p := range c.Policies {
		if p.ChoiceOf == 0 && p.Name == name {
			id = p.ID
			n++
		}
	}
	return id, n
}

func turns(r *hiss.Rule) bool { return r.Does("turn_on") != nil || r.Does("turn_off") != nil }

func hasDestinations(c *carried) bool {
	return Policy{Domains: c.domains, ASNs: c.asns, CIDRs: c.cidrs}.HasDestinations()
}
