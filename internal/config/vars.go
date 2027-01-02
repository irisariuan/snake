package config

import (
	"maps"
	"regexp"
	"slices"
	"strings"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/convert"
	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// Vars is what a policy's rules have to do with variables (var in Hiss). Each device has
// values of its own. In the rules of version 1 that they are carried out as, a site that
// there is not stands for each condition (convert.Conditions).
type Vars struct {
	// Setters give variables their values when a device looks a site up, and end
	// connections then (cut).
	Setters *ruleset.Rules
	atoms   []string // of the conditions, sorted
	conds   []*hiss.Node
}

// varsOf are those of a set; nil: it has nothing to do with any, and no rule that a lookup
// starts ends connections. texts are what it is from.
func varsOf(set *hiss.Set, texts []string) *Vars {
	v := &Vars{Setters: ruleset.SettersOf(set, texts)}
	if v.Setters == nil || len(set.Vars) == 0 && !v.Setters.Ends() {
		return nil
	}
	conds := convert.Conditions(set)
	v.atoms = slices.Sorted(maps.Keys(conds))
	for _, a := range v.atoms {
		v.conds = append(v.conds, conds[a])
	}
	return v
}

// Values says which conditions fit for a device now, for Fits.
func (v *Vars) Values(s *ruleset.Sessions, policy int, device string) string {
	if v == nil {
		return ""
	}
	out := make([]byte, len(v.conds))
	for i, n := range v.conds {
		if v.Setters.Holds(s, policy, device, n) {
			out[i] = 1
		}
	}
	return string(out)
}

// Fits reports whether the condition that an atom stands for does, by what Values gave.
func (v *Vars) Fits(atom, values string) bool {
	if v == nil {
		return false
	}
	i, ok := slices.BinarySearch(v.atoms, atom)
	return ok && i < len(values) && values[i] == 1
}

// VarsOf are those of a policy, also before Runtime.
func (c *Config) VarsOf(p Policy) *Vars {
	if !IsHiss(p.Domains) {
		return nil
	}
	return c.carry(p).vars
}

// atomText finds the sites that stand for conditions.
var atomText = regexp.MustCompile(`=[0-9a-f]{24}\.var\.invalid`)

// Show is a rule as people read it: with the conditions instead of what stands for them.
func (v *Vars) Show(rule string) string {
	if v == nil || !AsksVar(rule) {
		return rule
	}
	return atomText.ReplaceAllStringFunc(rule, func(atom string) string {
		if i, ok := slices.BinarySearch(v.atoms, atom); ok {
			return v.conds[i].String()
		}
		return atom
	})
}

// AsksVar reports whether a rule of version 1 has such a condition.
func AsksVar(rule string) bool { return strings.Contains(rule, ".var.invalid") }

// onlyBlocks: a rule that asks for variables only, and blocks or does nothing. It gives a
// policy no sites to take, as a drop: rule does not.
func onlyBlocks(rule string) bool {
	if !AsksVar(rule) || !match.IsRoute(rule) {
		return false
	}
	r, err := match.ParseRoute(rule)
	if err != nil || r.If == nil {
		return false
	}
	if slices.ContainsFunc(r.If.Positive(), func(a *match.Expr) bool { return !convert.IsCondition(a.Atom.Raw) }) {
		return false
	}
	return !slices.ContainsFunc(r.Branches(), func(a *match.Action) bool {
		return a.Kind != match.ActDrop && !(a.Expr.Atom != nil && a.Expr.Atom.Raw == NoSite)
	})
}
