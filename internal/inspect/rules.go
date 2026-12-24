// Package inspect applies a policy's content rules to the HTTP messages the
// mitm experiment relays, in each direction, and shows the traffic to the
// live viewer. The matching, the editing and the viewer are those of packages
// shared/content and shared/inspect of snake-core, which the client apps use
// too.
package inspect

import (
	"net/netip"
	"slices"

	"github.com/irisariuan/snake-core/shared/content"
	"github.com/irisariuan/snake-core/shared/sitelist"

	"github.com/irisariuan/snake/internal/config"
)

// Set is the content rules of one policy.
type Set struct {
	PolicyID   int
	PolicyName string
	Rules      []*content.Rule
	// Learn adds a site's address to the policy's sets (ContentRoute);
	// nil: the policy routes nothing.
	Learn func(dst netip.Addr)
}

// Compile compiles a policy's rules that are on. Rules that do not
// compile are left out (validation refuses them at save).
func Compile(id int, name string, rules []config.ContentRule) *Set {
	s := &Set{PolicyID: id, PolicyName: name}
	for i, r := range rules {
		if r.Disabled {
			continue
		}
		c, err := content.Rule{Name: r.Name, Index: i + 1, Sites: r.Sites, Direction: r.Direction, Where: r.Where,
			Pattern: r.Pattern, Regex: r.Regex, Action: r.Action, Replace: r.Replace}.Compile()
		if err != nil {
			continue
		}
		s.Rules = append(s.Rules, c)
	}
	if len(s.Rules) == 0 {
		return nil
	}
	return s
}

// Covers reports whether the policy has a rule for the site: such a
// policy takes the site's connections of its clients.
func (s *Set) Covers(name string) bool {
	if s == nil {
		return false
	}
	for _, r := range s.Rules {
		if content.Covers(r.Sites, name) {
			return true
		}
	}
	return false
}

// With returns the rules for a device's connection to a site: those of its
// policy (s, may be nil) and behind them what the list of intercepted sites
// says to do with the site's traffic, for every device. nil: there are none.
func (s *Set) With(actions []sitelist.Action, site string) *Set {
	var more []*content.Rule
	for _, a := range actions {
		if len(a.Apps) > 0 || !a.Rules[0].Covers(site) {
			continue // the router knows no apps; validation refuses such a line
		}
		for _, r := range a.Rules {
			r := *r
			r.Index += config.MaxContentRules // apart from the policy's
			more = append(more, &r)
		}
	}
	if len(more) == 0 {
		return s
	}
	out := &Set{}
	if s != nil {
		*out = *s
	}
	out.Rules = slices.Concat(out.Rules, more)
	return out
}
