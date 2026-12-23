// Package inspect applies a policy's content rules to the HTTP messages the
// mitm experiment relays, in each direction, and shows the traffic to the
// live viewer. The matching and editing is that of package shared/content of
// snake-core, which the client apps use too.
package inspect

import (
	"net/netip"

	"github.com/irisariuan/snake-core/shared/content"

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

// pick returns the set's rules for a request to a site (its path without
// the query), direction and place, in order.
func (s *Set) pick(name, path, direction, where string) []*content.Rule {
	if s == nil {
		return nil
	}
	return content.Pick(s.Rules, name, path, direction, where)
}
