// Package inspect matches and edits the content of HTTP messages the mitm
// experiment relays: the request's address, headers and bodies, in each
// direction, against a policy's content rules, and shows the traffic to
// the live viewer.
//
// Bodies are matched as a stream. A stage keeps the end of what it has
// seen (the hold) until more arrives, so a match that lies across two
// chunks is found. A match longer than the hold that also crosses a chunk
// boundary is missed; the hold is four times a plain pattern's length
// (at least 256 bytes) and 4 KB for a regular expression.
package inspect

import (
	"net/netip"
	"regexp"

	"github.com/irisariuan/snake/internal/config"
)

// ScanLimit is how much of a body (decompressed) is matched; the rest
// passes unmatched.
const ScanLimit = 1 << 20

const regexHold = 4096

// Rule is a compiled content rule.
type Rule struct {
	config.ContentRule
	Index int // position in the policy's list, from 1
	re    *regexp.Regexp
	hold  int
	// plain is the pattern in lower case when it is plain ASCII text: a
	// stream is then searched without the regular expression engine.
	plain []byte
}

// Label names the rule for the viewer.
func (r *Rule) Label() string {
	if r.Name != "" {
		return r.Name
	}
	return r.Pattern
}

// Set is the content rules of one policy.
type Set struct {
	PolicyID   int
	PolicyName string
	Rules      []*Rule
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
		re, err := r.Regexp()
		if err != nil || re.MatchString("") {
			continue
		}
		hold := regexHold
		if !r.Regex {
			hold = max(4*len(r.Pattern), 256)
		}
		cr := &Rule{ContentRule: r, Index: i + 1, re: re, hold: hold}
		if !r.Regex && isASCII(r.Pattern) {
			cr.plain = lowerASCII(nil, []byte(r.Pattern))
		}
		s.Rules = append(s.Rules, cr)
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
		if r.Covers(name) {
			return true
		}
	}
	return false
}

// pick returns the set's rules for a request to a site (its path without
// the query), direction and place, in order.
func (s *Set) pick(name, path, direction, where string) []*Rule {
	if s == nil {
		return nil
	}
	var out []*Rule
	for _, r := range s.Rules {
		if r.Direction == direction && r.Where == where && r.CoversPath(name, path) {
			out = append(out, r)
		}
	}
	return out
}

// expand returns what replaces one match.
func (r *Rule) expand(dst, src []byte, loc []int) []byte {
	if !r.Regex {
		return append(dst, r.Replace...)
	}
	return r.re.Expand(dst, []byte(r.Replace), src, loc)
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}
