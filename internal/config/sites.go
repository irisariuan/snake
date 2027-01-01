package config

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake-hiss/sitelist"
)

// The sites the mitm experiment opens are in lists: each policy has one for
// the connections it takes (Policy.MITM), and MITM.Domains with
// MITM.SiteRules is the one for those that no policy takes. An older version
// reads that one alone, for every connection.

// SiteLines are the lines of the list for connections that no policy takes,
// all in the rule format.
func (m MITM) SiteLines() []string {
	out := make([]string, 0, len(m.Domains)+len(m.SiteRules))
	for _, d := range m.Domains {
		if _, err := sitelist.Read(d); err != nil {
			// A name that rules do not take, such as 192.0.2.1 or a-.test.
			n := strings.TrimPrefix(d, "!")
			d = d[:len(d)-len(n)] + `re:(^|\.)` + regexp.QuoteMeta(n) + "$"
		}
		out = append(out, d)
	}
	return sitelist.Everywhere(append(out, m.SiteRules...)) // no policy, so * is every site
}

// checkSiteLines checks a policy's list.
func checkSiteLines(lines []string) error {
	if len(lines) > sitelist.Max {
		return fmt.Errorf("more than %d sites", sitelist.Max)
	}
	var n sitelist.Limits
	for _, line := range lines {
		if _, err := ReadSite(&n, line); err != nil {
			return fmt.Errorf("%q: %w", line, err)
		}
	}
	return nil
}

// trimLines leaves the empty lines out.
func trimLines(lines []string) (out []string) {
	for _, l := range lines {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// shareSites gives the policies their part of the list from before they had
// lists of their own, once. No site is opened for it that was not: until then
// the experiment got only the connections that the SNI proxy routed by name and
// those to sites that a redirect: rule leads elsewhere, so only policies with
// such get lines, and only for sites they take by name (linesFor). The list
// itself stays, for the connections that no policy takes.
func (c *Config) shareSites() {
	if !c.MITM.PerPolicy {
		m := MITM{Domains: mapStr(c.MITM.Domains, normalizeMITMDomain), SiteRules: c.MITM.SiteRules}
		if lines := m.SiteLines(); opensSites(lines) {
			for i := range c.Policies {
				if p := &c.Policies[i]; len(p.MITM)+len(p.MITMLists) == 0 && !IsHiss(p.Domains) {
					p.MITM = c.linesFor(*p, lines)
				}
			}
		}
	}
	c.MITM.PerPolicy = len(c.MITM.Domains)+len(c.MITM.SiteRules) > 0 || slices.ContainsFunc(c.Policies, func(p Policy) bool {
		return len(p.MITM)+len(p.MITMLists) > 0 || len(c.tabTexts(p)) > 0
	})
}

// linesFor are the lines of a list that matter to a policy: those for sites it
// can take, and with them all that leave a site out or do something.
//
// A policy that also takes connections by their address got none of those
// intercepted before, and its list counts for them too. So its lines are
// narrowed to its own sites. The same is done where they are too many for a
// list; nil if that does not help.
func (c *Config) linesFor(p Policy, lines []string) []string {
	p = c.Expand(p)
	t := policySites{below: map[string][]match.Pattern{}, names: map[string][]match.Pattern{}}
	byAddress := len(p.CIDRs)+len(p.ASNs) > 0 || p.ClientTag > 0 || !p.Sniffs()
	for _, d := range p.Domains {
		if match.StripComment(d) == "" {
			continue
		}
		r, err := match.Parse(d)
		// The sites of a redirect: rule reach the experiment all the same.
		if !p.Sniffs() && (err != nil || r.To == "" || r.Kind == match.CIDR) {
			continue
		}
		switch {
		case err != nil: // conditions, extensions
			t.every, byAddress = true, true
		case r.Drop:
		case r.Kind == match.CIDR || r.Kind == match.ASN:
			byAddress = true
		case r.Negate:
			if l := siteLine(r); l != "" {
				t.not = append(t.not, l)
			} else {
				t.unsaid = true
			}
		default:
			byAddress = byAddress || r.Session
			t.add(r)
		}
	}
	out := t.pick(lines, byAddress)
	if !byAddress && checkSiteLines(out) != nil {
		out = t.pick(lines, true)
	}
	if checkSiteLines(out) != nil {
		return nil
	}
	return out
}

// policySites are the sites that a policy takes by name.
type policySites struct {
	all   []match.Pattern
	names map[string][]match.Pattern // by the name that all sites of a rule have or end with
	below map[string][]match.Pattern // by that name and every name it is below of
	every bool                       // there are sites that cannot be told by a name
	not   []string                   // the lines that leave out what the policy does

	unsaid bool // no line can say all that the policy leaves out
}

func (t *policySites) add(r match.Pattern) {
	t.all = append(t.all, r)
	n := baseName(r)
	if n == "" {
		t.every = true
		return
	}
	for t.names[n] = append(t.names[n], r); n != ""; _, n, _ = strings.Cut(n, ".") {
		t.below[n] = append(t.below[n], r)
	}
}

// pick picks the lines for the sites. narrow: a line for more than these
// becomes the lines for them, what does something with other sites stays out,
// and so does what the policy leaves out.
func (t *policySites) pick(lines []string, narrow bool) (out []string) {
	opens, seen := false, map[string]bool{}
	add := func(line string) {
		if !seen[line] {
			seen[line] = true
			out = append(out, line)
		}
	}
	read := make([]sitelist.Line, len(lines))
	all := false // a line opens every site, so those that only open one add nothing
	for i, line := range lines {
		l, err := sitelist.Read(line)
		if err != nil {
			l.Blank = true
		}
		read[i] = l
		all = all || !l.Blank && l.Action == nil && !l.Pattern.Negate && everySite(l.Pattern)
	}
	for i, l := range read {
		if len(out) > sitelist.Max {
			break // too many already
		}
		line := lines[i]
		switch {
		case l.Blank || seen[line]:
			continue
		case l.Pattern.Negate || l.Action != nil && l.Action.Global:
			add(line)
			continue
		case all && l.Action == nil && !everySite(l.Pattern):
			continue
		}
		name := plainName(l.Pattern)
		here := t.every || name == "" && len(t.all) > 0 || t.below[name] != nil // it opens a site that the policy takes
		within := t.every && name != ""                                         // and none beside
		for n := name; n != ""; _, n, _ = strings.Cut(n, ".") {
			here = here || t.names[n] != nil
			within = within || slices.ContainsFunc(t.names[n], func(s match.Pattern) bool {
				return plainName(s) == "" && (n != name || l.Pattern.Kind == match.Exact) || covers(s, l.Pattern)
			})
		}
		switch {
		case narrow && here && !within && l.Action == nil && (name != "" || everySite(l.Pattern)):
			own := t.all
			if name != "" {
				own = t.below[name]
			}
			for _, s := range own {
				if !covers(l.Pattern, s) {
					continue
				}
				if line := siteLine(s); line != "" {
					add(line)
					opens = true
				}
			}
		case here || l.Action != nil && !narrow:
			add(line)
			opens = opens || here
		}
	}
	if !opens || narrow && t.unsaid {
		return nil
	}
	if narrow {
		for _, line := range t.not {
			add(line)
		}
	}
	return out
}

// everySite reports whether a line of a site list is the one for every site.
func everySite(p match.Pattern) bool { return p.Kind == match.Glob && p.Value == "**" }

// covers reports whether a, every site or a rule for a name, has all the
// sites of b.
func covers(a, b match.Pattern) bool {
	if everySite(a) {
		return true
	}
	n := baseName(b)
	if n == "" || a.Kind == match.Exact && b.Kind != match.Exact {
		return false
	}
	// What a pattern matches is below its base.
	return a.Match(n) || a.Kind == match.Subdomains && plainName(a) == n && (b.Kind == match.Subdomains || plainName(b) == "")
}

// baseName is the name that all sites of a rule have or end with; "": there
// is none.
func baseName(p match.Pattern) string {
	if n := plainName(p); n != "" {
		return n
	}
	return strings.ToLower(p.Base)
}

// siteLine is the line of a site list for the sites of a policy's rule; "":
// there is none.
func siteLine(p match.Pattern) string {
	before, ok := map[match.Kind]string{match.Suffix: "", match.Exact: "=", match.Subdomains: ".", match.Glob: "", match.Keyword: "~", match.Regex: "re:"}[p.Kind]
	if !ok {
		return ""
	}
	line := before + p.Value
	if p.Negate {
		line = "!" + line
	}
	if _, err := sitelist.Read(line); err != nil {
		return ""
	}
	return line
}

// plainName is the name of a rule for a name, alone or with what is below;
// "": it is another kind of rule.
func plainName(p match.Pattern) string {
	switch p.Kind {
	case match.Suffix, match.Exact, match.Subdomains:
		return strings.ToLower(p.Value)
	}
	return ""
}
