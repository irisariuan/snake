package config

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake-core/shared/sitelist"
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
	return append(out, m.SiteRules...)
}

// checkSiteLines checks a policy's list.
func checkSiteLines(lines []string) error {
	if len(lines) > sitelist.Max {
		return fmt.Errorf("more than %d sites", sitelist.Max)
	}
	var n sitelist.Limits
	for _, line := range lines {
		l, err := n.Read(line)
		if err == nil && l.Action != nil {
			err = CheckSiteAction(*l.Action)
		}
		if err != nil {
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
// such get lines. The list itself stays, for the
// connections that no policy takes.
func (c *Config) shareSites() {
	if !c.MITM.PerPolicy {
		m := MITM{Domains: mapStr(c.MITM.Domains, normalizeMITMDomain), SiteRules: c.MITM.SiteRules}
		if lines := m.SiteLines(); opensSites(lines) {
			for i := range c.Policies {
				if p := &c.Policies[i]; len(p.MITM) == 0 {
					p.MITM = c.linesFor(*p, lines)
				}
			}
		}
	}
	c.MITM.PerPolicy = len(c.MITM.Domains)+len(c.MITM.SiteRules) > 0 || slices.ContainsFunc(c.Policies, func(p Policy) bool { return len(p.MITM) > 0 })
}

// linesFor are the lines of a list that matter to a policy: those for sites it
// can take, and with them all that leave a site out or do something.
func (c *Config) linesFor(p Policy, lines []string) (out []string) {
	p = c.Expand(p)
	names, above := map[string]bool{}, map[string]bool{} // the policy's names, and those they are below of
	every := false                                       // it takes sites that cannot be told by a name
	for _, d := range p.Domains {
		if match.StripComment(d) == "" {
			continue
		}
		r, err := match.Parse(d)
		// The sites of a redirect: rule reach the experiment all the same.
		if !p.Sniffs() && (err != nil || r.To == "" || r.Kind == match.CIDR) {
			continue
		}
		switch n := plainName(r); {
		case err != nil:
			every = true
		case r.Negate || r.Drop:
		case n == "":
			every = true
		default:
			for names[n] = true; n != ""; _, n, _ = strings.Cut(n, ".") {
				above[n] = true
			}
		}
	}
	opens := false
	for _, line := range lines {
		l, err := sitelist.Read(line)
		if err != nil || l.Blank {
			continue
		}
		here := false // it opens a site that the policy takes
		if !l.Pattern.Negate && (l.Action == nil || !l.Action.Global) {
			n := plainName(l.Pattern)
			here = every || n == "" && len(names) > 0 || above[n]
			for ; n != "" && !here; _, n, _ = strings.Cut(n, ".") {
				here = names[n]
			}
		}
		if here || l.Pattern.Negate || l.Action != nil {
			out = append(out, line)
		}
		opens = opens || here
	}
	if !opens {
		return nil
	}
	return out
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
