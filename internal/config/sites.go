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
				if p := &c.Policies[i]; len(p.MITM)+len(p.MITMLists) == 0 {
					p.MITM = c.linesFor(*p, lines)
				}
			}
		}
	}
	c.MITM.PerPolicy = len(c.MITM.Domains)+len(c.MITM.SiteRules) > 0 || slices.ContainsFunc(c.Policies, func(p Policy) bool { return len(p.MITM)+len(p.MITMLists) > 0 })
}

// linesFor are the lines of a list that matter to a policy: those for sites it
// can take, and with them all that leave a site out or do something.
//
// A policy that also takes connections by their address got none of those
// intercepted before, and its list counts for them too. So a line for more
// than the policy's own sites, such as "*", becomes the lines for these sites,
// and what does something with other sites stays out.
func (c *Config) linesFor(p Policy, lines []string) (out []string) {
	p = c.Expand(p)
	var sites []match.Pattern                                       // the sites it takes
	names, above := map[string][]match.Pattern{}, map[string]bool{} // those by name, and the names they are below of
	every := false                                                  // it takes sites that cannot be told by a name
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
		if err == nil && (r.Negate || r.Drop) {
			continue
		}
		if err != nil || r.Session || r.Kind == match.CIDR || r.Kind == match.ASN {
			byAddress = true
		}
		if err == nil {
			sites = append(sites, r)
		}
		n := plainName(r)
		if err != nil || n == "" {
			every = true
			continue
		}
		for names[n] = append(names[n], r); n != ""; _, n, _ = strings.Cut(n, ".") {
			above[n] = true
		}
	}
	opens, seen := false, map[string]bool{}
	add := func(line string) {
		if !seen[line] {
			seen[line] = true
			out = append(out, line)
		}
	}
	for _, line := range lines {
		l, err := sitelist.Read(line)
		if err != nil || l.Blank {
			continue
		}
		if l.Pattern.Negate || l.Action != nil && l.Action.Global {
			add(line)
			continue
		}
		n := plainName(l.Pattern)
		here := every || n == "" && len(names) > 0 || above[n] // it opens a site that the policy takes
		within := every && n != ""                             // and none beside
		for ; n != ""; _, n, _ = strings.Cut(n, ".") {
			here = here || names[n] != nil
			within = within || slices.ContainsFunc(names[n], func(s match.Pattern) bool { return covers(s, l.Pattern) })
		}
		switch {
		case byAddress && here && !within && l.Action == nil && (plainName(l.Pattern) != "" || everySite(l.Pattern)):
			for _, s := range sites {
				if !covers(l.Pattern, s) {
					continue
				}
				if own := siteLine(s); own != "" {
					add(own)
					opens = true
				}
			}
		case here || l.Action != nil && !byAddress:
			add(line)
			opens = opens || here
		}
	}
	// The sites of a long rule list can be more than a list may have.
	if !opens || byAddress && checkSiteLines(out) != nil {
		return nil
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
	n := plainName(b)
	if n == "" {
		return false
	}
	return a.Match(n) && (a.Kind != match.Exact || b.Kind == match.Exact) ||
		a.Kind == match.Subdomains && b.Kind == match.Subdomains && plainName(a) == n
}

// siteLine is the line of a site list for the sites of a policy's rule; "":
// there is none.
func siteLine(p match.Pattern) string {
	before, ok := map[match.Kind]string{match.Suffix: "", match.Exact: "=", match.Subdomains: ".", match.Glob: "", match.Keyword: "~", match.Regex: "re:"}[p.Kind]
	if !ok {
		return ""
	}
	line := before + p.Value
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
