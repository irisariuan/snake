package config

import (
	"fmt"
	"regexp"
	"strings"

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
