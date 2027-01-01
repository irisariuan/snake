package config

import (
	"net/netip"
	"slices"
	"strings"
)

// A new version of Snake can find a mistake in rules in Hiss that an older one took.
// They stay as they are then, instead of keeping all the settings from being used:
// such a policy blocks what it is for (blockAll), and such a MITM tab opens nothing
// (package intercept of snake-core), until someone corrects them.

// blockAll are the rules of a policy whose own have a mistake: one that is missing may
// be what blocks a site. They are all names, and all addresses on the internet. The
// home's own networks stay open, so that devices there and on a VPN reach each other.
var blockAll = func() []string {
	out := []string{"drop:**", "drop:cidr:2000::/3", "drop:cidr:64:ff9b::/96"}
	// split adds the parts of p that are not at home.
	var split func(p netip.Prefix)
	split = func(p netip.Prefix) {
		if slices.ContainsFunc(PrivateNets, func(h netip.Prefix) bool { return h.Bits() <= p.Bits() && h.Contains(p.Addr()) }) {
			return
		}
		if !slices.ContainsFunc(PrivateNets, p.Overlaps) {
			out = append(out, "drop:cidr:"+p.String())
			return
		}
		b := p.Addr().As4()
		n := p.Bits() + 1
		split(netip.PrefixFrom(p.Addr(), n))
		b[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
		split(netip.PrefixFrom(netip.AddrFrom4(b), n))
	}
	split(netip.MustParsePrefix("0.0.0.0/0"))
	return out
}()

func hissText(lines []string) string { return strings.Join(lines, "\n") }

// textWith is the text of a policy's rules, or of its list, that has the mistake.
func (c *Config) textWith(p Policy, err RuleError) string {
	if l, ok := c.List(err.List); ok && err.List != "" {
		return hissText(l.Domains)
	}
	return hissText(p.Domains)
}

// ValidateSaved is Validate for settings that were saved before. Mistakes in the text
// of rules in Hiss are not among the problems: Mistake tells them.
func (c *Config) ValidateSaved() error { return c.validate(func(string, error) bool { return true }) }

// ValidateAfter is Validate for a change of settings that are in use. A mistake in
// Hiss that was there before, in the same text, is not among the problems.
func (c *Config) ValidateAfter(was *Config) error {
	err := c.Validate()
	if err == nil || was == nil {
		return err
	}
	type mistake struct{ text, err string }
	had := map[mistake]bool{}
	for _, l := range was.RuleLists {
		if IsHiss(l.Domains) {
			for _, err := range checkHissList(l) {
				had[mistake{hissText(l.Domains), err.Error()}] = true
			}
		}
	}
	for _, p := range was.Policies {
		if IsHiss(p.Domains) {
			for _, err := range was.carry(p).errs {
				had[mistake{was.textWith(p, err), err.Error()}] = true
			}
		}
		if IsHiss(p.MITM) {
			if err := was.checkTab(p); err != nil {
				had[mistake{hissText(p.MITM), err.Error()}] = true
			}
		}
	}
	return c.validate(func(text string, err error) bool { return had[mistake{text, err.Error()}] })
}

// Mistake is what is wrong with the rules in Hiss of a policy, which then blocks what
// it is for, and with its MITM tab, which then opens no site.
func (c *Config) Mistake(p Policy) (rules, tab string) {
	if IsHiss(p.Domains) {
		if errs := c.carry(p).errs; len(errs) > 0 {
			rules = errs[0].Error()
		}
	}
	if IsHiss(p.MITM) {
		if err := c.checkTab(p); err != nil {
			tab = err.Error()
		}
	}
	return rules, tab
}
