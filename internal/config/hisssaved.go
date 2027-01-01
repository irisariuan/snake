package config

import (
	"net/netip"
	"slices"
	"strings"
)

// A new version of Snake can find a mistake in rules in Hiss that an older one took.
// They stay as they are then, instead of keeping all the settings from being used:
// such a policy blocks what it is for (blockAll), and such MITM rules open nothing
// (package intercept of snake-core), until someone corrects them.

// blockAll are the rules of a policy whose own have a mistake: one that is missing may
// be what blocks a site. They are all addresses on the internet. The home's own networks
// stay open, so that devices there and on a VPN reach each other and the router's page:
// so no drop:** here, which would also block the address of a name at home.
var blockAll = func() []string {
	out := []string{"drop:cidr:2000::/3", "drop:cidr:64:ff9b::/96"}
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

// textKind is where a text in Hiss stands.
type textKind int

const (
	rulesText textKind = iota
	listText
	tabText
)

// textWith is the text of a policy's rules, or of its list, that has the mistake.
func (c *Config) textWith(p Policy, err RuleError) (textKind, string) {
	if l, ok := c.List(err.List); ok && err.List != "" {
		return listText, hissText(l.Domains)
	}
	return rulesText, hissText(p.Domains)
}

// ValidateSaved is Validate for settings that were saved before. Mistakes in the text
// of rules in Hiss are not among the problems: Mistake tells them.
func (c *Config) ValidateSaved() error {
	return c.validate(func(textKind, string) bool { return true })
}

// ValidateAfter is Validate for a change of settings that are in use. Mistakes in a text
// in Hiss that had one before, and is as it was, are not among the problems.
func (c *Config) ValidateAfter(was *Config) error {
	err := c.Validate()
	if was == nil {
		return err
	}
	if err == nil {
		return c.refuseClashes(was)
	}
	type key struct {
		kind textKind
		text string
	}
	had := map[key]bool{}
	for _, l := range was.RuleLists {
		if IsHiss(l.Domains) && len(checkHissList(l))+len(listMistakes(l)) > 0 {
			had[key{listText, hissText(l.Domains)}] = true
		}
	}
	for _, p := range was.Policies {
		if IsHiss(p.Domains) && len(was.carry(p).errs) > 0 {
			// The mistakes of one text can hide those of the others.
			had[key{rulesText, hissText(p.Domains)}] = true
			for _, n := range p.Lists {
				if l, ok := was.List(n); ok && IsHiss(l.Domains) {
					had[key{listText, hissText(l.Domains)}] = true
				}
			}
		}
		if checkTabVersion(p) == errTwoTexts {
			had[key{tabText, twoTexts(p)}] = true
		}
		for _, e := range was.tabErrors(p) {
			had[key{tabText, was.tabKey(p, e)}] = true
		}
		if _, err := was.starTexts(p); err != nil {
			had[key{tabText, was.tabKey(p, RuleError{})}] = true
		}
	}
	if err := c.validate(func(k textKind, text string) bool { return had[key{k, text}] }); err != nil {
		return err
	}
	return c.refuseClashes(was)
}

// Mistake is what is wrong with the rules in Hiss of a policy, which then blocks what
// it is for, and with its MITM rules, which then open no site.
func (c *Config) Mistake(p Policy) (rules, tab string) {
	if IsHiss(p.Domains) {
		if errs := c.carry(p).errs; len(errs) > 0 {
			rules = errs[0].Error()
		}
	}
	if len(c.tabTexts(p)) > 0 {
		if err := c.checkTab(p); err != nil {
			tab = err.Error()
		}
	}
	return rules, tab
}
