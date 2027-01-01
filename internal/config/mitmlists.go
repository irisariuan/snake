package config

import (
	"errors"
	"fmt"
	"slices"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake-hiss/sitelist"
)

// MITMList is a named list of lines as in Policy.MITM, the same as in the Snake
// Apps. A new version of what its address has waits for the person's yes.
type MITMList = config.MITMList

// asShared is what the lists' checks look at.
func (c *Config) asShared() *config.Config {
	s := &config.Config{MITMLists: c.MITMLists}
	for _, p := range c.Policies {
		s.Policies = append(s.Policies, config.Policy{Name: p.Name, MITM: p.MITM, MITMLists: p.MITMLists})
	}
	return s
}

// checkMITMLists checks the lists, and that each policy knows those it uses.
func (c *Config) checkMITMLists() error {
	if len(c.MITMLists) == 0 && !slices.ContainsFunc(c.Policies, func(p Policy) bool { return len(p.MITMLists) > 0 }) {
		return nil
	}
	s := c.asShared()
	if err := s.CheckMITMLists(); err != nil {
		return err
	}
	c.MITMLists = s.MITMLists
	for _, l := range c.MITMLists {
		for _, line := range l.Lines {
			if r, err := sitelist.Read(line); err == nil && r.Action != nil {
				if err := CheckSiteAction(*r.Action); err != nil {
					return fmt.Errorf("MITM rule list %q: %q: %w", l.Name, line, err)
				}
			}
		}
	}
	return nil
}

// MITMList returns the list with this name.
func (c *Config) MITMList(name string) (MITMList, bool) {
	if i := c.mitmList(name); i >= 0 {
		return c.MITMLists[i], true
	}
	return MITMList{}, false
}

func (c *Config) mitmList(name string) int {
	return slices.IndexFunc(c.MITMLists, func(l MITMList) bool { return l.Name == name })
}

// SiteLines are a policy's lines for sites: its own, then those of its lists.
func (c *Config) SiteLines(p Policy) []string {
	if len(p.MITMLists) == 0 {
		return p.MITM
	}
	return (&config.Config{MITMLists: c.MITMLists}).SiteLines(config.Policy{MITM: p.MITM, MITMLists: p.MITMLists})
}

// LedLines are the lines for the connections that the policy's redirect: rules
// lead elsewhere: SiteLines, and with MITMAuto one for each site of such a rule,
// which has no certificate at the new place. nil: the policy opens none by
// itself. For a MITM tab in Hiss they are only those by themselves.
func (c *Config) LedLines(p Policy) []string {
	if !p.MITMAuto {
		return nil
	}
	if IsHiss(p.Domains) {
		p.Domains = c.carry(p).domains
	}
	var rules []string // a rule list has none (checkList)
	for _, d := range p.Domains {
		if match.IsRedirect(d) {
			rules = append(rules, d)
		}
	}
	if len(rules) == 0 {
		return nil
	}
	var own []string
	if !IsHiss(p.MITM) {
		own = c.SiteLines(p)
	}
	if out := config.LedLines(own, rules); len(out) > len(own) {
		return out
	}
	return nil
}

// MITMNeeds are the sites of a policy, saved or not, that need interception, and
// whether they are intercepted. on: the experiment is, for this policy.
func (c *Config) MITMNeeds(p Policy, on bool) ([]config.NeedSite, error) {
	if IsHiss(p.Domains) || IsHiss(p.MITM) {
		s := c.withLists(p)
		s.MITM.On = on
		for _, l := range c.ListsWithMITM(p) {
			if i := slices.IndexFunc(s.RuleLists, func(r config.RuleList) bool { return r.Name == l.List }); i >= 0 && !l.Yes {
				s.RuleLists[i].Domains = WithoutMITM(s.RuleLists[i].Domains)
			}
		}
		return s.MITMNeeds(config.Policy{ID: p.ID, Domains: p.Domains, Lists: p.Lists, MITM: p.MITM, MITMLists: p.MITMLists, MITMAuto: p.MITMAuto})
	}
	s := &config.Config{MITMLists: c.MITMLists, MITM: config.MITM{On: on}}
	return s.MITMNeeds(config.Policy{Domains: c.Expand(Policy{Domains: p.Domains, Lists: p.Lists}).Domains, MITM: p.MITM, MITMLists: p.MITMLists, MITMAuto: p.MITMAuto})
}

// ReadMITMList reads the text of a list from elsewhere. Lines for something the
// router cannot do are left out, like those that cannot be read.
func ReadMITMList(text string) (config.ReadMITM, error) {
	return config.ReadMITMList(text, func(l sitelist.Line) error {
		if l.Action == nil {
			return nil
		}
		return CheckSiteAction(*l.Action)
	})
}

// maxMITMLists is how much all lists may hold, in bytes, with what waits: they
// are on the router's flash, and the page sends all of them with each save.
const maxMITMLists = 1 << 20

// CheckMITMSize is asked when a list grows, not with every save: one that is
// about something else must not fail for it.
func (c *Config) CheckMITMSize() error {
	n := 0
	for _, l := range c.MITMLists {
		for _, line := range l.Lines {
			n += len(line) + 4
		}
		if l.Waiting != nil {
			for _, line := range l.Waiting.Lines {
				n += len(line) + 4
			}
		}
	}
	if n > maxMITMLists {
		return errors.New("the MITM rule lists are larger than 1 MB together: delete some first")
	}
	return nil
}

// ErrNoMITMList: the list was deleted or renamed meanwhile.
var ErrNoMITMList = errors.New("there is no such MITM rule list any more")

// SaveMITMList puts l in the place of the list called old, which the policies
// go on using, or adds it. What waits for a yes stays only while it is about
// the same address.
func (c *Config) SaveMITMList(l MITMList, old string) error {
	l.Waiting, l.Skipped = nil, ""
	at := -1
	if old != "" {
		if at = c.mitmList(old); at < 0 {
			return ErrNoMITMList
		}
	}
	if i := c.mitmList(l.Name); i >= 0 && i != at {
		return fmt.Errorf("a MITM rule list named %q already exists", l.Name)
	}
	if at < 0 {
		c.MITMLists = append(c.MITMLists, l)
		return nil
	}
	if was := c.MITMLists[at]; was.Source == l.Source && l.Source != "" {
		l.Skipped = was.Skipped
		if was.Waiting != nil {
			l.Offer(was.Waiting.Lines)
		}
	}
	c.MITMLists[at] = l
	for i := range c.Policies {
		for j, n := range c.Policies[i].MITMLists {
			if n == old {
				c.Policies[i].MITMLists[j] = l.Name
			}
		}
	}
	return nil
}

// DeleteMITMList takes a list away that no policy uses.
func (c *Config) DeleteMITMList(name string) error {
	for _, p := range c.Policies {
		if slices.Contains(p.MITMLists, name) {
			return fmt.Errorf("MITM rule list %q is used by the policy %q", name, p.Name)
		}
	}
	c.MITMLists = slices.DeleteFunc(c.MITMLists, func(l MITMList) bool { return l.Name == name })
	return nil
}

// AnswerMITMList takes the version of a list that waits, or turns it down. mark
// says which one the person saw.
func (c *Config) AnswerMITMList(name, mark string, yes bool) error {
	i := c.mitmList(name)
	if i < 0 {
		return ErrNoMITMList
	}
	l := &c.MITMLists[i]
	if l.Waiting == nil || config.LinesMark(l.Waiting.Lines) != mark {
		return errors.New("another version of the list waits now: look at it again")
	}
	if yes {
		l.Lines, l.Skipped = l.Waiting.Lines, ""
	} else {
		l.Skipped = mark
	}
	l.Waiting = nil
	return nil
}
