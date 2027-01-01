package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/shared/config"
	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/interception"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// A policy's MITM tab (Policy.MITM) is in Hiss if it begins with "@rules 2", like
// its rules. Of version 2.1 see onetext.go. It is not turned into version 1: the engine of the Snake Apps carries
// it out as it is (package interception).

// unseen are the facts that a MITM tab on the router cannot ask for. A rule with
// one would never count, or a drop always.
var unseen = map[string]string{
	"app":       "the router does not know which app a connection is from",
	"device":    "on the router choose the devices in the policy, not in its MITM tab",
	"group":     "on the router choose the devices in the policy, not in its MITM tab",
	"network":   "the router does not know in its MITM rules which network a device is on",
	"port":      "do not ask for the port in the MITM tab on the router: which sites are opened does not go by it",
	"connected": "connected(...) does not work in the MITM tab on the router yet",
	"time":      "time and weekday do not work on the router yet",
	"weekday":   "time and weekday do not work on the router yet",
}

// notInRules are the facts, triggers and actions that the router refuses in a
// policy's rules in Hiss (convert.ForRouter).
var notInRules = map[string]bool{
	"app": true, "device": true, "group": true, "network": true, "port": true, "protocol": true, "time": true, "weekday": true,
	"join": true, "leave": true, "var": true, "set": true, "turn_on": true, "turn_off": true, "use": true,
}

// NotOnRouter reports whether the router refuses a word of Hiss, in a MITM tab or
// in other rules: the editor does not offer it.
func NotOnRouter(word string, tab bool) bool {
	if tab {
		return unseen[word] != ""
	}
	return notInRules[word]
}

// CheckTab is what is wrong with a MITM tab in Hiss. have are the extensions whose
// names it can use, for an editor; nil: what is wrong with those names is not said, as
// what is saved stays when an extension goes.
func CheckTab(lines []string, have hiss.Extensions) (errs []RuleError) {
	all := text{text: strings.Join(lines, "\n")}
	line := counter{text: all.text}
	d, wrong := interception.CompileWith([]string{all.text}, nil, have)
	if have != nil {
		wrong = append(wrong, d.Set().OnSave...)
	}
	for _, err := range wrong {
		var e *hiss.Error
		if errors.As(err, &e) {
			errs = append(errs, RuleError{Line: line.line(e.Pos), Text: e.Text})
		} else {
			errs = append(errs, RuleError{Text: err.Error()})
		}
	}
	for _, r := range d.Set().Rules {
		told := map[string]bool{}
		(&hiss.Set{Rules: []*hiss.Rule{r}}).Walk(func(n *hiss.Node) {
			if why := unseen[n.Text]; n.Op == hiss.OpFact && why != "" && !told[why] {
				told[why] = true
				errs = append(errs, RuleError{Line: line.line(r.Pos), Text: why})
			}
		})
	}
	slices.SortStableFunc(errs, func(a, b RuleError) int { return a.Line - b.Line })
	return slices.Compact(errs)
}

// checkTab checks a policy's MITM tab in either version.
func (c *Config) checkTab(p Policy) error {
	if len(p.MITM) > 0 && !IsHiss(p.MITM) {
		return checkSiteLines(p.MITM)
	}
	if errs := c.tabErrors(p); len(errs) > 0 {
		return errs[0]
	}
	_, err := c.starTexts(p)
	return err
}

// checkTabVersion: a policy's rules and its MITM tab are in one version, as "*" in
// the tab is what the rules name.
func checkTabVersion(p Policy) error {
	tab, rules := IsHiss(p.MITM), IsHiss(p.Domains)
	switch {
	case len(p.MITM) > 0 && (IsNewer(p.Domains) || IsNewer(p.MITM)):
		return errTwoTexts
	case tab && !rules && len(p.Domains)+len(p.ASNs)+len(p.CIDRs) > 0:
		return errors.New("the MITM tab is in version 2 of the rules and the policy's rules are in version 1: change them to version 2 too")
	case rules && !tab && len(p.MITM) > 0:
		return errors.New("the policy's rules are in version 2 and its MITM tab is in version 1: change that to version 2 too")
	case (rules || tab) && len(p.MITMLists) > 0:
		return errors.New("lists of MITM rules are in version 1 and cannot be used by a policy in version 2 yet: copy their rules into the MITM tab")
	}
	return nil
}

// hissTexts are a policy's rules and those of its lists, all in Hiss.
func (c *Config) hissTexts(p Policy) ([]string, error) {
	return c.withLists(p).HissTexts(config.Policy{Domains: p.Domains, Lists: p.Lists})
}

// withLists has the policy's rule lists as the shared code reads them.
func (c *Config) withLists(p Policy) *config.Config {
	s := &config.Config{MITMLists: c.MITMLists}
	for _, n := range p.Lists {
		if l, ok := c.List(n); ok {
			s.RuleLists = append(s.RuleLists, config.RuleList{Name: l.Name, Domains: l.Domains, ASNs: l.ASNs, CIDRs: l.CIDRs})
		}
	}
	return s
}

// starTexts are the texts that "*" in the policy's MITM rules in Hiss stands for:
// nil when there is none.
func (c *Config) starTexts(p Policy) ([]string, error) {
	if !slices.ContainsFunc(c.tabTexts(p), func(t string) bool { return strings.Contains(t, "*") }) {
		return nil, nil
	}
	return c.hissTexts(p)
}

// HissSet are the rules for connections of a policy, saved or not, whose MITM tab
// is in Hiss: "*" there stands for the sites that they take.
func (c *Config) HissSet(p Policy) (*hiss.Set, error) {
	texts, err := c.hissTexts(p)
	if err != nil {
		return nil, err
	}
	return HissSetOf(texts)
}

// HissSetOf is HissSet for Policy.StarTexts.
func HissSetOf(texts []string) (*hiss.Set, error) {
	d, errs := ruleset.CompileHissAll(texts, nil)
	if len(errs) > 0 {
		return nil, fmt.Errorf("the policy's rules: %w", errs[0])
	}
	return d.Set(), nil
}

// TabExtensions are the names of the extensions that a MITM tab, in either
// version, lets change something.
func TabExtensions(lines []string) []string { return config.TabExtensions(lines) }
