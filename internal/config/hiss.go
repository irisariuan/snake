package config

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/irisariuan/snake-core/shared/config"
	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/convert"
	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake-hiss/rulefile"
)

// Rules in version 2 of the language (Hiss) begin with the line "@rules 2", in
// a policy (Policy.Domains) as in a rule list. They are saved as they were
// written. The firewall goes by addresses that are learned from names, so what
// it carries out are rules of version 1 (package convert of snake-hiss):
//
//	Policy.Domains, "@rules 2" first --> Hiss --+--> rules of version 1 --+--> Expand, Runtime
//	its lists in Hiss --------------------------+                         |
//	its lists in version 1 -----------------------------------------------+
//
// A rule that this cannot do is an error of Validate: none is left out.

// IsHiss reports whether rules are in Hiss.
func IsHiss(lines []string) bool { return config.IsHiss(lines) }

// ExtensionsIn are the names of the extensions that rules ask, in either version.
func ExtensionsIn(lines []string) []string { return config.ExtensionsIn(lines) }

// RuleError is why rules in Hiss cannot be used.
type RuleError struct {
	List string // the rule list that it is in; "": the policy's own rules
	Line int    // from 1; 0: it is about all of them
	Text string
}

func (e RuleError) Error() string {
	text := e.Text
	if e.Line > 0 {
		text = fmt.Sprintf("line %d: %s", e.Line, text)
	}
	if e.List != "" {
		text = fmt.Sprintf("rule list %s: %s", e.List, text)
	}
	return text
}

// carried are rules in Hiss as the router carries them out.
type carried struct {
	domains []string
	asns    []int
	cidrs   []string
	from    map[string]place // of each of domains
	errs    []RuleError
	lists   bool // the lists in version 1 are among them
	mixes   bool // what its rules do depends on the lists in version 1
}

// place is where a rule stands: List and Line as in RuleError.
type place struct {
	list string
	line int
}

var errInHiss = "in version 2 addresses and networks stand among the rules, as 10.0.0.0/8 or AS13335: move them there"

// CheckRules is what is wrong with rules in Hiss, of a policy that uses these
// lists.
func (c *Config) CheckRules(lines, lists []string) []RuleError {
	return c.carry(Policy{Domains: lines, Lists: lists}).errs
}

// Carried are the rules of version 1 that rules in Hiss are carried out as.
func (c *Config) Carried(lines, lists []string) []string {
	return c.Expand(Policy{Domains: lines, Lists: lists}).Domains
}

// RuleSource tells where a rule of Expand stands: in which list ("": the policy
// itself), and in Hiss on which line.
func (c *Config) RuleSource(p Policy) map[string]string {
	out := map[string]string{}
	add := func(rules []string, source string) {
		for _, r := range rules {
			out[strings.TrimSpace(r)] = source
		}
	}
	for _, n := range p.Lists {
		if l, ok := c.List(n); ok && !IsHiss(l.Domains) {
			add(l.Domains, "list: "+l.Name)
		}
	}
	if !IsHiss(p.Domains) {
		add(p.Domains, "policy")
		return out
	}
	for r, at := range c.carry(p).from {
		out[r] = "policy"
		if at.list != "" {
			out[r] = "list: " + at.list
		}
	}
	return out
}

// CountRules counts the lines of rules that are not only a comment.
func CountRules(lines []string) (n int) {
	for i, l := range lines {
		if l = strings.TrimSpace(l); l != "" && l[0] != '#' && !(i == 0 && IsHiss(lines[:1])) {
			n++
		}
	}
	return n
}

// text is one of the texts that a policy in Hiss goes by.
type text struct {
	list, text string
	// head is how many lines are above the second one in the list's file: its name
	// and what else there is about it (api.FormatRules). Lines are counted with
	// them, as the person sees them there.
	head int
}

func (t text) line(n int) int {
	if n > 1 {
		n += t.head
	}
	return n
}

func textOf(l RuleList) text {
	t := text{l.Name, strings.Join(l.Domains, "\n"), 1}
	for _, s := range []string{l.Description, l.Source} {
		if s != "" {
			t.head++
		}
	}
	return t
}

// carry is what a policy in Hiss does, with its lists. With errs it is not to be
// used.
func (c *Config) carry(p Policy) *carried {
	texts := []text{{"", strings.Join(p.Domains, "\n"), 0}}
	var old []RuleList
	for _, n := range p.Lists {
		switch l, ok := c.List(n); {
		case !ok:
		case IsHiss(l.Domains):
			texts = append(texts, textOf(l))
		default:
			old = append(old, l)
		}
	}
	key := func(lists []RuleList) [sha256.Size]byte {
		h := sha256.New()
		for _, t := range texts {
			fmt.Fprintf(h, "%d %d %d %s%s", t.head, len(t.list), len(t.text), t.list, t.text)
		}
		for _, l := range lists {
			fmt.Fprintf(h, "%d %d %v %q", len(l.Domains), len(l.Name), l.ASNs, l.CIDRs)
			h.Write([]byte(l.Name))
			for _, d := range l.Domains {
				fmt.Fprintf(h, "%d %s", len(d), d)
			}
		}
		return [sha256.Size]byte(h.Sum(nil))
	}
	alone := lately.get(key(nil), func() *carried { return carry(texts, nil) })
	if len(old) == 0 || !alone.mixes && !slices.ContainsFunc(old, func(l RuleList) bool { return slices.ContainsFunc(l.Domains, remembers) }) {
		return alone
	}
	// What a rule does depends on others: all of them have to be looked at together.
	return lately.get(key(old), func() *carried {
		var errs []RuleError
		s := &config.Config{}
		q := config.Policy{Domains: []string{HissHead}}
		for _, l := range old {
			s.RuleLists = append(s.RuleLists, config.RuleList{Name: l.Name, Domains: l.Domains, ASNs: l.ASNs, CIDRs: l.CIDRs})
			q.Lists = append(q.Lists, l.Name)
		}
		all, err := s.HissTexts(q)
		if err != nil {
			errs = append(errs, RuleError{Text: err.Error()})
		}
		converted := text{list: strings.Join(q.Lists, ", ")}
		if len(all) > 1 {
			converted.text = all[1]
		}
		out := carry(texts, &converted)
		out.errs = append(errs, out.errs...)
		return out
	})
}

// HissHead is the line that rules in Hiss begin with.
const HissHead = "@rules 2"

// remembers reports whether a rule of version 1 goes by what was before: a
// session, a condition or a lasting block. Then it matters which rules are
// before and after it.
func remembers(rule string) bool {
	rule = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(rule), "!"))
	if match.IsRoute(rule) {
		return true
	}
	has := func(s string) bool { return len(rule) > len(s) && strings.EqualFold(rule[:len(s)], s) }
	if !has("session") && !has("drop[") {
		return false
	}
	p, err := match.Parse(rule)
	return err != nil || p.Session
}

// carry makes one set of the texts. converted are the lists in version 1, if they
// matter to it.
func carry(texts []text, converted *text) *carried {
	out := &carried{from: map[string]place{}}
	if converted != nil {
		out.lists = true
		texts = append(slices.Clone(texts), *converted)
	}
	own := func(part int) bool { return converted == nil || part < len(texts)-1 }
	fail := func(part, pos, end int, why string) {
		t := texts[part]
		pos, end = min(max(pos, 0), len(t.text)), min(max(end, 0), len(t.text))
		if !own(part) {
			line := strings.TrimSpace(strings.Split(t.text[pos:max(pos, end)]+"\n", "\n")[0])
			out.errs = append(out.errs, RuleError{Text: fmt.Sprintf("the rule %q from a rule list in version 1: %s", line, why)})
			return
		}
		out.errs = append(out.errs, RuleError{t.list, t.line(1 + strings.Count(t.text[:pos], "\n")), why})
	}
	var sets []*hiss.Set
	for i, t := range texts {
		set, errs := hiss.Compile(t.text, hiss.Connections)
		sets = append(sets, set)
		for _, err := range errs {
			var e *hiss.Error
			if errors.As(err, &e) {
				fail(i, e.Pos, e.End, e.Text)
			} else {
				out.errs = append(out.errs, RuleError{List: t.list, Text: err.Error()})
			}
		}
		for _, r := range set.Rules {
			if i == 0 || !own(i) {
				continue
			}
			if r.Does("redirect") != nil {
				fail(i, r.Pos, r.End, rulefile.ErrRedirect)
			}
			if asks(r, "extension") { // the list may come from elsewhere
				fail(i, r.Pos, r.End, rulefile.ErrExtension)
			}
		}
	}
	set, err := hiss.Join(sets...)
	if err != nil {
		out.errs = append(out.errs, RuleError{Text: err.Error()})
	}
	for _, r := range set.Rules {
		out.mixes = out.mixes || r.Trigger == "lookup" || asks(r, "connected") || asks(r, "extension") ||
			slices.ContainsFunc(r.Do, func(d *hiss.Do) bool { return d.Arg("for") != nil })
	}
	if len(out.errs) > 0 {
		return out
	}
	rules, errs := convert.ForRouter(set)
	for _, e := range errs {
		fail(e.Part, e.Pos, e.End, e.Text)
	}
	if len(errs) > 0 {
		return out
	}
	lines := make([]counter, len(texts))
	for i, t := range texts {
		lines[i].text = t.text
	}
	for _, r := range rules {
		if v, ok := strings.CutPrefix(r.Line, "cidr:"); ok {
			out.cidrs = append(out.cidrs, v)
			continue
		}
		if v, ok := strings.CutPrefix(r.Line, "asn:"); ok {
			n, _ := strconv.Atoi(v)
			out.asns = append(out.asns, n)
			continue
		}
		out.domains = append(out.domains, r.Line)
		if _, had := out.from[r.Line]; !had {
			out.from[r.Line] = place{texts[r.Part].list, texts[r.Part].line(lines[r.Part].line(r.Pos))}
		}
	}
	return out
}

// counter counts lines, fast when it is asked from top to bottom.
type counter struct {
	text    string
	at, had int
}

func (c *counter) line(pos int) int {
	if pos = min(pos, len(c.text)); pos < c.at {
		c.at, c.had = 0, 0
	}
	c.had += strings.Count(c.text[c.at:pos], "\n")
	c.at = pos
	return 1 + c.had
}

// asks reports whether a rule asks for a fact.
func asks(r *hiss.Rule, fact string) (yes bool) {
	(&hiss.Set{Rules: []*hiss.Rule{r}}).Walk(func(n *hiss.Node) { yes = yes || n.Op == hiss.OpFact && n.Text == fact })
	return yes
}

// lately are the last rules that were translated: the same ones are asked for when
// they are checked, when they are used and when they are shown.
var lately kept

type kept struct {
	sync.Mutex
	made map[[sha256.Size]byte]*carried
	keys [][sha256.Size]byte
}

const maxKept = 64 // policies

func (k *kept) get(key [sha256.Size]byte, make func() *carried) *carried {
	k.Lock()
	defer k.Unlock()
	if c, ok := k.made[key]; ok {
		return c
	}
	if k.made == nil {
		k.made = map[[sha256.Size]byte]*carried{}
	}
	if len(k.keys) == maxKept {
		delete(k.made, k.keys[0])
		k.keys = slices.Delete(k.keys, 0, 1)
	}
	c := make()
	k.made[key], k.keys = c, append(k.keys, key)
	return c
}

// checkVersions checks what only one version of the rules can have.
func (c *Config) checkVersions(p Policy) error {
	if !IsHiss(p.Domains) {
		for _, n := range p.Lists {
			if l, _ := c.List(n); IsHiss(l.Domains) {
				return fmt.Errorf("the rule list %q is in version 2 of the rules and the policy is in version 1: change the policy to version 2 first", n)
			}
		}
		return nil
	}
	switch {
	case len(p.ASNs)+len(p.CIDRs) > 0:
		return errors.New(errInHiss)
	case len(p.MITM) > 0:
		return errors.New("the policy's rules are in version 2 and its MITM tab is in version 1: change that to version 2 too")
	case len(p.MITMLists) > 0:
		return errors.New("lists of MITM rules are in version 1 and cannot be used by a policy in version 2 yet: copy their rules into the MITM tab")
	}
	return nil
}

// CheckHissList checks the text of a rule list in Hiss by itself.
func CheckHissList(name, rules string) []RuleError {
	return carry([]text{{"", HissHead, 0}, {name, rules, 0}}, nil).errs
}

// checkHissList checks a rule list in Hiss by itself.
func checkHissList(l RuleList) (errs []RuleError) {
	if len(l.ASNs)+len(l.CIDRs) > 0 {
		return []RuleError{{List: l.Name, Text: errInHiss}}
	}
	one := Config{RuleLists: []RuleList{l}}
	return one.CheckRules([]string{HissHead}, []string{l.Name})
}

// normalizeLines cleans rules. Those in Hiss stay as they were written, but for
// line ends and the empty lines around them.
func normalizeLines(lines []string) []string {
	if !IsHiss(lines) {
		return dedupKeepComments(mapStr(match.Lines(lines), normalizeRule))
	}
	out := strings.Split(strings.NewReplacer("\r\n", "\n", "\r", "\n", "\ufeff", "").Replace(strings.Join(lines, "\n")), "\n")
	for i := range out {
		out[i] = strings.TrimRight(out[i], " \t")
	}
	blank := func(l string) bool { return strings.TrimSpace(l) == "" }
	for len(out) > 0 && blank(out[0]) {
		out = out[1:]
	}
	for len(out) > 0 && blank(out[len(out)-1]) {
		out = out[:len(out)-1]
	}
	return slices.Clone(out)
}

// checkRedirect says why a redirect: rule from an address cannot be done here.
func checkRedirect(r match.Pattern) string {
	from, _ := netip.ParsePrefix(r.Value)
	to, err := netip.ParseAddr(r.To)
	switch {
	case private(from) || err == nil && private(netip.PrefixFrom(to, to.BitLen())):
		return "on the router a redirect from an address works between internet addresses only, not with those of private networks"
	case err == nil && to.Is4() != from.Addr().Is4():
		return "a redirect cannot lead from an IPv4 address to an IPv6 one, or the other way round"
	}
	return ""
}
