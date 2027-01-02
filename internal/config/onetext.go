package config

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/interception"
	"github.com/irisariuan/snake-hiss/match"
)

// From version 2.1 of the rules on ("@rules 2.1") a policy has one text, Policy.Domains. Its
// MITM rules stand in there, in "@place mitm { }", and Policy.MITM is empty. A rule list can
// have some too: they count for a policy once the person has said yes to them for it
// (Policy.ListMarks), as a list can come from elsewhere.

// IsNewer reports whether rules are in version 2.1 or a later one.
func IsNewer(lines []string) bool { return config.IsNewer(hissText(lines)) }

var errTwoTexts = errors.New("in version 2.1 a policy has one text: its MITM rules stand among its other rules, in @place mitm { }, and not in a tab of their own")

// twoTexts stands for both texts of a policy that has two though it should have one: it was
// saved by a version of Snake that took them, and they go on.
func twoTexts(p Policy) string { return hissText(p.MITM) + "\x00\x00" + hissText(p.Domains) }

// memo keeps what was last made of texts: the same ones are asked for when they are
// checked, when they are used and when they are shown.
type memo[T any] struct {
	sync.Mutex
	m map[[sha256.Size]byte]T
	// room is how much text in bytes it may be about, where what is kept is as long as
	// that (0: no matter), and used how much it is.
	room, used int
}

const memoMost = 256

func (k *memo[T]) get(text string, make_ func() T) T {
	key := sha256.Sum256([]byte(text))
	k.Lock()
	v, ok := k.m[key]
	k.Unlock()
	if ok {
		return v
	}
	v = make_() // without the lock: it can take long
	k.Lock()
	defer k.Unlock()
	size := len(text) + 16*strings.Count(text, "\n") // each line by itself is a string
	if k.room > 0 && size > k.room {
		return v
	}
	if k.m == nil || len(k.m) >= memoMost || k.room > 0 && k.used+size > k.room {
		k.m, k.used = map[[sha256.Size]byte]T{}, 0
	}
	k.m[key] = v
	k.used += size
	return v
}

var (
	listMarks memo[ofList]
	withouts  = memo[[]string]{room: 8 << 20}
	traffics  memo[string]
	tabErrs   memo[[]RuleError]
	tabRules  memo[string]
)

// ofList are the MITM rules of a rule list.
type ofList struct {
	mark string // names them; "": it has none
	// wide: they are also for sites that they do not name, as with "*". Then a yes to them
	// is one for what the policy takes.
	wide bool
}

func inList(l RuleList) ofList {
	text := hissText(l.Domains)
	if !config.IsNewer(text) || !strings.Contains(text, "mitm") {
		return ofList{}
	}
	return listMarks.get(text, func() ofList {
		s := &config.Config{RuleLists: []config.RuleList{{Name: "l", Domains: l.Domains}}}
		in := func(site string) string {
			return s.TabMark(config.Policy{Domains: []string{newerHead, site}, Lists: []string{"l"}})
		}
		a := in("a.example")
		return ofList{a, a != in("b.example")}
	})
}

// ListMITMRules is how the marks of a rule list's MITM rules begin (ListMITM.Mark), for
// every policy. "": it has none.
func ListMITMRules(l RuleList) string { return inList(l).mark }

// traffic names the connections that a policy takes, by its rules and lists.
func (c *Config) traffic(p Policy) string {
	p = p.Named()
	h := sha256.New()
	fmt.Fprintf(h, "%q", hissText(p.Domains))
	for _, n := range p.Lists {
		if l, ok := c.List(n); ok {
			fmt.Fprintf(h, "%q %v %q ", l.Name, l.ASNs, l.CIDRs)
			for _, d := range l.Domains {
				fmt.Fprintf(h, "%d ", len(d))
				h.Write([]byte(d))
			}
		}
	}
	return traffics.get(string(h.Sum(nil)), func() string {
		return c.withLists(p).Traffic(config.Policy{Domains: p.Domains, Lists: p.Lists})[:16]
	})
}

const newerHead = "@rules 2.1"

// ListMITM are the MITM rules of one of a policy's rule lists.
type ListMITM struct {
	List string `json:"list"`
	// Mark names them: the person says yes to them with it (Policy.ListMarks).
	Mark string `json:"mark"`
	Yes  bool   `json:"yes"`
}

// ListsWithMITM are those of the policy's rule lists that have MITM rules.
func (c *Config) ListsWithMITM(p Policy) (out []ListMITM) {
	p = p.Named()
	traffic := sync.OnceValue(func() string { return c.traffic(p) })
	for _, n := range p.Lists {
		if l, ok := c.List(n); ok {
			of := inList(l)
			if of.mark == "" {
				continue
			}
			if of.wide && IsHiss(p.Domains) {
				of.mark += "-" + traffic()
			}
			out = append(out, ListMITM{l.Name, of.mark, slices.Contains(p.ListMarks, of.mark)})
		}
	}
	return out
}

// KeepYes is for a change that the person makes at the router: what they said yes to in
// was stays so where only the connections of the policy are others now. The MITM rules are
// still the same then.
func (c *Config) KeepYes(was *Config) {
	rules := func(mark string) string { r, _, _ := strings.Cut(mark, "-"); return r }
	for i := range c.Policies {
		p := &c.Policies[i]
		k := slices.IndexFunc(was.Policies, func(o Policy) bool { return o.ID == p.ID && p.ID > 0 })
		if k < 0 || len(p.ListMarks) == 0 {
			continue
		}
		for _, l := range c.ListsWithMITM(*p) {
			if !l.Yes && slices.ContainsFunc(was.ListsWithMITM(was.Policies[k]), func(o ListMITM) bool {
				return o.Yes && rules(o.Mark) == rules(l.Mark) && slices.Contains(p.ListMarks, o.Mark)
			}) {
				p.ListMarks = append(slices.Clone(p.ListMarks), l.Mark)
			}
		}
	}
}

// PolicyMITM is a policy that uses a rule list with MITM rules.
type PolicyMITM struct {
	Policy int    `json:"policy"`
	Name   string `json:"name"`
	Mark   string `json:"mark"`
}

// WaitingFor are the policies for which the person has not said yes to the MITM rules of
// this rule list.
func (c *Config) WaitingFor(list string) []PolicyMITM {
	out := []PolicyMITM{}
	for _, p := range c.Policies {
		for _, l := range c.ListsWithMITM(p) {
			if l.List == list && !l.Yes {
				out = append(out, PolicyMITM{p.ID, p.Name, l.Mark})
			}
		}
	}
	return out
}

// TakeListMITM says yes to the MITM rules of a rule list for a policy. mark says which ones
// the person saw.
func (c *Config) TakeListMITM(list, mark string, policy int) error {
	for i := range c.Policies {
		p := &c.Policies[i]
		for _, l := range c.ListsWithMITM(*p) {
			if p.ID != policy || l.List != list {
				continue
			}
			if l.Mark != mark {
				return errors.New("the MITM rules of the rule list changed meanwhile: look at them again")
			}
			if !l.Yes {
				p.ListMarks = append(slices.Clone(p.ListMarks), mark)
			}
			return nil
		}
	}
	return errors.New("the policy does not use this rule list, or the list has no MITM rules any more")
}

// keepMarks forgets a yes to what no list of the policy says any more.
func (c *Config) keepMarks(p *Policy) {
	if len(p.ListMarks) == 0 {
		return
	}
	var out []string
	for _, l := range c.ListsWithMITM(*p) {
		if l.Yes && !slices.Contains(out, l.Mark) {
			out = append(out, l.Mark)
		}
	}
	p.ListMarks = out
}

// mitmTexts are the texts in Hiss with the MITM rules that count for a policy: its MITM
// tab, its own text and its rule lists, as far as they have some. A list that waits for a
// yes is not among them.
func (c *Config) mitmTexts(p Policy) (out []text) {
	if IsHiss(p.MITM) {
		out = append(out, text{text: hissText(p.MITM)})
	}
	if !IsHiss(p.Domains) {
		return out
	}
	own := (&config.Config{}).TabTexts(config.Policy{Domains: p.Domains})
	for _, t := range own {
		out = append(out, text{text: t})
	}
	for _, l := range c.ListsWithMITM(p) {
		if l.Yes {
			l, _ := c.List(l.List)
			out = append(out, textOf(l))
		}
	}
	return out
}

func plain(texts []text) (out []string) {
	for _, t := range texts {
		out = append(out, t.text)
	}
	return out
}

// tabTexts are mitmTexts without where they are from, also of a policy after Expand.
func (c *Config) tabTexts(p Policy) []string {
	if p.MITMTexts != nil {
		return p.MITMTexts
	}
	return plain(c.mitmTexts(p))
}

// TabTexts is what MITM rules in Hiss a policy goes by, saved or after Runtime: nil for
// none, and for one in version 1.
func (c *Config) TabTexts(p Policy) []string { return c.tabTexts(p) }

// BlockRules stand for rules in version 2.1 with a mistake.
var BlockRules = []string{newerHead, "** or 0.0.0.0/0 or ::/0 -> drop"}

// WithoutMITM are rules without the MITM rules that stand among them (version 2.1), and
// without the comments there. With a mistake in them it cannot be told which those are:
// then they are BlockRules.
func WithoutMITM(lines []string) []string {
	text := hissText(lines)
	if !config.IsNewer(text) || !strings.Contains(text, "mitm") { // only so is that place named
		return lines
	}
	return withouts.get(text, func() []string {
		out, ok := hiss.Only(text, hiss.Connections)
		if !ok {
			return BlockRules
		}
		return strings.Split(out, "\n")
	})
}

// HasMITM reports whether something stands among the rules that is not for connections.
func HasMITM(lines []string) bool {
	return !slices.Equal(WithoutMITM(lines), lines) || len((&config.Config{}).TabTexts(config.Policy{Domains: lines})) > 0
}

// AsSaved are rules as they are saved, in either version.
func AsSaved(lines []string) []string {
	for range 4 { // what is taken out can bring together what is then read in another way
		now := normalizeLines(lines)
		if slices.Equal(now, lines) {
			break
		}
		lines = now
	}
	return lines
}

// TabRules is the same for policies with the same MITM rules, whatever else they say. ""
// for one without any in Hiss.
func (c *Config) TabRules(p Policy) string {
	texts := c.tabTexts(p)
	if len(texts) == 0 {
		return ""
	}
	return tabRules.get(strings.Join(texts, "\x00"), func() string {
		h := sha256.New()
		d, errs := interception.CompileAll(texts, nil)
		if len(errs) > 0 {
			fmt.Fprintf(h, "%q", texts)
		}
		s := d.Set()
		for _, r := range s.Rules {
			fmt.Fprintf(h, "%v %q\n", r.Out, r.Key())
		}
		if len(s.Vars) > 0 { // with the values that they begin with
			for _, t := range texts {
				for _, n := range hiss.Definitions(t) {
					if n.Kind == "var" {
						fmt.Fprintf(h, "%q\n", n.Line)
					}
				}
			}
		}
		return fmt.Sprintf("%x", h.Sum(nil))
	})
}

// tabErrors is what is wrong with the MITM rules in Hiss of a policy.
func (c *Config) tabErrors(p Policy) (errs []RuleError) {
	texts := c.mitmTexts(p)
	for _, t := range texts {
		errs = append(errs, tabMistakes(t)...)
	}
	if len(errs) > 0 || len(texts) < 2 {
		return errs
	}
	all := plain(texts)
	return tabErrs.get(strings.Join(all, "\x00"), func() []RuleError {
		if _, wrong := interception.CompileAll(all, nil); len(wrong) > 0 {
			return []RuleError{{Text: wrong[0].Error()}}
		}
		return nil
	})
}

// tabMistakes is CheckTab for the MITM rules in one of a policy's texts, or in a list.
func tabMistakes(t text) []RuleError {
	errs := slices.Clone(tabErrs.get(t.text, func() []RuleError { return CheckTab(strings.Split(t.text, "\n"), nil) }))
	for i := range errs {
		errs[i].List, errs[i].Line = t.list, t.line(errs[i].Line)
	}
	return errs
}

// listMistakes is what is wrong with the MITM rules in a rule list.
func listMistakes(l RuleList) []RuleError {
	if inList(l).mark == "" {
		return nil
	}
	return tabMistakes(textOf(l))
}

// with adds mistakes that are not told yet: some are seen in the rules and in the MITM
// rules of a text.
func with(errs []RuleError, more ...RuleError) []RuleError {
	for _, e := range more {
		if !slices.Contains(errs, e) {
			errs = append(errs, e)
		}
	}
	return errs
}

// checkTabAfter is checkTab where a mistake in a text that had says does not count.
func (c *Config) checkTabAfter(p Policy, had func(k textKind, text string) bool) error {
	for _, e := range c.tabErrors(p) {
		// Of a list and of both kinds of rules it is told there.
		if e.List == "" && !had(tabText, c.tabKey(p, e)) && !(IsHiss(p.Domains) && slices.Contains(c.carry(p).errs, e)) {
			return e
		}
	}
	err := c.checkTab(p)
	if err != nil && len(c.mitmTexts(p)) > 0 && (len(c.tabErrors(p)) > 0 || had(tabText, c.tabKey(p, RuleError{}))) {
		return nil
	}
	return err
}

// tabKey stands for the text with one of tabErrors, or for all of them.
func (c *Config) tabKey(p Policy, e RuleError) string {
	if e.Line > 0 {
		for _, t := range c.mitmTexts(p) {
			if t.list == e.List { // the tab, else the policy's own text: never both
				return t.text
			}
		}
	}
	return strings.Join(plain(c.mitmTexts(p)), "\x00")
}

// refuseClashes says which rules of a policy and of its lists say different things where
// nothing tells which counts, unless they did in the settings was. It is not in Validate:
// saved settings with it are used.
func (c *Config) refuseClashes(was *Config) error {
	inHiss := func(c *Config) *config.Config {
		s := &config.Config{}
		for _, p := range c.Policies {
			q := config.Policy{Name: p.Name, Domains: p.Domains, MITM: p.MITM}
			names := map[string]string{}
			for _, l := range c.forPolicy(p).RuleLists {
				name := fmt.Sprintf("%d %s", p.ID, l.Name) // for this policy only
				names[l.Name], l.Name = name, name
				s.RuleLists, q.Lists = append(s.RuleLists, l), append(q.Lists, l.Name)
			}
			q.Domains = config.RenameInRules(q.Domains, names)
			s.Policies = append(s.Policies, q)
		}
		return s
	}
	if err := decide.RefuseClashes(inHiss(c), inHiss(was)); err != nil {
		return &Clash{err}
	}
	had := was.portClashes()
	for k, err := range c.portClashes() {
		if _, ok := had[k]; !ok {
			return &Clash{err}
		}
	}
	return nil
}

// portClashes are the places that two policies for the same device lead to with
// different ports. The router goes by the device and the address.
func (c *Config) portClashes() map[string]error {
	type lead struct {
		p    Policy
		port int
	}
	out, all := map[string]error{}, map[string][]lead{}
	var ps []Policy
	ports := false
	for _, p := range c.Policies {
		if !p.Enabled || !IsNewer(p.Domains) && !slices.ContainsFunc(p.Domains, match.IsRedirect) && !IsHiss(p.Domains) {
			continue
		}
		q := c.Expand(p)
		ps = append(ps, q)
		ports = ports || len(q.Ports) > 0
	}
	if !ports {
		return out
	}
	for _, p := range ps {
		leads := map[string]int{}
		for _, d := range p.Domains {
			if match.IsRedirect(d) {
				if r, err := match.Parse(d); err == nil && r.To != "" {
					leads[r.To] = p.Ports[r.To]
				}
			}
		}
		for to, port := range leads {
			for _, o := range all[to] {
				if o.port != port && c.mayShare(o.p, p) {
					out[fmt.Sprint(o.p.ID, p.ID, to)] = fmt.Errorf("the policies %q and %q both redirect to %s, but to different ports: a router goes by the device and the address, so a device of both would get the wrong one", o.p.Name, p.Name, to)
				}
			}
			all[to] = append(all[to], lead{p, port})
		}
	}
	return out
}

// mayShare reports whether a device may be in both policies: only MAC addresses
// tell devices apart for sure.
func (c *Config) mayShare(a, b Policy) bool {
	out := append(c.ResolveExcluded(a), c.ResolveExcluded(b)...)
	left := func(p Policy) []string {
		return slices.DeleteFunc(c.ResolveDevices(p), func(d string) bool {
			return slices.ContainsFunc(out, func(o string) bool { return strings.EqualFold(o, d) })
		})
	}
	as, bs := left(a), left(b)
	switch {
	case len(a.Devices) == 0 && len(b.Devices) == 0:
		return true
	case len(a.Devices) == 0:
		return len(bs) > 0
	case len(b.Devices) == 0:
		return len(as) > 0
	}
	return slices.ContainsFunc(as, func(d string) bool {
		return slices.ContainsFunc(bs, func(o string) bool { return !ClientMAC(d) || !ClientMAC(o) || strings.EqualFold(d, o) })
	})
}

// Clash is an error that tells rules, also MITM rules, of a policy and its lists.
type Clash struct{ err error }

func (e *Clash) Error() string { return e.err.Error() }

// forPolicy is withLists without the MITM rules that wait for a yes.
func (c *Config) forPolicy(p Policy) *config.Config {
	s := c.withLists(p)
	for _, l := range c.ListsWithMITM(p) {
		if i := slices.IndexFunc(s.RuleLists, func(r config.RuleList) bool { return r.Name == l.List }); i >= 0 && !l.Yes {
			s.RuleLists[i].Domains = WithoutMITM(s.RuleLists[i].Domains)
		}
	}
	return s
}
