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
	"github.com/irisariuan/snake-hiss/ruleset"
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
	from    []place        // of each of domains
	ports   map[string]int // Policy.Ports
	errs    []RuleError
	times   *convert.Times // what they ask of the time; nil: nothing
	timed   *ruleset.Rules // those that start by the clock; nil: none
	vars    *Vars          // nil: none
	keeps   bool           // Policy.KeepsOpen
	lists   bool           // the lists in version 1 are among them
	mixes   bool           // what its rules do depends on the lists in version 1
	keys    []ruleKey      // in lately
	at      wayed          // what counts of it at some time
}

// wayed are the last ones by convert.Times.Way: most rules with a time start and end every
// day, and to write a long list again takes seconds.
type wayed struct {
	sync.Mutex
	list []wayOf
}

type wayOf struct {
	way   string
	rules *carried
}

func (w *wayed) get(way string, make func() *carried) *carried {
	w.Lock()
	defer w.Unlock()
	i := slices.IndexFunc(w.list, func(o wayOf) bool { return o.way == way })
	if i < 0 {
		i = len(w.list)
		w.list = append(w.list, wayOf{way, make()})
	}
	x := w.list[i]
	w.list = slices.Insert(slices.Delete(w.list, i, i+1), 0, x)
	w.list = w.list[:min(len(w.list), 3)]
	return x.rules
}

// place is where a rule stands: List and Line as in RuleError.
type place struct {
	list string
	line int
}

var errInHiss = "in version 2 addresses and networks stand among the rules, as 10.0.0.0/8 or AS13335: move them there"

// CheckRules is what is wrong with rules in Hiss, of a policy that uses these
// lists, and without a mistake the rules of version 1 that it is carried out as.
func (c *Config) CheckRules(lines, lists []string) (rules []string, errs []RuleError) {
	p := Policy{Domains: lines, Lists: lists}.Named()
	lists = p.Lists
	h := c.translate(p, func(_ ruleKey, make func() *carried) *carried { return make() }) // while someone types: not to be kept
	errs = h.errs
	if IsNewer(lines) {
		errs = with(errs, tabMistakes(text{text: hissText(lines)})...)
	}
	for _, n := range lists {
		if l, ok := c.List(n); ok {
			errs = with(errs, listMistakes(l)...)
		}
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return c.merge(p, h).Domains, nil
}

// RuleSource tells where a rule of Expand stands: in which list or in the policy
// itself.
func (c *Config) RuleSource(p Policy) map[string]string {
	p = p.Named()
	out := map[string]string{}
	var h *carried
	if IsHiss(p.Domains) {
		h = c.carry(p)
		for i, r := range h.domains {
			if l := h.from[i].list; l != "" {
				out[r] = "list: " + l
			}
		}
	}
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
	if h == nil {
		add(p.Domains, "policy")
		return out
	}
	for i, r := range h.domains {
		if h.from[i].list == "" {
			out[r] = "policy"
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
	of   []string // the rule lists that it is from
}

func (t text) line(n int) int {
	if n > 1 {
		n += t.head
	}
	return n
}

func textOf(l RuleList) text {
	t := text{list: l.Name, text: strings.Join(l.Domains, "\n"), head: 1, of: []string{l.Name}}
	for _, s := range []string{l.Description, l.Source} {
		if s != "" {
			t.head++
		}
	}
	return t
}

// carry is what a policy in Hiss does, with its lists. With errs it is not to be
// used. If its rules ask what time it is, these are all that count at any time.
func (c *Config) carry(p Policy) *carried { return c.translate(p, lately.get) }

func (c *Config) translate(p Policy, get func(key ruleKey, make func() *carried) *carried) *carried {
	return c.translateAt(p, nil, get)
}

// translateAt is carry for a moment. nil: for all.
func (c *Config) translateAt(p Policy, clock *Clock, get func(key ruleKey, make func() *carried) *carried) *carried {
	p = p.Named()
	texts := []text{{text: strings.Join(p.Domains, "\n")}}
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
	key := func(lists []RuleList) ruleKey {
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
		return ruleKey(h.Sum(nil))
	}
	// now is what counts of all at this moment.
	now := func(all *carried, converted func() ([]text, error)) *carried {
		if clock == nil || all.times == nil || len(all.errs) > 0 {
			return all
		}
		way := clock.way(all.times)
		return all.at.get(way, func() *carried {
			lists, _ := converted()
			out := carry(texts, lists, way)
			if len(out.errs) > 0 { // only without a clock: all others were checked
				out.errs = []RuleError{{Text: errNoClock}}
			} else if hasDestinations(all) && !hasDestinations(out) {
				// Without any the policy would be for all that its devices do.
				out.domains, out.from = append(out.domains, NoSite), append(out.from, place{})
			}
			out.times, out.timed, out.vars, out.keys, out.keeps = all.times, all.timed, all.vars, all.keys, all.keeps
			return out
		})
	}
	one := key(nil)
	// A list in version 1 that the text names counts where it stands there.
	named := len(old) > 0 && config.IsNewer22(texts[0].text)
	var alone *carried
	if !named {
		alone = get(one, func() *carried {
			out := carry(texts, nil, "")
			out.keys = []ruleKey{one}
			return out
		})
	}
	if len(old) == 0 || !named && !alone.mixes && !slices.ContainsFunc(old, func(l RuleList) bool { return slices.ContainsFunc(l.Domains, remembers) }) {
		return now(alone, func() ([]text, error) { return nil, nil })
	}
	// What a rule does depends on others: all of them have to be looked at together.
	both := key(old)
	converted := sync.OnceValues(func() ([]text, error) { return convertedLists(texts[0].text, old) })
	return now(get(both, func() *carried {
		lists, err := converted()
		out := carry(texts, lists, "")
		if err != nil {
			out.errs = append([]RuleError{{Text: err.Error()}}, out.errs...)
		}
		out.keys = []ruleKey{one, both}
		if named {
			out.keys = out.keys[1:]
		}
		return out
	}), converted)
}

// convertedLists are lists in version 1 as texts in Hiss: one, or one for each place that the
// policy's text has them in.
func convertedLists(own string, old []RuleList) (out []text, err error) {
	s := &config.Config{}
	q := config.Policy{Domains: strings.Split(own, "\n")}
	for _, l := range old {
		s.RuleLists = append(s.RuleLists, config.RuleList{Name: l.Name, Domains: l.Domains, ASNs: l.ASNs, CIDRs: l.CIDRs})
		q.Lists = append(q.Lists, l.Name)
	}
	all, err := s.HissTexts(q)
	for i, t := range all.All[min(1, len(all.All)):] {
		out = append(out, text{list: strings.Join(all.Lists[i+1], ", "), text: t, of: all.Lists[i+1]})
	}
	return out, err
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

// onlyRead is for carry: not what a router can do.
const onlyRead = "read"

// carry makes one set of the texts. converted are the lists in version 1, if they
// matter to it. way is what counts of them (convert.Times); "": what does at any time.
func carry(texts, converted []text, way string) *carried {
	out := &carried{}
	if converted != nil {
		out.lists = true
		texts = slices.Concat(texts, converted)
	}
	own := func(part int) bool { return part < len(texts)-len(converted) }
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
	var lists [][]string
	for i, t := range texts {
		set, errs := hiss.Compile(t.text, hiss.Connections)
		sets, lists = append(sets, set), append(lists, t.of)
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
			if own(i) && r.Trigger == "time" && turns(r) {
				fail(i, r.Pos, r.End, errTurnInList)
			}
			if asks(r, "extension") { // the list may come from elsewhere
				fail(i, r.Pos, r.End, rulefile.ErrExtension)
			}
		}
	}
	set, err := hiss.JoinLists(lists, sets...)
	if e := (*hiss.Error)(nil); errors.As(err, &e) {
		fail(0, e.Pos, e.End, e.Text)
	} else if err != nil {
		out.errs = append(out.errs, RuleError{Text: err.Error()})
	}
	set, apps := withoutApps(set)
	for _, r := range set.Rules {
		out.mixes = out.mixes || r.Trigger == "lookup" || asks(r, "connected") ||
			slices.ContainsFunc(r.Do, func(d *hiss.Do) bool {
				return d.Arg("for") != nil || d.Name == "drop" && d.Arg("cut") != nil && !r.Cuts()
			})
	}
	if len(out.errs) > 0 || way == onlyRead {
		return out
	}
	var rules []convert.RouterRule
	var errs []convert.RouterError
	if way == "" {
		rules, out.times, errs = convert.ForRouterAll(set)
		var all []string
		for _, t := range texts {
			all = append(all, t.text)
		}
		out.timed, out.vars = ruleset.TimedOf(set, all), varsOf(set, all)
	} else {
		rules, errs = convert.ForRouter(convert.TimesOf(set).Rules(set, way))
	}
	for _, e := range errs {
		fail(e.Part, e.Pos, e.End, e.Text)
	}
	if len(errs) > 0 {
		return out
	}
	// The kernel has one set of what a policy blocks.
	cuts := false
	type at struct{ part, pos int }
	drops := map[at]bool{}
	for _, r := range set.Rules {
		if r.Does("drop") != nil {
			drops[at{r.Part, r.Pos}] = true
		}
	}
	for _, r := range rules {
		if drops[at{r.Part, r.Pos}] {
			out.keeps, cuts = out.keeps || r.Keeps, cuts || !r.Keeps
		}
	}
	if out.keeps && cuts && way == "" {
		i := slices.IndexFunc(rules, func(r convert.RouterRule) bool { return r.Keeps })
		fail(rules[i].Part, rules[i].Pos, rules[i].End, errSomeKeep)
		return out
	}
	refused := map[int]bool{}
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
		if r.Port > 0 {
			if q, err := match.Parse(r.Line); err == nil {
				if a, err := netip.ParseAddr(q.To); err == nil && Private(a) && !refused[r.Pos] {
					refused[r.Pos] = true // once for all its sites
					fail(r.Part, r.Pos, r.End, ErrPrivatePort)
				}
				if out.ports == nil {
					out.ports = map[string]int{}
				}
				out.ports[q.To] = r.Port
			}
		}
		out.domains = append(out.domains, r.Line)
		out.from = append(out.from, place{texts[r.Part].list, texts[r.Part].line(lines[r.Part].line(r.Pos))})
	}
	if apps && !hasDestinations(out) {
		// Without any the policy would be for all that its devices do.
		out.domains, out.from = append(out.domains, NoSite), append(out.from, place{})
	}
	return out
}

const errSomeKeep = "on a router either all lines with drop of a policy end open connections or none does: write cut: false at each of them, or put this line into a policy of its own"

// withoutApps is a set without the rules of its app block, which is off here: a router does
// not see which app connects. apps: it had some.
func withoutApps(s *hiss.Set) (_ *hiss.Set, apps bool) {
	app := func(r *hiss.Rule) bool { return r.Apps }
	if !slices.ContainsFunc(s.Rules, app) {
		return s, false
	}
	return s.Having(slices.DeleteFunc(slices.Clone(s.Rules), app)), true
}

// Named is the policy with the rule lists that its text names: from version 2.2 of the rules
// on they are those.
func (p Policy) Named() Policy {
	if names, ok := config.UsedLists(p.Domains); ok {
		p.Lists = append([]string{}, names...)
	}
	return p
}

// ErrPrivatePort says why a redirect to another port cannot lead to a private network.
const ErrPrivatePort = "a router cannot lead to another port in a private network: devices there reach each other without passing it, so the port would stay as it was. Write the redirect without port:"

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

// lately are the rules that were translated for configurations: the same ones are
// asked for when it is checked, when it is used and when it is shown. They can be
// long, so of others than the one in use only few stay.
var lately kept

type kept struct {
	sync.Mutex
	made  map[ruleKey]*made
	inUse map[ruleKey]bool // by the last Runtime
	room  int              // for others
}

type ruleKey [sha256.Size]byte

type made struct {
	once  sync.Once
	rules *carried
}

// expect makes room for all of a configuration that is about to be checked.
func (k *kept) expect(c *Config) {
	k.Lock()
	k.room = 0
	for _, p := range c.Policies {
		if IsHiss(p.Domains) {
			k.room += 2 // see translate
		}
	}
	k.Unlock()
}

func (k *kept) get(key ruleKey, make func() *carried) *carried {
	k.Lock()
	m, ok := k.made[key]
	if !ok {
		if k.made == nil || len(k.made) >= len(k.inUse)+k.room+8 {
			k.drop()
		}
		m = &made{}
		k.made[key] = m
	}
	k.Unlock()
	m.once.Do(func() { m.rules = make() }) // without the lock: it can take seconds
	return m.rules
}

// use says which ones are in use now.
func (k *kept) use(keys map[ruleKey]bool) {
	k.Lock()
	defer k.Unlock()
	k.inUse = keys
	k.drop()
}

func (k *kept) drop() {
	left := map[ruleKey]*made{}
	for key, m := range k.made {
		if k.inUse[key] {
			left[key] = m
		}
	}
	k.made = left
}

// checkVersions checks what only one version of the rules can have.
func (c *Config) checkVersions(p Policy) error {
	if err := checkTabVersion(p); err != nil {
		return err
	}
	if !IsHiss(p.Domains) {
		for _, n := range p.Lists {
			if l, _ := c.List(n); IsHiss(l.Domains) {
				return fmt.Errorf("the rule list %q is in version 2 of the rules and the policy is in version 1: change the policy to version 2 first", n)
			}
		}
		return nil
	}
	if len(p.ASNs)+len(p.CIDRs) > 0 {
		return errors.New(errInHiss)
	}
	return nil
}

// CheckHissList checks the text of a rule list in Hiss by itself.
// Without a mistake it gives the rules of version 1 that it is carried out as.
func CheckHissList(name, rules string) ([]string, []RuleError) {
	h := carry([]text{{text: HissHead}, {list: name, text: rules}}, nil, "")
	errs := h.errs
	if IsNewer(strings.Split(rules, "\n")) {
		errs = with(errs, tabMistakes(text{list: name, text: rules})...)
	}
	return h.domains, errs
}

// checkHissList checks a rule list in Hiss that no policy uses: what it says on the
// router is seen with one.
func checkHissList(l RuleList) (errs []RuleError) {
	if len(l.ASNs)+len(l.CIDRs) > 0 {
		return []RuleError{{List: l.Name, Text: errInHiss}}
	}
	return carry([]text{{text: HissHead}, textOf(l)}, nil, onlyRead).errs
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
