package engine

import (
	"bufio"
	"cmp"
	"encoding/json"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-hiss/match"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/sniproxy"
	"github.com/irisariuan/snake/internal/system"
	"github.com/irisariuan/snake/internal/webrtc"
)

// A rule that asks what time it is starts and ends while devices still remember the
// addresses of its sites. So for the policies that have one the router keeps which names
// it saw with which address, and puts each address where the rules that count now say:
//
//	22:00  ~ads -> drop starts      192.0.2.1 (ads.example, seen at 21:40)   into the drop set
//	07:01  it ends                  192.0.2.1                                out of it
//
// Only names that some rule of the policy is for at some time are kept.

// known is that, by policy.
type known struct {
	mu sync.Mutex
	of map[int]*knownOf
}

type knownOf struct {
	ever []string   // Timely.Ever, that names is from
	any  *match.Set // what they are for at any time
	at   map[netip.Addr][]seen
	n    int // how many there are in at
	max  int // of them, 0: maxKnown
}

// seen are names that an address was seen with.
type seen struct {
	Names []string `json:"names"`
	// Led is the redirect: rule that led a device there; then Names is the site in front.
	Led string    `json:"led,omitempty"`
	At  time.Time `json:"at"`
	// By is the device that looked it up, where that is kept (openCuts).
	By netip.Addr `json:"-"`
}

// maxKnown is how much is kept of a policy, and maxNames of an address.
const maxKnown, maxNames = 1 << 16, 64

// anyTime compiles all that rules are for at some time.
func anyTime(ever []string) *match.Set {
	var lines []string
	for _, l := range ever {
		l = match.StripComment(l)
		if p, err := match.Parse(l); err == nil && match.IsRedirect(l) {
			if p.Kind == match.CIDR {
				continue
			}
			from := strings.TrimSpace(l[strings.Index(l, ":")+1:])
			l, _, _ = strings.Cut(from, ";to:")
		}
		if l = strings.TrimSpace(strings.TrimPrefix(l, "!")); l != "" {
			lines = append(lines, l)
		}
	}
	return match.MustCompile(lines)
}

// configure follows the policies. added are those of which nothing was kept before.
func (k *known) configure(cfg *config.Config) (added []int) {
	k.mu.Lock()
	defer k.mu.Unlock()
	was := k.of
	k.of = map[int]*knownOf{}
	for _, p := range cfg.Policies {
		if p.ChoiceOf != 0 || !p.Timely.Depends() {
			continue
		}
		o := was[p.ID]
		if o == nil {
			o = &knownOf{at: map[netip.Addr][]seen{}}
			added = append(added, p.ID)
		}
		if o.any == nil || !sameRules(o.ever, p.Timely.Ever) {
			o.ever, o.any = p.Timely.Ever, anyTime(p.Timely.Ever)
		}
		k.of[p.ID] = o
	}
	return added
}

// set is what the policy's rules are for at any time; nil: they do not ask for it.
func (k *known) set(policy int) *match.Set {
	k.mu.Lock()
	defer k.mu.Unlock()
	if o := k.of[policy]; o != nil {
		return o.any
	}
	return nil
}

// note keeps the names of addresses, if some rule is for them.
func (k *known) note(policy int, led string, names []string, addrs ...netip.Addr) {
	set := k.set(policy)
	if set == nil || len(names) == 0 || led == "" && !set.MatchAny(names...).Matched {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if o := k.of[policy]; o != nil {
		for _, a := range addrs {
			o.add(a.Unmap(), seen{Names: slices.Clone(names), Led: led, At: time.Now()})
		}
	}
}

func (o *knownOf) add(a netip.Addr, s seen) {
	list := o.at[a]
	if i := slices.IndexFunc(list, func(x seen) bool { return x.Led == s.Led && x.By == s.By && slices.Equal(x.Names, s.Names) }); i >= 0 {
		if s.At.After(list[i].At) {
			list[i].At = s.At
		}
		return
	}
	if len(list) >= maxNames { // many names of one address: the one seen longest ago goes
		i := 0
		for j := range list {
			if list[j].At.Before(list[i].At) {
				i = j
			}
		}
		list[i] = s
		return
	}
	if o.n >= cmp.Or(o.max, maxKnown) {
		o.sweep()
	}
	o.at[a] = append(list, s)
	o.n++
}

// sweep forgets the quarter that was seen longest ago.
func (o *knownOf) sweep() {
	var at []time.Time
	for _, list := range o.at {
		for _, s := range list {
			at = append(at, s.At)
		}
	}
	slices.SortFunc(at, time.Time.Compare)
	left := len(at)/4 + 1
	until := at[left-1]
	o.n = 0
	for a, list := range o.at {
		list = slices.DeleteFunc(list, func(s seen) bool { // many can be as old as the last one of them
			if left == 0 || s.At.After(until) {
				return false
			}
			left--
			return true
		})
		if len(list) == 0 {
			delete(o.at, a)
			continue
		}
		o.at[a] = list
		o.n += len(list)
	}
}

// places are the sets that an address belongs in, by what its names say.
type places struct {
	route, drop, hold bool
	device            string // the rules that are for a device, not for an address
}

// in reports whether the address belongs in the set of this kind.
func (w places) in(kind string) bool {
	switch kind {
	case netfilter.KindDomain:
		return w.route
	case netfilter.KindDrop:
		return w.drop
	}
	return w.hold
}

// sameSets reports whether both are the same but for what is for a device.
func (w places) sameSets(o places) bool {
	w.device = o.device
	return w == o
}

// placeKinds are the kinds of sets that hold addresses of sites.
var placeKinds = [...]string{netfilter.KindDomain, netfilter.KindDrop, netfilter.KindHold}

func placesOf(p config.Policy, set *match.Set, list []seen) (out places) {
	for _, s := range list {
		if s.Led != "" {
			out.route = out.route || slices.ContainsFunc(set.Redirects, func(r match.Pattern) bool { return r.Raw == s.Led })
			continue
		}
		names := s.Names
		if p.IgnoreCNAME {
			names = names[:1]
		}
		switch res := set.MatchAny(names...); {
		case !res.Matched:
		case res.Route, res.Session:
			out.device += res.Rule + "\n"
			out.route = out.route || res.Plain != ""
		case !res.Drop:
			out.route = true
		case match.Pretends(res.DropType, p.Pretends()):
			out.hold = true
		default:
			out.drop = true
		}
	}
	return out
}

// addrsOf is a copy of what is known of a policy.
func (k *known) addrsOf(policy int) map[netip.Addr][]seen {
	k.mu.Lock()
	defer k.mu.Unlock()
	o := k.of[policy]
	if o == nil {
		return nil
	}
	out := make(map[netip.Addr][]seen, len(o.at))
	for a, list := range o.at {
		out[a] = slices.Clone(list)
	}
	return out
}

// namesOf are the names that an address was seen with.
func (k *known) namesOf(policy int, a netip.Addr) []seen {
	k.mu.Lock()
	defer k.mu.Unlock()
	if o := k.of[policy]; o != nil {
		return slices.Clone(o.at[a])
	}
	return nil
}

// shift is what a change of the rules that count does to the known addresses of a policy.
type shift struct {
	policy   config.Policy
	set      *match.Set
	add, del map[string]map[netip.Addr]bool // by kind of set
	cut      *cut                           // nil: what counted before is not known, as when Snake starts
}

// startShift puts the addresses of the policies whose rules ask for the time into the sets
// that the rules that count now say. This is before the kernel has these rules, so that
// nothing is in no set meanwhile, and endShift comes after. applyMu is held.
func (e *Engine) startShift(now *config.Config) (out []shift) {
	if e.DryRun || e.knownFor == now {
		return nil
	}
	before := map[int]config.Policy{}
	if e.knownFor != nil {
		for _, p := range e.knownFor.Policies {
			before[p.ID] = p
		}
	}
	for _, p := range now.Policies {
		old, had := before[p.ID]
		if !p.Enabled || p.ChoiceOf != 0 || !p.Timely.Depends() || had && old.Enabled && old.Timely.Depends() && !p.Timely.Changed(old.Timely) {
			continue
		}
		had = had && old.Enabled
		set := e.domainSet(p)
		var oldSet *match.Set
		if had {
			oldSet = old.DomainRules()
		}
		m := newShift(p, set)
		if had {
			m.cut = &cut{policy: p, addrs: map[netip.Addr]bool{}, nets: changedNets(e.allNets(old, oldSet), e.allNets(p, set))}
		}
		for a, list := range e.known.addrsOf(p.ID) {
			want := placesOf(p, set, list)
			if had {
				is := placesOf(old, oldSet, list)
				if is == want {
					continue
				}
				m.cut.addrs[a] = !is.sameSets(want)
			}
			m.put(a, want)
		}
		if len(m.add) > 0 {
			counts := e.ipset().Counts()
			for kind, addrs := range m.add {
				e.putIn(p, kind, addrs, counts)
			}
		}
		out = append(out, m)
	}
	return out
}

func newShift(p config.Policy, set *match.Set) shift {
	return shift{policy: p, set: set, add: map[string]map[netip.Addr]bool{}, del: map[string]map[netip.Addr]bool{}}
}

// put says in which sets an address belongs and in which not.
func (m *shift) put(a netip.Addr, want places) {
	for _, k := range placeKinds {
		to := m.del
		if want.in(k) {
			to = m.add
		}
		if to[k] == nil {
			to[k] = map[netip.Addr]bool{}
		}
		to[k][a] = true
	}
}

// inSets sorts addresses by the set of this kind that they go in, of those that there are.
func inSets(policy int, kind string, addrs map[netip.Addr]bool, counts map[string]int) map[string][]string {
	out := map[string][]string{}
	for a := range addrs {
		n := netfilter.SetName(policy, kind, a.Is6())
		if _, there := counts[n]; there {
			out[n] = append(out[n], a.String())
		}
	}
	return out
}

func (e *Engine) putIn(p config.Policy, kind string, addrs map[netip.Addr]bool, counts map[string]int) (ok bool) {
	ok = counts != nil
	for n, list := range inSets(p.ID, kind, addrs, counts) {
		if err := e.ipset().AddMany(n, list); err != nil {
			logx.Warnf("policy %s: addresses for the rules that count now: %v", p.Name, err)
			ok = false
		}
	}
	return ok
}

// endShift takes the addresses out of the other sets, when the kernel has the rules that
// count now, and has the open connections start again that it is about.
func (e *Engine) endShift(now *config.Config, moves []shift) {
	if e.DryRun {
		return
	}
	e.knownFor = now
	if len(moves) == 0 {
		return
	}
	var cuts []cut
	again := map[int]bool{}
	for _, m := range moves {
		e.takeOut(m)
		again[m.policy.ID] = true
		if m.cut != nil {
			for _, se := range e.endResting(m.policy) {
				m.cut.pairs = append(m.cut.pairs, [2]string{se.Client, se.Addr})
			}
			cuts = append(cuts, *m.cut)
		}
	}
	e.sni.Forget()
	e.cutConns(now, cuts)
	e.again.Store(&takeAgain{again, time.Now()})
}

func (e *Engine) takeOut(m shift) {
	if len(m.del) == 0 {
		return
	}
	counts := e.ipset().Counts()
	for kind, addrs := range m.del {
		for n, list := range inSets(m.policy.ID, kind, addrs, counts) {
			if err := e.ipset().Del(n, list); err != nil {
				logx.Warnf("policy %s: addresses of rules that do not count now: %v", m.policy.Name, err)
			}
			e.dns.Forget(n, list)
		}
		// Meanwhile a device may have looked up another site at one of them. Its name is
		// known before its address goes in the set.
		back := map[netip.Addr]bool{}
		for a := range addrs {
			if placesOf(m.policy, m.set, e.known.namesOf(m.policy.ID, a)).in(kind) {
				back[a] = true
			}
		}
		e.putIn(m.policy, kind, back, counts)
	}
}

// stillIn are the addresses that are in the sets they are to be taken out of.
func (e *Engine) stillIn(m shift) map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	counts := e.ipset().Counts()
	for kind, addrs := range m.del {
		for n := range inSets(m.policy.ID, kind, addrs, counts) {
			if counts[n] == 0 {
				continue
			}
			for _, x := range e.ipset().Members(n, 0) {
				x, _, _ = strings.Cut(x, " ") // behind it is how long it stays
				if a, err := netip.ParseAddr(x); err == nil && addrs[a] {
					out[a] = false
				}
			}
		}
	}
	return out
}

// takeAgain says for which policies the addresses are taken out once more. dnsmasq fills
// sets too, by itself, and goes by the former rules until it has started again; so does an
// answer that was on its way.
type takeAgain struct {
	policies map[int]bool
	at       time.Time
}

// takeAgainAfter is when: a restart of dnsmasq takes some seconds.
var takeAgainAfter = [...]time.Duration{5 * time.Second, 30 * time.Second}

// settleShift takes them out once more when it is time to.
func (e *Engine) settleShift(now time.Time) {
	t := e.again.Load()
	if t == nil {
		return
	}
	if e.settled.at != t {
		e.settled.at, e.settled.n = t, 0
	}
	if now.Sub(t.at) < takeAgainAfter[e.settled.n] {
		return
	}
	e.applyMu.Lock()
	if cfg := e.knownFor; cfg != nil {
		var cuts []cut
		for _, p := range cfg.Policies {
			if !t.policies[p.ID] || !p.Enabled || p.ChoiceOf != 0 {
				continue
			}
			m := newShift(p, e.domainSet(p))
			for a, list := range e.known.addrsOf(p.ID) {
				m.put(a, placesOf(p, m.set, list))
			}
			// A connection that began by the former rules since then starts again too.
			cuts = append(cuts, cut{policy: p, addrs: e.stillIn(m)})
			e.takeOut(m)
		}
		e.cutConns(cfg, cuts)
	}
	e.applyMu.Unlock()
	if e.settled.n++; e.settled.n == len(takeAgainAfter) {
		e.again.CompareAndSwap(t, nil)
	}
}

// allNets are the address ranges of a policy: 1 for those that it takes, 2 and 4 for those
// that it blocks.
func (e *Engine) allNets(p config.Policy, set *match.Set) map[string]int {
	out := map[string]int{}
	for _, x := range e.netEntries(p) {
		out[x] |= 1
	}
	for i, hold := range []bool{false, true} {
		for _, x := range e.netEntriesOf(set.DropNets(hold, p.Pretends())) {
			out[x] |= 2 << i
		}
	}
	return out
}

// changedNets are those that are not in both for the same.
func changedNets(a, b map[string]int) (out []netip.Prefix) {
	in := maps.Clone(a)
	for x, n := range b {
		in[x] ^= n
	}
	for x, n := range in {
		if n == 0 {
			continue
		}
		if p, err := netip.ParsePrefix(x); err == nil {
			out = append(out, p.Masked())
		} else if a, err := netip.ParseAddr(x); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

// endResting ends the sessions of rules that do not count now, but for those that say how
// long they hold (for:): these go on until that is over.
func (e *Engine) endResting(p config.Policy) []*Session {
	rest := p.Timely.Resting()
	if len(rest) == 0 {
		return nil
	}
	gone := e.endSessions(p.ID, func(se *Session) bool { return rest[se.Rule] && !saysHowLong(se.Rule) })
	if len(gone) > 0 {
		_ = e.writeSessionChains(p.ID)
	}
	return gone
}

// saysHowLong: the rule has a for: . A session does not tell, as it can have the time of the
// settings.
func saysHowLong(rule string) bool {
	return strings.Contains(rule, "[ttl=") || strings.Contains(rule, ";ttl=")
}

// cut says which connections of a policy's devices start again.
type cut struct {
	policy config.Policy
	// addrs: false is one where a device that has a session goes on, as the session does.
	addrs map[netip.Addr]bool
	nets  []netip.Prefix
	pairs [][2]string // device, address
}

func (c *cut) empty() bool { return len(c.addrs)+len(c.nets)+len(c.pairs) == 0 }

// has reports whether a connection is one of them. goesOn are the sessions of the policy.
func (c *cut) has(src, dst netip.Addr, goesOn map[[2]string]bool) bool {
	pair := [2]string{src.String(), dst.String()}
	if all, ok := c.addrs[dst]; ok && (all || !goesOn[pair]) {
		return true
	}
	return slices.ContainsFunc(c.nets, func(n netip.Prefix) bool { return n.Contains(dst) }) || slices.Contains(c.pairs, pair)
}

// cutConns has open connections start again: the kernel goes by the rules only when one
// begins. Those of other devices, and to other addresses, go on.
func (e *Engine) cutConns(cfg *config.Config, cuts []cut) {
	cuts = slices.DeleteFunc(cuts, func(c cut) bool { return c.empty() })
	if len(cuts) == 0 || !cfg.Settings.FlushConntrack || !e.Caps().Conntrack {
		return
	}
	type who struct {
		cut
		macs, notMACs map[string]bool
		nets, notNets []netip.Prefix
		all           bool
		goesOn        map[[2]string]bool
	}
	var list []who
	for _, c := range cuts {
		w := who{cut: c, goesOn: map[[2]string]bool{}}
		for _, se := range e.Sessions(c.policy.ID) {
			w.goesOn[[2]string{se.Client, se.Addr}] = true
		}
		in := cfg.ResolveDevices(c.policy)
		w.all = len(in) == 0
		w.macs, w.nets = splitClients(in)
		w.notMACs, w.notNets = splitClients(cfg.ResolveExcluded(c.policy))
		list = append(list, w)
		e.rememberFlows(c.policy.ID) // what apps registered stays in its policy
	}
	own, macs := ownAddrs(), sniproxy.MACTable()
	inNets := func(nets []netip.Prefix, a netip.Addr) bool {
		return slices.ContainsFunc(nets, func(n netip.Prefix) bool { return n.Contains(a) })
	}
	f, ok := e.conntrackTable()
	if !ok {
		return
	}
	pairs := map[[2]string]bool{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 64*1024)
	for sc.Scan() {
		s, d, ok := webrtc.LiveFlow(sc.Text())
		if !ok || pairs[[2]string{s, d}] {
			continue
		}
		src, err1 := netip.ParseAddr(s)
		dst, err2 := netip.ParseAddr(d)
		if err1 != nil || err2 != nil || slices.Contains(own, src) {
			continue // the router's own
		}
		for _, w := range list {
			if !w.has(src, dst, w.goesOn) {
				continue
			}
			mac := strings.ToLower(macs(src))
			if w.notMACs[mac] && mac != "" || inNets(w.notNets, src) || !w.all && !w.macs[mac] && !inNets(w.nets, src) {
				continue
			}
			pairs[[2]string{s, d}] = true
			break
		}
	}
	f.Close()
	for p := range pairs {
		family := "ipv4"
		if strings.Contains(p[0], ":") {
			family = "ipv6"
		}
		_, _ = e.R.Run("conntrack", "-D", "-f", family, "--orig-src", p[0], "--orig-dst", p[1])
	}
	if len(pairs) > 0 {
		logx.Debugf("%d open connections start again by the rules that count now", len(pairs))
	}
}

// ownAddrs are the addresses of the router itself.
func ownAddrs() (out []netip.Addr) {
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr().Unmap())
		}
	}
	return out
}

func (e *Engine) knownPath() string { return filepath.Join(e.P.Base, "known.json") }

// saveKnown keeps it for the next start, as the addresses are kept too.
func (e *Engine) saveKnown() {
	if e.DryRun {
		return
	}
	out := map[int]map[netip.Addr][]seen{}
	e.known.mu.Lock()
	for id := range e.known.of {
		out[id] = nil
	}
	e.known.mu.Unlock()
	if len(out) == 0 {
		_ = os.Remove(e.knownPath())
		return
	}
	for id := range out {
		out[id] = e.known.addrsOf(id)
		for _, list := range out[id] {
			for i := range list {
				list[i].At = list[i].At.Truncate(time.Hour) // so that the file seldom changes
			}
		}
	}
	b, err := json.Marshal(out)
	if err == nil {
		_, err = system.WriteIfChanged(e.knownPath(), b, 0o600)
	}
	if err != nil {
		logx.Warnf("save the names that rules with a time are for: %v", err)
	}
}

// loadKnown reads it.
func (e *Engine) loadKnown() {
	var all map[int]map[netip.Addr][]seen
	if b, err := os.ReadFile(e.knownPath()); err == nil {
		if err := json.Unmarshal(b, &all); err != nil {
			logx.Warnf("the names that rules with a time are for: %v", err)
		}
	}
	e.known.mu.Lock()
	for id, at := range all {
		if o := e.known.of[id]; o != nil {
			for a, list := range at {
				for _, s := range list {
					if len(s.Names) > 0 {
						o.add(a, s)
					}
				}
			}
		}
	}
	e.known.mu.Unlock()
}

// learnKnown adds what the inspector has seen of policies that had no rule with a time
// before.
func (e *Engine) learnKnown(cfg *config.Config, ids []int) {
	for _, p := range cfg.Policies {
		if !slices.Contains(ids, p.ID) {
			continue
		}
		var sets []string
		for _, k := range []string{netfilter.KindDomain, netfilter.KindDrop, netfilter.KindHold} {
			sets = append(sets, netfilter.SetName(p.ID, k, false), netfilter.SetName(p.ID, k, true))
		}
		for _, r := range e.dns.Records(sets...) {
			a, err := netip.ParseAddr(r.Addr)
			if err != nil {
				continue
			}
			names := []string{r.Name}
			if r.Matched != "" && r.Matched != r.Name {
				names = append(names, r.Matched)
			}
			led := ""
			if match.IsRedirect(r.Rule) {
				led, names = r.Rule, names[:1]
			}
			e.known.note(p.ID, led, names, a)
		}
	}
}
