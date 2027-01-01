package engine

import (
	"bufio"
	"encoding/json"
	"errors"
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
}

// seen are names that an address was seen with.
type seen struct {
	Names []string `json:"names"`
	// Led is the redirect: rule that led a device there; then Names is the site in front.
	Led string    `json:"led,omitempty"`
	At  time.Time `json:"at"`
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
			o.add(a.Unmap(), seen{slices.Clone(names), led, time.Now()})
		}
	}
}

func (o *knownOf) add(a netip.Addr, s seen) {
	list := o.at[a]
	if i := slices.IndexFunc(list, func(x seen) bool { return x.Led == s.Led && slices.Equal(x.Names, s.Names) }); i >= 0 {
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
	if o.n >= maxKnown {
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
	until := at[len(at)/4]
	o.n = 0
	for a, list := range o.at {
		if list = slices.DeleteFunc(list, func(s seen) bool { return !s.At.After(until) }); len(list) == 0 {
			delete(o.at, a)
			continue
		}
		o.at[a] = list
		o.n += len(list)
	}
}

// places are the sets that an address belongs in, by what its names say.
type places struct{ route, drop, hold bool }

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
		case !res.Matched, res.Route, res.Session: // those are for a device, not for an address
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

// followRules is moveKnown from what counted at the last apply; applyMu is held.
func (e *Engine) followRules(now *config.Config) {
	if e.knownFor != now {
		e.moveKnown(e.knownFor, now)
		e.knownFor = now
	}
}

// moveKnown puts the addresses of the policies whose rules ask for the time where the rules
// that count now say, and has the open connections start again that it is about. was is what
// counted before; nil: that is not known, as when Snake starts.
func (e *Engine) moveKnown(was, now *config.Config) {
	if e.DryRun || e.Disabled() {
		return
	}
	ips := e.ipset()
	counts := ips.Counts()
	before := map[int]config.Policy{}
	if was != nil {
		for _, p := range was.Policies {
			before[p.ID] = p
		}
	}
	var cuts []cut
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
		add, del := map[string][]string{}, map[string][]string{}
		c := cut{policy: p, addrs: map[netip.Addr]bool{}}
		for a, list := range e.known.addrsOf(p.ID) {
			want := placesOf(p, set, list)
			if had {
				if is := placesOf(old, oldSet, list); is == want {
					continue
				}
				c.addrs[a] = true
			}
			for _, x := range []struct {
				kind string
				in   bool
			}{{netfilter.KindDomain, want.route}, {netfilter.KindDrop, want.drop}, {netfilter.KindHold, want.hold}} {
				n := netfilter.SetName(p.ID, x.kind, a.Is6())
				if _, there := counts[n]; !there {
					continue
				}
				if x.in {
					add[n] = append(add[n], a.String())
				} else {
					del[n] = append(del[n], a.String())
				}
			}
		}
		var errs []error
		for n, list := range add { // first, so that none is nowhere meanwhile
			errs = append(errs, ips.AddMany(n, list))
		}
		for n, list := range del {
			errs = append(errs, ips.Del(n, list))
			e.dns.Forget(n, list)
		}
		if err := errors.Join(errs...); err != nil {
			logx.Warnf("policy %s: addresses for the rules that count now: %v", p.Name, err)
		}
		if had {
			c.nets = changedNets(e.allNets(old, oldSet), e.allNets(p, set))
			for _, se := range e.endResting(p) {
				c.pairs = append(c.pairs, [2]string{se.Client, se.Addr})
			}
			cuts = append(cuts, c)
		}
	}
	e.sni.Forget()
	e.cutConns(now, cuts)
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

// resting are the rules of a policy that count at another time.
func resting(p config.Policy) map[string]bool {
	if !p.Timely.Depends() {
		return nil
	}
	now := map[string]bool{}
	for _, l := range p.Domains {
		now[l] = true
	}
	out := map[string]bool{}
	for _, l := range p.Timely.Ever {
		if !now[l] {
			out[l] = true
		}
	}
	return out
}

// endResting ends the sessions of rules that do not count now, but for those that say how
// long they hold (for:): these go on until that is over.
func (e *Engine) endResting(p config.Policy) []*Session {
	rest := resting(p)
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
	addrs  map[netip.Addr]bool
	nets   []netip.Prefix
	pairs  [][2]string // device, address
}

func (c *cut) empty() bool { return len(c.addrs)+len(c.nets)+len(c.pairs) == 0 }

func (c *cut) has(src, dst netip.Addr) bool {
	return c.addrs[dst] || slices.ContainsFunc(c.nets, func(n netip.Prefix) bool { return n.Contains(dst) }) ||
		slices.ContainsFunc(c.pairs, func(p [2]string) bool { return p[0] == src.String() && p[1] == dst.String() })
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
	}
	var list []who
	for _, c := range cuts {
		w := who{cut: c}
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
			if !w.has(src, dst) {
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
