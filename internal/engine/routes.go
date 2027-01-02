package engine

import (
	"bufio"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-hiss/convert"
	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake/internal/dnsinspect"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/webrtc"
)

// Conditional rules (if:COND;then:ACTION;else:ACTION;finally:ACTION, see
// package match): the if: part's names are routed like plain rules, and
// the addresses they resolved to are remembered here per atom. When a
// device looks up a name of a branch, the condition is evaluated for that
// device from its live connections at that moment: an atom holds if the
// device has a live connection to one of the atom's addresses. The branch
// it picks starts route or drop sessions for the device.

// condAddrTTL is how long an address stays attributed to an if: atom
// after the last answer that gave it.
const condAddrTTL = 24 * time.Hour

type condKey struct {
	Policy int
	Rule   string
	Atom   int
}

type condStore struct {
	mu sync.Mutex
	m  map[condKey]map[string]time.Time // address -> last answered
}

// recordCond remembers that addrs were answered for these if: atoms.
func (e *Engine) recordCond(policy int, addrs []string, hits []match.CondHit) {
	now := time.Now()
	c := &e.cond
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[condKey]map[string]time.Time{}
	}
	for _, h := range hits {
		k := condKey{policy, h.Rule, h.Atom}
		if c.m[k] == nil {
			c.m[k] = map[string]time.Time{}
		}
		for _, a := range addrs {
			if ip := net.ParseIP(a); ip != nil {
				c.m[k][ip.String()] = now
			}
		}
	}
}

// pruneCond forgets addresses not answered for condAddrTTL.
func (e *Engine) pruneCond(now time.Time) {
	c := &e.cond
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, addrs := range c.m {
		for a, t := range addrs {
			if now.Sub(t) > condAddrTTL {
				delete(addrs, a)
			}
		}
		if len(addrs) == 0 {
			delete(c.m, k)
		}
	}
}

// conntrackTable returns the kernel's connection table: the procfs file
// when the kernel has it, otherwise the conntrack tool's extended listing
// (same line format; some kernels, e.g. Ubuntu's, have no procfs file).
func (e *Engine) conntrackTable() (io.ReadCloser, bool) {
	path := e.conntrackPath
	if path == "" {
		path = "/proc/net/nf_conntrack"
	}
	if f, err := os.Open(path); err == nil {
		return f, true
	}
	var b strings.Builder
	ok := false
	for _, fam := range []string{"ipv4", "ipv6"} {
		// Without its last line, the number of entries: Run would get it from
		// stderr in the middle of an entry, which then is lost.
		if out, err := e.R.Run("sh", "-c", "exec conntrack -L -o extended -f "+fam+" 2>/dev/null"); err == nil {
			b.WriteString(out + "\n")
			ok = true
		}
	}
	return io.NopCloser(strings.NewReader(b.String())), ok
}

// liveDsts lists the destinations the device has live connections to, from any
// of its addresses.
func (e *Engine) liveDsts(client string) map[string]bool {
	out := map[string]bool{}
	f, ok := e.conntrackTable()
	if !ok {
		return out
	}
	defer f.Close()
	readLive(f, e.addrStrings(client), out)
	return out
}

func readLive(r io.Reader, clients []string, out map[string]bool) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 64*1024)
	for sc.Scan() {
		if src, dst, ok := webrtc.LiveFlow(sc.Text()); ok && slices.Contains(clients, src) {
			out[dst] = true
		}
	}
}

// condHolds evaluates a rule's if: part for a device's lookup of a name.
func (e *Engine) condHolds(policy int, rt *match.Route, client, name string) bool {
	p, _ := e.runtimePolicy(policy)
	p.ID = policy
	return e.asking(p, client, name).holds(rt)
}

// holds evaluates a rule's if: part, from the device's live destinations and
// its variables.
func (a *asking) holds(rt *match.Route) bool {
	if rt.If == nil {
		return true
	}
	if a.live == nil && slices.ContainsFunc(rt.If.All(), func(x *match.Expr) bool { return !convert.IsCondition(x.Atom.Raw) }) {
		a.live = a.e.liveDsts(a.client)
	}
	c := &a.e.cond
	return rt.If.Eval(func(x *match.Expr) bool {
		if convert.IsCondition(x.Atom.Raw) {
			return a.vars.Fits(x.Atom.Raw, a.value())
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		for addr := range c.m[condKey{a.policy, rt.Raw, x.ID}] {
			if a.live[addr] {
				return true
			}
		}
		return false
	})
}

// refusedLookup does for a lookup that blockdns=1 refused what RouteAction
// does with an answer: the device may still know the name's addresses from
// before, when another branch of the rule routed them. Those sessions become
// what the rules say now. After a plain drop: rule, which comes before the
// others and has no sessions, they end, and the addresses join the drop set.
func (e *Engine) refusedLookup(policy int, client, rule, name string) error {
	q, err := match.Parse(rule)
	plain := err == nil && q.Drop
	var addrs []string
	clients := e.addrStrings(client)
	its := func(se *Session) bool {
		return slices.Contains(clients, se.Client) && se.Name == name && se.Source != SessionDrop
	}
	if plain {
		for _, se := range e.endSessions(policy, its) {
			addrs = append(addrs, se.Addr)
		}
	} else {
		for _, se := range e.Sessions(policy) {
			if its(&se) {
				addrs = append(addrs, se.Addr)
			}
		}
	}
	if len(addrs) == 0 {
		return nil
	}
	if plain {
		kind := netfilter.KindDrop
		for _, p := range e.runtime().Policies {
			if p.ID == policy && match.Pretends(q.Opts.Type, p.Pretends()) {
				kind = netfilter.KindHold
			}
		}
		var errs []error
		for _, v6 := range []bool{false, true} {
			if of := slices.DeleteFunc(slices.Clone(addrs), func(a string) bool { return isV6(a) != v6 }); len(of) > 0 {
				errs = append(errs, e.ipset().AddMany(netfilter.SetName(policy, kind, v6), of))
			}
		}
		e.cutLater()
		return errors.Join(append(errs, e.writeSessionChains(policy))...)
	}
	_, err = e.routeLook(policy, client, addrs, nil, nil, name, name)
	return err
}

// acts reports whether RouteAction would do something for a connection to name at addr,
// or did before and that goes on.
func (e *Engine) acts(policy int, client, addr, name string) bool {
	if e.sessionState(policy, client, []string{addr}) != "" {
		return true
	}
	p, ok := e.runtimePolicy(policy)
	if !ok {
		return false
	}
	a := e.asking(p, client, name)
	return slices.ContainsFunc(e.domainSet(p).StepsOf([]string{name, name}, name, name), func(st match.Step) bool {
		_, _, ok := a.picks(st, name)
		return ok
	})
}

// RouteAction handles a lookup matching route/drop session rules (if:,
// route: and drop[...]: rules): every rule matching name or matched (the
// name the rules matched: name or a CNAME of it) applies, top to bottom,
// so for an address the last one wins. An if: rule's branch is picked by
// the device's condition (then: or else:, then finally:). It reports what
// the device's sessions do with the addresses afterwards (match.ActRoute,
// match.ActDrop or ""). all are the answer's names, for what a drop[...]:
// rule excepts with not: (none: matched and name).
func (e *Engine) RouteAction(policy int, client string, addrs []string, rule, name, matched string, all ...string) (string, error) {
	return e.routeParts(policy, []lookPart{{client, addrs}}, nil, name, matched, all)
}

// routeLook is RouteAction for a lookup: for the addresses that the device
// which asked from client connects from (see lookParts).
func (e *Engine) routeLook(policy int, client string, addrs []string, covers coversFunc, taken dnsinspect.Taken, name, matched string, all ...string) (string, error) {
	return e.routeParts(policy, e.lookParts(client, addrs, covers, taken), taken, name, matched, all)
}

// routeParts does RouteAction for each part, and then has the kernel know. Those for
// which it does something are added to taken (nil: nobody asks).
func (e *Engine) routeParts(policy int, parts []lookPart, taken dnsinspect.Taken, name, matched string, all []string) (act string, err error) {
	write := false
	var errs []error
	var live map[string]bool // read once, if a condition asks: it is that of the whole device
	for _, p := range parts {
		changed, err := e.routePart(policy, p, name, matched, all, &live)
		write = write || changed
		errs = append(errs, err)
	}
	if write {
		errs = append(errs, e.writeSessionChains(policy))
	}
	for _, p := range parts {
		a := e.sessionState(policy, p.client, p.addrs)
		if a != "" && taken != nil {
			taken[p.client] = true
		}
		if a != "" && act != match.ActDrop {
			act = a
		}
	}
	return act, errors.Join(errs...)
}

// routePart is RouteAction without installing anything: it reports whether the
// policy's chains have to be written.
func (e *Engine) routePart(policy int, part lookPart, name, matched string, all []string, live *map[string]bool) (write bool, err error) {
	client, addrs := part.client, part.addrs
	p, ok := e.runtimePolicy(policy)
	if !ok {
		return false, nil
	}
	set := e.domainSet(p)
	var errs []error
	if len(all) == 0 {
		all = []string{matched, name}
	}
	a, steps := e.asking(p, client, name), set.StepsOf(all, matched, name)
	a.live = *live
	for _, st := range steps {
		kind, opts, ok := a.picks(st, matched)
		if !ok {
			continue
		}
		source := SessionRule
		if kind == match.ActDrop {
			source = SessionDrop
		}
		changed, err := e.putSessions(policy, client, addrs, source, st.Raw(), name, opts)
		write = write || changed
		errs = append(errs, err)
	}
	e.rememberLook(p, set, a, steps, addrs, matched, all)
	*live = a.live
	return write, errors.Join(errs...)
}
