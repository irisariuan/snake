package engine

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/match"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/logx"
)

// Variables in Hiss have a value for each device. The MITM tab, which can have the same
// ones, keeps them (mitm.Proxy.Sessions).
//
//	a device looks a.example up ---> a rule sets $work (lookedUp)
//	                            \--> $work fits or not ---> a session, as for if: (condHolds)
//	$work has another value     ---> what the device looked up before is decided again (followVars)
//
// A rule with for: starts by a lookup only, and goes on until that is over. Without it the
// session is there as long as the value and the lookup are (renewVars), not session_ttl.

const (
	// ownLook is how long a lookup, and the first connection after it, go by the values
	// from before it: the device asks for both kinds of addresses, and then connects.
	ownLook = 2 * time.Second
	// What is remembered of lookups: names of a device, names of all devices, addresses of
	// a name, and how long.
	maxVarNames, maxVarLooks, maxVarAddrs = 256, 4096, 64
	varLookTTL                            = 24 * time.Hour
	// A session of such a rule without for: holds for varHold, and begins anew long before
	// that is over.
	varHold, renewEvery, renewAt = 10 * time.Minute, 20 * time.Second, 5 * time.Minute
	// How long before the end of a session with for: that of another rule takes over: more
	// than it takes followAllVars to come again.
	beforeEnd = 3 * time.Second
)

// varStore has the lookups that rules with a condition on a variable are about.
type varStore struct {
	mu    sync.Mutex
	looks map[varDevice]map[string]*varLook // by name
	n     int                               // in all
	own   map[varLookKey]ownValues
	rules map[int]varRules // by policy
	redo  sync.Mutex       // one followVars at a time
	owed  map[int]bool     // policies whose chains writeOwed has to write; redo is held
	next  time.Time        // for renewEvery
}

type varDevice struct {
	policy int
	client string
}

type varLookKey struct {
	varDevice
	name string
}

// ownValues are the values from before a lookup.
type ownValues struct {
	vars   *config.Vars
	values string
	until  time.Time
}

// varRules tell one version of a policy's rules from the next.
type varRules struct {
	domains []string
	n       int
}

// varLook is a name that a device looked up.
type varLook struct {
	matched string
	all     []string
	addrs   map[string]time.Time // when they were answered
	at      time.Time
	values  string // that it was decided by
	n       int    // varRules.n then
	rules   map[string]bool
	act     *varAct
}

// varAct is what the rules do with a name.
type varAct struct {
	kind, rule, name string
	opts             match.Opts
}

// asking is a device whose conditions are looked at, for a name.
type asking struct {
	e            *Engine
	policy       int
	client, name string
	vars         *config.Vars
	live         map[string]bool
	values       *string
}

func (e *Engine) asking(p config.Policy, client, name string) *asking {
	return &asking{e: e, policy: p.ID, client: client, name: name, vars: p.Vars}
}

// value is Vars.Values, for the name.
func (a *asking) value() string {
	if a.values == nil {
		v := a.e.varValues(a.policy, a.vars, a.client, a.name)
		a.values = &v
	}
	return *a.values
}

func (e *Engine) varValues(policy int, vars *config.Vars, client, name string) string {
	e.vars.mu.Lock()
	own, ok := e.vars.own[varLookKey{varDevice{policy, client}, name}]
	e.vars.mu.Unlock()
	if ok && own.vars == vars && e.rem.time().Before(own.until) {
		return own.values
	}
	return vars.Values(e.mitm.Sessions(), policy, client)
}

// nothingKnown is for what rules with set(...) ask besides sites, variables and the time.
func nothingKnown(string, map[string]*hiss.Node) (v hiss.Value, ok bool) { return v, false }

// runtimePolicy is a policy as it runs.
func (e *Engine) runtimePolicy(id int) (config.Policy, bool) {
	if cfg := e.runtime(); cfg != nil {
		for _, p := range cfg.Policies {
			if p.ID == id {
				return p, true
			}
		}
	}
	return config.Policy{}, false
}

// lookedUp gives variables the values that rules set when a device looks names up; the
// first is the one that it asked for. What the device looked up before then goes by them:
// it reports whether writeOwed has to follow, before the device gets the answer.
func (e *Engine) lookedUp(policy int, client string, names []string) (set bool) {
	p, ok := e.runtimePolicy(policy)
	a, err := netip.ParseAddr(client)
	if !ok || p.Vars == nil || !p.Enabled || e.Disabled() || len(names) == 0 || err != nil {
		return false
	}
	client = a.Unmap().String()
	s, now := e.mitm.Sessions(), e.rem.time()
	k := varLookKey{varDevice{policy, client}, names[0]}
	own := ownValues{p.Vars, p.Vars.Values(s, policy, client), now.Add(ownLook)}
	e.vars.mu.Lock()
	had, ok := e.vars.own[k]
	ok = ok && had.vars == p.Vars && now.Before(had.until)
	if !ok {
		if e.vars.own == nil {
			e.vars.own = map[varLookKey]ownValues{}
		}
		e.vars.own[k] = own
	}
	e.vars.mu.Unlock()
	if p.Vars.Setters.LookedUp(s, policy, client, names, nothingKnown) {
		e.followVars(policy, client)
		return true
	} else if !ok {
		e.vars.mu.Lock()
		delete(e.vars.own, k)
		e.vars.mu.Unlock()
	}
	return false
}

// writeOwed writes the chains that followVars changed. When it returns, the kernel also
// knows what another caller's followVars did before.
func (e *Engine) writeOwed() {
	s := &e.vars
	s.redo.Lock()
	defer s.redo.Unlock()
	if len(s.owed) > 0 {
		e.writeVars(slices.Sorted(maps.Keys(s.owed))...)
		s.owed = nil
	}
}

func (e *Engine) writeVars(ids ...int) {
	if err := e.writeSessionChains(ids...); err != nil {
		logx.Warnf("rules with variables: %v", err)
	}
}

// version is the number of the policy's rules, a new one when they changed. s.mu is held.
func (s *varStore) version(p config.Policy) int {
	r, ok := s.rules[p.ID]
	if !ok || !sameRules(r.domains, p.Domains) {
		if s.rules == nil {
			s.rules = map[int]varRules{}
		}
		r = varRules{p.Domains, r.n + 1}
		s.rules[p.ID] = r
	}
	return r.n
}

// rememberLook keeps a lookup that steps are about, if they ask for variables.
func (e *Engine) rememberLook(p config.Policy, set *match.Set, a *asking, steps []match.Step, addrs []string, matched string, all []string) {
	if p.Vars == nil || !slices.ContainsFunc(steps, func(st match.Step) bool { return config.AsksVar(st.Raw()) }) {
		return
	}
	if _, led := set.Redirect(a.name, netip.Addr{}); led {
		return // the device may have this address, or that of the other site
	}
	next := varLook{matched: matched, all: slices.Clone(all), at: e.rem.time(), values: a.value()}
	next.decide(a, steps)
	old := next.act == nil && e.sessionState(p.ID, a.client, addrs) != "" // maybe of this name, forgotten since
	s := &e.vars
	s.mu.Lock()
	defer s.mu.Unlock()
	next.n = s.version(p)
	d := varDevice{p.ID, a.client}
	l := s.looks[d][a.name]
	if l == nil {
		if len(s.looks[d]) >= maxVarNames {
			s.forgetOldest(d)
		}
		if s.n >= maxVarLooks { // of the device with the most, so that none takes the place of others
			most := d
			for o, names := range s.looks {
				if len(names) > len(s.looks[most]) {
					most = o
				}
			}
			s.forgetOldest(most)
		}
		if s.looks == nil {
			s.looks = map[varDevice]map[string]*varLook{}
		}
		if s.looks[d] == nil {
			s.looks[d] = map[string]*varLook{}
		}
		l = &varLook{addrs: map[string]time.Time{}}
		s.looks[d][a.name] = l
		s.n++
		if old {
			next.n = 0 // followVars ends it
		}
	} else if l.values != next.values || l.n != next.n {
		// A session of what it was decided before may go on: followVars ends it.
		next.n = 0
		maps.Copy(next.rules, l.rules)
	}
	next.addrs = l.addrs
	*l = next
	for _, v := range addrs {
		if x, err := netip.ParseAddr(v); err == nil {
			l.addrs[x.Unmap().String()] = l.at
		}
	}
	for len(l.addrs) > maxVarAddrs {
		old := ""
		for v, at := range l.addrs {
			if old == "" || at.Before(l.addrs[old]) {
				old = v
			}
		}
		delete(l.addrs, old)
	}
}

// decide says what the steps do with the name: those that do not say how long, and the
// last one counts.
func (l *varLook) decide(a *asking, steps []match.Step) {
	l.act, l.rules = nil, map[string]bool{}
	for _, st := range steps {
		raw := st.Raw()
		if config.AsksVar(raw) {
			l.rules[raw] = true
		}
		if saysHowLong(raw) {
			continue
		}
		if kind, opts, ok := a.picks(st, l.matched); ok {
			l.act = &varAct{kind, raw, a.name, opts}
		}
	}
}

// picks is what a step does with the name.
func (a *asking) picks(st match.Step, matched string) (kind string, opts match.Opts, ok bool) {
	if st.Route == nil {
		return match.ActDrop, st.Drop.Opts, true
	}
	defer func() {
		if ok && holdsByVar(st.Raw()) {
			opts.TTL = varHold
		}
	}()
	x := st.Route.Pick(a.holds(st.Route), matched, a.name)
	if x == nil {
		return "", opts, false
	}
	return x.Kind, x.Opts, true
}

// holdsByVar: a rule of version 1 holds while a condition on a variable does.
func holdsByVar(rule string) bool { return config.AsksVar(rule) && !saysHowLong(rule) }

// forgetOldest takes the oldest sixteenth of a device's names out. Their sessions go on
// while the rules say so (endForgotten). s.mu is held.
func (s *varStore) forgetOldest(d varDevice) {
	names := slices.SortedFunc(maps.Keys(s.looks[d]), func(a, b string) int { return s.looks[d][a].at.Compare(s.looks[d][b].at) })
	for _, name := range names[:min(len(names), len(names)/16+1)] {
		s.forget(d, name)
	}
}

func (s *varStore) forget(d varDevice, name string) {
	if s.looks[d][name] == nil {
		return
	}
	delete(s.looks[d], name)
	if s.n--; len(s.looks[d]) == 0 {
		delete(s.looks, d)
	}
}

// followAllVars is for what changes variables without a lookup: the MITM tab, the clock,
// and the end of for:. It also forgets what is old.
func (e *Engine) followAllVars() {
	s, now := &e.vars, e.rem.time()
	s.mu.Lock()
	idle := len(s.looks)+len(s.own)+len(s.rules) == 0
	s.mu.Unlock()
	if idle {
		return
	}
	with := map[int]bool{}
	cfg := e.runtime()
	if cfg == nil {
		return
	}
	for _, p := range cfg.Policies {
		with[p.ID] = p.Enabled && p.Vars != nil
	}
	s.mu.Lock()
	for k, o := range s.own {
		if !now.Before(o.until) {
			delete(s.own, k)
		}
	}
	maps.DeleteFunc(s.rules, func(id int, _ varRules) bool { return !with[id] })
	var list []varDevice
	gone := map[int]map[string]bool{} // rules of policies that have none with variables now
	for d, names := range s.looks {
		for name, l := range names {
			if !with[d.policy] {
				if gone[d.policy] == nil {
					gone[d.policy] = map[string]bool{}
				}
				maps.Copy(gone[d.policy], l.rules)
			}
			maps.DeleteFunc(l.addrs, func(_ string, at time.Time) bool { return now.Sub(at) > varLookTTL })
			if !with[d.policy] || len(l.addrs) == 0 {
				s.forget(d, name)
			}
		}
		if len(s.looks[d]) > 0 {
			list = append(list, d)
		}
	}
	renew := !now.Before(s.next) || s.next.Sub(now) > renewEvery
	if renew {
		s.next = now.Add(renewEvery)
	}
	s.mu.Unlock()
	if renew {
		e.renewVars(list)
		for id, on := range with {
			if on && e.endForgotten(id, "") {
				e.writeVars(id)
			}
		}
	}
	for id, rules := range gone {
		if len(e.endSessions(id, func(se *Session) bool { return rules[se.Rule] && !saysHowLong(se.Rule) })) > 0 {
			_ = e.writeSessionChains(id)
		}
	}
	for _, d := range list {
		e.followVars(d.policy, d.client)
		e.writeOwed() // not once for all: lookups may wait for it
	}
}

// endForgotten ends the sessions of a policy, or of one device, that no lookup stands for
// any more and whose rule does not do that now. It reports whether there were any.
func (e *Engine) endForgotten(policy int, client string) bool {
	p, ok := e.runtimePolicy(policy)
	if !ok || p.Vars == nil {
		return false
	}
	var own []Session
	for _, se := range e.Sessions(policy) {
		if (client == "" || se.Client == client) && se.Source != SessionWebRTC && holdsByVar(se.Rule) {
			own = append(own, se)
		}
	}
	if len(own) == 0 {
		return false
	}
	s := &e.vars
	known := map[sessionKey]bool{}
	s.mu.Lock()
	for _, se := range own {
		d := varDevice{policy, se.Client}
		if known[sessionKey{policy, se.Client, ""}] {
			continue
		}
		known[sessionKey{policy, se.Client, ""}] = true
		for _, l := range s.looks[d] {
			for x := range l.addrs {
				known[sessionKey{policy, se.Client, x}] = true
			}
		}
	}
	s.mu.Unlock()
	steps := map[string]match.Step{}
	for _, st := range e.domainSet(p).Steps {
		steps[st.Raw()] = st
	}
	over := map[sessionKey]bool{}
	live := map[string]map[string]bool{} // by device
	for _, se := range own {
		k := sessionKey{policy, se.Client, se.Addr}
		if known[k] {
			continue
		}
		st, ok := steps[se.Rule]
		if ok && st.Route != nil && !st.Route.MatchName(se.Name) {
			continue // by another name of the site, which is not known here: until it ends by itself
		}
		if ok {
			var kind string
			a := e.asking(p, se.Client, se.Name)
			a.live = live[se.Client]
			kind, _, ok = a.picks(st, se.Name)
			live[se.Client] = a.live
			ok = ok && (kind == match.ActDrop) == (se.Source == SessionDrop)
		}
		over[k] = !ok
	}
	return len(e.endSessions(policy, func(se *Session) bool {
		return over[sessionKey{policy, se.Client, se.Addr}] && holdsByVar(se.Rule)
	})) > 0
}

// renewVars begins the sessions of these devices anew that are soon over, or missing, where
// the rule still holds.
func (e *Engine) renewVars(list []varDevice) {
	e.vars.redo.Lock() // or followVars ends one meanwhile, and it begins again by the old value
	defer e.vars.redo.Unlock()
	type found struct {
		Session
		left time.Duration
	}
	now := e.rem.time()
	has, full := map[sessionKey]found{}, map[int]bool{}
	for _, d := range list {
		if _, had := full[d.policy]; had {
			continue
		}
		all := e.Sessions(d.policy)
		full[d.policy] = len(all) >= maxSessions // those that gave way do not come back each time
		for _, se := range all {
			has[sessionKey{d.policy, se.Client, se.Addr}] = found{se, se.Expires.Sub(now)}
		}
	}
	puts := map[varDevice]map[string]*varAct{}
	s := &e.vars
	s.mu.Lock()
	for _, d := range list {
		for _, l := range s.looks[d] {
			if l.act == nil || !holdsByVar(l.act.rule) {
				continue
			}
			for x := range l.addrs {
				if isV6(x) != isV6(d.client) {
					continue
				}
				se, ok := has[sessionKey{d.policy, d.client, x}]
				switch {
				case !ok:
					if !full[d.policy] {
						l.n = 0
					}
					continue
				case se.Permanent:
					continue
				case saysHowLong(se.Rule):
					// Just before it is over, so that the address is not open until the next time.
					if at := se.Expires.Add(-beforeEnd); se.left > beforeEnd {
						if at.Before(s.next) {
							s.next = at
						}
						continue
					}
				case se.left >= renewAt:
					continue
				}
				if puts[d] == nil {
					puts[d] = map[string]*varAct{}
				}
				if had := puts[d][x]; had == nil || l.act.kind == match.ActDrop && had.kind != match.ActDrop {
					puts[d][x] = l.act
				}
			}
		}
	}
	s.mu.Unlock()
	write := map[int]bool{}
	for d, acts := range puts {
		write[d.policy] = e.putActs(d, acts) || write[d.policy]
	}
	for id, changed := range write {
		if changed {
			if err := e.writeSessionChains(id); err != nil {
				logx.Warnf("rules with variables: %v", err)
			}
		}
	}
}

// putActs starts or renews the sessions of a device for what rules do with addresses. It
// reports whether the chains have to be written.
func (e *Engine) putActs(d varDevice, acts map[string]*varAct) (changed bool) {
	by := map[*varAct][]string{}
	for x, act := range acts {
		by[act] = append(by[act], x)
	}
	for act, addrs := range by {
		source := SessionRule
		if act.kind == match.ActDrop {
			source = SessionDrop
		}
		did, err := e.putSessions(d.policy, d.client, addrs, source, act.rule, act.name, act.opts)
		if err != nil {
			logx.Warnf("rules with variables: %v", err)
		}
		changed = changed || did
	}
	return changed
}

// followVars decides again what rules do with the sites that a device looked up before,
// where they ask for a variable that has another value now, or are others. The caller
// does writeOwed.
func (e *Engine) followVars(policy int, client string) {
	p, ok := e.runtimePolicy(policy)
	if !ok || p.Vars == nil || !p.Enabled || e.Disabled() {
		return
	}
	s := &e.vars
	s.redo.Lock()
	defer s.redo.Unlock()
	d := varDevice{policy, client}
	now := p.Vars.Values(e.mitm.Sessions(), policy, client)
	set := e.domainSet(p)
	s.mu.Lock()
	n := s.version(p)
	var names []string
	for name, l := range s.looks[d] {
		if l.values != now || l.n != n {
			names = append(names, name)
		}
	}
	s.mu.Unlock()
	if len(names) == 0 {
		return
	}
	slices.Sort(names)
	rules := map[string]bool{} // that may have begun a session
	addrs := map[string]bool{}
	var live map[string]bool
	for _, name := range names {
		a := e.asking(p, client, name)
		v := a.value() // its own lookup may have changed it just now
		s.mu.Lock()
		l := s.looks[d][name]
		if l == nil || l.values == v && l.n == n {
			s.mu.Unlock()
			continue
		}
		next := varLook{matched: l.matched, all: l.all}
		s.mu.Unlock()
		a.live = live
		next.decide(a, set.StepsOf(next.all, next.matched, name))
		live = a.live
		s.mu.Lock()
		if l = s.looks[d][name]; l != nil {
			for r := range l.rules {
				rules[r] = true
			}
			for r := range next.rules {
				rules[r] = true
			}
			for x := range l.addrs {
				addrs[x] = true
			}
			l.values, l.n, l.act = v, n, next.act
			if len(next.rules) > 0 {
				l.rules = next.rules
			} else {
				s.forget(d, name) // no rule asks for a variable here any more
			}
		}
		s.mu.Unlock()
	}
	// Several names can have one address. What blocks it counts first.
	acts := map[string]*varAct{}
	s.mu.Lock()
	for _, name := range slices.Sorted(maps.Keys(s.looks[d])) {
		l := s.looks[d][name]
		for x := range l.addrs {
			if addrs[x] && l.act != nil && (acts[x] == nil || l.act.kind == match.ActDrop && acts[x].kind != match.ActDrop) {
				acts[x] = l.act
			}
		}
	}
	s.mu.Unlock()
	held := map[string]string{} // what a rule that says how long does
	for _, se := range e.Sessions(policy) {
		if se.Client == client && saysHowLong(se.Rule) {
			held[se.Addr] = match.ActRoute
			if se.Source == SessionDrop {
				held[se.Addr] = match.ActDrop
			}
		}
	}
	changed := len(e.endSessions(policy, func(se *Session) bool {
		return se.Client == client && addrs[se.Addr] && acts[se.Addr] == nil && rules[se.Rule] && !saysHowLong(se.Rule)
	})) > 0
	maps.DeleteFunc(acts, func(x string, act *varAct) bool {
		return held[x] == match.ActDrop || held[x] == act.kind
	})
	changed = e.putActs(d, acts) || changed
	if e.endForgotten(policy, client) || changed {
		if s.owed == nil {
			s.owed = map[int]bool{}
		}
		s.owed[policy] = true
	}
	logx.Debugf("policy %s: %d sites that %s looked up go by other values of variables", p.Name, len(names), client)
}

// showRule is a policy's rule as people read it.
func (e *Engine) showRule(policy int, rule string) string {
	if !config.AsksVar(rule) {
		return rule
	}
	p, _ := e.runtimePolicy(policy)
	return p.Vars.Show(rule)
}

// varWarnings are what is wrong with rules that have variables. cfg is what runs.
func (e *Engine) varWarnings(cfg *config.Config) (out []string) {
	if e.Disabled() || e.Caps().NFQueue {
		return nil
	}
	for _, p := range cfg.Policies {
		if p.Enabled && p.Vars != nil && len(p.Vars.Setters.Set().Vars) == 0 {
			out = append(out, fmt.Sprintf("policy %q has rules with cut, and those do nothing that start with a lookup: this router's kernel cannot show Snake what devices look up (NFQUEUE)", p.Name))
		} else if p.Enabled && p.Vars != nil {
			out = append(out, fmt.Sprintf("policy %q has rules with variables, and they do nothing: this router's kernel cannot show Snake what devices look up (NFQUEUE)", p.Name))
		}
	}
	return out
}
