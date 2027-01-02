package engine

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake/internal/dnsinspect"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/system"
	"github.com/irisariuan/snake/internal/webrtc"
)

// Sessions are device + address pairs a policy routes for that device only:
//
//   - session: rules: the addresses a DNS answer gave the device that looked
//     the name up (or that the SNI proxy saw it connect to);
//   - WebRTC peers: the addresses a device's STUN revealed during its
//     session window.
//
// They are not added to the policy's sets and not saved (except permanent
// ones, ttl=-1, which end only by a set=0/toggle lookup). A session lasts
// SessionTTL after the device's last connection to the address: the
// daemon renews sessions with live connections (conntrack) on every scan,
// so a new connection within the TTL renews it, and the countdown only
// starts once the last connection closed. Each policy has a session chain
// (netfilter.SessionChain) with one rule per pair, rewritten as sessions
// start and end.

// Session sources.
const (
	SessionRule   = "rule"   // session: domain rule
	SessionWebRTC = "webrtc" // WebRTC peer learned from STUN
	SessionDrop   = "drop"   // drop[...]: rule: blocked for the device, not routed
)

// maxSessions bounds the sessions per policy (the oldest give way).
const maxSessions = 4096

type sessionKey struct {
	Policy       int
	Client, Addr string
}

// Session is one device + address pair.
type Session struct {
	Policy  int       `json:"policy"`
	Client  string    `json:"client"`
	Addr    string    `json:"addr"`
	Source  string    `json:"source"`         // SessionRule or SessionWebRTC
	Rule    string    `json:"rule,omitempty"` // session: rule that matched
	Name    string    `json:"name,omitempty"` // DNS name or TLS server name
	Created time.Time `json:"created"`
	Seen    time.Time `json:"seen"` // last lookup, connection or refresh
	Expires time.Time `json:"expires"`
	// TTL is the rule's ttl option (0: session_ttl); OnLookup counts it
	// from the last lookup instead of the last connection.
	TTL      time.Duration `json:"ttl,omitempty"`
	OnLookup bool          `json:"onlookup,omitempty"`
	// Share: other devices the session is routed for (share= option):
	// "global", group names, devices.
	Share []string `json:"share,omitempty"`
	// Permanent sessions (ttl=-1) never expire: a set=0 or set=toggle
	// lookup ends them. They are saved across restarts.
	Permanent bool `json:"permanent,omitempty"`
	// Type (drop sessions): the rule's type= option, match.TypeReject or
	// match.TypePretend; "" is the policy's drop mode.
	Type string `json:"type,omitempty"`
	// loaded: the session's rule is in the kernel (writeSessionChains).
	loaded bool
}

func (se *Session) ttl(def time.Duration) time.Duration {
	if se.TTL > 0 {
		return se.TTL
	}
	return def
}

type sessionStore struct {
	mu sync.Mutex
	m  map[sessionKey]*Session
	// active: policies whose session chains exist, per family (from the
	// last apply). Chains of other policies are not written.
	active map[int]sessionChains
	// saved: the permanent sessions as last written to disk.
	saved string
	// dropHits: packet counts of drop session rules at the last scan
	// (blocked attempts renew a drop session).
	dropHits map[sessionKey]uint64
}

// sessionChains says which session chains a policy has, per family
// (index 0 IPv4, 1 IPv6), and the excluded devices its drop chain starts
// with.
type sessionChains struct {
	Route, Drop [2]bool
	Excluded    []string
	// Sink is the drop sink's port in each family whose nat table has
	// the policy's drop session chain too, for the sessions that pretend
	// (0: none).
	Sink [2]int
	// Kept: its drop sessions are also in a netfilter.KeptChain.
	Kept [2]bool
	// KeepsOpen: see netfilter.PolicyState.
	KeepsOpen bool
}

func (s *sessionStore) init() {
	if s.m == nil {
		s.m = map[sessionKey]*Session{}
	}
}

func isV6(addr string) bool { return strings.Contains(addr, ":") }

func (e *Engine) sessionTTL() time.Duration {
	if cfg := e.runtime(); cfg != nil && cfg.Settings.SessionTTL > 0 {
		return time.Duration(cfg.Settings.SessionTTL) * time.Second
	}
	return 10 * time.Minute
}

// lookSessions is AddSessions for a lookup: for the addresses that the device
// which asked from client connects from (see lookParts). It reports whether there
// were any.
func (e *Engine) lookSessions(policy int, client string, addrs []string, covers coversFunc, taken dnsinspect.Taken, rule, name string, opts match.Opts) (bool, error) {
	write := false
	var errs []error
	parts := e.lookParts(client, addrs, covers, taken)
	for _, p := range parts {
		if taken != nil {
			taken[p.client] = true
		}
		changed, err := e.putSessions(policy, p.client, p.addrs, SessionRule, rule, name, opts)
		write = write || changed
		errs = append(errs, err)
	}
	if write {
		errs = append(errs, e.writeSessionChains(policy))
	}
	return len(parts) > 0, errors.Join(errs...)
}

// AddSessions starts (or renews) sessions of a policy for one device. New
// pairs are installed before it returns, so the caller can release the
// DNS answer or connection knowing the route is in place. With a negative
// ttl (opts.Permanent), the sessions never expire and opts.SetMode says
// whether the lookup turns them on, off or flips them.
func (e *Engine) AddSessions(policy int, client string, addrs []string, source, rule, name string, opts match.Opts) error {
	changed, err := e.putSessions(policy, client, addrs, source, rule, name, opts)
	if !changed || err != nil {
		return err
	}
	return e.writeSessionChains(policy)
}

// putSessions is AddSessions without installing anything: it reports whether
// the policy's chains have to be written.
func (e *Engine) putSessions(policy int, client string, addrs []string, source, rule, name string, opts match.Opts) (changed bool, err error) {
	c := net.ParseIP(client)
	if c == nil {
		return false, fmt.Errorf("session: bad device address %q", client)
	}
	client = c.String()
	e.rem.mu.Lock() // also below: the experiment is not switched meanwhile
	defer e.rem.mu.Unlock()
	if changed, ok := e.putCore(policy, client, addrs, source, rule, name, opts); ok {
		return changed, nil
	}
	now := e.rem.time()
	ttl := e.sessionTTL()
	if opts.TTL > 0 {
		ttl = opts.TTL
	}
	exp := now.Add(ttl)
	drop := source == SessionDrop
	s := &e.sess
	s.mu.Lock()
	s.init()
	for _, a := range addrs {
		ip := net.ParseIP(a)
		if ip == nil || (ip.To4() == nil) != (c.To4() == nil) {
			continue // the families must match
		}
		k := sessionKey{policy, client, ip.String()}
		se, ok := s.m[k]
		same := ok && (se.Source == SessionDrop) == drop
		if opts.Permanent() {
			on := opts.SetMode() == match.SetOn || (opts.SetMode() == match.SetToggle && !same)
			if !on {
				// set=0, or toggling an existing session: ends it (a
				// session of the other kind is left alone).
				if same {
					delete(s.m, k)
					changed = true
				}
				continue
			}
		}
		if ok && !same {
			// Route after drop (or drop after route), e.g. the other
			// branch of an if: rule: the latest decision replaces it.
			delete(s.m, k)
			ok = false
		}
		if ok {
			timed := se.Permanent && !opts.Permanent() // changes nothing, see below
			if !timed && (rule != "" && (!sameStrings(se.Share, opts.Share) || se.Type != opts.Type) || opts.Permanent() && !se.Permanent) {
				// Its rules may change. A copy, not loaded yet: a writer
				// that has read the old one marks only that.
				c := *se
				c.loaded = false
				se = &c
				s.m[k] = se
			}
			se.Seen = now
			if opts.Permanent() {
				if !se.Permanent {
					se.Permanent, se.Expires, changed = true, time.Time{}, true
				}
				se.TTL, se.OnLookup = opts.TTL, false
			} else if se.Permanent {
				// A timed rule does not shorten a permanent session.
				continue
			} else if exp.After(se.Expires) || se.OnLookup && rule != "" {
				// A lookup renews every session, onlookup or not. (A peer's
				// address does not make one shorter.)
				se.Expires = exp
			}
			if rule != "" {
				se.Rule, se.Name = rule, name
				if !se.Permanent {
					se.TTL, se.OnLookup = opts.TTL, opts.OnLookup
				}
				if !sameStrings(se.Share, opts.Share) {
					se.Share = append([]string(nil), opts.Share...)
					changed = true // the chain changes
				}
				if se.Type != opts.Type {
					se.Type, changed = opts.Type, true
				}
			}
			continue
		}
		ns := &Session{Policy: policy, Client: client, Addr: k.Addr, Source: source, Rule: rule, Name: name, Created: now, Seen: now, Expires: exp,
			TTL: opts.TTL, OnLookup: opts.OnLookup, Share: append([]string(nil), opts.Share...), Type: opts.Type}
		if opts.Permanent() {
			ns.Permanent, ns.Expires = true, time.Time{}
		}
		s.m[k] = ns
		changed = true
	}
	if changed {
		s.trim(policy)
	}
	s.mu.Unlock()
	return changed, nil
}

// loadSession returns once the rule of the device's session for an address is
// in the kernel, and reports whether there is one. Another caller may have
// started the session and still be loading it; of several that wait, one
// writes for all.
func (e *Engine) loadSession(policy int, client, addr string) (bool, error) {
	if e.sessionLoaded(policy, client, addr) {
		return true, nil
	}
	if e.sessionState(policy, client, []string{addr}) == "" {
		return false, nil
	}
	err := e.writeSessionChainsUnless(func() bool { return e.sessionLoaded(policy, client, addr) }, policy)
	// Written, although another caller may have changed it since.
	ok := err == nil && e.sessionState(policy, client, []string{addr}) != ""
	return ok || e.sessionLoaded(policy, client, addr), err
}

func (e *Engine) sessionLoaded(policy int, client, addr string) bool {
	c, a := net.ParseIP(client), net.ParseIP(addr)
	if c == nil || a == nil {
		return false
	}
	s := &e.sess
	s.mu.Lock()
	defer s.mu.Unlock()
	se := s.m[sessionKey{policy, c.String(), a.String()}]
	return se != nil && se.loaded
}

// sessionState says what the device's sessions do with these addresses
// now: match.ActDrop, match.ActRoute or "" (the first address with a
// session decides).
func (e *Engine) sessionState(policy int, client string, addrs []string) string {
	c := net.ParseIP(client)
	if c == nil {
		return ""
	}
	s := &e.sess
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range addrs {
		ip := net.ParseIP(a)
		if ip == nil {
			continue
		}
		if se, ok := s.m[sessionKey{policy, c.String(), ip.String()}]; ok {
			if se.Source == SessionDrop {
				return match.ActDrop
			}
			return match.ActRoute
		}
	}
	return ""
}

// trim keeps at most maxSessions per policy, dropping the soonest to expire.
func (s *sessionStore) trim(policy int) {
	var mine []*Session
	for k, se := range s.m {
		if k.Policy == policy {
			mine = append(mine, se)
		}
	}
	if len(mine) <= maxSessions {
		return
	}
	sort.Slice(mine, func(i, j int) bool {
		if mine[i].Permanent != mine[j].Permanent {
			return mine[j].Permanent // permanent sessions go last
		}
		return mine[i].Expires.Before(mine[j].Expires)
	})
	for _, se := range mine[:len(mine)-maxSessions] {
		delete(s.m, sessionKey{se.Policy, se.Client, se.Addr})
	}
}

// sessionPairs lists the rules of a policy's session chain in a family,
// in a stable order: [source match, address]. The source match is the
// device that started the session ("-s IP"), and the devices it is shared
// with ("-s IP/subnet", "-m mac --mac-source MAC", or "" for every device
// of the policy).
func (e *Engine) sessionPairs(id int, v6 bool) [][2]string { return e.pairsOf(id, v6, false) }

// dropPairs lists the rules of a policy's drop session chain, like
// sessionPairs, each with whether it pretends (the session's type, or the
// policy's drop mode). A rule two sessions share pretends if either does.
func (e *Engine) dropPairs(id int, v6 bool) []netfilter.DropPair {
	def := e.policyPretends(id)
	groups := e.groupMembers()
	s := &e.sess
	s.mu.Lock()
	defer s.mu.Unlock()
	pretend := map[[2]string]bool{}
	for k, se := range s.m {
		if k.Policy != id || isV6(k.Addr) != v6 || se.Source != SessionDrop {
			continue
		}
		for _, spec := range shareSpecs(se, v6, groups) {
			pr := [2]string{spec, k.Addr}
			pretend[pr] = pretend[pr] || match.Pretends(se.Type, def)
		}
	}
	out := make([]netfilter.DropPair, 0, len(pretend))
	for pr, p := range pretend {
		out = append(out, netfilter.DropPair{Src: pr[0], Addr: pr[1], Pretend: p})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr+" "+out[i].Src < out[j].Addr+" "+out[j].Src })
	return out
}

// policyPretends reports whether a policy's drop mode is "pretend".
func (e *Engine) policyPretends(id int) bool {
	if cfg := e.runtime(); cfg != nil {
		for _, p := range cfg.Policies {
			if p.ID == id {
				return p.Pretends()
			}
		}
	}
	return false
}

// sessionPretends reports whether the device's drop session for an address
// pretends (without one: the policy's drop mode).
func (e *Engine) sessionPretends(policy int, client, addr string) bool {
	def := e.policyPretends(policy)
	s := &e.sess
	s.mu.Lock()
	defer s.mu.Unlock()
	if se, ok := s.m[sessionKey{policy, client, addr}]; ok && se.Source == SessionDrop {
		return match.Pretends(se.Type, def)
	}
	return def
}

func (e *Engine) pairsOf(id int, v6, drop bool) [][2]string {
	groups := e.groupMembers()
	s := &e.sess
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := map[[2]string]bool{}
	var out [][2]string
	for k, se := range s.m {
		if k.Policy != id || isV6(k.Addr) != v6 || (se.Source == SessionDrop) != drop {
			continue
		}
		for _, spec := range shareSpecs(se, v6, groups) {
			pr := [2]string{spec, k.Addr}
			if !seen[pr] {
				seen[pr] = true
				out = append(out, pr)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i][1]+" "+out[i][0] < out[j][1]+" "+out[j][0] })
	return out
}

// shareSpecs lists the source matches of a session's chain rules.
func shareSpecs(se *Session, v6 bool, groups map[string][]string) []string {
	specs := []string{"-s " + se.Client}
	var devices []string
	for _, sh := range se.Share {
		switch {
		case sh == match.ShareGlobal:
			return []string{""} // every device of the policy covers the rest
		case match.ShareDevice(sh):
			devices = append(devices, sh)
		default:
			devices = append(devices, groups[sh]...)
		}
	}
	for _, d := range devices {
		if hw, err := net.ParseMAC(d); err == nil && len(hw) == 6 {
			specs = append(specs, "-m mac --mac-source "+hw.String())
			continue
		}
		ip := net.ParseIP(d)
		if ip == nil {
			if pip, _, err := net.ParseCIDR(d); err == nil {
				ip = pip
			}
		}
		if ip != nil && (ip.To4() == nil) == v6 {
			specs = append(specs, "-s "+d)
		}
	}
	return specs
}

// groupMembers maps group names to their devices (current config).
func (e *Engine) groupMembers() map[string][]string {
	out := map[string][]string{}
	if cfg := e.runtime(); cfg != nil {
		for _, g := range cfg.Groups {
			out[g.Name] = g.MACs
		}
	}
	return out
}

// sharedLive reports whether a device the session is shared with (by
// address) has a live connection to its address. Devices given by MAC are
// not matched against the connection table.
func sharedLive(se *Session, srcs []string, groups map[string][]string) bool {
	var nets []string
	for _, sh := range se.Share {
		switch {
		case sh == match.ShareGlobal:
			return len(srcs) > 0
		case match.ShareDevice(sh):
			nets = append(nets, sh)
		default:
			nets = append(nets, groups[sh]...)
		}
	}
	for _, n := range nets {
		var pfx *net.IPNet
		if ip := net.ParseIP(n); ip != nil {
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			pfx = &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
		} else if _, p, err := net.ParseCIDR(n); err == nil {
			pfx = p
		}
		if pfx == nil {
			continue
		}
		for _, src := range srcs {
			if ip := net.ParseIP(src); ip != nil && pfx.Contains(ip) {
				return true
			}
		}
	}
	return false
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Sessions lists the sessions of a policy (0: all), soonest to expire last.
func (e *Engine) Sessions(policy int) []Session {
	s := &e.sess
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Session
	for k, se := range s.m {
		if policy == 0 || k.Policy == policy {
			out = append(out, *se)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Expires.After(out[j].Expires) })
	return out
}

// setSessionChains records which policies have a session chain (per
// family) after an apply, and forgets sessions of the others.
func (e *Engine) setSessionChains(active map[int]sessionChains) {
	r := &e.rem
	r.mu.Lock()
	defer r.mu.Unlock()
	for id := range r.pol {
		if _, ok := active[id]; !ok {
			delete(r.pol, id)
		}
	}
	s := &e.sess
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	s.active = active
	for k := range s.m {
		if _, ok := active[k.Policy]; !ok {
			delete(s.m, k)
		}
	}
}

// writeSessionChains rewrites the session chains of the given policies
// (iptables-restore --noflush: declaring the chain flushes only it).
func (e *Engine) writeSessionChains(ids ...int) error { return e.writeSessionChainsUnless(nil, ids...) }

// writeSessionChainsUnless does nothing if done, asked when it is this
// writer's turn, says that an earlier writer did it.
func (e *Engine) writeSessionChainsUnless(done func() bool, ids ...int) error {
	e.savePermanent()
	if e.DryRun || e.Disabled() {
		return nil
	}
	e.unlead()
	// One writer at a time, from reading the sessions to loading the
	// chains: two concurrent writers could load the older reading last
	// and drop a session added in between.
	e.sessWriteMu.Lock()
	defer e.sessWriteMu.Unlock()
	if done != nil && done() {
		return nil
	}
	s := &e.sess
	s.mu.Lock()
	active := s.active
	var writing []*Session
	for k, se := range s.m {
		if slices.Contains(ids, k.Policy) {
			writing = append(writing, se)
		}
	}
	// What of it begins to block now.
	blocks := slices.ContainsFunc(writing, func(se *Session) bool { return se.Source == SessionDrop && !se.loaded })
	s.mu.Unlock()
	var errs []string
	var failed [2]bool // per family
	for _, v6 := range []bool{false, true} {
		var mg, fl, nt strings.Builder
		for _, id := range ids {
			ch := active[id]
			if ch.Route[b2i(v6)] {
				qc := netfilter.SessionChain(id)
				mg.WriteString(":" + qc + " - [0:0]\n")
				for _, pr := range e.sessionPairs(id, v6) {
					src := ""
					if pr[0] != "" {
						src = pr[0] + " "
					}
					fmt.Fprintf(&mg, "-A %s %s-d %s -g %s\n", qc, src, pr[1], netfilter.MarkChain(id))
				}
			}
			if ch.Drop[b2i(v6)] {
				dc := netfilter.DropSessionChain(id)
				fl.WriteString(":" + dc + " - [0:0]\n")
				pairs := e.dropPairs(id, v6)
				for _, r := range netfilter.DropSessionRules(ch.Excluded, pairs, v6, ch.KeepsOpen) {
					fl.WriteString("-A " + dc + " " + r + "\n")
				}
				if port := ch.Sink[b2i(v6)]; port > 0 {
					nt.WriteString(":" + dc + " - [0:0]\n")
					for _, r := range netfilter.SinkSessionRules(pairs, port) {
						nt.WriteString("-A " + dc + " " + r + "\n")
					}
				}
				if ch.Kept[b2i(v6)] {
					kc := netfilter.KeptChain(id)
					nt.WriteString(":" + kc + " - [0:0]\n")
					for _, r := range netfilter.KeptRules(ch.Excluded, pairs, v6) {
						nt.WriteString("-A " + kc + " " + r + "\n")
					}
				}
				e.resetDropHits(id, v6) // counters restart with the chain
			}
		}
		var in string
		if mg.Len() > 0 {
			in += "*mangle\n" + mg.String() + "COMMIT\n"
		}
		if fl.Len() > 0 {
			in += "*filter\n" + fl.String() + "COMMIT\n"
		}
		if nt.Len() > 0 {
			in += "*nat\n" + nt.String() + "COMMIT\n"
		}
		if in == "" {
			continue
		}
		bin := "iptables-restore"
		if v6 {
			bin = "ip6tables-restore"
		}
		if _, err := e.R.RunInput(in, bin, "--noflush"); err != nil {
			errs = append(errs, err.Error())
			failed[b2i(v6)] = true
		}
	}
	s.mu.Lock()
	for _, se := range writing {
		if !failed[b2i(isV6(se.Addr))] {
			se.loaded = true
		}
	}
	s.mu.Unlock()
	if len(errs) > 0 {
		err := fmt.Errorf("sessions: %s", strings.Join(errs, "; "))
		logx.Warnf("%v", err)
		return err
	}
	if blocks {
		e.cutSoon()
	}
	return nil
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// refreshSessions renews sessions with a live connection and ends expired
// ones. conntrack is /proc/net/nf_conntrack (a reader in tests).
func (e *Engine) refreshSessions(conntrack io.Reader, now time.Time) {
	s := &e.sess
	s.mu.Lock()
	n := len(s.m)
	s.mu.Unlock()
	if n == 0 {
		return
	}
	live := map[[2]string]bool{}
	byDst := map[string][]string{}
	if conntrack != nil {
		sc := bufio.NewScanner(conntrack)
		sc.Buffer(make([]byte, 64*1024), 64*1024)
		for sc.Scan() {
			if src, dst, ok := webrtc.LiveFlow(sc.Text()); ok {
				live[[2]string{src, dst}] = true
				byDst[dst] = append(byDst[dst], src)
			}
		}
	}
	groups := e.groupMembers()
	attempts := e.dropAttempts()
	s.mu.Lock()
	// A blocked attempt renews only the sessions whose own rules counted
	// it (their device, or one they are shared with), not every device's
	// session to the same address.
	hits := map[sessionKey]bool{}
	for k, se := range s.m {
		if se.Source != SessionDrop {
			continue
		}
		for _, spec := range shareSpecs(se, isV6(k.Addr), groups) {
			if attempts[sessionKey{Policy: k.Policy, Client: specSource(spec), Addr: k.Addr}] {
				hits[k] = true
				break
			}
		}
	}
	// What counts at another time is not renewed: it ends when its for: is over.
	rest, rests := e.restingRules(), map[sessionKey]bool{}
	for k, se := range s.m {
		if rest[k.Policy][se.Rule] {
			rests[k] = true
			delete(hits, k)
		}
	}
	s.mu.Unlock()
	ids, ok := e.scanOwn(live, byDst, hits, rests, groups, now)
	if !ok {
		ids = e.scanCore(live, hits, rests)
	}
	if len(ids) == 0 {
		return
	}
	sort.Ints(ids)
	_ = e.writeSessionChains(ids...)
}

// scanOwn renews and ends the sessions; ok is false when snake-core keeps them.
func (e *Engine) scanOwn(live map[[2]string]bool, byDst map[string][]string, hits, rests map[sessionKey]bool, groups map[string][]string, now time.Time) (ids []int, ok bool) {
	e.rem.mu.Lock()
	defer e.rem.mu.Unlock()
	if e.rem.on {
		return nil, false
	}
	def := e.sessionTTL()
	s := &e.sess
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, se := range s.m {
		if se.Permanent {
			continue // ends only by set=0 / set=toggle
		}
		renew := !rests[k] && !se.OnLookup && se.Source != SessionDrop &&
			(live[[2]string{k.Client, k.Addr}] || (len(se.Share) > 0 && sharedLive(se, byDst[k.Addr], groups)))
		if !se.OnLookup && se.Source == SessionDrop && hits[k] {
			renew = true // a blocked attempt
		}
		if renew {
			se.Seen = now
			if exp := now.Add(se.ttl(def)); exp.After(se.Expires) {
				se.Expires = exp
			}
			continue
		}
		if now.After(se.Expires) {
			delete(s.m, k)
			if !slices.Contains(ids, k.Policy) {
				ids = append(ids, k.Policy)
			}
		}
	}
	return ids, true
}

// refreshSessionsNow reads the kernel's connection table.
func (e *Engine) refreshSessionsNow() {
	e.pruneCond(time.Now())
	f, ok := e.conntrackTable()
	if !ok {
		e.refreshSessions(nil, time.Now()) // still expire
		return
	}
	defer f.Close()
	e.refreshSessions(f, time.Now())
}

// clearSessions ends every session of a policy (Flush learned).
func (e *Engine) clearSessions(policy int) {
	e.endSessions(policy, func(*Session) bool { return true })
	_ = e.writeSessionChains(policy)
}

// dropAttempts reads the drop session chains' packet counters and returns
// the (policy, source, address) rules with blocked attempts since the last
// scan. The source (Client of the key) is normalised by ruleSource.
func (e *Engine) dropAttempts() map[sessionKey]bool {
	out := map[sessionKey]bool{}
	if e.DryRun {
		return out
	}
	s := &e.sess
	s.mu.Lock()
	// The tables to read: filter, and nat where a drop session chain
	// redirects to the drop sink (those connections never reach filter).
	type src struct {
		v6    bool
		table string
	}
	var srcs []src
	for _, v6 := range []bool{false, true} {
		drop, sink := false, false
		for _, ch := range s.active {
			if ch.Drop[b2i(v6)] {
				drop = true
				sink = sink || ch.Sink[b2i(v6)] > 0
			}
		}
		if drop {
			srcs = append(srcs, src{v6, "filter"})
		}
		if sink {
			srcs = append(srcs, src{v6, "nat"})
		}
	}
	s.mu.Unlock()
	counts := map[sessionKey]uint64{}
	for _, sr := range srcs {
		bin := "iptables-save"
		if sr.v6 {
			bin = "ip6tables-save"
		}
		save, err := e.R.Run(bin, "-c", "-t", sr.table)
		if err != nil {
			continue
		}
		parseDropCounters(save, counts)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dropHits == nil {
		s.dropHits = map[sessionKey]uint64{}
	}
	for k, n := range counts {
		if n > s.dropHits[k] {
			out[k] = true
		}
		s.dropHits[k] = n
	}
	return out
}

// ruleSource normalises the source match of a chain rule: an address
// ("192.168.1.5"), a network ("192.168.1.0/24"), a MAC ("mac
// aa:bb:cc:dd:ee:ff") or "" for a rule that matches every device.
func ruleSource(kind, v string) string {
	if kind == "mac" {
		if hw, err := net.ParseMAC(v); err == nil {
			return "mac " + hw.String()
		}
		return "mac " + strings.ToLower(v)
	}
	if ip := net.ParseIP(strings.TrimSuffix(strings.TrimSuffix(v, "/32"), "/128")); ip != nil {
		return ip.String()
	}
	if _, n, err := net.ParseCIDR(v); err == nil {
		return n.String()
	}
	return v
}

// specSource is ruleSource of a shareSpecs entry.
func specSource(spec string) string {
	f := strings.Fields(spec)
	for i := 0; i+1 < len(f); i++ {
		switch f[i] {
		case "-s":
			return ruleSource("ip", f[i+1])
		case "--mac-source":
			return ruleSource("mac", f[i+1])
		}
	}
	return ""
}

// parseDropCounters sums "[pkts:bytes] -A SNAKE_D<id> ... -d ADDR ..."
// lines of iptables-save -c per (policy, source, address).
func parseDropCounters(save string, counts map[sessionKey]uint64) {
	for _, l := range strings.Split(save, "\n") {
		if !strings.HasPrefix(l, "[") {
			continue
		}
		end := strings.Index(l, "]")
		if end < 0 {
			continue
		}
		var pkts, bytes uint64
		if _, err := fmt.Sscanf(l[1:end], "%d:%d", &pkts, &bytes); err != nil {
			continue
		}
		f := strings.Fields(l[end+1:])
		if len(f) < 2 || f[0] != "-A" || !strings.HasPrefix(f[1], "SNAKE_D") {
			continue
		}
		var id int
		if _, err := fmt.Sscanf(f[1], "SNAKE_D%d", &id); err != nil {
			continue
		}
		src := specSource(strings.Join(f[2:], " "))
		for i := 2; i+1 < len(f); i++ {
			if f[i] == "-d" {
				a := strings.TrimSuffix(strings.TrimSuffix(f[i+1], "/32"), "/128")
				if ip := net.ParseIP(a); ip != nil {
					counts[sessionKey{Policy: id, Client: src, Addr: ip.String()}] += pkts
				}
				break
			}
		}
	}
}

// resetDropHits forgets the counters of a policy's drop chain in a family
// (they restart when the chain is rewritten).
func (e *Engine) resetDropHits(id int, v6 bool) {
	s := &e.sess
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range s.dropHits {
		if k.Policy == id && isV6(k.Addr) == v6 {
			delete(s.dropHits, k)
		}
	}
}

// savePermanent writes the permanent sessions to disk when they changed.
func (e *Engine) savePermanent() {
	if e.P.Sessions == "" || e.DryRun {
		return
	}
	s := &e.sess
	s.mu.Lock()
	var perm []Session
	for _, se := range s.m {
		if se.Permanent {
			perm = append(perm, *se)
		}
	}
	sort.Slice(perm, func(i, j int) bool {
		a, b := perm[i], perm[j]
		if a.Policy != b.Policy {
			return a.Policy < b.Policy
		}
		if a.Client != b.Client {
			return a.Client < b.Client
		}
		return a.Addr < b.Addr
	})
	if perm == nil {
		perm = []Session{}
	}
	b, err := json.MarshalIndent(perm, "", "  ")
	if err != nil || string(b) == s.saved {
		s.mu.Unlock()
		return
	}
	s.saved = string(b)
	s.mu.Unlock()
	if err = system.WriteFile(e.P.Sessions, b, 0o600); err != nil {
		logx.Warnf("sessions: save: %v", err)
		// Not saved: the next call must try again.
		s.mu.Lock()
		if s.saved == string(b) {
			s.saved = ""
		}
		s.mu.Unlock()
	}
}

// loadPermanent restores the permanent sessions saved by savePermanent
// (their chains are written by the next apply).
func (e *Engine) loadPermanent() {
	if e.P.Sessions == "" {
		return
	}
	b, err := os.ReadFile(e.P.Sessions)
	if err != nil {
		return
	}
	var perm []Session
	if err := json.Unmarshal(b, &perm); err != nil {
		logx.Warnf("sessions: %s: %v", e.P.Sessions, err)
		return
	}
	e.rem.mu.Lock()
	defer e.rem.mu.Unlock()
	s := &e.sess
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	add := map[sessionKey]*Session{}
	for _, se := range perm {
		if net.ParseIP(se.Client) == nil || net.ParseIP(se.Addr) == nil || !se.Permanent {
			continue
		}
		se := se
		k := sessionKey{se.Policy, se.Client, se.Addr}
		if _, ok := s.m[k]; !ok {
			s.m[k], add[k] = &se, &se
		}
	}
	e.adopt(add)
	s.saved = string(b)
}
