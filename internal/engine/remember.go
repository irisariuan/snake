package engine

import (
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake-hiss/ruleset"
	"github.com/irisariuan/snake/internal/config"
)

// With the decide experiment snake-core keeps the sessions (ruleset.Sessions):
// what a new decision does to an earlier one, how long each lasts, which give
// way. The session store (sessions.go) then holds a copy, from which the
// firewall's chains are written as before. Whatever changes a session goes
// through here while r.on.

type rememberStore struct {
	// mu is held over a change and the copy of it, so that an older copy
	// never comes last. It is taken before sessionStore.mu.
	mu  sync.Mutex
	on  bool
	pol map[int]*remembered
	now func() time.Time // the clock of all sessions, in tests
}

// remembered are a policy's sessions.
type remembered struct {
	*ruleset.Sessions
	copied int // how many the store has
}

func (r *rememberStore) time() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

// of are the policy's sessions, nil when snake-core does not keep them. r.mu is
// held.
func (r *rememberStore) of(e *Engine, policy int) *remembered {
	if !r.on {
		return nil
	}
	m := r.pol[policy]
	if m == nil {
		m = &remembered{Sessions: ruleset.NewSessions()}
		m.ByAddress, m.Limit = true, maxSessions // as the firewall knows them
		m.TTL, m.Member = e.sessionTTL, e.sharedWith
		// They end at a scan of the connections only, none before the next.
		m.Now = func() time.Time { return time.Unix(1, 0) }
		m.Sweep()
		m.Now = r.time
		r.pol[policy] = m
	}
	return m
}

// configureRemember turns it on or off. Either way the sessions go on.
func (e *Engine) configureRemember(on bool) {
	r := &e.rem
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.on == on {
		return
	}
	r.on, r.pol = on, map[int]*remembered{}
	if !on {
		return
	}
	e.sess.mu.Lock()
	defer e.sess.mu.Unlock()
	e.adopt(maps.Clone(e.sess.m))
}

// adopt hands sessions that the store has to snake-core. r.mu and
// sessionStore.mu are held.
func (e *Engine) adopt(add map[sessionKey]*Session) {
	lists := map[int][]ruleset.Session{}
	def := e.sessionTTL()
	for k, se := range add {
		a, err := netip.ParseAddr(k.Addr)
		if err != nil {
			continue
		}
		ttl := se.TTL
		if ttl == 0 {
			ttl = def
		}
		lists[k.Policy] = append(lists[k.Policy], ruleset.Session{SavedSession: ruleset.SavedSession{Policy: k.Policy, Device: k.Client, Share: slices.Clone(se.Share), Name: se.Name, Addr: a, Rule: se.Rule,
			Drop: se.Source == SessionDrop, Type: se.Type, At: se.Created}, Permanent: se.Permanent, OnLookup: se.OnLookup, TTL: ttl, Ends: se.Expires})
	}
	for id, list := range lists {
		m := e.rem.of(e, id)
		if m == nil {
			return // the router keeps them
		}
		m.Restore(list)
		if m.copied += len(list); m.Len() != m.copied {
			e.sess.copyAll(id, m, e.rem.time())
		}
	}
}

// sharedWith is ruleset.Sessions.Member: a device or a group's device has the
// address. Those given by their MAC address are not known here (sharedLive).
func (e *Engine) sharedWith(share, device string) bool {
	a, err := netip.ParseAddr(device)
	if err != nil {
		return false
	}
	in := func(v string) bool {
		if x, err := netip.ParseAddr(v); err == nil {
			return x.Unmap() == a
		}
		x, err := netip.ParsePrefix(v)
		return err == nil && x.Contains(a)
	}
	if match.ShareDevice(share) {
		return in(share)
	}
	cfg := e.runtime()
	return cfg != nil && slices.ContainsFunc(cfg.Groups, func(g config.Group) bool { return g.Name == share && slices.ContainsFunc(g.MACs, in) })
}

// putCore is putSessions by snake-core; ok is false when it does not keep the
// sessions. client is in its short form. r.mu is held.
func (e *Engine) putCore(policy int, client string, addrs []string, source, rule, name string, opts match.Opts) (changed, ok bool) {
	r := &e.rem
	m := r.of(e, policy)
	c, err := netip.ParseAddr(client)
	if m == nil || err != nil {
		return false, false
	}
	var list []netip.Addr
	for _, s := range addrs {
		if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" && a.Unmap().Is4() == c.Is4() { // the families must match
			list = append(list, a.Unmap())
		}
	}
	m.Decide(policy, client, list, ruleset.Decision{Rule: rule, Name: name, Drop: source == SessionDrop, Opts: opts})
	now := r.time()
	s := &e.sess
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	for _, a := range list {
		k := sessionKey{policy, client, a.String()}
		v, has := m.At(policy, client, a)
		if !has {
			if s.m[k] != nil {
				delete(s.m, k)
				m.copied--
				changed = true
			}
			continue
		}
		if s.m[k] == nil {
			m.copied++
		}
		changed = s.take(k, v, source, now) || changed
	}
	if m.Len() != m.copied {
		changed = s.copyAll(policy, m, now) || changed // some gave way
	}
	return changed, true
}

// take puts a copy of a session in the store and reports whether the chains or
// the saved sessions change. s.mu is held.
func (s *sessionStore) take(k sessionKey, v ruleset.Session, source string, seen time.Time) (changed bool) {
	se := &Session{Policy: k.Policy, Client: k.Client, Addr: k.Addr, Source: source, Rule: v.Rule, Name: v.Name, Created: v.At, Seen: seen, Expires: v.Ends,
		TTL: v.TTL, OnLookup: v.OnLookup, Share: v.Share, Permanent: v.Permanent, Type: v.Type}
	if v.Drop {
		se.Source = SessionDrop
	} else if source == SessionDrop {
		se.Source = SessionRule
	}
	old := s.m[k]
	if old != nil && (old.Source == SessionDrop) == v.Drop {
		se.Source, se.Created = old.Source, old.Created
		if old.Type == se.Type && sameStrings(old.Share, se.Share) {
			se.loaded = old.loaded
			changed = old.Permanent != se.Permanent
			*old = *se
			return changed
		}
	}
	s.m[k] = se
	return true
}

// copyAll makes the store's sessions of a policy those of m. s.mu is held.
func (s *sessionStore) copyAll(policy int, m *remembered, now time.Time) (changed bool) {
	list := m.List()
	have := make(map[sessionKey]bool, len(list))
	for _, v := range list {
		k := sessionKey{policy, v.Device, v.Addr.String()}
		have[k] = true
		seen, source := now, SessionRule
		if old := s.m[k]; old != nil {
			source = old.Source
			if !v.InUse {
				seen = old.Seen
			}
		}
		changed = s.take(k, v, source, seen) || changed
	}
	for k := range s.m {
		if k.Policy == policy && !have[k] {
			delete(s.m, k)
			changed = true
		}
	}
	m.copied = len(list)
	return changed
}

// scanCore tells snake-core which connections are open (source, destination)
// and whose sessions had blocked attempts, and ends what has not been used for
// long enough. It returns the policies whose chains have to be written.
func (e *Engine) scanCore(live map[[2]string]bool, hits, rests map[sessionKey]bool) (ids []int) {
	r := &e.rem
	// Only connections to addresses with a session matter.
	s := &e.sess
	wanted := map[string][]int{}
	s.mu.Lock()
	for k := range s.m {
		if !slices.Contains(wanted[k.Addr], k.Policy) {
			wanted[k.Addr] = append(wanted[k.Addr], k.Policy)
		}
	}
	s.mu.Unlock()
	open := map[int][]ruleset.Open{}
	for f := range live {
		if ids := wanted[f[1]]; ids != nil {
			if a, err := netip.ParseAddr(f[1]); err == nil {
				for _, id := range ids {
					if rests[sessionKey{id, f[0], f[1]}] {
						continue
					}
					open[id] = append(open[id], ruleset.Open{Device: f[0], Addr: a})
				}
			}
		}
	}
	r.mu.Lock()
	keeps := slices.Collect(maps.Keys(r.pol))
	r.mu.Unlock()
	for _, id := range keeps {
		if e.scanPolicy(id, open[id], hits) {
			ids = append(ids, id)
		}
	}
	return ids
}

// scanPolicy is scanCore for one policy: a lookup waits no longer than that.
func (e *Engine) scanPolicy(policy int, open []ruleset.Open, hits map[sessionKey]bool) (changed bool) {
	r := &e.rem
	r.mu.Lock()
	defer r.mu.Unlock()
	m := r.pol[policy]
	if m == nil {
		return false // off, or turned off meanwhile
	}
	for k := range hits {
		if a, err := netip.ParseAddr(k.Addr); err == nil && k.Policy == policy {
			m.Used(policy, k.Client, a)
		}
	}
	m.SetOpen(open)
	m.Sweep()
	s := &e.sess
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.copyAll(policy, m, r.time())
}

// endSessions ends the sessions of a policy that which picks, and returns
// them. The caller writes the chains.
func (e *Engine) endSessions(policy int, which func(*Session) bool) []*Session {
	r := &e.rem
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []*Session
	gone := map[sessionKey]bool{}
	s := &e.sess
	s.mu.Lock()
	for k, se := range s.m {
		if k.Policy == policy && which(se) {
			delete(s.m, k)
			gone[k] = true
			out = append(out, se)
		}
	}
	s.mu.Unlock()
	if m := r.pol[policy]; m != nil && len(gone) > 0 {
		m.End(func(v ruleset.SavedSession) bool { return gone[sessionKey{policy, v.Device, v.Addr.String()}] })
		m.copied -= len(gone)
	}
	return out
}
