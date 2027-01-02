package engine

import (
	"bufio"
	"cmp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/webrtc"
)

// The sets of sites' addresses keep an address for good (unless
// domain_set_timeout is set), and the kernel refuses new ones once a set is full.
// A new site would then go out past its policy, or past its drop: rule. So the
// addresses that were not looked up for longest make room:
//
//	every hour     a set that is nearly full loses a quarter
//	at an add      a set that is full does too, before the device gets its answer
//
// One that was looked up in the last day, or that a connection is open to, stays.
// If that leaves nothing to take out, the add fails, and the device does not get
// the address (dnsinspect).

const (
	siteSetMax = 131072             // addresses in one set
	nearlyFull = siteSetMax / 8 * 7 // from here on it is not left to the next add
	roomTaken  = siteSetMax / 4     // how many go at once
	roomChunk  = 1024               // adds wait while so many are taken out
	// staysFor is how long an address stays after its last lookup: programs keep
	// addresses longer than their TTL.
	staysFor = 24 * time.Hour
	// roomRetry is how long a set in which nothing could go is left alone.
	roomRetry = 10 * time.Minute
)

// roomMaker makes room in full sets, in one at a time.
type roomMaker struct {
	netfilter.Room
	mu   sync.Mutex
	made map[string]time.Time // by set: when room was made
	none map[string]time.Time // by set: when nothing could go
}

// siteSet reports whether the set holds addresses of sites.
func siteSet(name string) bool {
	rest, ok := strings.CutPrefix(name, netfilter.SetPrefix)
	_, kind, _ := strings.Cut(rest, "_")
	return ok && len(kind) > 1 && (strings.HasSuffix(kind, "4") || strings.HasSuffix(kind, "6")) && slices.Contains(placeKinds[:], kind[:len(kind)-1])
}

// keepRoom makes room in the sets that are nearly full.
func (e *Engine) keepRoom() {
	if e.DryRun || e.Disabled() {
		return
	}
	for name, n := range e.ipset().Counts() {
		if n >= nearlyFull && siteSet(name) {
			e.makeRoom(name)
		}
	}
}

// makeRoom is netfilter.Room.Make.
func (e *Engine) makeRoom(set string) bool {
	if !siteSet(set) {
		return false
	}
	asked := time.Now()
	r := &e.room
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.made[set].After(asked) {
		return true // while this one waited
	}
	if t, ok := r.none[set]; ok && time.Since(t) < roomRetry {
		return false
	}
	n, err := e.takeOldest(set)
	if err != nil {
		logx.Warnf("make room in %s: %v", set, err)
	}
	if r.made == nil {
		r.made, r.none = map[string]time.Time{}, map[string]time.Time{}
	}
	if n == 0 {
		r.none[set] = time.Now()
		logx.Warnf("%s is full of addresses in use: devices get no address of a new site that belongs in it", set)
		return false
	}
	r.made[set] = time.Now()
	delete(r.none, set)
	logx.Infof("%s was full: %d addresses not looked up for longest were taken out", set, n)
	return true
}

// takeOldest takes the addresses out of a set that were not looked up for
// longest, and returns how many.
func (e *Engine) takeOldest(set string) (taken int, err error) {
	type entry struct {
		addr string
		at   int64 // 0: not known
	}
	ips, live, until := e.ipset(), e.liveAddrs(), time.Now().Add(-staysFor)
	// What was looked up is kept for the next start from time to time only: soon
	// after one, an address without a time may be new.
	unknown := e.started.Before(until)
	var old []entry
	for addrs := range slices.Chunk(ips.Members(set, 0), roomChunk) {
		for i, m := range addrs {
			addrs[i], _, _ = strings.Cut(m, " ") // behind it is how long it stays
		}
		for i, at := range e.dns.LastSeen(set, addrs) {
			x := entry{addr: addrs[i]}
			switch {
			case live[x.addr], strings.Contains(x.addr, "/"), at.After(until), at.IsZero() && !unknown:
				continue
			case !at.IsZero():
				x.at = at.UnixNano()
			}
			old = append(old, x)
		}
	}
	slices.SortFunc(old, func(a, b entry) int { return cmp.Compare(a.at, b.at) })
	for some := range slices.Chunk(old[:min(len(old), roomTaken)], roomChunk) {
		addrs := make([]string, len(some))
		for i, x := range some {
			addrs[i] = x.addr
		}
		gone, err := ips.TakeOut(set, addrs, func(a []string) []string { return e.dns.ForgetOld(set, a, until) })
		if err != nil {
			return taken, err
		}
		taken += len(gone)
		if len(gone) > 0 {
			e.decider.Forget(gone)
		}
	}
	if taken > 0 {
		e.sni.Forget()
	}
	return taken, nil
}

// liveAddrs are the addresses that connections are open to.
func (e *Engine) liveAddrs() map[string]bool {
	out := map[string]bool{}
	f, ok := e.conntrackTable()
	if !ok {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 64*1024)
	for sc.Scan() {
		if _, dst, ok := webrtc.LiveFlow(sc.Text()); ok {
			out[dst] = true
		}
	}
	return out
}
