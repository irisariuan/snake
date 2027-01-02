// Package dnsinspect matches DNS answers that dnsmasq sends to LAN clients
// against snake's domain rules (wildcards, regexes, keywords, exclusions,
// CNAME chains) and adds the answered addresses to the policy ipsets.
//
// Answers are taken from an NFQUEUE on the router's OUTPUT path and released
// only after the addresses are in the set, so the client's first connection
// already follows the policy. If a set is full and no old address can make
// room, the device does not get the answer: it would connect past the policy.
// Answers over TCP are reassembled from their connection's segments (tcp.go).
// The queue is fail-open: when the daemon is not running, answers pass
// straight through.
package dnsinspect

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	nfqueue "github.com/florianl/go-nfqueue/v2"
	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake-core/shared/dnsanswer"
	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/packet"
)

// Rules are one policy's compiled domain rules, in policy order.
type Rules struct {
	ID          int
	Name        string
	Set         *match.Set
	FollowCNAME bool
	Set4, Set6  string // target ipsets ("" to skip a family)
	// DropSet4/6 receive the addresses of answers matching drop: rules.
	DropSet4, DropSet6 string
	// HoldSet4/6 receive them instead for drop: rules that pretend: their
	// type= option, or without one DropPretend (the policy's drop mode).
	HoldSet4, HoldSet6 string
	DropPretend        bool
	// Session starts sessions for answers matching session: rules: the
	// addresses are routed for the device that asked only, not added to
	// the sets. It reports whether it started or renewed one. For taken see Route.
	// nil: session: rules are treated as plain rules.
	Session func(client string, addrs []string, rule, name string, opts match.Opts, taken Taken) (bool, error)
	// Route handles answers matching route/drop session rules (if:,
	// route: and drop[...]: rules, applied top to bottom; an if: rule's
	// branch is picked by the device's condition). It reports what the
	// device's sessions now do with the addresses (match.ActRoute,
	// match.ActDrop or ""). matched is the name the rules matched (the
	// question or a CNAME). It leaves out the addresses of the device that an
	// earlier policy has taken, and adds those for which it does something. nil:
	// such rules are not routed.
	Route func(client string, addrs []string, rule, name, matched string, all []string, taken Taken) (string, error)
	// Cond receives the addresses of answers matching if: atoms (which are
	// routed like plain rules too).
	Cond func(addrs []string, hits []match.CondHit)
	// Seen is told of every answer, before its addresses are in the sets. led is the
	// redirect: rule for a site that leads to these addresses; then names is that site.
	// nil: nobody asks.
	Seen func(led string, names []string, addrs []net.IP)
	// LookedUp is told of what a device looks up, before it gets the answer and
	// after the rules did what they do with it. nil: nobody asks.
	LookedUp func(client string, names []string)
	// For reports whether the policy is for the device that asked from client, where
	// it connects to addrs (none: anywhere). What its rules remember of one is left
	// out for others. nil: it is for every one.
	For func(client net.IP, addrs []net.IP) bool
	// Takes is For without what devices share: whether the kernel matches the
	// device's connections against the sets. nil: every one's.
	Takes func(client net.IP, addrs []net.IP) bool
}

// Taken are addresses of the device that asked for which a policy did something
// with the answer. A device has several, and a policy may be for some only.
type Taken map[string]bool

// Answer is the relevant content of a DNS response.
type Answer struct {
	Question string   `json:"question"`
	Chain    []string `json:"chain,omitempty"` // CNAME targets in order
	IPs      []net.IP `json:"ips"`
}

// maxNames bounds the names kept of an answer; real ones have a few.
const maxNames = 256

// ParseAnswer extracts the question, CNAME chain and A/AAAA addresses.
func ParseAnswer(msg []byte) (Answer, bool) {
	r, ok := dnsanswer.Parse(msg, maxNames)
	if !ok || r.RCode != dnsmessage.RCodeSuccess {
		return Answer{}, false
	}
	a := Answer{Question: r.Names[0], Chain: r.Names[1:], IPs: make([]net.IP, 0, len(r.Addrs))}
	for _, ip := range r.Addrs {
		a.IPs = append(a.IPs, ip.AsSlice())
	}
	if r.Broken {
		return a, len(a.IPs) > 0
	}
	return a, a.Question != ""
}

func clean(n string) string { return dnsanswer.Clean(n) }

// Decide returns the first policy whose rules match the answer.
func Decide(rules []Rules, a Answer) (Rules, match.Result, bool) {
	all := append([]string{a.Question}, a.Chain...)
	for _, r := range rules {
		names := all
		if !r.FollowCNAME {
			names = all[:1]
		}
		res := r.Set.MatchAny(names...)
		if res.Matched {
			return r, res, true
		}
	}
	return Rules{}, match.Result{}, false
}

// Decision is one policy whose rules match an answer.
type Decision struct {
	Rules  Rules
	Result match.Result
}

// DecideAll returns every policy whose rules match the answer, in policy
// order.
func DecideAll(rules []Rules, a Answer) []Decision {
	all := append([]string{a.Question}, a.Chain...)
	var out []Decision
	for _, r := range rules {
		names := all
		if !r.FollowCNAME {
			names = all[:1]
		}
		if res := r.Set.MatchAny(names...); res.Matched {
			out = append(out, Decision{r, res})
		}
	}
	return out
}

// Stats are counters for the UI.
type Stats struct {
	Answers  uint64 `json:"answers"`
	Matched  uint64 `json:"matched"`
	Dropped  uint64 `json:"dropped"`  // matched a drop: rule
	Sessions uint64 `json:"sessions"` // matched a session: rule (routed for the asking device)
	Added    uint64 `json:"added"`
	Errors   uint64 `json:"errors"`
	TCP      uint64 `json:"tcp"` // answers that came over TCP (included in Answers)
}

// inspectorWorkers bounds concurrent set updates for held answers.
const inspectorWorkers = 16

// adding is an addition to a set that is under way.
type adding struct {
	done chan struct{}
	err  error // once done
}

// Inspector runs the queue.
type Inspector struct {
	IPSet netfilter.IPSet
	// CacheTTL skips re-adding an address seen recently (0 = always add).
	CacheTTL time.Duration

	mu      sync.Mutex
	rules   []Rules
	nf      *nfqueue.Nfqueue
	cancel  context.CancelFunc
	cache   map[string]time.Time
	names   map[string]string // address -> name it was answered for (matched answers only)
	recs    map[string]*Record
	pending map[string]*adding // set+addr being added right now
	stats   Stats
	queue   uint16
	tcp     tcpTracker

	// Blocked, if set before Start, is told when an address that a drop: rule blocks
	// was added to a set.
	Blocked func()

	// answered are the addresses devices were answered, until when they
	// count (Remember); nil: not kept.
	answered map[netip.Addr]time.Time

	note func(client netip.Addr, names []string, addrs []net.IP) // SetNote
	told func(client netip.Addr, names []string, addrs []net.IP) // SetAnswered
}

// SetNote has every answer to a device told to fn: the queried name, its
// CNAMEs, and the addresses. The answer waits for it. nil: no longer.
func (i *Inspector) SetNote(fn func(client netip.Addr, names []string, addrs []net.IP)) {
	i.mu.Lock()
	i.note = fn
	i.mu.Unlock()
}

// SetAnswered is SetNote for a second one who wants to know. It is for as long as
// the inspector is there.
func (i *Inspector) SetAnswered(fn func(client netip.Addr, names []string, addrs []net.IP)) {
	i.mu.Lock()
	i.told = fn
	i.mu.Unlock()
}

// tell passes an answer to the SetNote and SetAnswered functions.
func (i *Inspector) tell(dst net.IP, ans Answer) {
	i.mu.Lock()
	fns := [...]func(netip.Addr, []string, []net.IP){i.note, i.told}
	i.mu.Unlock()
	if a, ok := netip.AddrFromSlice(dst); ok && !dst.IsLoopback() {
		for _, fn := range fns {
			if fn != nil {
				fn(a.Unmap(), append([]string{ans.Question}, ans.Chain...), ans.IPs)
			}
		}
	}
}

// An address counts as looked up for a day after the last answer that had
// it: programs keep addresses longer than their TTL.
const (
	answeredLife = 24 * time.Hour
	maxAnswered  = 65536
)

// Remember says whether to keep the addresses of all answers (Answered).
func (i *Inspector) Remember(on bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if !on {
		i.answered = nil
	} else if i.answered == nil {
		i.answered = map[netip.Addr]time.Time{}
	}
}

// Answered reports whether a device looked up a name of this address.
func (i *Inspector) Answered(a netip.Addr) bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	return time.Now().Before(i.answered[a.Unmap()])
}

// rememberLocked keeps the addresses of an answer; i.mu must be held.
func (i *Inspector) rememberLocked(ips []net.IP) {
	if i.answered == nil {
		return
	}
	now := time.Now()
	if len(i.answered) >= maxAnswered {
		for a, until := range i.answered {
			if now.After(until) {
				delete(i.answered, a)
			}
		}
		for a := range i.answered { // any, if that was not enough
			if len(i.answered) < maxAnswered*3/4 {
				break
			}
			delete(i.answered, a)
		}
	}
	for _, ip := range ips {
		if a, ok := netip.AddrFromSlice(ip); ok {
			i.answered[a.Unmap()] = now.Add(answeredLife)
		}
	}
}

// Stats returns a copy of the counters.
func (i *Inspector) Stats() Stats {
	return Stats{Answers: atomic.LoadUint64(&i.stats.Answers), Matched: atomic.LoadUint64(&i.stats.Matched), Dropped: atomic.LoadUint64(&i.stats.Dropped), Sessions: atomic.LoadUint64(&i.stats.Sessions),
		Added: atomic.LoadUint64(&i.stats.Added), Errors: atomic.LoadUint64(&i.stats.Errors), TCP: atomic.LoadUint64(&i.stats.TCP)}
}

// Record describes how an address got into a policy's domain set.
type Record struct {
	Set       string    `json:"set"`
	Addr      string    `json:"addr"`
	Name      string    `json:"name"`              // query name
	Matched   string    `json:"matched,omitempty"` // name in the CNAME chain that matched
	Rule      string    `json:"rule"`              // rule that matched
	Client    string    `json:"client,omitempty"`  // device the answer went to ("router" for the router itself)
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Hits      int       `json:"hits"`
}

// MaxRecords bounds the address records kept in memory.
const MaxRecords = 100000

func recKey(set, addr string) string { return set + " " + addr }

// record stores an answer; i.mu must be held.
func (i *Inspector) record(r Record) {
	if i.recs == nil {
		i.recs = map[string]*Record{}
	}
	k := recKey(r.Set, r.Addr)
	if old := i.recs[k]; old != nil {
		r.FirstSeen, r.Hits = old.FirstSeen, old.Hits
	} else {
		r.FirstSeen = r.LastSeen
		if len(i.recs) >= MaxRecords {
			i.pruneLocked(MaxRecords / 10)
		}
	}
	r.Hits++
	i.recs[k] = &r
}

// pruneLocked drops the n least recently seen records.
func (i *Inspector) pruneLocked(n int) {
	all := make([]*Record, 0, len(i.recs))
	for _, r := range i.recs {
		all = append(all, r)
	}
	sort.Slice(all, func(a, b int) bool { return all[a].LastSeen.Before(all[b].LastSeen) })
	for _, r := range all[:min(n, len(all))] {
		delete(i.recs, recKey(r.Set, r.Addr))
	}
}

// Records returns copies of the records of the given sets, by address.
func (i *Inspector) Records(sets ...string) map[string]*Record {
	want := map[string]bool{}
	for _, s := range sets {
		want[s] = true
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	out := map[string]*Record{}
	for _, r := range i.recs {
		if want[r.Set] {
			c := *r
			out[r.Addr] = &c
		}
	}
	return out
}

// AllRecords returns copies of every record (for saving).
func (i *Inspector) AllRecords() []Record {
	i.mu.Lock()
	defer i.mu.Unlock()
	out := make([]Record, 0, len(i.recs))
	for _, r := range i.recs {
		out = append(out, *r)
	}
	sort.Slice(out, func(a, b int) bool { return recKey(out[a].Set, out[a].Addr) < recKey(out[b].Set, out[b].Addr) })
	return out
}

// LoadRecords restores saved records (existing ones win).
func (i *Inspector) LoadRecords(rs []Record) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.recs == nil {
		i.recs = map[string]*Record{}
	}
	for _, r := range rs {
		k := recKey(r.Set, r.Addr)
		if i.recs[k] == nil && len(i.recs) < MaxRecords {
			r := r
			i.recs[k] = &r
		}
	}
}

// Forget drops records (and the re-add cache) for addresses of a set, so a
// later answer adds them again. nil addrs forgets the whole set.
func (i *Inspector) Forget(set string, addrs []string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if addrs == nil {
		for k, r := range i.recs {
			if r.Set == set {
				delete(i.recs, k)
			}
		}
		for k := range i.cache {
			if strings.HasPrefix(k, set+" ") {
				delete(i.cache, k)
			}
		}
		return
	}
	for _, a := range addrs {
		delete(i.recs, recKey(set, a))
		delete(i.cache, recKey(set, a))
	}
}

// LastSeen is when each address of a set was last answered (zero: not known).
func (i *Inspector) LastSeen(set string, addrs []string) []time.Time {
	out := make([]time.Time, len(addrs))
	i.mu.Lock()
	defer i.mu.Unlock()
	for n, a := range addrs {
		if r := i.recs[recKey(set, a)]; r != nil {
			out[n] = r.LastSeen
		}
	}
	return out
}

// ForgetOld is Forget for those of the addresses that were not answered since
// then. It returns them.
func (i *Inspector) ForgetOld(set string, addrs []string, since time.Time) []string {
	i.mu.Lock()
	defer i.mu.Unlock()
	var old []string
	for _, a := range addrs {
		k := recKey(set, a)
		if r := i.recs[k]; r != nil && r.LastSeen.After(since) {
			continue
		}
		delete(i.recs, k)
		delete(i.cache, k)
		old = append(old, a)
	}
	return old
}

// NameOf returns the policy domain an address was last answered for, or "".
func (i *Inspector) NameOf(addr string) string {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.names[addr]
}

// Running reports whether the queue is open.
func (i *Inspector) Running() bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.nf != nil
}

// SetCacheTTL changes CacheTTL while the queue may be open.
func (i *Inspector) SetCacheTTL(d time.Duration) {
	i.mu.Lock()
	i.CacheTTL = d
	i.mu.Unlock()
}

// SetRules swaps the rule list without reopening the queue.
func (i *Inspector) SetRules(r []Rules) {
	i.mu.Lock()
	i.rules = r
	i.cache = map[string]time.Time{}
	i.mu.Unlock()
}

// Start opens the queue (no-op if already open on the same number).
func (i *Inspector) Start(queue uint16) error {
	i.mu.Lock()
	if i.nf != nil && i.queue == queue {
		i.mu.Unlock()
		return nil
	}
	i.mu.Unlock()
	i.Stop()
	cfg := nfqueue.Config{
		NfQueue:      queue,
		MaxPacketLen: 0xffff,
		MaxQueueLen:  2048,
		Copymode:     nfqueue.NfQnlCopyPacket,
		WriteTimeout: 100 * time.Millisecond,
		Flags:        nfqueue.NfQaCfgFlagFailOpen,
	}
	nf, err := nfqueue.Open(&cfg)
	if err != nil {
		return fmt.Errorf("dns nfqueue %d: %w", queue, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	// Answers that need no set change are released at once; the others
	// are released by workers once their addresses are in the sets, so a
	// slow add never holds up unrelated lookups.
	sem := make(chan struct{}, inspectorWorkers)
	fn := func(a nfqueue.Attribute) int {
		if a.PacketID == nil {
			return 0
		}
		id := *a.PacketID
		var work func() bool
		if a.Payload != nil {
			work = i.handle(*a.Payload)
		}
		if work == nil {
			_ = nf.SetVerdict(id, nfqueue.NfAccept)
			return 0
		}
		settle := func() {
			verdict := nfqueue.NfAccept
			if !work() {
				verdict = nfqueue.NfDrop // the device asks again
			}
			_ = nf.SetVerdict(id, verdict)
		}
		select {
		case sem <- struct{}{}:
			go func() {
				defer func() { <-sem }()
				settle()
			}()
		default: // all workers busy: do it here
			settle()
		}
		return 0
	}
	errFn := func(e error) int {
		if ctx.Err() != nil {
			return 1
		}
		logx.Debugf("dns nfqueue: %v", e)
		return 0
	}
	if err := nf.RegisterWithErrorFunc(ctx, fn, errFn); err != nil {
		cancel()
		nf.Close()
		return fmt.Errorf("dns nfqueue %d register: %w", queue, err)
	}
	i.mu.Lock()
	i.nf, i.cancel, i.queue = nf, cancel, queue
	if i.cache == nil {
		i.cache = map[string]time.Time{}
	}
	i.mu.Unlock()
	logx.Infof("dns inspector listening on nfqueue %d", queue)
	return nil
}

// handle inspects one DNS answer. It returns nil when the answer can be
// released right away (not a policy answer, or its addresses are already
// in the sets); otherwise it returns the work that must finish first, which
// reports whether the answer may go on then.
func (i *Inspector) handle(raw []byte) func() bool {
	pk, ok := packet.Parse(raw)
	switch {
	case !ok:
		return nil
	case pk.UDP:
		return i.handleMsg(pk.Dst, pk.Payload, false)
	case pk.TCP:
		return i.handleTCP(pk)
	}
	return nil
}

// routable leaves out 0.0.0.0 and ::. They are how a blocking resolver
// says "nowhere": not an address to route, to drop or to count for a
// condition, and a hash:ip set refuses them.
func routable(ips []net.IP) []net.IP {
	out := ips[:0]
	for _, ip := range ips {
		if !ip.IsUnspecified() {
			out = append(out, ip)
		}
	}
	return out
}

// handleMsg inspects one DNS message sent to dst.
func (i *Inspector) handleMsg(dst net.IP, msg []byte, tcp bool) func() bool {
	ans, ok := ParseAnswer(msg)
	ans.IPs = routable(ans.IPs)
	if !ok || len(ans.IPs) == 0 {
		w := i.withoutAddr(dst, ans, msg)
		if w == nil {
			return nil
		}
		return func() bool { w(); return true }
	}
	w := i.handleAnswer(dst, ans, ok, tcp)
	if w == nil {
		return nil
	}
	return func() bool { return !keepsBack(w()) || dst.IsLoopback() } // errors are counted and logged
}

// errAdding: another answer's add of the same address took too long.
var errAdding = errors.New("the address is still being added")

// keepsBack reports whether an answer must not go on after this error: an
// address of it is not in its policy's set, so the device would connect past
// the policy. Other errors are not about one address: without the sets, or the
// tool that fills them, no lookup would work at all.
func keepsBack(err error) bool {
	return errors.Is(err, netfilter.ErrSetFull) || errors.Is(err, errAdding)
}

// withoutAddr is for a lookup of a site that has no address: the device looked
// it up all the same.
func (i *Inspector) withoutAddr(dst net.IP, ans Answer, msg []byte) func() {
	if dst.IsLoopback() {
		return nil
	}
	i.mu.Lock()
	rules := i.rules
	i.mu.Unlock()
	if !slices.ContainsFunc(rules, func(r Rules) bool { return r.LookedUp != nil }) {
		return nil
	}
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil || !h.Response || h.RCode != dnsmessage.RCodeSuccess && h.RCode != dnsmessage.RCodeNameError {
		return nil
	}
	q, err := p.Question()
	if err != nil || q.Type != dnsmessage.TypeA && q.Type != dnsmessage.TypeAAAA {
		return nil
	}
	told := lookedUp(rules, dst, Answer{Question: clean(q.Name.String()), Chain: ans.Chain})
	if len(told) == 0 {
		return nil
	}
	return func() {
		for _, tell := range told {
			tell()
		}
	}
}

// Led takes an answer that Snake itself gives the device at dst for name,
// whose redirect: rule in policy leads to the site ans is about: the addresses
// go that policy's way, and what any policy says of the other site holds as if
// the device had looked it up. It returns once that is in force.
//
// After an error the device must not get the addresses: they may not go the
// policy's way.
func (i *Inspector) Led(policy int, rule, name string, dst net.IP, ans Answer) error {
	ans.IPs = slices.Clone(ans.IPs)
	if w := i.handleAnswer(dst, ans, true, false); w != nil {
		if err := w(); err != nil {
			return err
		}
	}
	i.mu.Lock()
	rules := i.rules
	i.mu.Unlock()
	at := slices.IndexFunc(rules, func(r Rules) bool { return r.ID == policy })
	if at < 0 {
		return errors.New("the policy is not in force yet")
	}
	r := rules[at]
	recordConds(rules, Answer{Question: name, IPs: ans.IPs}) // if: rules about the site in front
	if r.Seen != nil {
		r.Seen(rule, []string{name}, ans.IPs)
	}
	i.tell(dst, Answer{Question: name, IPs: ans.IPs})
	for _, ip := range ans.IPs {
		if v6 := ip.To4() == nil; v6 && r.Set6 == "" || !v6 && r.Set4 == "" {
			return fmt.Errorf("the policy has no set for %s", ip)
		}
	}
	if w := i.apply(r, match.Result{Matched: true, Rule: rule, Name: name}, Answer{Question: name, IPs: ans.IPs}, dst); w != nil {
		if err := w(); err != nil {
			return err
		}
	}
	for _, tell := range lookedUp(rules, dst, Answer{Question: name}) {
		tell()
	}
	return nil
}

func (i *Inspector) handleAnswer(dst net.IP, ans Answer, ok, tcp bool) func() error {
	ans.IPs = routable(ans.IPs)
	if !ok || len(ans.IPs) == 0 {
		return nil
	}
	atomic.AddUint64(&i.stats.Answers, 1)
	if tcp {
		atomic.AddUint64(&i.stats.TCP, 1)
	}
	i.mu.Lock()
	rules := i.rules
	if !dst.IsLoopback() { // not the router's own lookups
		i.rememberLocked(ans.IPs)
	}
	i.mu.Unlock()
	i.tell(dst, ans)
	// Addresses of route: rules' if: atoms count for their conditions,
	// whatever routes the answer (negated atoms are not routed at all).
	recordConds(rules, ans)
	for _, r := range rules {
		if r.Seen != nil {
			r.Seen("", append([]string{ans.Question}, ans.Chain...), ans.IPs)
		}
	}
	// Every policy whose rules match gets the answer: each has its own
	// sets, which only its own devices are matched against, so a rule
	// shared by two device policies must fill both. (Only the first one
	// got it once, and the second policy's devices then went via WAN, or
	// past its drop: rule.) Session and route/drop session rules act for
	// the asking device, so those stay with the first policy for it where
	// one acts.
	var works []func() error
	add := func(w func() error) {
		if w != nil {
			works = append(works, w)
		}
	}
	taken := Taken{} // by the works until then
	for _, d := range DecideAll(rules, ans) {
		put := func(w func() error) {
			if w == nil {
				return
			}
			add(func() error {
				err := w()
				if keepsBack(err) && d.Rules.Takes != nil && !d.Rules.Takes(dst, ans.IPs) {
					err = errors.New(err.Error()) // not about this device: it gets its answer
				}
				return err
			})
		}
		if !d.Result.Route && !(d.Result.Session && d.Rules.Session != nil) {
			put(i.apply(d.Rules, d.Result, ans, dst))
			continue
		}
		if d.Rules.For == nil || d.Rules.For(dst, ans.IPs) {
			add(i.forDevice(d.Rules, d.Result, ans, dst, taken))
		}
		if d.Result.Plain != "" { // for every device, where none acts
			put(i.apply(d.Rules, match.Result{Matched: true, Rule: d.Result.Plain, Name: d.Result.PlainName}, ans, dst))
		}
	}
	told := lookedUp(rules, dst, ans)
	switch {
	case len(works)+len(told) == 0:
		return nil
	case len(works) == 1 && len(told) == 0:
		return works[0]
	}
	return func() error {
		var errs []error
		for _, w := range works {
			errs = append(errs, w())
		}
		for _, tell := range told {
			tell()
		}
		return errors.Join(errs...)
	}
}

// lookedUp are the calls of Rules.LookedUp for an answer to a device.
func lookedUp(rules []Rules, dst net.IP, ans Answer) (out []func()) {
	if dst.IsLoopback() { // the router itself
		return nil
	}
	for _, r := range rules {
		if r.LookedUp == nil || r.For != nil && !r.For(dst, nil) {
			continue
		}
		names := []string{ans.Question}
		if r.FollowCNAME {
			names = append(names, ans.Chain...)
		}
		out = append(out, func() { r.LookedUp(dst.String(), names) })
	}
	return out
}

// forDevice is apply for a rule that acts for the asking device only: no sets,
// no records.
func (i *Inspector) forDevice(r Rules, res match.Result, ans Answer, dst net.IP, taken Taken) func() error {
	if res.Route {
		// Route or drop sessions, by the device's condition.
		if r.Route == nil || dst.IsLoopback() {
			return nil
		}
		client := dst.String()
		addrs := make([]string, 0, len(ans.IPs))
		for _, ip := range ans.IPs {
			addrs = append(addrs, ip.String())
		}
		return func() error {
			act, err := r.Route(client, addrs, res.Rule, ans.Question, res.Name, res.Names, taken)
			if err != nil {
				atomic.AddUint64(&i.stats.Errors, 1)
				logx.Warnf("dns inspector: conditional rule: %v", err)
			}
			switch act {
			case match.ActRoute:
				atomic.AddUint64(&i.stats.Sessions, 1)
			case match.ActDrop:
				atomic.AddUint64(&i.stats.Dropped, 1)
			}
			if act != "" && res.Plain == "" { // else counted with the plain rule
				atomic.AddUint64(&i.stats.Matched, 1)
			}
			return err
		}
	}
	// The router's own lookups (pre-resolving) start no session.
	if dst.IsLoopback() {
		return nil
	}
	client := dst.String()
	addrs := make([]string, 0, len(ans.IPs))
	for _, ip := range ans.IPs {
		addrs = append(addrs, ip.String())
	}
	logx.Debugf("dns: %s matched %q -> session of %s in policy %s", ans.Question, res.Rule, client, r.Name)
	return func() error {
		did, err := r.Session(client, addrs, res.Rule, ans.Question, res.Opts, taken)
		if did {
			atomic.AddUint64(&i.stats.Matched, 1)
			atomic.AddUint64(&i.stats.Sessions, 1)
		}
		if err != nil {
			atomic.AddUint64(&i.stats.Errors, 1)
			logx.Warnf("dns inspector: session: %v", err)
		}
		return err
	}
}

// apply does what one policy's matching rule asks for an answer sent to
// dst, in the policy's sets. It returns the work that must finish before the
// answer is released (nil: none).
func (i *Inspector) apply(r Rules, res match.Result, ans Answer, dst net.IP) func() error {
	if res.Drop {
		// Blocked: the addresses go to the drop sets instead.
		r.Set4, r.Set6 = r.DropSet4, r.DropSet6
		if match.Pretends(res.DropType, r.DropPretend) {
			r.Set4, r.Set6 = r.HoldSet4, r.HoldSet6
		}
		atomic.AddUint64(&i.stats.Dropped, 1)
	}
	atomic.AddUint64(&i.stats.Matched, 1)
	logx.Debugf("dns: %s matched %q (%s) -> policy %s", ans.Question, res.Rule, res.Name, r.Name)
	add := map[string][]string{}
	var keys []string
	var waits []*adding
	now := time.Now()
	client := dst.String()
	if dst.IsLoopback() {
		client = "router"
	}
	i.mu.Lock()
	if i.pending == nil {
		i.pending = map[string]*adding{}
	}
	for _, ip := range ans.IPs {
		set := r.Set4
		if ip.To4() == nil {
			set = r.Set6
		}
		if set != "" {
			i.record(Record{Set: set, Addr: ip.String(), Name: ans.Question, Matched: res.Name, Rule: res.Rule, Client: client, LastSeen: now})
		}
	}
	if i.names == nil || len(i.names) > 50000 {
		i.names = map[string]string{}
	}
	for _, ip := range ans.IPs {
		i.names[ip.String()] = ans.Question
	}
	mine := &adding{done: make(chan struct{})}
	for _, ip := range ans.IPs {
		set := r.Set4
		if ip.To4() == nil {
			set = r.Set6
		}
		if set == "" {
			continue
		}
		key := set + " " + ip.String()
		if a, ok := i.pending[key]; ok {
			// Another answer is adding it right now: release after it.
			waits = append(waits, a)
			continue
		}
		if i.CacheTTL > 0 && now.Before(i.cache[key]) {
			continue
		}
		i.cache[key] = now.Add(i.CacheTTL)
		i.pending[key] = mine
		keys = append(keys, key)
		add[set] = append(add[set], ip.String())
	}
	if len(i.cache) > 50000 {
		i.cache = map[string]time.Time{}
	}
	i.mu.Unlock()
	if len(add) == 0 && len(waits) == 0 {
		return nil
	}
	return func() error {
		var failed []string
		var errs []error
		for set, ips := range add {
			if err := i.IPSet.AddMany(set, ips); err != nil {
				atomic.AddUint64(&i.stats.Errors, 1)
				logx.Warnf("dns inspector: add to %s: %v", set, err)
				errs = append(errs, fmt.Errorf("add to %s: %w", set, err))
				for _, ip := range ips {
					failed = append(failed, set+" "+ip)
				}
				continue
			}
			atomic.AddUint64(&i.stats.Added, uint64(len(ips)))
		}
		if res.Drop && len(errs) < len(add) && i.Blocked != nil {
			i.Blocked()
		}
		i.mu.Lock()
		for _, k := range keys {
			delete(i.pending, k)
		}
		for _, k := range failed {
			delete(i.cache, k) // retry on the next answer
		}
		i.mu.Unlock()
		mine.err = errors.Join(errs...)
		close(mine.done)
		for _, a := range waits {
			select {
			case <-a.done:
				errs = append(errs, a.err)
			case <-time.After(time.Second):
				errs = append(errs, errAdding)
			}
		}
		return errors.Join(errs...)
	}
}

// Stop closes the queue.
func (i *Inspector) Stop() {
	i.mu.Lock()
	nf, cancel := i.nf, i.cancel
	i.nf, i.cancel = nil, nil
	i.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if nf != nil {
		nf.Close()
	}
}

// Query asks a resolver for A and AAAA records of name and returns the
// combined answer, including the CNAME chain (used by the domain tester).
func Query(server, name string, timeout time.Duration) (Answer, error) {
	return query(server, name, timeout, false)
}

// QueryTCP is Query over TCP.
func QueryTCP(server, name string, timeout time.Duration) (Answer, error) {
	return query(server, name, timeout, true)
}

func query(server, name string, timeout time.Duration, tcp bool) (Answer, error) {
	out := Answer{Question: clean(name)}
	fqdn, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil {
		return out, err
	}
	var lastErr error
	got := false
	for i, t := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		m := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: uint16(time.Now().UnixNano()) + uint16(i), RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: fqdn, Type: t, Class: dnsmessage.ClassINET}},
		}
		buf, err := m.Pack()
		if err != nil {
			return out, err
		}
		if tcp {
			resp, err := queryTCP(server, buf, timeout)
			if err != nil {
				lastErr = err
				continue
			}
			a, ok := ParseAnswer(resp)
			if !ok {
				continue
			}
			got = true
			out.merge(a)
			continue
		}
		c, err := net.DialTimeout("udp", server, timeout)
		if err != nil {
			return out, err
		}
		_ = c.SetDeadline(time.Now().Add(timeout))
		if _, err := c.Write(buf); err != nil {
			c.Close()
			lastErr = err
			continue
		}
		resp := make([]byte, 4096)
		n, err := c.Read(resp)
		c.Close()
		if err != nil {
			lastErr = err
			continue
		}
		a, ok := ParseAnswer(resp[:n])
		if !ok {
			continue
		}
		got = true
		out.merge(a)
	}
	if !got && lastErr != nil {
		return out, lastErr
	}
	if !got {
		return out, fmt.Errorf("no answer for %s", name)
	}
	return out, nil
}

// merge adds a's CNAME chain (without duplicates) and addresses to out.
func (out *Answer) merge(a Answer) {
	for _, cn := range a.Chain {
		dup := false
		for _, x := range out.Chain {
			dup = dup || x == cn
		}
		if !dup {
			out.Chain = append(out.Chain, cn)
		}
	}
	out.IPs = append(out.IPs, a.IPs...)
}

// recordConds hands the answer's addresses to every policy whose route:
// rules' if: atoms match its names.
func recordConds(rules []Rules, ans Answer) {
	var addrs []string
	for _, r := range rules {
		if r.Cond == nil || !r.Set.HasConds() {
			continue
		}
		names := []string{ans.Question}
		if r.FollowCNAME {
			names = append(names, ans.Chain...)
		}
		hits := r.Set.CondHits(names...)
		if len(hits) == 0 {
			continue
		}
		if addrs == nil {
			for _, ip := range ans.IPs {
				addrs = append(addrs, ip.String())
			}
		}
		r.Cond(addrs, hits)
	}
}
