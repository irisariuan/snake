// Package decide lets snake-core's decision code (shared/decide) choose the
// policy of new connections (the decide experiment). The kernel still carries
// them.
//
// The first packets of the devices' connections are queued from the raw table.
// A packet snake-core routes goes on with its policy's mark, which the
// firewall saves for the connection. Every other packet goes on as it came, and
// the firewall's own rules decide: so do they when the queue is full, when the
// daemon is down, and while settings change. What they would send into a
// tunnel or refuse therefore never goes out directly because of this package.
//
// The firewall goes by sets of addresses, which do not know names. To decide
// the same, a policy takes an address if its rules route the address alone, or
// it under any name a device looked it up by (see policy).
//
// The firewall cannot ask extensions (extension: rules). What they say counts
// only here, so for the devices of a policy that has some, "as it came" could
// mean a way that a script would not have allowed. Their connections wait while
// the settings change, and come here from the other queues too (see After). Only
// when the queue is full or the daemon is down nobody asks.
package decide

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	nfqueue "github.com/florianl/go-nfqueue/v2"

	shared "github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-core/shared/extension"
	"github.com/irisariuan/snake-core/shared/extension/ask"
	"github.com/irisariuan/snake-hiss/ruleset"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/packet"
)

// Policy is a policy that is on.
type Policy struct {
	ID int
	// Rules are nil for a policy that only takes connections apps send to it.
	Rules *ruleset.Rules
	// Scripts are the extension: rules among them with the names left out
	// (nil: Rules has no rules that remember).
	Scripts *ruleset.Rules
	// Whole: the policy has devices and no rules but drop: ones, so it takes
	// all they do. (With only ! rules it takes nothing here, unlike in the apps.)
	Whole bool
	// QuestionOnly: rules go by the queried name, not by its CNAMEs.
	QuestionOnly bool
	// NoIPv6: the policy routes no IPv6.
	NoIPv6 bool
	// Remembers: some rules go by what happened before (session:, if:,
	// route:, drop[...]:). Those the router decides: what the policy takes by
	// them, Holds reports.
	Remembers bool
	// Mark is the policy's packet mark.
	Mark uint32
	// Holds reports whether the firewall gives the policy a connection for
	// another reason than Rules, or by a name not known here (nil: never).
	Holds func(client netip.Addr, mac string, dst netip.Addr, udp bool) bool
	// Guard is how well the policy protects what it takes now.
	Guard Guard
}

// Guard compares policies when an extension gave no answer.
type Guard int

const (
	Open     Guard = iota // no tunnel works, and it lets connections out without
	Tunnel                // through a tunnel
	KeptBack              // that, or not at all (kill switch)
)

// Config is what is decided by.
type Config struct {
	Policies []Policy
	// Candidates are the policies for a device (mac "" if unknown) by
	// snake-core, in the order in which they decide. One that is not in
	// Policies does not count.
	Candidates func(client netip.Addr, mac string) []shared.Candidate
	// Mask are the packet mark's bits that belong to policies; they are
	// cleared before a policy's mark is set.
	Mask uint32
	// Life is how long a lookup counts, no longer than in the firewall's sets
	// (0: always).
	Life time.Duration
	// Only: just connections that extensions could be asked about are decided,
	// as it is not known which firewall rules are in force.
	Only bool
	// Not reports connections that are not decided here, which the firewall
	// tells apart by itself except for those of other queues (see After). raw is
	// the packet.
	Not func(client, dst netip.Addr, raw []byte) bool
	// Ask is what an extension says about a connection (nil: they all fail).
	Ask ask.Asker
	// Device names a device for them (nil: they get its address).
	Device func(client netip.Addr, mac string) string
}

const (
	maxAddrs = 16384 // addresses with names
	perAddr  = 8     // names of one
	perReply = 32    // addresses kept of one answer
)

// lookup is a queried name with its CNAMEs.
type lookup struct {
	names []string
	at    time.Time
}

// Stats are the counts since the experiment was turned on.
type Stats struct {
	Since time.Time `json:"since"`
	// Routed connections were given a policy by snake-core, Left ones were
	// left to the firewall's rules: snake-core routes them nowhere, or it
	// cannot tell. UDP flows count once for each packet before the first
	// answer.
	Routed uint64 `json:"routed"`
	Left   uint64 `json:"left"`
	// Blocked connections were stopped by an extension.
	Blocked uint64 `json:"blocked,omitempty"`
}

// Decider decides. The zero Decider is off.
type Decider struct {
	cfg                   atomic.Pointer[Config] // nil: off, or the settings are changing
	last                  atomic.Pointer[Config] // the latest, also while they change
	routed, left, blocked atomic.Uint64

	amu    sync.Mutex
	asking map[string]int // connections that wait for an extension, by device
	waits  int            // all of them

	mu    sync.Mutex
	on    bool
	since time.Time
	names map[netip.Addr][]lookup
	life  time.Duration // of the latest Config

	qmu    sync.Mutex
	nf     *nfqueue.Nfqueue
	cancel context.CancelFunc
	queue  uint16
}

// Configure takes the settings now in force and ends a Pause.
func (d *Decider) Configure(c *Config) {
	d.mu.Lock()
	if !d.on {
		d.on, d.since, d.names = true, time.Now(), map[netip.Addr][]lookup{}
	}
	if d.life != c.Life { // the firewall's sets start empty then
		clear(d.names)
		d.life = c.Life
	}
	d.mu.Unlock()
	d.last.Store(c)
	d.cfg.Store(c)
}

// InForce are the settings that connections are decided by, nil for none.
func (d *Decider) InForce() *Config { return d.cfg.Load() }

// Pause leaves connections to the firewall's rules until Configure, but for
// those that extensions could be asked about: they wait.
func (d *Decider) Pause() { d.cfg.Store(nil) }

// AsksNobody: the settings that change now, or could not be put in force, have
// no extensions, so no connection waits for them during this Pause.
func (d *Decider) AsksNobody() { d.last.Store(d.cfg.Load()) }

// Stop closes the queue and forgets everything.
func (d *Decider) Stop() {
	d.last.Store(nil)
	d.Pause()
	d.close()
	d.mu.Lock()
	d.on, d.names = false, nil
	d.mu.Unlock()
	d.routed.Store(0)
	d.left.Store(0)
	d.blocked.Store(0)
}

// Stats returns the counts, nil when off.
func (d *Decider) Stats() *Stats {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.on {
		return nil
	}
	return &Stats{Since: d.since, Routed: d.routed.Load(), Left: d.left.Load(), Blocked: d.blocked.Load()}
}

// Answer notes the addresses a device was answered for names: the queried
// name, then its CNAMEs. The answer waits for it.
func (d *Decider) Answer(names []string, addrs []net.IP) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.on {
		return
	}
	now := time.Now()
	for _, ip := range addrs[:min(len(addrs), perReply)] {
		a, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		a = a.Unmap()
		// A new list each time: Policy reads the old one without the lock.
		l := make([]lookup, 0, perAddr)
		for _, x := range d.names[a] {
			if !slices.Equal(x.names, names) {
				l = append(l, x)
			}
		}
		if len(l) == perAddr {
			l = slices.Delete(l, 0, 1)
		}
		d.names[a] = append(l, lookup{names, now})
	}
	if len(d.names) <= maxAddrs {
		return
	}
	// The quarter not looked up for longest goes.
	at := make([]time.Time, 0, len(d.names))
	for _, l := range d.names {
		at = append(at, l[len(l)-1].at)
	}
	slices.SortFunc(at, time.Time.Compare)
	until := at[len(at)-maxAddrs*3/4]
	for a, l := range d.names {
		if l[len(l)-1].at.Before(until) {
			delete(d.names, a)
		}
	}
}

// Forget drops the names of addresses, of all when addrs is nil: they were
// taken out of the firewall's sets, which decide until the next lookup.
func (d *Decider) Forget(addrs []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if addrs == nil {
		clear(d.names)
	}
	for _, s := range addrs {
		if a, err := netip.ParseAddr(s); err == nil {
			delete(d.names, a.Unmap())
		}
	}
}

// candidate is a policy that counts for the device of a connection.
type candidate struct {
	*Policy
	by shared.Candidate
}

// candidates are the policies that count for f, in order.
func (c *Config) candidates(f flow) []candidate {
	list := c.Candidates(f.client, f.mac)
	out := make([]candidate, 0, len(list))
	for _, x := range list {
		i := slices.IndexFunc(c.Policies, func(p Policy) bool { return p.ID == x.ID })
		if i < 0 || c.Policies[i].Rules == nil || f.dst.Is6() && c.Policies[i].NoIPv6 {
			continue
		}
		out = append(out, candidate{&c.Policies[i], x})
	}
	return out
}

// takes: the policy routes a connection to dst, by the address alone or
// by one of the names it was looked up by after since. A drop: rule for any of
// them leaves it to the firewall, which refuses it.
func (p candidate) takes(dst netip.Addr, known []lookup, since time.Time) (routed, stop bool) {
	ask := func(names []string) {
		a := p.by.Takes(shared.Flow{Names: names, Dst: dst, NoSteps: true})
		if a.What == ruleset.Route && !p.Whole && !p.Rules.Routes() {
			return // all of the device, as it has only ! rules: see Whole
		}
		// Where a redirect: rule leads is the firewall's to do as well.
		stop = stop || a.What == ruleset.Drop || a.To != ""
		routed = routed || a.What == ruleset.Route
	}
	ask(nil)
	for _, l := range known {
		if l.at.Before(since) {
			continue
		}
		names := l.names
		if p.QuestionOnly {
			names = names[:1]
		}
		ask(names)
	}
	return routed, stop
}

// flow is a device's new connection.
type flow struct {
	client netip.Addr
	mac    string
	dst    netip.Addr
	port   uint16
	udp    bool
}

// device tells the devices apart: one has several IPv6 addresses.
func (f flow) device() string { return cmp.Or(f.mac, f.client.String()) }

// way is how a connection goes on.
type way struct {
	p     *Policy // the one that takes it; nil: the firewall's rules say
	block bool    // an extension stops it
	asks  bool    // that is only known once an extension was asked
}

// says asks the extensions of a policy's rules about f, which no other rule of
// the policy decides. nil: they are not asked now.
type says func(p *Policy, names []string) ruleset.Answer

// asker asks the extensions that c names, for one connection.
func (c *Config) asker(f flow) says {
	var began time.Time
	return func(p *Policy, names []string) (a ruleset.Answer) {
		look := func(said *ruleset.Said) {
			rules := p.Scripts
			if rules == nil {
				rules = p.Rules
			}
			a = ruleset.Match(p.ID, []*ruleset.Rules{rules}, ruleset.Flow{Names: names, Dst: f.dst, Extensions: said})
		}
		if began.IsZero() {
			began = time.Now()
		}
		if c.Ask == nil || time.Since(began) > ask.Time {
			look(nil)
			return a
		}
		look(ask.All(look, func() extension.Connection {
			x := extension.Connection{Names: names, Address: f.dst.String(), Port: int(f.port), Protocol: "tcp", Device: f.client.String()}
			if f.udp {
				x.Protocol = "udp"
			}
			if c.Device != nil {
				if n := c.Device(f.client, f.mac); n != "" {
					x.Device = n
				}
			}
			return x
		}, c.Ask, nil)) // no triggers: a policy's rules on the router have none (convert.ForRouter)
		return a
	}
}

// asks reports whether the policy, one that counts for a connection, asks
// extensions about it.
func (p candidate) asks() bool { return !p.Whole && len(p.Rules.Extensions()) > 0 }

// asks reports whether extensions could be asked about f.
func (c *Config) asks(f flow) bool { return slices.ContainsFunc(c.candidates(f), candidate.asks) }

// policy says which policy takes a device's new connection, if one does.
//
// It is the first in order, as in the firewall. Its drop: rules, and those of
// all other policies of the device, are in the firewall's filter table, which
// comes later and refuses what a policy routed too.
//
// An extension is asked when no other rule of its policy decides, and no
// earlier policy has the connection. If it gives no answer the connection goes
// the more protected of the two possible ways.
func (d *Decider) policy(c *Config, f flow, ask says) way {
	d.mu.Lock()
	known := d.names[f.dst]
	d.mu.Unlock()
	var since time.Time
	if c.Life > 0 {
		since = time.Now().Add(-c.Life)
	}
	var buf [8]*Policy
	before := buf[:0] // those of the device whose rules do not take it
	held := func() *Policy {
		for _, b := range before {
			if b.Holds != nil && b.Holds(f.client, f.mac, f.dst, f.udp) {
				return b
			}
		}
		return nil
	}
	remembers := false  // a policy up to this one does
	stopped := false    // one of them leaves it to the firewall
	var perhaps *Policy // the best that would take it if an extension had not failed
	list := c.candidates(f)
	for i, x := range list {
		p := x.Policy
		if p.Remembers && !remembers {
			remembers = true
			if perhaps == nil && !slices.ContainsFunc(list[i:], candidate.asks) {
				return way{}
			}
		}
		routed, stop := x.takes(f.dst, known, since)
		if stop && perhaps == nil {
			return way{}
		}
		// The firewall may only refuse it from the next lookup on: what would
		// it do until then?
		stopped = stopped || stop
		if p.Remembers && !p.Whole {
			// Its rules may name what it does not remember for this device:
			// only the firewall's own sets and sessions say what it takes.
			before, routed = append(before, p), false
			if b := held(); b != nil {
				return perhaps.or(nil, b.Guard)
			}
		}
		if routed {
			switch b := held(); {
			case b != nil:
				return perhaps.or(nil, b.Guard)
			case remembers || stopped:
				return perhaps.or(nil, p.Guard)
			}
			return perhaps.or(p, p.Guard)
		}
		if !p.Remembers {
			before = append(before, p)
		}
		if stopped || !x.asks() {
			continue
		}
		if ask == nil {
			return way{asks: true}
		}
		if b := held(); b != nil { // also p itself
			return perhaps.or(nil, b.Guard)
		}
		switch a := ask(p, p.names(known, since)); {
		case a.What == ruleset.Drop:
			return way{block: true}
		case a.What == ruleset.Route:
			return perhaps.or(p, p.Guard)
		case a.Unsure != "" && (perhaps == nil || p.Guard > perhaps.Guard):
			perhaps = p
		}
	}
	if perhaps == nil {
		return way{}
	}
	if b := held(); b != nil {
		return perhaps.or(nil, b.Guard)
	}
	return perhaps.or(nil, Open)
}

// or is the way of p, whose extension gave no answer (nil: there is none), if
// that is more protected than the way to other, which has the guard g.
func (p *Policy) or(other *Policy, g Guard) way {
	if p != nil && p.Guard > g {
		return way{p: p}
	}
	return way{p: other}
}

// names are all that an address was looked up by after since, the latest first,
// as an extension gets to know them: without the lookups that the policy leaves
// out, which may be another device's, unless it leaves out all of them.
func (p *Policy) names(known []lookup, since time.Time) (all []string) {
	var out []string
	for _, l := range slices.Backward(known) {
		if l.at.Before(since) {
			continue
		}
		names := l.names
		if p.QuestionOnly {
			names = names[:1]
		}
		to := &all
		if p.Scripts != nil && ruleset.Match(p.ID, []*ruleset.Rules{p.Scripts}, ruleset.Flow{Names: names, NoSteps: true}).What == ruleset.Leave {
			to = &out
		}
		for _, n := range names {
			if !slices.Contains(*to, n) {
				*to = append(*to, n)
			}
		}
	}
	if len(all) == 0 {
		return out
	}
	return all
}

// verdict is what becomes of a queued packet.
type verdict struct {
	mark uint32 // it goes on with this one, if own is false
	own  bool   // it goes on as it came
	drop bool
	// ask: the extensions are to be asked, which takes time.
	ask func() verdict
}

const (
	// asksMax is how many connections wait for extensions at the same time. More
	// of them count as if the extensions had failed.
	asksMax = 256
	// asksEach is how many of them may be one device's.
	asksEach = 128
	// changes is how long a connection waits for settings that change. Then it
	// is dropped; programs send the first packet again.
	changes = 3 * time.Second
)

// decide says what becomes of a queued packet. It does not wait.
func (d *Decider) decide(raw []byte, mac string, mark uint32) (v verdict) {
	defer caught(&v, verdict{own: true})
	f, ok := flowOf(raw, mac)
	if !ok {
		return verdict{own: true}
	}
	c := d.cfg.Load()
	if c == nil {
		if c = d.last.Load(); c == nil || !c.asks(f) {
			return verdict{own: true}
		}
		if !d.enter(f) {
			return verdict{drop: true}
		}
		return verdict{ask: func() verdict { return d.wait(f, mark) }}
	}
	if c.Only && !c.asks(f) {
		return verdict{own: true}
	}
	w := d.policy(c, f, nil)
	if !w.asks {
		return d.verdict(c, w, mark)
	}
	if !d.enter(f) {
		none := *c
		none.Ask = nil
		return d.verdict(c, d.policy(c, f, none.asker(f)), mark)
	}
	return verdict{ask: func() verdict { return d.wait(f, mark) }}
}

// enter counts a connection that waits, unless there are too many.
func (d *Decider) enter(f flow) bool {
	client := f.device()
	d.amu.Lock()
	defer d.amu.Unlock()
	if d.waits >= asksMax || d.asking[client] >= asksEach {
		return false
	}
	if d.asking == nil {
		d.asking = map[string]int{}
	}
	d.waits++
	d.asking[client]++
	return true
}

func (d *Decider) leave(f flow) {
	client := f.device()
	d.amu.Lock()
	defer d.amu.Unlock()
	d.waits--
	if d.asking[client]--; d.asking[client] == 0 {
		delete(d.asking, client)
	}
}

func flowOf(raw []byte, mac string) (f flow, ok bool) {
	pk, ok := packet.Parse(raw)
	if !ok || !pk.UDP && !pk.TCP {
		return f, false
	}
	src, _ := netip.AddrFromSlice(pk.Src)
	dst, _ := netip.AddrFromSlice(pk.Dst)
	return flow{client: src.Unmap(), mac: mac, dst: dst.Unmap(), port: pk.DstPort, udp: pk.UDP}, true
}

// wait asks the extensions about f, by the settings in force once they answered:
// before, a mark may mean something else.
func (d *Decider) wait(f flow, mark uint32) (v verdict) {
	defer d.leave(f)
	defer caught(&v, verdict{drop: true})
	for until := time.Now().Add(changes); time.Now().Before(until); {
		c := d.cfg.Load()
		if c == nil {
			if d.last.Load() == nil {
				return verdict{own: true} // turned off
			}
			time.Sleep(20 * time.Millisecond)
			continue
		}
		if c.Only && !c.asks(f) {
			return verdict{own: true}
		}
		if w := d.policy(c, f, c.asker(f)); d.cfg.Load() == c {
			return d.verdict(c, w, mark)
		}
	}
	return verdict{drop: true}
}

func caught(v *verdict, to verdict) {
	if r := recover(); r != nil {
		logx.Errorf("decide: panic: %v", r)
		*v = to
	}
}

// After hands packets that another queue lets go on to the Decider, as its own
// queue does not get them: a verdict ends the raw table. The zero After (or one
// without D) does nothing.
type After struct {
	D *Decider
	m sync.Map // packet id -> func() verdict
}

// not is Config.Not, for a few at the same time: it may start a program.
func (a *After) not(c *Config, f flow, raw []byte) bool {
	looking <- struct{}{}
	defer func() { <-looking }()
	return c.Not(f.client, f.dst, raw)
}

var looking = make(chan struct{}, 4)

// Note is called with each packet of the other queue before its verdict.
func (a *After) Note(id uint32, raw []byte, mac string, mark uint32) {
	if a.D == nil {
		return
	}
	c := a.D.last.Load()
	if c == nil {
		return
	}
	f, ok := flowOf(raw, mac)
	if !ok || f.port == 53 || !c.asks(f) {
		return
	}
	raw = slices.Clone(raw[:min(len(raw), 256)])
	a.m.Store(id, func() (v verdict) {
		defer caught(&v, verdict{drop: true})
		if c.Not != nil && a.not(c, f, raw) {
			return verdict{own: true}
		}
		v = a.D.decide(raw, mac, mark)
		if v.ask != nil {
			v = v.ask()
		}
		return v
	})
}

// Drop is called when the other queue drops the packet, or gives it a mark.
func (a *After) Drop(id uint32) { a.m.Delete(id) }

// Accept is called when the other queue lets the packet go on. It reports
// whether the packet gets its verdict here.
func (a *After) Accept(id uint32, nf *nfqueue.Nfqueue) bool {
	next, ok := a.m.LoadAndDelete(id)
	if ok {
		go func() { say(nf, id, next.(func() verdict)()) }()
	}
	return ok
}

func say(nf *nfqueue.Nfqueue, id uint32, v verdict) {
	switch {
	case v.drop:
		_ = nf.SetVerdict(id, nfqueue.NfDrop)
	case v.own:
		_ = nf.SetVerdict(id, nfqueue.NfAccept)
	default:
		_ = nf.SetVerdictWithOption(id, nfqueue.NfAccept, nfqueue.WithMark(v.mark))
	}
}

func (d *Decider) verdict(c *Config, w way, mark uint32) verdict {
	switch {
	case w.block:
		d.blocked.Add(1)
		return verdict{drop: true}
	case w.p == nil:
		d.left.Add(1)
		return verdict{own: true}
	}
	d.routed.Add(1)
	return verdict{mark: mark&^c.Mask | w.p.Mark}
}

// Start opens the queue (no-op if already open on the same number).
func (d *Decider) Start(queue uint16) error {
	d.qmu.Lock()
	same := d.nf != nil && d.queue == queue
	d.qmu.Unlock()
	if same {
		return nil
	}
	d.close()
	nf, err := nfqueue.Open(&nfqueue.Config{
		NfQueue:      queue,
		MaxPacketLen: 256, // the headers are enough
		MaxQueueLen:  4096,
		Copymode:     nfqueue.NfQnlCopyPacket,
		WriteTimeout: 100 * time.Millisecond,
		Flags:        nfqueue.NfQaCfgFlagFailOpen,
	})
	if err != nil {
		return fmt.Errorf("decide nfqueue %d: %w", queue, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	fn := func(a nfqueue.Attribute) int {
		if a.PacketID == nil {
			return 0
		}
		var raw []byte
		if a.Payload != nil {
			raw = *a.Payload
		}
		mac := ""
		if a.HwAddr != nil && len(*a.HwAddr) == 6 {
			mac = net.HardwareAddr(*a.HwAddr).String()
		}
		var mark uint32
		if a.Mark != nil {
			mark = *a.Mark
		}
		id := *a.PacketID
		if v := d.decide(raw, mac, mark); v.ask != nil {
			go func() { say(nf, id, v.ask()) }() // the others do not wait for a script
		} else {
			say(nf, id, v)
		}
		return 0
	}
	errFn := func(e error) int {
		if ctx.Err() != nil {
			return 1
		}
		logx.Debugf("decide nfqueue: %v", e)
		return 0
	}
	if err := nf.RegisterWithErrorFunc(ctx, fn, errFn); err != nil {
		cancel()
		nf.Close()
		return fmt.Errorf("decide nfqueue %d register: %w", queue, err)
	}
	d.qmu.Lock()
	d.nf, d.queue, d.cancel = nf, queue, func() { cancel(); nf.Close() }
	d.qmu.Unlock()
	logx.Infof("snake-core decides new connections on nfqueue %d", queue)
	return nil
}

func (d *Decider) close() {
	d.qmu.Lock()
	cancel := d.cancel
	d.nf, d.cancel = nil, nil
	d.qmu.Unlock()
	if cancel != nil {
		cancel()
	}
}
