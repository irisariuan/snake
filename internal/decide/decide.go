// Package decide lets snake-core's decision code (shared/ruleset) choose the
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
// only here, so without this package such a rule does nothing.
package decide

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	nfqueue "github.com/florianl/go-nfqueue/v2"

	"github.com/irisariuan/snake-core/shared/extension"
	"github.com/irisariuan/snake-core/shared/extension/ask"
	"github.com/irisariuan/snake-core/shared/ruleset"
	"github.com/irisariuan/snake/internal/dnsinspect"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/packet"
)

// Policy is a policy that is on.
type Policy struct {
	ID      int
	Devices dnsinspect.Devices
	// Rules are nil for a policy that only takes connections apps send to it.
	Rules *ruleset.Rules
	// Whole: the policy has devices and no rules, so it takes all they do.
	Whole bool
	// QuestionOnly: rules go by the queried name, not by its CNAMEs.
	QuestionOnly bool
	// NoIPv6: the policy routes no IPv6.
	NoIPv6 bool
	// Remembers: some rules go by what happened before (session:, if:,
	// route:, drop[...]:). Those the router decides.
	Remembers bool
	// Mark is the policy's packet mark.
	Mark uint32
	// Holds reports whether the firewall gives the policy a connection for
	// another reason than Rules, or by a name not known here (nil: never).
	Holds func(client, dst netip.Addr, udp bool) bool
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
	Policies []Policy // in order
	// Mask are the packet mark's bits that belong to policies; they are
	// cleared before a policy's mark is set.
	Mask uint32
	// Life is how long a lookup counts, no longer than in the firewall's sets
	// (0: always).
	Life time.Duration
	// Ask is what an extension says about a connection (nil: they all fail).
	Ask func(name string, c extension.Connection) ruleset.Says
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
	routed, left, blocked atomic.Uint64
	asking                atomic.Int32 // connections that wait for an extension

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
	d.cfg.Store(c)
}

// Pause leaves every connection to the firewall's rules until Configure.
func (d *Decider) Pause() { d.cfg.Store(nil) }

// Stop closes the queue and forgets everything.
func (d *Decider) Stop() {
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

// takes: the policy's rules route a connection to dst, by the address alone or
// by one of the names it was looked up by after since. A drop: rule for any of
// them leaves it to the firewall, which refuses it.
func (p *Policy) takes(dst netip.Addr, known []lookup, since time.Time) (routed, stop bool) {
	if p.Whole {
		return true, false
	}
	ask := func(names []string) {
		a := ruleset.Match(p.ID, []*ruleset.Rules{p.Rules}, ruleset.Flow{Names: names, Dst: dst, NoSteps: true})
		// Where a redirect: rule leads is the firewall's to do as well.
		stop = stop || a.What == ruleset.Drop || a.To != ""
		routed = routed || a.What == ruleset.Route
	}
	ask(nil)
	for _, l := range known {
		if stop {
			break
		}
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
			a = ruleset.Match(p.ID, []*ruleset.Rules{p.Rules}, ruleset.Flow{Names: names, Dst: f.dst, Extensions: said})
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
		}, c.Ask))
		return a
	}
}

// policy says which policy takes a device's new connection, if one does.
//
// It is the first in order, as in the firewall. Its drop: rules, and those of
// all other policies of the device, are in the firewall's filter table, which
// comes later and refuses what a policy routed too.
//
// An extension is asked when no other rule of its policy decides. If it gives
// no answer the connection goes the more protected of the two possible ways.
func (d *Decider) policy(c *Config, f flow, ask says) way {
	d.mu.Lock()
	known := d.names[f.dst]
	d.mu.Unlock()
	var since time.Time
	if c.Life > 0 {
		since = time.Now().Add(-c.Life)
	}
	var buf [8]*Policy
	before := buf[:0] // those of the device that do not take it
	held := func() bool {
		return slices.ContainsFunc(before, func(b *Policy) bool { return b.Holds != nil && b.Holds(f.client, f.dst, f.udp) })
	}
	var perhaps *Policy // the best that would take it if an extension had not failed
	for i := range c.Policies {
		p := &c.Policies[i]
		if p.Rules == nil || f.dst.Is6() && p.NoIPv6 || !p.Devices.Covers(f.client, f.mac) {
			continue
		}
		if p.Remembers {
			return perhaps.or(nil, Tunnel)
		}
		routed, stop := p.takes(f.dst, known, since)
		if stop {
			return way{}
		}
		if !routed && !p.Whole && len(p.Rules.Extensions()) > 0 {
			if ask == nil {
				return way{asks: true}
			}
			switch a := ask(p, p.names(known, since)); {
			case a.What == ruleset.Drop:
				return way{block: true}
			case a.What == ruleset.Route:
				routed = true
			case a.Unsure != "" && (perhaps == nil || p.Guard > perhaps.Guard) && !held():
				perhaps = p
			}
		}
		if !routed {
			before = append(before, p)
			continue
		}
		if held() {
			return perhaps.or(nil, Tunnel)
		}
		return perhaps.or(p, p.Guard)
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
// as an extension gets to know them.
func (p *Policy) names(known []lookup, since time.Time) (all []string) {
	for _, l := range slices.Backward(known) {
		if l.at.Before(since) {
			continue
		}
		names := l.names
		if p.QuestionOnly {
			names = names[:1]
		}
		for _, n := range names {
			if !slices.Contains(all, n) {
				all = append(all, n)
			}
		}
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

// asksMax is how many connections wait for extensions at the same time. More of
// them count as if the extensions had failed.
const asksMax = 256

// decide says what becomes of a queued packet. It does not wait.
func (d *Decider) decide(raw []byte, mac string, mark uint32) (v verdict) {
	defer caught(&v)
	c := d.cfg.Load()
	pk, parsed := packet.Parse(raw)
	if c == nil || !parsed || !pk.UDP && !pk.TCP {
		return verdict{own: true}
	}
	src, _ := netip.AddrFromSlice(pk.Src)
	dst, _ := netip.AddrFromSlice(pk.Dst)
	f := flow{client: src.Unmap(), mac: mac, dst: dst.Unmap(), port: pk.DstPort, udp: pk.UDP}
	w := d.policy(c, f, nil)
	if !w.asks {
		return d.verdict(c, w, mark)
	}
	if d.asking.Add(1) > asksMax {
		d.asking.Add(-1)
		none := *c
		none.Ask = nil
		return d.verdict(c, d.policy(c, f, none.asker(f)), mark)
	}
	return verdict{ask: func() (v verdict) {
		defer d.asking.Add(-1)
		defer caught(&v)
		w := d.policy(c, f, c.asker(f))
		if d.cfg.Load() != c { // the marks may mean something else by now
			return verdict{own: true}
		}
		return d.verdict(c, w, mark)
	}}
}

func caught(v *verdict) {
	if r := recover(); r != nil {
		logx.Errorf("decide: panic: %v", r)
		*v = verdict{own: true}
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
		say := func(v verdict) {
			switch {
			case v.drop:
				_ = nf.SetVerdict(id, nfqueue.NfDrop)
			case v.own:
				_ = nf.SetVerdict(id, nfqueue.NfAccept)
			default:
				_ = nf.SetVerdictWithOption(id, nfqueue.NfAccept, nfqueue.WithMark(v.mark))
			}
		}
		if v := d.decide(raw, mac, mark); v.ask != nil {
			go func() { say(v.ask()) }() // the others do not wait for a script
		} else {
			say(v)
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
