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
}

// Config is what is decided by.
type Config struct {
	Policies []Policy // in order
	// Mask are the packet mark's bits that belong to policies; they are
	// cleared before a policy's mark is set.
	Mask uint32
	// Life is how long a lookup counts, no longer than in the firewall's sets
	// (0: always).
	Life time.Duration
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
}

// Decider decides. The zero Decider is off.
type Decider struct {
	cfg          atomic.Pointer[Config] // nil: off, or the settings are changing
	routed, left atomic.Uint64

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
}

// Stats returns the counts, nil when off.
func (d *Decider) Stats() *Stats {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.on {
		return nil
	}
	return &Stats{Since: d.since, Routed: d.routed.Load(), Left: d.left.Load()}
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

// policy is the one that takes a device's new connection, nil when that is
// left to the firewall's rules.
//
// It is the first in order, as in the firewall. Its drop: rules, and those of
// all other policies of the device, are in the firewall's filter table, which
// comes later and refuses what a policy routed too.
func (d *Decider) policy(c *Config, client netip.Addr, mac string, dst netip.Addr, udp bool) *Policy {
	d.mu.Lock()
	known := d.names[dst]
	d.mu.Unlock()
	var since time.Time
	if c.Life > 0 {
		since = time.Now().Add(-c.Life)
	}
	var buf [8]*Policy
	before := buf[:0] // those of the device that do not take it
	for i := range c.Policies {
		p := &c.Policies[i]
		if p.Rules == nil || dst.Is6() && p.NoIPv6 || !p.Devices.Covers(client, mac) {
			continue
		}
		if p.Remembers {
			return nil
		}
		routed, stop := p.takes(dst, known, since)
		switch {
		case stop:
			return nil
		case !routed:
			before = append(before, p)
			continue
		}
		if slices.ContainsFunc(before, func(b *Policy) bool { return b.Holds != nil && b.Holds(client, dst, udp) }) {
			return nil
		}
		return p
	}
	return nil
}

// decide returns the mark a queued packet goes on with; ok false: its own.
func (d *Decider) decide(raw []byte, mac string, mark uint32) (_ uint32, ok bool) {
	defer func() {
		if r := recover(); r != nil {
			logx.Errorf("decide: panic: %v", r)
			ok = false
		}
	}()
	c := d.cfg.Load()
	pk, parsed := packet.Parse(raw)
	if c == nil || !parsed || !pk.UDP && !pk.TCP {
		return 0, false
	}
	src, _ := netip.AddrFromSlice(pk.Src)
	dst, _ := netip.AddrFromSlice(pk.Dst)
	p := d.policy(c, src.Unmap(), mac, dst.Unmap(), pk.UDP)
	if p == nil {
		d.left.Add(1)
		return 0, false
	}
	d.routed.Add(1)
	return mark&^c.Mask | p.Mark, true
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
		if m, ok := d.decide(raw, mac, mark); ok {
			_ = nf.SetVerdictWithOption(*a.PacketID, nfqueue.NfAccept, nfqueue.WithMark(m))
		} else {
			_ = nf.SetVerdict(*a.PacketID, nfqueue.NfAccept)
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
