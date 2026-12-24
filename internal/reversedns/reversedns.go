// Package reversedns finds the reverse DNS names of the addresses devices
// connect to without having looked them up, for rules with
// matchreversedns=1.
//
// The first packets of the devices' connections are queued from the raw
// table, before connection tracking. A packet to an address no device was
// given by a lookup is held while the address's own name is looked up, and
// released once the matching rule's session is installed, so that the
// policy routes the connection from its first packet.
//
// The question names the address, so it goes only through the tunnel of a
// policy that has such a rule, never directly. Without an answer in time the
// connection goes on as without the rule; the next one finds the name.
//
// The queue is fail-open: with the daemon down, connections go on as if the
// option were not set.
package reversedns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	nfqueue "github.com/florianl/go-nfqueue/v2"

	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake-core/shared/rdns"
	"github.com/irisariuan/snake/internal/decide"
	"github.com/irisariuan/snake/internal/dnsinspect"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/packet"
)

const (
	maxFlows  = 1024 // connections held at once
	perClient = 128  // of one device
	maxHeld   = 16   // packets held of one
	// doneLife is how long a decided connection is remembered, for its
	// packets that come before the first reply.
	doneLife = 30 * time.Second
	maxDone  = 8192
	// maxSeen bounds the addresses known to have been asked about, and the
	// flows in went.
	maxSeen = 16384
	// wentLife is how long a flow in went stays there after its last packet
	// that came here (one in netfilter.QUICFlowTimeout seconds at least).
	wentLife = 5 * time.Minute
)

// Policy is a policy with a matchreversedns=1 rule.
type Policy struct {
	ID   int
	Name string
	Set  *match.Set
	dnsinspect.Devices
	// NoIPv6: the policy leaves IPv6 alone.
	NoIPv6 bool
	// Ask sends a question through the policy's tunnel; nil: it has none now.
	Ask rdns.Ask
	// Encrypted: Ask keeps the question from who runs the tunnel's exit.
	Encrypted bool
	// Ready reports whether Ask can be used by now (nil: always).
	Ready func() bool
}

func (p *Policy) canAsk() bool { return p.Ask != nil && (p.Ready == nil || p.Ready()) }

// Config is what the queue goes by.
type Config struct {
	Policies []Policy
	// Named4 and Named6 are the devices whose HTTPS over IPv4 and IPv6 is
	// read for its server name, which says more than the address: port 443
	// is left to that.
	Named4, Named6 []dnsinspect.Devices
	// Local reports whether an address is in a network of this router
	// (IPv6 networks have public addresses); nil: none is.
	Local func(netip.Addr) bool
	// Answered reports whether an address was in the answer to a lookup.
	Answered func(netip.Addr) bool
	// Refuses reports whether nobody may be asked about a name for a device
	// (blockdns=1).
	Refuses func(client netip.Addr, mac, name string) bool
	// Decided reports whether a policy has a session of the device for the
	// address, so that there is nothing to find out.
	Decided func(policy int, client, addr string) bool
	// Matched starts the sessions for a policy's rules that take one of the
	// names, and reports whether there are any.
	Matched func(policy int, client, addr string, names []string) (bool, error)
}

// Flow is a connection from a device.
type Flow struct {
	UDP      bool
	Src, Dst netip.AddrPort
}

// Verdict lets a queued packet go on, or drops it.
type Verdict func(id uint32, accept bool)

// flow is a connection that is held.
type flow struct {
	held []heldPacket
}

// heldPacket is a packet that waits. verdict belongs to the queue it came
// from, which may have been closed and opened again since.
type heldPacket struct {
	id      uint32
	verdict Verdict
}

// Queue runs the queue. The zero value is ready.
type Queue struct {
	cfg atomic.Pointer[Config]
	// Decider gets the packets that go on; set before Start.
	Decider *decide.Decider
	cache   rdns.Cache

	mu     sync.Mutex
	nf     *nfqueue.Nfqueue
	cancel context.CancelFunc
	queue  uint16

	fmu     sync.Mutex
	flows   map[Flow]*flow
	clients map[netip.Addr]int
	done    map[Flow]time.Time
	seen    map[netip.Addr]bool
	// went are UDP flows that went on without a lookup, until when that
	// counts: they have their route, holding them later would only stop them
	// for a moment.
	went map[Flow]time.Time
}

// Running reports whether the queue is open.
func (q *Queue) Running() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.nf != nil
}

// Configure swaps the policies without reopening the queue.
func (q *Queue) Configure(c Config) { q.cfg.Store(&c) }

// device is who a connection is from.
type device struct {
	addr netip.Addr
	mac  string
}

// policies are those whose rules could take a connection of the device to
// dst by a reverse DNS name.
func (c *Config) policies(d device, dst netip.AddrPort) []*Policy {
	if !rdns.Public(dst.Addr()) || c.Answered(dst.Addr()) {
		return nil
	}
	if c.Local != nil && c.Local(dst.Addr()) {
		return nil
	}
	named := c.Named4
	if dst.Addr().Is6() {
		named = c.Named6
	}
	if dst.Port() == 443 && slices.ContainsFunc(named, func(n dnsinspect.Devices) bool { return n.Covers(d.addr, d.mac) }) {
		return nil
	}
	var out []*Policy
	for i := range c.Policies {
		p := &c.Policies[i]
		if dst.Addr().Is6() && p.NoIPv6 || !p.Covers(d.addr, d.mac) {
			continue
		}
		if c.Decided(p.ID, d.addr.String(), dst.Addr().String()) {
			return nil
		}
		out = append(out, p)
	}
	return out
}

// lookup asks for the names of an address through the first policy's tunnel
// that gets an answer. After one with encrypted DNS the question does not go
// out in the open for another.
func (c *Config) lookup(ctx context.Context, pols []*Policy, a netip.Addr, skip func(string) bool) (rdns.Found, error) {
	err, encrypted := rdns.ErrNoWay, false
	for _, p := range pols {
		if p.Ask == nil || encrypted && !p.Encrypted {
			continue
		}
		encrypted = encrypted || p.Encrypted
		if !p.canAsk() {
			continue
		}
		found, e := rdns.Lookup(ctx, a, p.Ask, skip)
		if e == nil {
			return found, nil
		}
		err = e
	}
	return rdns.Found{}, err
}

// decide finds the names of a connection's address and starts the session of
// the first policy with a rule for them.
func (q *Queue) decide(ctx context.Context, c *Config, d device, dst netip.Addr, pols []*Policy) {
	skip := func(name string) bool { return c.Refuses(d.addr, d.mac, name) }
	names := q.cache.Names(ctx, dst, skip, func(ctx context.Context) (rdns.Found, error) {
		found, err := c.lookup(ctx, pols, dst, skip)
		if !errors.Is(err, rdns.ErrNoWay) {
			q.note(dst)
		}
		return found, err
	})
	if len(names) == 0 {
		return
	}
	for _, p := range pols {
		if p.Set.Excludes(names...) || len(match.ReverseSteps(p.Set.Steps, names...)) == 0 {
			continue
		}
		ok, err := c.Matched(p.ID, d.addr.String(), dst.String(), names)
		if err != nil {
			logx.Warnf("reverse dns: %v", err)
		}
		if ok {
			logx.Debugf("reverse dns: %s is %s, for a rule of policy %s", dst, names[0], p.Name)
			return
		}
	}
}

// note remembers that an address was asked about: a connection to it is not
// held again, also when what was found is old. (A flow that goes on after its
// entry in the flow set ended would stop for the time of a lookup.)
func (q *Queue) note(a netip.Addr) {
	q.fmu.Lock()
	defer q.fmu.Unlock()
	if q.seen == nil || len(q.seen) >= maxSeen {
		q.seen = map[netip.Addr]bool{}
	}
	q.seen[a] = true
}

// SetRunning says which UDP flows had a reply when the queue was opened: they
// keep their route.
func (q *Queue) SetRunning(flows []Flow) {
	q.fmu.Lock()
	defer q.fmu.Unlock()
	for _, k := range flows {
		q.goesOnLocked(k)
	}
}

// goesOnLocked puts a flow in went; q.fmu must be held.
func (q *Queue) goesOnLocked(k Flow) {
	if !k.UDP { // of a TCP connection only the first packet comes here
		return
	}
	now := time.Now()
	if len(q.went) >= maxSeen {
		for k, until := range q.went {
			if now.After(until) {
				delete(q.went, k)
			}
		}
		if len(q.went) >= maxSeen {
			q.went = nil
		}
	}
	if q.went == nil {
		q.went = map[Flow]time.Time{}
	}
	q.went[k] = now.Add(wentLife)
}

// packet decides one queued packet, now or later; it does not wait.
func (q *Queue) packet(id uint32, raw []byte, mac string, verdict Verdict) {
	pk, ok := packet.Parse(raw)
	c := q.cfg.Load()
	if !ok || c == nil || !pk.UDP && !pk.TCP {
		verdict(id, true)
		return
	}
	src, _ := netip.AddrFromSlice(pk.Src)
	dst, _ := netip.AddrFromSlice(pk.Dst)
	k := Flow{pk.UDP, netip.AddrPortFrom(src.Unmap(), pk.SrcPort), netip.AddrPortFrom(dst.Unmap(), pk.DstPort)}
	d := device{k.Src.Addr(), mac}
	now := time.Now()

	q.fmu.Lock()
	if f := q.flows[k]; f != nil {
		// What is over the limit is dropped: a packet that goes ahead of the
		// others would give the connection its route.
		full := len(f.held) >= maxHeld
		if !full {
			f.held = append(f.held, heldPacket{id, verdict})
		}
		q.fmu.Unlock()
		if full {
			verdict(id, false)
		}
		return
	}
	went := now.Before(q.went[k]) || len(q.flows) >= maxFlows || q.clients[d.addr] >= perClient
	if went {
		q.goesOnLocked(k)
	}
	went = went || now.Before(q.done[k])
	q.fmu.Unlock()
	if went {
		verdict(id, true)
		return
	}
	pols := c.policies(d, k.Dst)
	if !slices.ContainsFunc(pols, (*Policy).canAsk) && len(q.cache.Known(k.Dst.Addr())) == 0 {
		q.fmu.Lock()
		q.goesOnLocked(k)
		q.fmu.Unlock()
		verdict(id, true)
		return
	}

	q.fmu.Lock()
	if q.flows == nil {
		q.flows, q.clients, q.done = map[Flow]*flow{}, map[netip.Addr]int{}, map[Flow]time.Time{}
	}
	q.flows[k] = &flow{held: []heldPacket{{id, verdict}}}
	q.clients[d.addr]++
	known := q.seen[k.Dst.Addr()]
	q.fmu.Unlock()
	go func() {
		defer func() {
			if r := recover(); r != nil {
				logx.Errorf("reverse dns: panic: %v", r)
			}
			q.release(k)
		}()
		ctx, cancel := context.WithTimeout(context.Background(), rdns.Wait)
		defer cancel()
		if known {
			cancel() // only what was found before; a new lookup goes on
		}
		q.decide(ctx, c, d, k.Dst.Addr(), pols)
	}()
}

// release lets a held connection go on.
func (q *Queue) release(k Flow) {
	now := time.Now()
	q.fmu.Lock()
	f := q.flows[k]
	if f == nil { // let go already: two readers overlap while the queue is opened again
		q.fmu.Unlock()
		return
	}
	delete(q.flows, k)
	client := k.Src.Addr()
	if q.clients[client]--; q.clients[client] <= 0 {
		delete(q.clients, client)
	}
	if len(q.done) >= maxDone {
		for k, until := range q.done {
			if now.After(until) {
				delete(q.done, k)
			}
		}
		if len(q.done) >= maxDone {
			clear(q.done)
		}
	}
	if k.UDP { // of a TCP connection only the first packet comes here
		q.done[k] = now.Add(doneLife)
	}
	held := f.held
	q.fmu.Unlock()
	for _, h := range held {
		h.verdict(h.id, true)
	}
}

// Start opens the queue (no-op if already open on the same number).
func (q *Queue) Start(queue uint16) error {
	q.mu.Lock()
	same := q.nf != nil && q.queue == queue
	q.mu.Unlock()
	if same {
		return nil
	}
	q.Stop()
	nf, err := nfqueue.Open(&nfqueue.Config{
		NfQueue:      queue,
		MaxPacketLen: 256, // the headers are enough
		MaxQueueLen:  4096,
		Copymode:     nfqueue.NfQnlCopyPacket,
		WriteTimeout: 100 * time.Millisecond,
		Flags:        nfqueue.NfQaCfgFlagFailOpen,
	})
	if err != nil {
		return fmt.Errorf("reverse dns nfqueue %d: %w", queue, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	after := &decide.After{D: q.Decider}
	verdict := func(id uint32, accept bool) {
		v := nfqueue.NfDrop
		if accept {
			if after.Accept(id, nf) {
				return
			}
			v = nfqueue.NfAccept
		} else {
			after.Drop(id)
		}
		_ = nf.SetVerdict(id, v)
	}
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
		after.Note(*a.PacketID, raw, mac, mark)
		q.packet(*a.PacketID, raw, mac, verdict)
		return 0
	}
	errFn := func(e error) int {
		if ctx.Err() != nil {
			return 1
		}
		logx.Debugf("reverse dns nfqueue: %v", e)
		return 0
	}
	if err := nf.RegisterWithErrorFunc(ctx, fn, errFn); err != nil {
		cancel()
		nf.Close()
		return fmt.Errorf("reverse dns nfqueue %d register: %w", queue, err)
	}
	q.mu.Lock()
	q.nf, q.queue = nf, queue
	q.cancel = func() { cancel(); nf.Close() } // the kernel drops held packets; devices send them again
	q.mu.Unlock()
	logx.Infof("reading new connections for matchreversedns rules on nfqueue %d", queue)
	return nil
}

// Stop closes the queue.
func (q *Queue) Stop() {
	q.mu.Lock()
	cancel := q.cancel
	q.nf, q.cancel = nil, nil
	q.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}
