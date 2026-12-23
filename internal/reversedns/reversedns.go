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
	// maxSeen bounds the addresses known to have been asked about.
	maxSeen = 16384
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
}

// Config is what the queue goes by.
type Config struct {
	Policies []Policy
	// Named are the devices whose HTTPS is read for its server name, which
	// says more than the address: port 443 is left to that.
	Named []dnsinspect.Devices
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

// Stats are counters for the UI.
type Stats struct {
	Asked   uint64 `json:"asked"`   // connections whose address was looked up or known
	Matched uint64 `json:"matched"` // of these, taken by a rule
}

type flowKey struct {
	udp      bool
	src, dst netip.AddrPort
}

// flow is a connection that is held.
type flow struct {
	held []uint32 // packet ids
}

// Queue runs the queue. The zero value is ready.
type Queue struct {
	cfg   atomic.Pointer[Config]
	cache rdns.Cache

	asked, matched atomic.Uint64

	mu     sync.Mutex
	nf     *nfqueue.Nfqueue
	cancel context.CancelFunc
	queue  uint16

	fmu     sync.Mutex
	flows   map[flowKey]*flow
	clients map[netip.Addr]int
	done    map[flowKey]time.Time
	seen    map[netip.Addr]bool
}

// Stats returns the counters.
func (q *Queue) Stats() Stats { return Stats{q.asked.Load(), q.matched.Load()} }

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
	if dst.Port() == 443 && slices.ContainsFunc(c.Named, func(n dnsinspect.Devices) bool { return n.Covers(d.addr, d.mac) }) {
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
	q.asked.Add(1)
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
			q.matched.Add(1)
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

// packet decides one queued packet. accept releases it, now or later; packet
// does not wait.
func (q *Queue) packet(id uint32, raw []byte, mac string, accept func(id uint32)) {
	pk, ok := packet.Parse(raw)
	c := q.cfg.Load()
	if !ok || c == nil || !pk.UDP && !pk.TCP {
		accept(id)
		return
	}
	src, _ := netip.AddrFromSlice(pk.Src)
	dst, _ := netip.AddrFromSlice(pk.Dst)
	k := flowKey{pk.UDP, netip.AddrPortFrom(src.Unmap(), pk.SrcPort), netip.AddrPortFrom(dst.Unmap(), pk.DstPort)}
	d := device{k.src.Addr(), mac}
	now := time.Now()

	q.fmu.Lock()
	if f := q.flows[k]; f != nil {
		full := len(f.held) >= maxHeld
		if !full {
			f.held = append(f.held, id)
		}
		q.fmu.Unlock()
		if full {
			accept(id)
		}
		return
	}
	pass := now.Before(q.done[k]) || len(q.flows) >= maxFlows || q.clients[d.addr] >= perClient
	q.fmu.Unlock()
	if pass {
		accept(id)
		return
	}
	pols := c.policies(d, k.dst)
	if !slices.ContainsFunc(pols, func(p *Policy) bool { return p.Ask != nil }) && len(q.cache.Known(k.dst.Addr())) == 0 {
		accept(id)
		return
	}

	q.fmu.Lock()
	if q.flows == nil {
		q.flows, q.clients, q.done = map[flowKey]*flow{}, map[netip.Addr]int{}, map[flowKey]time.Time{}
	}
	f := &flow{held: []uint32{id}}
	q.flows[k] = f
	q.clients[d.addr]++
	known := q.seen[k.dst.Addr()]
	q.fmu.Unlock()
	go func() {
		defer func() {
			if r := recover(); r != nil {
				logx.Errorf("reverse dns: panic: %v", r)
			}
			q.release(k, d.addr, accept)
		}()
		ctx, cancel := context.WithTimeout(context.Background(), rdns.Wait)
		defer cancel()
		if known {
			cancel() // only what was found before; a new lookup goes on
		}
		q.decide(ctx, c, d, k.dst.Addr(), pols)
	}()
}

// release lets a held connection go on.
func (q *Queue) release(k flowKey, client netip.Addr, accept func(uint32)) {
	now := time.Now()
	q.fmu.Lock()
	f := q.flows[k]
	delete(q.flows, k)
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
	if k.udp { // of a TCP connection only the first packet comes here
		q.done[k] = now.Add(doneLife)
	}
	held := f.held
	q.fmu.Unlock()
	for _, id := range held {
		accept(id)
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
	accept := func(id uint32) { _ = nf.SetVerdict(id, nfqueue.NfAccept) }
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
		q.packet(*a.PacketID, raw, mac, accept)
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
