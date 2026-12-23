package dnsinspect

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	nfqueue "github.com/florianl/go-nfqueue/v2"
	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/packet"
)

// Blocker refuses the lookups of names that drop: rules with blockdns=1
// match, before anybody is asked, and answers those that redirect: rules lead
// to another site (lead.go).
//
// The devices' DNS queries (port 53, whichever server they ask) are queued
// from the raw table, before connection tracking. A refused one is dropped
// there and answered "no such name" with the asked server's address as the
// sender; the answer goes straight to the device's link, so it leaves no
// connection entry behind that a later query from the same port would run
// into. Over TCP the connection is reset. dnsmasq cannot do this: its
// answers are the same for every device, and a policy may be for some only.
//
// The queue is fail-open: with the daemon down, names are looked up as if
// blockdns were not set, and the connections stay blocked.
type Blocker struct {
	mu     sync.Mutex
	nf     *nfqueue.Nfqueue
	cancel context.CancelFunc
	queue  uint16
	tcp    tcpTracker

	pol     atomic.Pointer[[]BlockPolicy]
	refused atomic.Uint64
	led     atomic.Uint64
}

// queryLimits bounds what is kept of the devices' own TCP connections: any
// device can open them, without a server. Queries are short.
var queryLimits = tcpLimits{flows: 1024, perSource: 64, buf: 4096}

// NewBlocker returns a Blocker that is not running yet.
func NewBlocker() *Blocker { return &Blocker{tcp: tcpTracker{lim: queryLimits}} }

// BlockPolicy is a policy with a blockdns=1 or redirect: rule, or one whose
// rules come before those of such a policy.
type BlockPolicy struct {
	Name string
	Set  *match.Set
	Devices
	// Holds evaluates the if: part of a rule for a device.
	Holds func(client string, r *match.Route) bool
	// Refused, if set, is told of each lookup that rule refused, before it
	// is answered.
	Refused func(client, rule, name string)
	// SendsOn: sendon.Addr is answered for, so browsers can be sent on.
	SendsOn bool
	// All: it takes everything of its devices, so no later policy redirects.
	All bool
	// Lead looks up the site to, where a redirect: rule leads name, for a
	// device. Its addresses are routed by the policy when it returns
	// without an error.
	Lead func(client, rule, name, to string, v6 bool) ([]netip.Addr, time.Duration, error)
}

// Devices are the devices a policy is for.
type Devices struct {
	// MACs and Nets limit it to these (both empty: every device).
	// ExcludeMACs and ExcludeNets are devices it never applies to.
	MACs, ExcludeMACs map[string]bool
	Nets, ExcludeNets []netip.Prefix
}

// Covers reports whether a device is one of them.
func (p *Devices) Covers(client netip.Addr, mac string) bool {
	in := func(macs map[string]bool, nets []netip.Prefix) bool {
		if macs[mac] {
			return true
		}
		for _, n := range nets {
			if n.Contains(client) {
				return true
			}
		}
		return false
	}
	return !in(p.ExcludeMACs, p.ExcludeNets) && (len(p.MACs)+len(p.Nets) == 0 || in(p.MACs, p.Nets))
}

// Refused is the number of lookups refused.
func (b *Blocker) Refused() uint64 { return b.refused.Load() }

// Running reports whether the queue is open.
func (b *Blocker) Running() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.nf != nil
}

// SetPolicies swaps the policies without reopening the queue.
func (b *Blocker) SetPolicies(p []BlockPolicy) { b.pol.Store(&p) }

// Refuses reports whether a device's lookup of name is refused.
func (b *Blocker) Refuses(client netip.Addr, mac, name string) bool {
	_, _, ok := b.blocks(client, mac, name)
	return ok
}

// blocks returns the policy and rule that refuse a device's lookup of name.
func (b *Blocker) blocks(client netip.Addr, mac, name string) (p *BlockPolicy, rule string, ok bool) {
	pols := b.pol.Load()
	if pols == nil {
		return nil, "", false
	}
	client = client.Unmap()
	for i := range *pols {
		p = &(*pols)[i]
		if !p.Covers(client, mac) {
			continue
		}
		if rule, ok := p.Set.BlocksLookup(name, func(r *match.Route) bool {
			return p.Holds != nil && p.Holds(client.String(), r)
		}); ok {
			return p, rule, true
		}
	}
	return nil, "", false
}

// refuseLookup notes a lookup that a rule refused.
func (b *Blocker) refuseLookup(pol *BlockPolicy, client netip.Addr, rule, name string) {
	b.refused.Add(1)
	logx.Debugf("dns: lookup of %s by %s refused by %q (policy %s)", name, client.Unmap(), rule, pol.Name)
	if pol.Refused != nil {
		pol.Refused(client.Unmap().String(), rule, name)
	}
}

// asked returns the name a DNS query asks for.
func asked(msg []byte) (dnsmessage.Header, dnsmessage.Question, bool) {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil || h.Response || h.OpCode != 0 {
		return h, dnsmessage.Question{}, false
	}
	q, err := p.Question()
	return h, q, err == nil
}

// noSuchName is the "no such name" answer to a query. It has no SOA record,
// so that resolvers on the way do not keep it (RFC 2308, section 5).
func noSuchName(h dnsmessage.Header, q dnsmessage.Question) ([]byte, error) {
	m := dnsmessage.Message{
		Header: dnsmessage.Header{ID: h.ID, Response: true, RecursionDesired: h.RecursionDesired,
			RecursionAvailable: true, RCode: dnsmessage.RCodeNameError},
		Questions: []dnsmessage.Question{q},
	}
	return m.Pack()
}

// refuse decides one queued packet from a device. When its lookup is
// refused, it returns the packet to send back, or later, which takes its time
// to make it.
func (b *Blocker) refuse(raw []byte, mac string) (answer []byte, later func() []byte, drop bool) {
	pk, ok := packet.Parse(raw)
	if !ok {
		return nil, nil, false
	}
	client, ok := netip.AddrFromSlice(pk.Src)
	if !ok {
		return nil, nil, false
	}
	check := func(msg []byte) (dnsmessage.Header, dnsmessage.Question, bool) {
		h, q, ok := asked(msg)
		if !ok {
			return h, q, false
		}
		name := clean(q.Name.String())
		pol, rule, ok := b.blocks(client, mac, name)
		if ok {
			b.refuseLookup(pol, client, rule, name)
		}
		return h, q, ok
	}
	switch {
	case pk.UDP:
		h, q, ok := check(pk.Payload)
		if !ok {
			a, slow := b.lead(client, mac, h, q)
			if a == nil {
				return nil, nil, false
			}
			reply := func() []byte {
				if m := a(); m != nil {
					return packet.ReplyUDP(pk, m)
				}
				return nil
			}
			if !slow {
				return reply(), nil, true
			}
			return nil, reply, true
		}
		if m, err := noSuchName(h, q); err == nil {
			answer = packet.ReplyUDP(pk, m)
		}
		return answer, nil, true
	case pk.TCP:
		if pk.Flags&packet.FlagRST != 0 {
			b.tcp.forget(pk)
			return nil, nil, false
		}
		msgs, lost := b.tcp.feed(pk)
		for _, msg := range msgs {
			// One to be led elsewhere is not answered here either: a
			// device asks over UDP first, and that answer is never cut.
			h, q, ok := check(msg)
			if !ok {
				a, _ := b.lead(client, mac, h, q)
				ok = a != nil
			}
			if ok {
				lost = true
				break
			}
		}
		if lost {
			// Also what cannot be read (a segment is missing, the query is
			// too long, or the connection is older than the daemon): the
			// device connects again. No longer followed, so a query sent
			// again before the reset arrives ends up here too.
			b.tcp.forget(pk)
			return packet.ResetTCP(pk), nil, true
		}
	}
	return nil, nil, false
}

// Start opens the queue (no-op if already open on the same number).
func (b *Blocker) Start(queue uint16) error {
	b.mu.Lock()
	same := b.nf != nil && b.queue == queue
	b.mu.Unlock()
	if same {
		return nil
	}
	b.Stop()
	link, err := openLink()
	if err != nil {
		return fmt.Errorf("dns block: %w", err)
	}
	nf, err := nfqueue.Open(&nfqueue.Config{
		NfQueue:      queue,
		MaxPacketLen: 0xffff,
		MaxQueueLen:  2048,
		Copymode:     nfqueue.NfQnlCopyPacket,
		WriteTimeout: 100 * time.Millisecond,
		Flags:        nfqueue.NfQaCfgFlagFailOpen,
	})
	if err != nil {
		link.Close()
		return fmt.Errorf("dns block nfqueue %d: %w", queue, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	sem := make(chan struct{}, inspectorWorkers)
	leads := &leadSlots{}
	fn := func(a nfqueue.Attribute) int {
		if a.PacketID == nil {
			return 0
		}
		decide := func() {
			verdict := nfqueue.NfAccept
			if a.Payload != nil {
				var hw net.HardwareAddr
				if a.HwAddr != nil && len(*a.HwAddr) == 6 {
					hw = net.HardwareAddr(*a.HwAddr)
				}
				answer, later, drop := b.refuse(*a.Payload, hw.String())
				send := func(answer []byte) {
					if answer != nil && a.InDev != nil {
						if err := link.Send(int(*a.InDev), hw, answer); err != nil {
							logx.Debugf("dns block: answer: %v", err)
						}
					}
				}
				if drop {
					verdict = nfqueue.NfDrop
					send(answer)
				}
				if later != nil {
					device := hw.String()
					if hw == nil {
						if pk, ok := packet.Parse(*a.Payload); ok {
							device = pk.Src.String()
						}
					}
					if leads.take(device) { // else too many at once: it asks again
						go func() {
							defer leads.free(device)
							send(later())
						}()
					}
				}
			}
			_ = nf.SetVerdict(*a.PacketID, verdict)
		}
		// An if: rule reads the connection table, which must not hold up
		// other lookups. TCP segments are read in their order.
		if a.Payload != nil && packet.IsUDP(*a.Payload) {
			select {
			case sem <- struct{}{}:
				go func() {
					defer func() { <-sem }()
					decide()
				}()
				return 0
			default: // all workers busy: do it here
			}
		}
		decide()
		return 0
	}
	errFn := func(e error) int {
		if ctx.Err() != nil {
			return 1
		}
		logx.Debugf("dns block nfqueue: %v", e)
		return 0
	}
	if err := nf.RegisterWithErrorFunc(ctx, fn, errFn); err != nil {
		cancel()
		nf.Close()
		link.Close()
		return fmt.Errorf("dns block nfqueue %d register: %w", queue, err)
	}
	b.mu.Lock()
	b.nf, b.queue = nf, queue
	b.cancel = func() { cancel(); nf.Close(); link.Close() }
	b.mu.Unlock()
	logx.Infof("refusing lookups of blockdns rules on nfqueue %d", queue)
	return nil
}

// Stop closes the queue.
func (b *Blocker) Stop() {
	b.mu.Lock()
	cancel := b.cancel
	b.nf, b.cancel = nil, nil
	b.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}
