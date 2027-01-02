package dnsinspect

import (
	"encoding/binary"
	"io"
	"net"
	"sync"
	"time"

	"github.com/irisariuan/snake/internal/packet"
)

// DNS over TCP (RFC 7766): every message is preceded by a 2-byte length
// and may be split over several segments, or share one with others. The
// tracker follows dnsmasq's side of each connection from its SYN-ACK,
// collects the bytes in order and hands out the complete messages. The
// segment that completes a message is the one held until the addresses
// are in the sets: the client cannot read the answer without it.
//
// Anything unexpected (a gap, a connection first seen mid-stream, a full
// table) stops tracking that connection and lets it through unchanged,
// like the rest of the queue. feed reports it (lost), for a caller that must
// not let anything past unread.

const (
	// maxTCPFlows bounds the connections tracked at once.
	maxTCPFlows = 4096
	// tcpIdle drops a connection's state after this long without a segment.
	tcpIdle = 2 * time.Minute
	// maxTCPBuf bounds the bytes buffered for one connection: one length
	// prefix and the largest possible message.
	maxTCPBuf = 2 + 0xffff
)

type flowKey struct {
	src, dst         [16]byte
	srcPort, dstPort uint16
}

func keyOf(pk packet.Packet) flowKey {
	var k flowKey
	copy(k.src[:], pk.Src.To16())
	copy(k.dst[:], pk.Dst.To16())
	k.srcPort, k.dstPort = pk.SrcPort, pk.DstPort
	return k
}

type tcpFlow struct {
	next uint32 // sequence number of the next byte expected
	buf  []byte // bytes of the message being collected
	seen time.Time
	// ended: the connection closed, and the flow goes once nothing of it
	// waits. skipped: segments from next on were not let go on unread, the
	// last of them up to skipTo.
	ended, skipped bool
	skipTo         uint32
	// waiting are the messages that may not go on (yet), by the sequence
	// number after their last byte. Only a segment with that last byte is
	// kept back: the client cannot read the message without it, however the
	// sender joins or splits what it repeats.
	waiting map[uint32]*tcpMsg
}

// tcpMsg is a message that waits for the sets (held), or that was refused
// and is tried once more when it comes again.
type tcpMsg struct {
	f    *tcpFlow
	end  uint32
	msg  []byte
	held bool
}

// maxTCPWaiting bounds the waiting messages of one connection.
const maxTCPWaiting = 32

// done reports whether a closed connection can be forgotten.
func (f *tcpFlow) done() bool { return f.ended && !f.skipped && len(f.waiting) == 0 }

// tcpLimits bounds what a tracker keeps.
type tcpLimits struct {
	flows, buf int
	// perSource, if not 0, bounds the connections of one sender. The oldest
	// then makes room for a new one, here and when the table is full.
	perSource int
}

// tcpTracker reassembles the DNS messages of TCP connections.
type tcpTracker struct {
	lim   tcpLimits // zero: maxTCPFlows and maxTCPBuf
	mu    sync.Mutex
	flows map[flowKey]*tcpFlow
	now   func() time.Time // for tests
}

// seqLess reports whether a comes before b in sequence space.
func seqLess(a, b uint32) bool { return int32(a-b) < 0 }

// feed takes one segment of one side of a connection and returns the DNS
// messages it completes, in order. lost: it has bytes that cannot be read,
// because the connection is not (or no longer) followed.
func (t *tcpTracker) feed(pk packet.Packet) (msgs [][]byte, lost bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	f, msgs, _, lost := t.read(pk)
	if f != nil && f.done() {
		delete(t.flows, keyOf(pk))
	}
	return msgs, lost
}

// read is feed without forgetting a connection that ended. It also returns
// the flow, nil if it is not followed, and the sequence number after each
// message; t.mu must be held.
func (t *tcpTracker) read(pk packet.Packet) (f *tcpFlow, msgs [][]byte, ends []uint32, lost bool) {
	lim := t.lim
	if lim == (tcpLimits{}) {
		lim = tcpLimits{flows: maxTCPFlows, buf: maxTCPBuf}
	}
	now := time.Now
	if t.now != nil {
		now = t.now
	}
	k := keyOf(pk)
	if t.flows == nil {
		t.flows = map[flowKey]*tcpFlow{}
	}
	f = t.flows[k]
	if pk.Flags&packet.FlagSYN != 0 {
		// SYN or SYN-ACK: the stream starts at the next byte. A repeated
		// one (retransmitted) restarts the same state.
		if f == nil && len(t.flows) >= lim.flows {
			t.sweep(now())
			if len(t.flows) >= lim.flows && lim.perSource == 0 {
				return nil, nil, nil, len(pk.Payload) > 0
			}
		}
		if f == nil && lim.perSource > 0 {
			t.makeRoom(k.src, lim)
		}
		f = &tcpFlow{next: pk.Seq + 1}
		t.flows[k] = f
		pk.Seq++ // of the first byte, if it brings some (TCP Fast Open)
	}
	if f == nil {
		return nil, nil, nil, len(pk.Payload) > 0
	}
	f.seen = now()
	if data := pk.Payload; len(data) > 0 {
		end := pk.Seq + uint32(len(data))
		switch {
		case !seqLess(f.next, end):
			// Retransmission of bytes already seen.
			data = nil
		case seqLess(f.next, pk.Seq):
			// A gap: the stream can no longer be followed.
			delete(t.flows, k)
			return nil, nil, nil, true
		default:
			data = data[f.next-pk.Seq:]
		}
		if len(data) > 0 {
			f.next = end
			f.buf = append(f.buf, data...)
			for len(f.buf) >= 2 {
				n := int(binary.BigEndian.Uint16(f.buf))
				if len(f.buf) < 2+n {
					break
				}
				if n > 0 {
					msgs = append(msgs, append([]byte(nil), f.buf[2:2+n]...))
					ends = append(ends, end-uint32(len(f.buf)-2-n))
				}
				f.buf = f.buf[2+n:]
			}
			if len(f.buf) == 0 {
				f.buf = nil
			} else if len(f.buf) > lim.buf {
				delete(t.flows, k)
				return nil, msgs, ends, true
			}
		}
	}
	if pk.Flags&(packet.FlagFIN|packet.FlagRST) != 0 {
		f.ended = true
	}
	return f, msgs, ends, false
}

// take is feed for an answer stream: it returns the messages to handle before
// the segment may go on, each to be settled, or that it must not go on. That
// is so if it ends a message that is being handled, or cannot be read in order.
// (The sender repeats a segment that was not acknowledged after 200 ms, maybe
// joined with others.) A message that was refused is handed out again.
func (t *tcpTracker) take(pk packet.Packet) (msgs []*tcpMsg, refused bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if f := t.flows[keyOf(pk)]; f != nil && len(pk.Payload) > 0 && pk.Flags&packet.FlagSYN == 0 {
		f.seen = time.Now()
		end := pk.Seq + uint32(len(pk.Payload))
		more := seqLess(f.next, end)
		for at, m := range f.waiting {
			if seqLess(pk.Seq, at) && !seqLess(end, at) {
				refused = refused || m.held
				msgs = append(msgs, m)
			}
		}
		if more {
			gap := seqLess(f.next, pk.Seq) && (f.skipped || len(f.waiting) > 0)
			refused = refused || gap || len(f.waiting)-len(msgs) >= maxTCPWaiting
			if refused && (!f.skipped || seqLess(f.skipTo, end)) {
				f.skipTo = end
			}
			f.skipped = refused || f.skipped && seqLess(end, f.skipTo)
		}
		if refused {
			return nil, true
		}
	}
	f, read, ends, _ := t.read(pk)
	for n, msg := range read {
		m := &tcpMsg{f: f, end: ends[n], msg: msg}
		if f != nil {
			if f.waiting == nil {
				f.waiting = map[uint32]*tcpMsg{}
			}
			f.waiting[m.end] = m
		}
		msgs = append(msgs, m)
	}
	for _, m := range msgs {
		m.held = true
	}
	if f != nil && f.done() {
		delete(t.flows, keyOf(pk))
	}
	return msgs, false
}

// settle ends the wait of a message: it may go on, or it was refused.
func (t *tcpTracker) settle(pk packet.Packet, m *tcpMsg, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	m.held = false
	if !ok || m.f == nil {
		return
	}
	delete(m.f.waiting, m.end)
	if m.f.done() && t.flows[keyOf(pk)] == m.f {
		delete(t.flows, keyOf(pk))
	}
}

// forget stops following a segment's connection.
func (t *tcpTracker) forget(pk packet.Packet) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.flows, keyOf(pk))
}

// makeRoom drops the oldest connection of a sender that has its share, else
// the oldest of all when the table is full; t.mu must be held.
func (t *tcpTracker) makeRoom(src [16]byte, lim tcpLimits) {
	var mine, any flowKey
	var mineAt, anyAt time.Time
	n := 0
	for k, f := range t.flows {
		if anyAt.IsZero() || f.seen.Before(anyAt) {
			any, anyAt = k, f.seen
		}
		if k.src == src {
			if n++; mineAt.IsZero() || f.seen.Before(mineAt) {
				mine, mineAt = k, f.seen
			}
		}
	}
	switch {
	case n >= lim.perSource:
		delete(t.flows, mine)
	case len(t.flows) >= lim.flows:
		delete(t.flows, any)
	}
}

// sweep drops idle connections; t.mu must be held.
func (t *tcpTracker) sweep(now time.Time) {
	for k, f := range t.flows {
		if now.Sub(f.seen) > tcpIdle {
			delete(t.flows, k)
		}
	}
}

// len returns the number of tracked connections.
func (t *tcpTracker) len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.flows)
}

// refuse is the work for a packet that must not go on.
func refuse() bool { return false }

// handleTCP inspects one segment of a DNS-over-TCP answer stream.
func (i *Inspector) handleTCP(pk packet.Packet) func() bool {
	msgs, refused := i.tcp.take(pk)
	if refused {
		return refuse
	}
	var works []func() bool
	for _, m := range msgs {
		w := i.handleMsg(pk.Dst, m.msg, true)
		if w == nil {
			i.tcp.settle(pk, m, true)
			continue
		}
		works = append(works, func() bool {
			ok := w()
			i.tcp.settle(pk, m, ok)
			return ok
		})
	}
	if len(works) == 0 {
		return nil
	}
	return func() bool {
		ok := true
		for _, w := range works {
			ok = w() && ok
		}
		return ok
	}
}

// queryTCP sends one DNS message over TCP and returns the answer.
func queryTCP(server string, msg []byte, timeout time.Duration) ([]byte, error) {
	c, err := net.DialTimeout("tcp", server, timeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	out := make([]byte, 2+len(msg))
	binary.BigEndian.PutUint16(out, uint16(len(msg)))
	copy(out[2:], msg)
	if _, err := c.Write(out); err != nil {
		return nil, err
	}
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(c, resp); err != nil {
		return nil, err
	}
	return resp, nil
}
