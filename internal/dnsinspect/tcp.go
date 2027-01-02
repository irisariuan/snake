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
	// held counts the segments that wait for the sets, ended: the connection
	// closed meanwhile. refused are the messages of segments that were not let
	// go on, by the sequence number after the segment.
	held    int
	ended   bool
	refused map[uint32][][]byte
}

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
	lim := t.lim
	if lim == (tcpLimits{}) {
		lim = tcpLimits{flows: maxTCPFlows, buf: maxTCPBuf}
	}
	now := time.Now
	if t.now != nil {
		now = t.now
	}
	k := keyOf(pk)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.flows == nil {
		t.flows = map[flowKey]*tcpFlow{}
	}
	f := t.flows[k]
	if pk.Flags&packet.FlagSYN != 0 {
		// SYN or SYN-ACK: the stream starts at the next byte. A repeated
		// one (retransmitted) restarts the same state.
		if f == nil && len(t.flows) >= lim.flows {
			t.sweep(now())
			if len(t.flows) >= lim.flows && lim.perSource == 0 {
				return nil, len(pk.Payload) > 0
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
		return nil, len(pk.Payload) > 0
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
			return nil, true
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
				}
				f.buf = f.buf[2+n:]
			}
			if len(f.buf) == 0 {
				f.buf = nil
			} else if len(f.buf) > lim.buf {
				delete(t.flows, k)
				return msgs, true
			}
		}
	}
	if pk.Flags&(packet.FlagFIN|packet.FlagRST) != 0 {
		if f.held > 0 || len(f.refused) > 0 {
			f.ended = true // what it held can come again
		} else {
			delete(t.flows, k)
		}
	}
	return msgs, false
}

// hold notes that a segment, which feed just read, waits for the sets.
func (t *tcpTracker) hold(pk packet.Packet) {
	t.mu.Lock()
	defer t.mu.Unlock()
	f := t.flows[keyOf(pk)]
	if f == nil { // it was the last one
		f = &tcpFlow{next: pk.Seq + uint32(len(pk.Payload)), ended: true, seen: time.Now()}
		t.flows[keyOf(pk)] = f
	}
	f.held++
}

// settle ends a hold: the segment goes on, or it does not.
func (t *tcpTracker) settle(pk packet.Packet, msgs [][]byte, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	f := t.flows[keyOf(pk)]
	if f == nil || f.held == 0 {
		return
	}
	f.held--
	if !ok {
		if f.refused == nil {
			f.refused = map[uint32][][]byte{}
		}
		f.refused[pk.Seq+uint32(len(pk.Payload))] = msgs
	}
	if f.ended && f.held == 0 && len(f.refused) == 0 {
		delete(t.flows, keyOf(pk))
	}
}

// again reports whether a segment must not go on because it brings again what
// is held, or comes after what was refused. (The sender repeats a segment that
// was not acknowledged after 200 ms.) If it is one that was refused, its
// messages are to be tried once more.
func (t *tcpTracker) again(pk packet.Packet) (held bool, retry [][]byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	f := t.flows[keyOf(pk)]
	if f == nil || len(pk.Payload) == 0 || pk.Flags&packet.FlagSYN != 0 {
		return false, nil
	}
	f.seen = time.Now()
	end := pk.Seq + uint32(len(pk.Payload))
	if msgs := f.refused[end]; msgs != nil {
		delete(f.refused, end)
		return true, msgs
	}
	return len(f.refused) > 0 || f.held > 0 && !seqLess(f.next, end), nil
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
	held, msgs := i.tcp.again(pk)
	if held && msgs == nil {
		return refuse
	}
	if !held {
		msgs, _ = i.tcp.feed(pk)
	}
	var works []func() bool
	for _, msg := range msgs {
		if w := i.handleMsg(pk.Dst, msg, true); w != nil {
			works = append(works, w)
		}
	}
	if len(works) == 0 {
		return nil
	}
	i.tcp.hold(pk)
	return func() bool {
		ok := true
		for _, w := range works {
			ok = w() && ok
		}
		i.tcp.settle(pk, msgs, ok)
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
