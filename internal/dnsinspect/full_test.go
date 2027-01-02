package dnsinspect

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/packet"
	"github.com/irisariuan/snake/internal/system"
)

// fullInspector has a policy whose set is full; makeRoom is its IPSet.MakeRoom.
func fullInspector(makeRoom func(rec *system.Recorder) bool, forIt func(net.IP, []net.IP) bool) (*Inspector, *system.Recorder) {
	rec := &system.Recorder{Fail: map[string]bool{"ipset -exist restore": true},
		Responses: map[string]string{"ipset -exist restore": "ipset v7.6: Error in line 1: Hash is full, cannot add more elements"}}
	i := &Inspector{IPSet: netfilter.IPSet{R: rec, MakeRoom: func(string) bool { return makeRoom(rec) }}, CacheTTL: time.Hour}
	i.SetRules([]Rules{{ID: 1, Name: "nf", Set: match.MustCompile([]string{"netflix.com"}), Set4: "SNK_1_d4", Takes: forIt}})
	return i, rec
}

func TestFullSetKeepsAnswerBack(t *testing.T) {
	no := func(*system.Recorder) bool { return false }
	answer := answerPacket("www.netflix.com", net.IPv4(203, 0, 113, 1))
	i, _ := fullInspector(no, nil)
	for n := range 2 { // also the second time: it is not taken for added
		if w := i.handle(answer); w == nil || w() {
			t.Fatalf("answer %d goes on though its address is not in the set", n+1)
		}
	}
	// Room is made: added, and the answer goes on.
	i, rec := fullInspector(func(rec *system.Recorder) bool { rec.Fail = nil; rec.Responses = nil; return true }, nil)
	if w := i.handle(answer); w == nil || !w() {
		t.Fatal("kept back though room was made")
	}
	if n := strings.Count(rec.Joined(), "add SNK_1_d4 203.0.113.1"); n != 2 {
		t.Errorf("%d adds:\n%s", n, rec.Joined())
	}
	if w := i.handle(answer); w != nil {
		t.Error("added again")
	}
	// The policy is not for the device that asks.
	i, _ = fullInspector(no, func(net.IP, []net.IP) bool { return false })
	if w := i.handle(answer); w == nil || !w() {
		t.Error("another device's answer is kept back")
	}
	// Another failure is not about this address.
	i, rec = fullInspector(no, nil)
	rec.Responses = nil
	if w := i.handle(answer); w == nil || !w() {
		t.Error("kept back though the set is not full")
	}
}

// An answer over TCP that was not let go on comes again, as it is not
// acknowledged.
func TestFullSetTCP(t *testing.T) {
	const isn = 1000
	msg := framed(answerPacket("www.netflix.com", net.IPv4(203, 0, 113, 1))[28:])
	for _, end := range []byte{0, packet.FlagFIN} {
		for _, ok := range []bool{false, true} {
			i, _ := fullInspector(func(rec *system.Recorder) bool {
				if ok {
					rec.Fail = nil
				}
				return ok
			}, nil)
			i.handle(tcpSeg(false, isn, packet.FlagSYN|packet.FlagACK, nil))
			seg := tcpSeg(false, isn+1, packet.FlagACK|end, msg)
			w := i.handle(seg)
			if w == nil {
				t.Fatal("not held")
			}
			goesOn := func(raw []byte) bool { w := i.handle(raw); return w == nil || w() }
			if goesOn(seg) {
				t.Errorf("end=%d ok=%v: repeated while it is held, it goes on", end, ok)
			}
			if w() != ok || goesOn(seg) != ok {
				t.Errorf("end=%d ok=%v: wrong afterwards", end, ok)
			}
			if fin := tcpSeg(false, isn+1+uint32(len(msg)), packet.FlagACK|packet.FlagFIN, nil); !goesOn(fin) || goesOn(seg) != ok {
				t.Errorf("end=%d ok=%v: wrong after the end", end, ok)
			}
			if n := i.tcp.len(); ok && n != 0 {
				t.Errorf("end=%d: still followed", end)
			}
		}
	}
}

// What was refused goes on once there is room, in the same connection, however
// the sender joins or splits what it repeats, and never with an address that
// is not in the set.
func TestFullSetTCPRoomLater(t *testing.T) {
	const isn = 1000
	a := framed(answerPacket("a.netflix.com", net.IPv4(203, 0, 113, 1))[28:])
	b := framed(answerPacket("b.netflix.com", net.IPv4(203, 0, 113, 2))[28:])
	c := framed(answerPacket("c.netflix.com", net.IPv4(203, 0, 113, 3))[28:])
	all := append(append(append([]byte(nil), a...), b...), c...)
	aEnd, bEnd := len(a), len(a)+len(b)
	type part struct{ from, to int }
	for name, repeats := range map[string][]part{
		"same":         {{0, aEnd}, {aEnd, bEnd}, {bEnd, len(all)}},
		"joined":       {{0, bEnd}, {bEnd, len(all)}},
		"joined, more": {{0, len(all)}},
		"split":        {{0, 10}, {10, aEnd + 5}, {aEnd + 5, bEnd}, {bEnd, len(all)}},
		"last first":   {{aEnd, bEnd}, {0, aEnd}, {bEnd, len(all)}},
	} {
		t.Run(name, func(t *testing.T) {
			room := false
			i, rec := fullInspector(func(rec *system.Recorder) bool {
				if room {
					rec.Fail = nil
				}
				return room
			}, nil)
			seg := func(p part) []byte { return tcpSeg(false, isn+1+uint32(p.from), packet.FlagACK, all[p.from:p.to]) }
			goesOn := func(raw []byte) bool { w := i.handle(raw); return w == nil || w() }
			goesOn(tcpSeg(false, isn, packet.FlagSYN|packet.FlagACK, nil))
			// Both wait at once; a repeat of both, with more, comes meanwhile.
			wa, wb := i.handle(seg(part{0, aEnd})), i.handle(seg(part{aEnd, bEnd}))
			if goesOn(seg(part{0, len(all)})) {
				t.Fatal("goes on while it waits")
			}
			if wa() || wb() || goesOn(seg(part{0, bEnd})) {
				t.Fatal("goes on without room")
			}
			room = true
			tried := len(rec.Joined()) // without room
			for _, p := range repeats {
				if !goesOn(seg(p)) {
					t.Errorf("%v: kept back with room", p)
				}
				in := rec.Joined()[tried:]
				for n, end := range []int{aEnd, bEnd, len(all)} {
					if ip := fmt.Sprintf("203.0.113.%d", n+1); p.from < end && end <= p.to && !strings.Contains(in, ip) {
						t.Errorf("%v goes on without %s in the set", p, ip)
					}
				}
			}
			goesOn(tcpSeg(false, isn+1+uint32(len(all)), packet.FlagACK|packet.FlagFIN, nil))
			if n := i.tcp.len(); n != 0 {
				t.Errorf("%d still followed", n)
			}
		})
	}
}

// One connection keeps a limited number of messages, and nothing unread gets by.
func TestFullSetTCPManyRefused(t *testing.T) {
	const isn = 1000
	room := false
	i, _ := fullInspector(func(rec *system.Recorder) bool {
		if room {
			rec.Fail = nil
		}
		return room
	}, nil)
	goesOn := func(raw []byte) bool { w := i.handle(raw); return w == nil || w() }
	goesOn(tcpSeg(false, isn, packet.FlagSYN|packet.FlagACK, nil))
	var segs [][]byte
	seq := uint32(isn + 1)
	for n := range 3 * maxTCPWaiting {
		msg := framed(answerPacket(fmt.Sprintf("s%d.netflix.com", n), net.IPv4(203, 0, 113, byte(n)))[28:])
		segs = append(segs, tcpSeg(false, seq, packet.FlagACK, msg))
		if goesOn(segs[n]) {
			t.Fatalf("answer %d goes on", n)
		}
		seq += uint32(len(msg))
	}
	goesOn(tcpSeg(false, seq, packet.FlagACK|packet.FlagFIN, nil))
	for _, f := range i.tcp.flows {
		if len(f.waiting) != maxTCPWaiting {
			t.Errorf("%d wait", len(f.waiting))
		}
	}
	if i.tcp.len() != 1 {
		t.Error("forgotten, so what was not read would go on")
	}
	// With room they go on in order; the last one, repeated early, does not.
	room = true
	last := len(segs) - 1
	for n, seg := range segs {
		if n > maxTCPWaiting && n < last && goesOn(segs[last]) {
			t.Fatalf("the last one goes on unread before answer %d", n)
		}
		if !goesOn(seg) {
			t.Fatalf("answer %d is kept back with room", n)
		}
	}
	if n := i.tcp.len(); n != 0 {
		t.Errorf("%d still followed", n)
	}
}

func TestForgetOld(t *testing.T) {
	i := &Inspector{IPSet: netfilter.IPSet{R: &system.Recorder{}}}
	now := time.Now()
	i.LoadRecords([]Record{{Set: "s", Addr: "1.1.1.1", LastSeen: now}, {Set: "s", Addr: "2.2.2.2", LastSeen: now.Add(-48 * time.Hour)}, {Set: "x", Addr: "3.3.3.3", LastSeen: now}})
	all := []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"}
	if at := i.LastSeen("s", all); !at[0].Equal(now) || at[1].IsZero() || !at[2].IsZero() {
		t.Errorf("last seen %v", at)
	}
	if got := strings.Join(i.ForgetOld("s", all, now.Add(-24*time.Hour)), " "); got != "2.2.2.2 3.3.3.3" || len(i.AllRecords()) != 2 {
		t.Errorf("forgot %s, %d records left", got, len(i.AllRecords()))
	}
}
