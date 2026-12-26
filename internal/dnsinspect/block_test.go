package dnsinspect

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake/internal/packet"
)

func dnsQuery(t *testing.T, name string) []byte {
	t.Helper()
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: 77, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeHTTPS, Class: dnsmessage.ClassINET}}}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// from builds the packet a device sends to a DNS server (as the answer to
// one from it).
func from(src, dst string, payload []byte) []byte {
	return packet.ReplyUDP(packet.Packet{Src: net.ParseIP(dst), Dst: net.ParseIP(src), SrcPort: 53, DstPort: 4000}, payload)
}

func blocker(p ...BlockPolicy) *Blocker {
	b := NewBlocker()
	b.SetPolicies(p)
	return b
}

func TestBlockerUDP(t *testing.T) {
	set := match.MustCompile([]string{"drop[blockdns=1]:ads.example.com"})
	b := blocker(BlockPolicy{Name: "p", Set: set})
	for _, ips := range [][2]string{{"192.168.1.20", "192.168.1.1"}, {"fd00::20", "fd00::1"}} {
		answer, _, drop := b.refuse(from(ips[0], ips[1], dnsQuery(t, "X.Ads.example.com")), "")
		if !drop {
			t.Fatalf("%v: not refused", ips)
		}
		pk, ok := packet.Parse(answer)
		if !ok || !pk.UDP || !pk.Src.Equal(net.ParseIP(ips[1])) || !pk.Dst.Equal(net.ParseIP(ips[0])) || pk.SrcPort != 53 || pk.DstPort != 4000 {
			t.Fatalf("answer packet %+v", pk)
		}
		var m dnsmessage.Message
		if err := m.Unpack(pk.Payload); err != nil || m.ID != 77 || !m.Response || m.RCode != dnsmessage.RCodeNameError ||
			len(m.Questions) != 1 || m.Questions[0].Name.String() != "X.Ads.example.com." {
			t.Errorf("answer %+v %v", m, err)
		}
	}
	for _, raw := range [][]byte{from("192.168.1.20", "192.168.1.1", dnsQuery(t, "example.com")), from("192.168.1.20", "192.168.1.1", []byte("junk")), {0x45}, nil} {
		if _, _, drop := b.refuse(raw, ""); drop {
			t.Errorf("refused %x", raw)
		}
	}
	if b.Refused() != 2 {
		t.Errorf("refused %d", b.Refused())
	}
}

func TestBlockerDevices(t *testing.T) {
	const mac = "02:00:00:00:00:01"
	set := match.MustCompile([]string{"drop[blockdns=1]:ads.example.com"})
	net20 := []netip.Prefix{netip.MustParsePrefix("192.168.1.20/32")}
	for name, tc := range map[string]struct {
		p    BlockPolicy
		mac  string
		want bool
	}{
		"address":          {BlockPolicy{Devices: Devices{Nets: net20}}, "", true},
		"mac":              {BlockPolicy{Devices: Devices{MACs: map[string]bool{mac: true}}}, mac, true},
		"other mac":        {BlockPolicy{Devices: Devices{MACs: map[string]bool{mac: true}}}, "02:00:00:00:00:02", false},
		"no mac":           {BlockPolicy{Devices: Devices{MACs: map[string]bool{mac: true}}}, "", false},
		"excluded mac":     {BlockPolicy{Devices: Devices{ExcludeMACs: map[string]bool{mac: true}}}, mac, false},
		"excluded address": {BlockPolicy{Devices: Devices{Nets: net20, ExcludeNets: net20}}, "", false},
	} {
		tc.p.Set = set
		if _, _, drop := blocker(tc.p).refuse(from("192.168.1.20", "192.168.1.1", dnsQuery(t, "ads.example.com")), tc.mac); drop != tc.want {
			t.Errorf("%s: %v", name, drop)
		}
	}
}

func TestBlockerCondition(t *testing.T) {
	holds, client := false, ""
	b := blocker(BlockPolicy{Set: match.MustCompile([]string{"if:game.example.com;then:drop[blockdns=1]:ads.example.com"}),
		Holds: func(c string, _ *match.Route) bool { client = c; return holds }})
	q := from("192.168.1.20", "192.168.1.1", dnsQuery(t, "ads.example.com"))
	if _, _, drop := b.refuse(q, ""); drop || client != "192.168.1.20" {
		t.Errorf("condition not met: %v for %q", drop, client)
	}
	holds = true
	if _, _, drop := b.refuse(q, ""); !drop {
		t.Error("condition met: not refused")
	}
}

// querySeg builds a segment from a device to its DNS server.
func querySeg(seq uint32, flags uint8, data []byte) []byte {
	b := packet.ResetTCP(packet.Packet{Src: net.IPv4(192, 168, 1, 1), Dst: net.IPv4(192, 168, 1, 20), SrcPort: 53, DstPort: 4000, Ack: seq})
	b[20+13] = flags
	binary.BigEndian.PutUint32(b[20+8:], 9000)
	b = append(b, data...)
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	return b
}

func TestBlockerTCP(t *testing.T) {
	b := blocker(BlockPolicy{Set: match.MustCompile([]string{"drop[blockdns=1]:ads.example.com"})})
	msg := func(name string) []byte {
		q := dnsQuery(t, name)
		return append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)
	}
	pass := func(what string, seg []byte) {
		t.Helper()
		if _, _, drop := b.refuse(seg, ""); drop {
			t.Errorf("%s: dropped", what)
		}
	}
	cut := func(what string, seg []byte, ack uint32) {
		t.Helper()
		answer, _, drop := b.refuse(seg, "")
		pk, ok := packet.Parse(answer)
		if !drop || !ok || pk.Flags != packet.FlagRST|packet.FlagACK || pk.Seq != 9000 || pk.Ack != ack {
			t.Errorf("%s: drop %v, answer %+v", what, drop, pk)
		}
	}
	pass("syn", querySeg(99, packet.FlagSYN, nil))
	ok, bad := msg("example.com"), msg("ads.example.com")
	pass("allowed query", querySeg(100, packet.FlagACK, ok))
	seq := 100 + uint32(len(ok))
	pass("length alone", querySeg(seq, packet.FlagACK, bad[:2]))
	end := seq + uint32(len(bad))
	cut("refused query", querySeg(seq+2, packet.FlagACK, bad[2:]), end)
	cut("sent again", querySeg(seq+2, packet.FlagACK, bad[2:]), end)
	pass("new connection", querySeg(5000, packet.FlagSYN, nil))
	pass("its query", querySeg(5001, packet.FlagACK, ok))
}

// What cannot be read does not get past: the device has to connect again.
func TestBlockerTCPUnread(t *testing.T) {
	q := dnsQuery(t, "ads.example.com")
	bad := append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)
	syn := querySeg(99, packet.FlagSYN, nil)
	for name, segs := range map[string][][]byte{
		"out of order":     {syn, querySeg(110, packet.FlagACK, bad[10:])},
		"no SYN seen":      {querySeg(100, packet.FlagACK, bad)},
		"query in the SYN": {querySeg(99, packet.FlagSYN, bad)},
		"too long":         {syn, querySeg(100, packet.FlagACK, append([]byte{0xff, 0xff}, make([]byte, queryLimits.buf)...))},
	} {
		b := blocker(BlockPolicy{Set: match.MustCompile([]string{"drop[blockdns=1]:ads.example.com"})})
		for i, seg := range segs {
			answer, _, drop := b.refuse(seg, "")
			if last := i == len(segs)-1; drop != last || drop && answer == nil {
				t.Errorf("%s: segment %d: dropped %v", name, i, drop)
			}
		}
		if n := b.tcp.len(); n != 0 {
			t.Errorf("%s: %d connections kept", name, n)
		}
	}
}

// Devices cannot fill the memory with connections nobody answers.
func TestQueryLimits(t *testing.T) {
	tr := &tcpTracker{lim: queryLimits}
	pk := packet.Packet{Dst: net.IPv4(192, 168, 1, 1), DstPort: 53, TCP: true}
	open := func(host byte, port int) {
		pk.Src, pk.SrcPort = net.IPv4(192, 168, 1, host), uint16(port)
		pk.Flags, pk.Seq, pk.Payload = packet.FlagSYN, 0, nil
		tr.feed(pk)
		pk.Flags, pk.Seq, pk.Payload = packet.FlagACK, 1, []byte{0x0f, 0xff, 1}
		tr.feed(pk)
	}
	open(2, 1)
	for p := range 3 * queryLimits.perSource {
		open(1, p)
	}
	if n := tr.len(); n != queryLimits.perSource+1 {
		t.Errorf("one device keeps %d connections", n)
	}
	for h := range 100 {
		for p := range queryLimits.perSource {
			open(byte(h+3), p)
		}
	}
	if n := tr.len(); n != queryLimits.flows {
		t.Errorf("%d connections kept", n)
	}
	// The newest is followed.
	pk.Seq, pk.Payload = 4, []byte{1}
	if _, lost := tr.feed(pk); lost {
		t.Error("newest connection lost")
	}
}
