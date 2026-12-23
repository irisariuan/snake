package dnsinspect

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake/internal/packet"
	"github.com/irisariuan/snake/pkg/match"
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
	b := &Blocker{}
	b.SetPolicies(p)
	return b
}

func TestBlockerUDP(t *testing.T) {
	set := match.MustCompile([]string{"drop[blockdns=1]:ads.example.com"})
	b := blocker(BlockPolicy{Name: "p", Set: set})
	for _, ips := range [][2]string{{"192.168.1.20", "192.168.1.1"}, {"fd00::20", "fd00::1"}} {
		answer, drop := b.refuse(from(ips[0], ips[1], dnsQuery(t, "X.Ads.example.com")), "")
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
		if _, drop := b.refuse(raw, ""); drop {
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
		"address":          {BlockPolicy{Nets: net20}, "", true},
		"mac":              {BlockPolicy{MACs: map[string]bool{mac: true}}, mac, true},
		"other mac":        {BlockPolicy{MACs: map[string]bool{mac: true}}, "02:00:00:00:00:02", false},
		"no mac":           {BlockPolicy{MACs: map[string]bool{mac: true}}, "", false},
		"excluded mac":     {BlockPolicy{ExcludeMACs: map[string]bool{mac: true}}, mac, false},
		"excluded address": {BlockPolicy{Nets: net20, ExcludeNets: net20}, "", false},
	} {
		tc.p.Set = set
		if _, drop := blocker(tc.p).refuse(from("192.168.1.20", "192.168.1.1", dnsQuery(t, "ads.example.com")), tc.mac); drop != tc.want {
			t.Errorf("%s: %v", name, drop)
		}
	}
}

func TestBlockerCondition(t *testing.T) {
	holds, client := false, ""
	b := blocker(BlockPolicy{Set: match.MustCompile([]string{"if:game.example.com;then:drop[blockdns=1]:ads.example.com"}),
		Holds: func(c string, _ *match.Route) bool { client = c; return holds }})
	q := from("192.168.1.20", "192.168.1.1", dnsQuery(t, "ads.example.com"))
	if _, drop := b.refuse(q, ""); drop || client != "192.168.1.20" {
		t.Errorf("condition not met: %v for %q", drop, client)
	}
	holds = true
	if _, drop := b.refuse(q, ""); !drop {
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
		if _, drop := b.refuse(seg, ""); drop {
			t.Errorf("%s: dropped", what)
		}
	}
	cut := func(what string, seg []byte, ack uint32) {
		t.Helper()
		answer, drop := b.refuse(seg, "")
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
