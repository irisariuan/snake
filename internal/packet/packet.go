// Package packet parses the IPv4/IPv6 + UDP/TCP headers of queued packets.
package packet

import (
	"encoding/binary"
	"net"
)

// Packet is the subset of a queued packet we care about.
type Packet struct {
	Src, Dst         net.IP
	SrcPort, DstPort uint16
	UDP              bool
	TCP              bool
	Seq              uint32 // TCP sequence number
	Ack              uint32 // TCP acknowledgement number
	Flags            uint8  // TCP flags (FlagFIN, ...)
	Payload          []byte // UDP or TCP payload
}

// TCP flags.
const (
	FlagFIN = 0x01
	FlagSYN = 0x02
	FlagRST = 0x04
	FlagACK = 0x10
)

// DSCP is the traffic class value of an IP packet, 0 if it has none.
func DSCP(b []byte) int {
	switch {
	case len(b) >= 2 && b[0]>>4 == 4:
		return int(b[1] >> 2)
	case len(b) >= 2 && b[0]>>4 == 6:
		return int(b[0]&0x0f)<<2 | int(b[1]>>6)
	}
	return 0
}

// ReplyUDP builds the packet that answers the UDP packet pk with payload.
func ReplyUDP(pk Packet, payload []byte) []byte {
	l4 := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(l4[0:], pk.DstPort)
	binary.BigEndian.PutUint16(l4[2:], pk.SrcPort)
	binary.BigEndian.PutUint16(l4[4:], uint16(len(l4)))
	copy(l4[8:], payload)
	return reply(pk, 17, l4, 6)
}

// ResetTCP builds the RST that ends the connection of the TCP segment pk
// for its sender.
func ResetTCP(pk Packet) []byte {
	l4 := make([]byte, 20)
	binary.BigEndian.PutUint16(l4[0:], pk.DstPort)
	binary.BigEndian.PutUint16(l4[2:], pk.SrcPort)
	binary.BigEndian.PutUint32(l4[4:], pk.Ack)
	binary.BigEndian.PutUint32(l4[8:], pk.Seq+uint32(len(pk.Payload)))
	l4[12] = 5 << 4
	l4[13] = FlagRST | FlagACK
	return reply(pk, 6, l4, 16)
}

// reply puts an IP header before l4, from pk's destination to its source,
// and fills in the checksums (l4's is at sumAt).
func reply(pk Packet, proto byte, l4 []byte, sumAt int) []byte {
	src, dst := pk.Dst.To4(), pk.Src.To4()
	var hdr []byte
	if src != nil && dst != nil {
		hdr = make([]byte, 20)
		hdr[0] = 0x45
		binary.BigEndian.PutUint16(hdr[2:], uint16(20+len(l4)))
		hdr[6] = 0x40 // do not fragment
		hdr[8], hdr[9] = 64, proto
		copy(hdr[12:], src)
		copy(hdr[16:], dst)
		binary.BigEndian.PutUint16(hdr[10:], ^sum(0, hdr))
	} else {
		src, dst = pk.Dst.To16(), pk.Src.To16()
		hdr = make([]byte, 40)
		hdr[0] = 0x60
		binary.BigEndian.PutUint16(hdr[4:], uint16(len(l4)))
		hdr[6], hdr[7] = proto, 64
		copy(hdr[8:], src)
		copy(hdr[24:], dst)
	}
	s := sum(0, src)
	s = sum(uint32(s), dst)
	s = sum(uint32(s)+uint32(proto)+uint32(len(l4)), l4)
	if s = ^s; s == 0 && proto == 17 {
		s = 0xffff // 0 means "no checksum"
	}
	binary.BigEndian.PutUint16(l4[sumAt:], s)
	return append(hdr, l4...)
}

// sum adds b to the ones' complement sum s.
func sum(s uint32, b []byte) uint16 {
	for ; len(b) >= 2; b = b[2:] {
		s += uint32(binary.BigEndian.Uint16(b))
	}
	if len(b) == 1 {
		s += uint32(b[0]) << 8
	}
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	return uint16(s)
}

// IsUDP reports whether a raw packet is UDP (IPv6: without extension
// headers).
func IsUDP(b []byte) bool {
	return len(b) >= 20 && b[0]>>4 == 4 && b[9] == 17 || len(b) >= 40 && b[0]>>4 == 6 && b[6] == 17
}

// Parse extracts IP addresses and the UDP or TCP payload from a raw
// IPv4/IPv6 packet.
func Parse(b []byte) (Packet, bool) {
	var pk Packet
	if len(b) < 1 {
		return pk, false
	}
	var l4 []byte
	switch b[0] >> 4 {
	case 4:
		if len(b) < 20 {
			return pk, false
		}
		ihl := int(b[0]&0x0f) * 4
		if ihl < 20 || len(b) < ihl {
			return pk, false
		}
		// Fragments other than the first carry no UDP header.
		if binary.BigEndian.Uint16(b[6:8])&0x1fff != 0 {
			return pk, false
		}
		pk.Src = net.IP(append([]byte(nil), b[12:16]...))
		pk.Dst = net.IP(append([]byte(nil), b[16:20]...))
		pk.UDP = b[9] == 17
		pk.TCP = b[9] == 6
		// Trailing bytes past the total length (padding) are not payload.
		if tot := int(binary.BigEndian.Uint16(b[2:4])); tot >= ihl && tot < len(b) {
			b = b[:tot]
		}
		l4 = b[ihl:]
	case 6:
		if len(b) < 40 {
			return pk, false
		}
		pk.Src = net.IP(append([]byte(nil), b[8:24]...))
		pk.Dst = net.IP(append([]byte(nil), b[24:40]...))
		next := b[6]
		off := 40
		// Skip common extension headers.
		for i := 0; i < 6 && (next == 0 || next == 43 || next == 60); i++ {
			if len(b) < off+8 {
				return pk, false
			}
			next = b[off]
			off += (int(b[off+1]) + 1) * 8
		}
		if off > len(b) {
			return pk, false
		}
		pk.UDP = next == 17
		pk.TCP = next == 6
		if pl := int(binary.BigEndian.Uint16(b[4:6])); pl > 0 && 40+pl >= off && 40+pl < len(b) {
			b = b[:40+pl]
		}
		l4 = b[off:]
	default:
		return pk, false
	}
	if pk.UDP {
		if len(l4) < 8 {
			return pk, false
		}
		pk.SrcPort = binary.BigEndian.Uint16(l4[0:2])
		pk.DstPort = binary.BigEndian.Uint16(l4[2:4])
		pk.Payload = l4[8:]
	}
	if pk.TCP {
		if len(l4) < 20 {
			return pk, false
		}
		hl := int(l4[12]>>4) * 4
		if hl < 20 || len(l4) < hl {
			return pk, false
		}
		pk.SrcPort = binary.BigEndian.Uint16(l4[0:2])
		pk.DstPort = binary.BigEndian.Uint16(l4[2:4])
		pk.Seq = binary.BigEndian.Uint32(l4[4:8])
		pk.Ack = binary.BigEndian.Uint32(l4[8:12])
		pk.Flags = l4[13]
		pk.Payload = l4[hl:]
	}
	return pk, true
}
