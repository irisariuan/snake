package compare

import (
	"bytes"
	"hash/maphash"
	"net/netip"
	"strconv"
	"strings"
)

// flow is a connection of the table.
type flow struct {
	udp      bool
	src, dst netip.Addr // as the device sent it
	// from and back are the addresses of the answers: other than dst and
	// src after address translation.
	from, back netip.Addr
	port       uint16 // dst's
	mark       uint32
}

// flowKey tells a TCP or UDP connection by its protocol, addresses and ports.
// The table is read every 20 seconds and most of it is not new, so the line is
// not taken apart for it.
//
//	ipv4 2 tcp 6 431999 ESTABLISHED src=.. dst=.. sport=.. dport=.. src=.. ..
func flowKey(seed maphash.Seed, line []byte) (key uint64, ok bool) {
	i := bytes.Index(line, []byte("src="))
	if i < 0 {
		return 0, false
	}
	udp := bytes.Contains(line[:i], []byte(" udp "))
	if !udp && !bytes.Contains(line[:i], []byte(" tcp ")) {
		return 0, false
	}
	rest := line[i:]
	p := bytes.Index(rest, []byte("dport="))
	if p < 0 {
		return 0, false
	}
	end := bytes.IndexByte(rest[p:], ' ')
	if end < 0 {
		return 0, false
	}
	key = maphash.Bytes(seed, rest[:p+end])
	if udp {
		key = ^key
	}
	return key, true
}

func parseFlow(line string) (f flow, ok bool) {
	var addrs [4]netip.Addr // src, dst, then those of the answers
	n := 0
	for x := range strings.FieldsSeq(line) {
		k, v, eq := strings.Cut(x, "=")
		switch {
		case !eq:
			f.udp = f.udp || x == "udp"
		case k == "src" || k == "dst":
			a, err := netip.ParseAddr(v)
			if err != nil || n == len(addrs) {
				return f, false
			}
			addrs[n] = a.Unmap()
			n++
		case k == "dport" && f.port == 0: // the first one
			p, err := strconv.ParseUint(v, 10, 16)
			if err != nil {
				return f, false
			}
			f.port = uint16(p)
		case k == "mark":
			m, err := strconv.ParseUint(v, 10, 32)
			if err != nil {
				return f, false
			}
			f.mark = uint32(m)
		}
	}
	f.src, f.dst, f.from, f.back = addrs[0], addrs[1], addrs[2], addrs[3]
	return f, n == len(addrs)
}
