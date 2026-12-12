package webrtc

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
)

// parseConnFields is parseConn as it was written first, with
// strings.Fields: the reference the in-place parser must agree with.
func parseConnFields(line string, mask uint32, shift uint) (c Conn, marked, live bool) {
	f := strings.Fields(line)
	if len(f) < 6 {
		return
	}
	c.V6 = f[0] == "ipv6"
	var mark uint64
	for _, x := range f {
		if c.Src == "" && strings.HasPrefix(x, "src=") {
			c.Src = strings.TrimPrefix(x, "src=")
		}
		if c.Dst == "" && strings.HasPrefix(x, "dst=") {
			c.Dst = strings.TrimPrefix(x, "dst=")
		}
		if strings.HasPrefix(x, "mark=") {
			mark, _ = strconv.ParseUint(strings.TrimPrefix(x, "mark="), 10, 32)
		}
	}
	if c.Src == "" {
		return
	}
	canon := func(s string) string {
		if ip := net.ParseIP(s); ip != nil {
			return ip.String()
		}
		return s
	}
	c.Src, c.Dst = canon(c.Src), canon(c.Dst)
	c.ID = int((uint32(mark) & mask) >> shift)
	marked = c.ID != 0
	live = !strings.Contains(line, " TIME_WAIT ") && !strings.Contains(line, " CLOSE ") && !strings.Contains(line, " FIN_WAIT ")
	return
}

// conntrackTable is a connection table of n entries in the format of
// /proc/net/nf_conntrack: TCP and UDP, both families, some marked.
func conntrackTable(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		port := 40000 + i%20000
		switch i % 4 {
		case 0:
			fmt.Fprintf(&b, "ipv4     2 tcp      6 %d ESTABLISHED src=192.168.50.%d dst=142.250.%d.%d sport=%d dport=443 packets=120 bytes=14000 src=142.250.%d.%d dst=85.1.2.3 sport=443 dport=%d packets=200 bytes=250000 [ASSURED] mark=%d use=2\n",
				400000+i, i%250+2, i%200, i%250, port, i%200, i%250, port, (i%5)<<22)
		case 1:
			fmt.Fprintf(&b, "ipv4     2 udp      17 %d src=192.168.50.%d dst=8.8.%d.%d sport=%d dport=443 packets=12 bytes=1400 src=8.8.%d.%d dst=85.1.2.3 sport=443 dport=%d packets=20 bytes=25000 [ASSURED] mark=0 use=2\n",
				i%180, i%250+2, i%200, i%250, port, i%200, i%250, port)
		case 2:
			fmt.Fprintf(&b, "ipv6     10 tcp      6 %d ESTABLISHED src=2a02:1210:0000:0000:0000:0000:0000:%04x dst=2606:4700:4700:0000:0000:0000:0000:%04x sport=%d dport=443 packets=120 bytes=14000 src=2606:4700:4700:0000:0000:0000:0000:%04x dst=2a02:1210:0000:0000:0000:0000:0000:%04x sport=443 dport=%d packets=200 bytes=250000 [ASSURED] mark=%d use=2\n",
				400000+i, i%65000, i%65000, port, i%65000, i%65000, port, (i%3)<<22)
		default:
			fmt.Fprintf(&b, "ipv4     2 tcp      6 %d TIME_WAIT src=192.168.50.%d dst=17.250.%d.%d sport=%d dport=443 packets=12 bytes=1400 src=17.250.%d.%d dst=85.1.2.3 sport=443 dport=%d packets=20 bytes=25000 [ASSURED] mark=0 use=2\n",
				i%120, i%250+2, i%200, i%250, port, i%200, i%250, port)
		}
	}
	return b.String()
}

func TestParseConnMatchesReference(t *testing.T) {
	lines := strings.Split(conntrackTable(2000), "\n")
	lines = append(lines,
		"",
		"   ",
		"ipv4 2 tcp 6 5",
		"ipv4 2 tcp 6 5 CLOSE src=10.0.0.1 dst=10.0.0.2 mark=4194304",
		"ipv4 2 tcp 6 5 FIN_WAIT src=10.0.0.1 dst=10.0.0.2 mark=4194304 use=1",
		"ipv4 2 tcp 6 5 ESTABLISHED dst=10.0.0.2 sport=1 dport=2 mark=4194304",           // no source
		"ipv4 2 tcp 6 5 ESTABLISHED src=10.0.0.1 sport=1 dport=2 mark=4194304",           // no destination
		"ipv4 2 tcp 6 5 ESTABLISHED src=10.0.0.1 dst=10.0.0.2 mark=99999999999 use=1",    // out of range
		"ipv4 2 tcp 6 5 ESTABLISHED src=10.0.0.1 dst=10.0.0.2 mark=0x400000 use=1",       // not decimal
		"ipv4 2 tcp 6 5 ESTABLISHED src=10.0.0.1 dst=10.0.0.2 mark=4194304 mark=8388608", // the last one counts
		"ipv4 2 tcp 6 5 ESTABLISHED src=010.0.0.1 dst=bogus mark=4194304 use=1",          // not addresses
		"ipv4 2 tcp 6 5 ESTABLISHED src= dst= mark= use=1",
		"ipv6 10 tcp 6 5 ESTABLISHED src=::ffff:10.0.0.1 dst=fe80:0000:0000:0000:0000:0000:0000:0001 mark=4194304",
		"ipv6 10 udp 17 5 src=2001:db8::1 dst=2001:0db8:0000:0000:0000:0000:0000:0002 secmark=0 mark=12582912 use=1",
		"ipv4\t2\ttcp\t6\t5\tESTABLISHED\tsrc=10.0.0.1\tdst=10.0.0.2\tmark=4194304",
		"ipv4 2 tcp 6 5 ESTABLISHED srcx=1 src=10.0.0.9 dstx=2 dst=10.0.0.8 marker=1 m s d mark=4194304")
	for _, mask := range []uint32{0x3fc00000, 0x00ff0000, 0} {
		shift := markShift(mask)
		for _, l := range lines {
			wc, wm, wl := parseConnFields(l, mask, shift)
			gc, gm, gl := parseConn(l, mask, shift)
			if gc != wc || gm != wm || gl != wl {
				t.Errorf("mask %#x, line %q:\n got %+v marked=%v live=%v\nwant %+v marked=%v live=%v", mask, l, gc, gm, gl, wc, wm, wl)
			}
		}
	}
}

func BenchmarkParseConn10k(b *testing.B) {
	lines := strings.Split(strings.TrimSpace(conntrackTable(10000)), "\n")
	b.ReportAllocs()
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		for _, l := range lines {
			parseConn(l, 0x3fc00000, 22)
		}
	}
}

func BenchmarkParseConnFields10k(b *testing.B) {
	lines := strings.Split(strings.TrimSpace(conntrackTable(10000)), "\n")
	b.ReportAllocs()
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		for _, l := range lines {
			parseConnFields(l, 0x3fc00000, 22)
		}
	}
}
