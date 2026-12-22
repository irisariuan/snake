//go:build linux

package netfilter

import (
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"github.com/irisariuan/snake/internal/system"
)

// The add request for a registered connection, attribute by attribute as
// the kernel's hash:ip,port,ip type reads it (hash_ipportip4_uadt and
// hash_ipportip6_uadt in net/netfilter/ipset/ip_set_hash_ipportip.c):
// IPSET_ATTR_IP 1 and IPSET_ATTR_IP2 20 nested with the address in network
// order, IPSET_ATTR_PORT 4 as 16 bits in network order and flagged so,
// IPSET_ATTR_PROTO 7 as one byte.
func TestFlowMessage(t *testing.T) {
	type attr struct {
		typ   uint16
		flags uint16 // NLA_F_NESTED, NLA_F_NET_BYTEORDER
		data  []byte
	}
	decode := func(b []byte) []attr {
		t.Helper()
		ad, err := netlink.NewAttributeDecoder(b)
		if err != nil {
			t.Fatal(err)
		}
		var out []attr
		for ad.Next() {
			a := attr{typ: ad.Type(), data: ad.Bytes()}
			if ad.TypeFlags()&netlink.Nested != 0 {
				a.flags |= netlink.Nested
			}
			if ad.TypeFlags()&netlink.NetByteOrder != 0 {
				a.flags |= netlink.NetByteOrder
			}
			out = append(out, a)
		}
		if err := ad.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	find := func(as []attr, typ uint16) attr {
		t.Helper()
		for _, a := range as {
			if a.typ == typ {
				return a
			}
		}
		t.Fatalf("no attribute %d in %+v", typ, as)
		return attr{}
	}
	for _, c := range []struct {
		src, dst string
		proto    uint8
		port     uint16
		family   uint8
		addrType uint16
	}{
		{"192.168.50.10", "203.0.113.9", 6, 40001, unix.AF_INET, 1},
		{"::ffff:192.168.50.10", "203.0.113.9", 17, 53, unix.AF_INET, 1},
		{"fd00::10", "2001:db8::9", 17, 443, unix.AF_INET6, 2},
	} {
		src, dst := netip.MustParseAddr(c.src), netip.MustParseAddr(c.dst)
		ae, fam, err := flowMessage("SNK_1_c4", src, c.proto, c.port, dst, 0)
		if err != nil {
			t.Fatal(err)
		}
		if fam != c.family {
			t.Errorf("%s: family %d, want %d", c.src, fam, c.family)
		}
		b, err := ae.Encode()
		if err != nil {
			t.Fatal(err)
		}
		top := decode(b)
		if p := find(top, 1); len(p.data) != 1 || p.data[0] != 6 {
			t.Errorf("protocol attribute %+v", p)
		}
		if n := find(top, 2); string(n.data) != "SNK_1_c4\x00" {
			t.Errorf("set name %q", n.data)
		}
		data := find(top, 7)
		if data.flags&netlink.Nested == 0 {
			t.Errorf("data attribute is not nested")
		}
		in := decode(data.data)
		if len(in) != 4 {
			t.Errorf("%d entry attributes, want 4: %+v", len(in), in)
		}
		for typ, want := range map[uint16]netip.Addr{1: src.Unmap(), 20: dst.Unmap()} {
			a := find(in, typ)
			if a.flags&netlink.Nested == 0 {
				t.Errorf("address attribute %d is not nested", typ)
			}
			ip := decode(a.data)
			if len(ip) != 1 || ip[0].typ != c.addrType || ip[0].flags&netlink.NetByteOrder == 0 || string(ip[0].data) != string(want.AsSlice()) {
				t.Errorf("address attribute %d: %+v, want type %d with %v", typ, ip, c.addrType, want)
			}
		}
		if p := find(in, 4); p.flags&netlink.NetByteOrder == 0 || len(p.data) != 2 || uint16(p.data[0])<<8|uint16(p.data[1]) != c.port {
			t.Errorf("port attribute %+v, want %d in network order", p, c.port)
		}
		if p := find(in, 7); len(p.data) != 1 || p.data[0] != c.proto {
			t.Errorf("protocol attribute %+v, want %d", p, c.proto)
		}
	}
	if _, _, err := flowMessage("S", netip.MustParseAddr("192.168.50.10"), 6, 1, netip.MustParseAddr("2001:db8::9"), 0); err == nil {
		t.Error("addresses of two families accepted")
	}
	if _, _, err := flowMessage("S", netip.Addr{}, 6, 1, netip.MustParseAddr("2001:db8::9"), 0); err == nil {
		t.Error("no source address accepted")
	}
}

// Without netlink a registered connection goes through the ipset tool, as
// one restore line; bad input starts no process.
func TestAddFlowTool(t *testing.T) {
	rec := &system.Recorder{}
	x := IPSet{R: rec}
	if err := x.AddFlow("SNK_1_c4", netip.MustParseAddr("::ffff:192.168.50.10"), "tcp", 40001, netip.MustParseAddr("203.0.113.9"), 0); err != nil {
		t.Fatal(err)
	}
	want := "ipset -exist restore <<EOF\nadd SNK_1_c4 192.168.50.10,tcp:40001,203.0.113.9\nEOF"
	if len(rec.Commands) != 1 || rec.Commands[0] != want {
		t.Fatalf("commands %q, want %q", rec.Commands, want)
	}
	rec.Commands = nil
	addr := netip.MustParseAddr
	for _, bad := range []struct {
		src   netip.Addr
		proto string
		port  int
		dst   netip.Addr
	}{
		{addr("192.168.50.10"), "icmp", 1, addr("203.0.113.9")},
		{addr("192.168.50.10"), "tcp", 0, addr("203.0.113.9")},
		{addr("192.168.50.10"), "udp", 65536, addr("203.0.113.9")},
		{netip.Addr{}, "tcp", 1, addr("203.0.113.9")},
		{addr("192.168.50.10"), "tcp", 1, netip.Addr{}},
		{addr("192.168.50.10"), "tcp", 1, addr("2001:db8::9")},
		{addr("fe80::1%br0"), "tcp", 1, addr("2001:db8::9")},
		{addr("fd00::10"), "tcp", 1, addr("2001:db8::9%eth0")},
	} {
		if err := x.AddFlow("SNK_1_c4", bad.src, bad.proto, bad.port, bad.dst, 0); err == nil {
			t.Errorf("%v %s port %d %v accepted", bad.src, bad.proto, bad.port, bad.dst)
		}
	}
	if len(rec.Commands) != 0 {
		t.Errorf("bad input ran %q", rec.Commands)
	}
}

// What the kernel's answers to a netlink add mean: a full or a missing set
// settles the call without the ipset tool and is no fault of netlink; any
// other failure asks the tool and counts as one.
func TestAddAnswer(t *testing.T) {
	kernel := func(n syscall.Errno) error {
		return fmt.Errorf("ipset add: %w", &netlink.OpError{Op: "receive", Err: n})
	}
	for _, c := range []struct {
		name          string
		err           error
		done, isError bool
		fault         bool
	}{
		{"added", nil, true, false, false},
		{"full set", kernel(4352), true, true, false},
		{"zero address", kernel(4353), true, true, false},
		{"another refusal of the set type", kernel(4354), true, true, false},
		{"missing set", kernel(syscall.ENOENT), true, true, false},
		{"protocol error", kernel(4097), false, false, true},
		{"out of memory", kernel(syscall.ENOMEM), false, false, true},
		{"not a kernel answer", errors.New("socket closed"), false, false, true},
	} {
		done, out, fault := addAnswer("SNK_1_c4", c.err)
		if done != c.done || (out != nil) != c.isError || fault != c.fault {
			t.Errorf("%s: done %v, error %v, fault %v", c.name, done, out, fault)
		}
	}
}

// Faults count up to the limit and stay there; an answer that is no fault
// starts the count again only below it.
func TestNoteAnswer(t *testing.T) {
	var n atomic.Int32
	fault := errors.New("refused")
	noteAnswer(&n, true, fault, "")
	noteAnswer(&n, true, fault, "")
	noteAnswer(&n, false, nil, "")
	if n.Load() != 0 {
		t.Fatalf("%d faults after a success", n.Load())
	}
	for i := 0; i < nlFaultLimit+1; i++ {
		noteAnswer(&n, true, fault, "")
	}
	noteAnswer(&n, false, nil, "")
	if n.Load() < nlFaultLimit {
		t.Fatalf("a late success brought the count back to %d", n.Load())
	}
}
