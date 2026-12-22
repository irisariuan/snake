//go:build linux

package netfilter

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// Kernel ipset netlink protocol (include/uapi/linux/netfilter/ipset/ip_set.h).
const (
	nfnlSubsysIPSet = 6
	ipsetProtocol   = 6

	ipsetCmdProtocol = 1
	ipsetCmdAdd      = 9
	ipsetCmdDel      = 10
	ipsetCmdTest     = 11

	ipsetAttrProtocol = 1
	ipsetAttrSetname  = 2
	ipsetAttrData     = 7
	ipsetAttrIP       = 1
	ipsetAttrCIDR     = 3
	ipsetAttrPort     = 4
	ipsetAttrTimeout  = 6
	ipsetAttrProto    = 7
	ipsetAttrIP2      = 20
	ipsetAttrIPv4     = 1
	ipsetAttrIPv6     = 2

	ipsetErrExist = 4103 // test: element is not in the set
)

// NL adds and tests ipset entries over netlink, without spawning the ipset
// tool (milliseconds per call on a router; this is microseconds). It is safe
// for concurrent use.
type NL struct {
	c *netlink.Conn
	// faults and flowFaults count the adds in a row that failed for a
	// reason of the netlink path (see nlFaultLimit): faults for plain
	// addresses, which turns netlink off altogether, flowFaults for
	// connections (AddFlow), which turns it off for those only.
	faults     atomic.Int32
	flowFaults atomic.Int32
}

// OpenNL connects to the kernel and checks that it speaks the ipset
// protocol snake uses.
func OpenNL() (*NL, error) {
	c, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return nil, err
	}
	n := &NL{c: c}
	ae := netlink.NewAttributeEncoder()
	ae.Uint8(ipsetAttrProtocol, ipsetProtocol)
	// The protocol command answers with a message of its own: no ACK.
	if _, err := n.execFlags(ipsetCmdProtocol, unix.AF_INET, ae, netlink.Request); err != nil {
		c.Close()
		return nil, fmt.Errorf("ipset netlink protocol: %w", err)
	}
	return n, nil
}

// Close releases the socket.
func (n *NL) Close() error { return n.c.Close() }

// Usable reports whether netlink calls should be tried.
func (n *NL) Usable() bool { return n != nil && n.faults.Load() < nlFaultLimit }

func (n *NL) exec(cmd uint16, family uint8, ae *netlink.AttributeEncoder) ([]netlink.Message, error) {
	// No NLM_F_EXCL: adding an existing entry succeeds and resets its
	// timeout, like `ipset -exist add`.
	return n.execFlags(cmd, family, ae, netlink.Request|netlink.Acknowledge)
}

func (n *NL) execFlags(cmd uint16, family uint8, ae *netlink.AttributeEncoder, flags netlink.HeaderFlags) ([]netlink.Message, error) {
	attrs, err := ae.Encode()
	if err != nil {
		return nil, err
	}
	// struct nfgenmsg { family, version, res_id (be16) }
	data := append([]byte{family, unix.NFNETLINK_V0, 0, 0}, attrs...)
	return n.c.Execute(netlink.Message{
		Header: netlink.Header{
			Type:  netlink.HeaderType(nfnlSubsysIPSet<<8 | cmd),
			Flags: flags,
		},
		Data: data,
	})
}

func adtMessage(set string, ip net.IP) (*netlink.AttributeEncoder, uint8) {
	return adtNetMessage(set, ip, -1)
}

// adtNetMessage is adtMessage for a network of bits prefix bits (-1: a
// plain address).
func adtNetMessage(set string, ip net.IP, bits int) (*netlink.AttributeEncoder, uint8) {
	family, typ, raw := uint8(unix.AF_INET), uint16(ipsetAttrIPv4), []byte(ip.To4())
	if raw == nil {
		family, typ, raw = unix.AF_INET6, ipsetAttrIPv6, []byte(ip.To16())
	}
	ae := netlink.NewAttributeEncoder()
	ae.Uint8(ipsetAttrProtocol, ipsetProtocol)
	ae.String(ipsetAttrSetname, set)
	ae.Nested(ipsetAttrData, func(d *netlink.AttributeEncoder) error {
		d.Nested(ipsetAttrIP, func(a *netlink.AttributeEncoder) error {
			a.Bytes(typ|netlink.NetByteOrder, raw)
			return nil
		})
		if bits >= 0 {
			d.Uint8(ipsetAttrCIDR, uint8(bits))
		}
		return nil
	})
	return ae, family
}

func errno(err error) syscall.Errno {
	var oe *netlink.OpError
	if errors.As(err, &oe) {
		var en syscall.Errno
		if errors.As(oe.Err, &en) {
			return en
		}
	}
	return 0
}

// Add adds addresses to a set (existing entries are refreshed).
func (n *NL) Add(set string, ips []net.IP) error {
	for _, ip := range ips {
		ae, fam := adtMessage(set, ip)
		if _, err := n.exec(ipsetCmdAdd, fam, ae); err != nil {
			return fmt.Errorf("ipset add %s %s: %w", set, ip, err)
		}
	}
	return nil
}

// AddNets adds networks to a hash:net set (existing entries are refreshed:
// their timeout starts again).
func (n *NL) AddNets(set string, nets []*net.IPNet) error {
	for _, nw := range nets {
		bits, _ := nw.Mask.Size()
		ae, fam := adtNetMessage(set, nw.IP, bits)
		if _, err := n.exec(ipsetCmdAdd, fam, ae); err != nil {
			return fmt.Errorf("ipset add %s %s: %w", set, nw, err)
		}
	}
	return nil
}

// flowMessage is the add request for the entry src,proto:port,dst of a
// hash:ip,port,ip set. The kernel wants the port in network byte order and
// marked as such (ip_set_attr_netorder in the set type's uadt).
func flowMessage(set string, src netip.Addr, proto uint8, port uint16, dst netip.Addr, seconds int) (*netlink.AttributeEncoder, uint8, error) {
	src, dst = src.Unmap(), dst.Unmap()
	if !src.IsValid() || !dst.IsValid() || src.Is4() != dst.Is4() {
		return nil, 0, fmt.Errorf("ipset add %s: source %s and destination %s are not addresses of one family", set, src, dst)
	}
	family, typ := uint8(unix.AF_INET), uint16(ipsetAttrIPv4)
	if src.Is6() {
		family, typ = unix.AF_INET6, ipsetAttrIPv6
	}
	addr := func(a netip.Addr) func(*netlink.AttributeEncoder) error {
		return func(e *netlink.AttributeEncoder) error {
			e.Bytes(typ|netlink.NetByteOrder, a.AsSlice())
			return nil
		}
	}
	ae := netlink.NewAttributeEncoder()
	ae.Uint8(ipsetAttrProtocol, ipsetProtocol)
	ae.String(ipsetAttrSetname, set)
	ae.Nested(ipsetAttrData, func(d *netlink.AttributeEncoder) error {
		d.Nested(ipsetAttrIP, addr(src))
		d.Bytes(ipsetAttrPort|netlink.NetByteOrder, []byte{byte(port >> 8), byte(port)})
		d.Uint8(ipsetAttrProto, proto)
		d.Nested(ipsetAttrIP2, addr(dst))
		if seconds > 0 {
			d.Bytes(ipsetAttrTimeout|netlink.NetByteOrder, binary.BigEndian.AppendUint32(nil, uint32(seconds)))
		}
		return nil
	})
	return ae, family, nil
}

// AddFlow adds the entry src,proto:port,dst to a hash:ip,port,ip set (an
// entry already there is refreshed: its timeout starts again) for a number
// of seconds, 0 for the set's own timeout. proto is the IP protocol number.
func (n *NL) AddFlow(set string, src netip.Addr, proto uint8, port uint16, dst netip.Addr, seconds int) error {
	ae, fam, err := flowMessage(set, src, proto, port, dst, seconds)
	if err != nil {
		return err
	}
	if _, err := n.exec(ipsetCmdAdd, fam, ae); err != nil {
		return fmt.Errorf("ipset add %s %s,%d:%d,%s: %w", set, src, proto, port, dst, err)
	}
	return nil
}

// DelFlow removes such an entry; one that is not there is no error.
func (n *NL) DelFlow(set string, src netip.Addr, proto uint8, port uint16, dst netip.Addr) error {
	ae, fam, err := flowMessage(set, src, proto, port, dst, 0)
	if err != nil {
		return err
	}
	if _, err := n.exec(ipsetCmdDel, fam, ae); err != nil && errno(err) != ipsetErrExist {
		return fmt.Errorf("ipset del %s %s,%d:%d,%s: %w", set, src, proto, port, dst, err)
	}
	return nil
}

// Test reports whether ip is in the set.
func (n *NL) Test(set string, ip net.IP) (bool, error) {
	ae, fam := adtMessage(set, ip)
	_, err := n.exec(ipsetCmdTest, fam, ae)
	switch {
	case err == nil:
		return true, nil
	case errno(err) == ipsetErrExist:
		return false, nil
	}
	return false, err
}

// parseIPs returns the entries as plain addresses, or nil if any is not one
// (CIDRs and options go through the ipset tool).
func parseIPs(entries []string) []net.IP {
	out := make([]net.IP, 0, len(entries))
	for _, e := range entries {
		ip := net.ParseIP(e)
		if ip == nil {
			return nil
		}
		out = append(out, ip)
	}
	return out
}
