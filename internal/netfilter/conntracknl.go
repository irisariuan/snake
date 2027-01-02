//go:build linux

package netfilter

import (
	"encoding/binary"
	"net/netip"
	"syscall"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// Conntrack netlink protocol (include/uapi/linux/netfilter/nfnetlink_conntrack.h).
const (
	nfnlSubsysCT = 1
	ctMsgDelete  = 2

	ctaTupleOrig    = 1
	ctaTupleIP      = 1
	ctaTupleProto   = 2
	ctaProtoNum     = 1
	ctaProtoSrcPort = 2
	ctaProtoDstPort = 3
)

// Conntrack asks the kernel to forget connections, without a program for each.
type Conntrack struct{ c *netlink.Conn }

// OpenConntrack opens it.
func OpenConntrack() (*Conntrack, error) {
	c, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return nil, err
	}
	return &Conntrack{c}, nil
}

// Close releases the socket.
func (c *Conntrack) Close() error { return c.c.Close() }

// Delete has the kernel forget the connection that began from src to dst. One that
// it does not have is no error.
func (c *Conntrack) Delete(proto uint8, src, dst netip.AddrPort) error {
	family, ip := uint8(unix.AF_INET), uint16(1) // CTA_IP_V4_SRC, then _DST
	if src.Addr().Is6() {
		family, ip = unix.AF_INET6, 3
	}
	ae := netlink.NewAttributeEncoder()
	// Without this the kernel would forget all connections, so an error ends it.
	ae.Nested(ctaTupleOrig, func(t *netlink.AttributeEncoder) error {
		t.Nested(ctaTupleIP, func(a *netlink.AttributeEncoder) error {
			a.Bytes(ip, src.Addr().AsSlice())
			a.Bytes(ip+1, dst.Addr().AsSlice())
			return nil
		})
		t.Nested(ctaTupleProto, func(p *netlink.AttributeEncoder) error {
			p.ByteOrder = binary.BigEndian
			p.Uint8(ctaProtoNum, proto)
			p.Uint16(ctaProtoSrcPort, src.Port())
			p.Uint16(ctaProtoDstPort, dst.Port())
			return nil
		})
		return nil
	})
	attrs, err := ae.Encode()
	if err != nil {
		return err
	}
	_, err = c.c.Execute(netlink.Message{
		Header: netlink.Header{Type: nfnlSubsysCT<<8 | ctMsgDelete, Flags: netlink.Request | netlink.Acknowledge},
		Data:   append([]byte{family, unix.NFNETLINK_V0, 0, 0}, attrs...),
	})
	if errno(err) == syscall.ENOENT {
		return nil
	}
	return err
}
