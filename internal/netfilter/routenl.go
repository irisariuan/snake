//go:build linux

package netfilter

import (
	"errors"
	"net/netip"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// RouteTo asks the kernel how the router itself sends to an address: over which
// interface, and through which other router (not valid: none).
func RouteTo(a netip.Addr) (ifindex int, via netip.Addr, err error) {
	c, err := netlink.Dial(unix.NETLINK_ROUTE, nil)
	if err != nil {
		return 0, via, err
	}
	defer c.Close()
	family := uint8(unix.AF_INET)
	if a.Is6() {
		family = unix.AF_INET6
	}
	ae := netlink.NewAttributeEncoder()
	ae.Bytes(unix.RTA_DST, a.AsSlice())
	attrs, err := ae.Encode()
	if err != nil {
		return 0, via, err
	}
	head := make([]byte, unix.SizeofRtMsg) // struct rtmsg
	head[0], head[1] = family, uint8(a.BitLen())
	msgs, err := c.Execute(netlink.Message{
		Header: netlink.Header{Type: unix.RTM_GETROUTE, Flags: netlink.Request},
		Data:   append(head, attrs...),
	})
	if err != nil {
		return 0, via, err
	}
	for _, m := range msgs {
		if m.Header.Type != unix.RTM_NEWROUTE || len(m.Data) < unix.SizeofRtMsg {
			continue
		}
		ad, err := netlink.NewAttributeDecoder(m.Data[unix.SizeofRtMsg:])
		if err != nil {
			return 0, via, err
		}
		for ad.Next() {
			switch ad.Type() {
			case unix.RTA_OIF:
				ifindex = int(ad.Uint32())
			case unix.RTA_GATEWAY:
				via, _ = netip.AddrFromSlice(ad.Bytes())
			}
		}
		if err := ad.Err(); err != nil {
			return 0, via, err
		}
		return ifindex, via, nil
	}
	return 0, via, errors.New("no route")
}
