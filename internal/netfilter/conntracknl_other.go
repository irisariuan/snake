//go:build !linux

package netfilter

import (
	"errors"
	"net/netip"
)

// Conntrack is a stub on non-Linux hosts.
type Conntrack struct{}

func OpenConntrack() (*Conntrack, error) { return nil, errors.New("conntrack netlink requires Linux") }
func (*Conntrack) Close() error          { return nil }
func (*Conntrack) Delete(uint8, netip.AddrPort, netip.AddrPort) error {
	return errors.New("conntrack netlink requires Linux")
}
