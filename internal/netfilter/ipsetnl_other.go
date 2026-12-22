//go:build !linux

package netfilter

import (
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
)

// NL is a stub on non-Linux hosts where netfilter netlink is unavailable.
type NL struct {
	faults     atomic.Int32
	flowFaults atomic.Int32
}

func OpenNL() (*NL, error)               { return nil, errors.New("ipset netlink requires Linux") }
func (n *NL) Close() error               { return nil }
func (n *NL) Usable() bool               { return false }
func (n *NL) Add(string, []net.IP) error { return errors.New("ipset netlink requires Linux") }
func (n *NL) AddNets(string, []*net.IPNet) error {
	return errors.New("ipset netlink requires Linux")
}
func (n *NL) AddFlow(string, netip.Addr, uint8, uint16, netip.Addr, int) error {
	return errors.New("ipset netlink requires Linux")
}
func (n *NL) DelFlow(string, netip.Addr, uint8, uint16, netip.Addr) error {
	return errors.New("ipset netlink requires Linux")
}
func (n *NL) Test(string, net.IP) (bool, error) {
	return false, errors.New("ipset netlink requires Linux")
}

func errno(error) syscall.Errno  { return 0 }
func parseIPs([]string) []net.IP { return nil }
