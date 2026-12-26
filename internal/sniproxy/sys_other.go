//go:build !linux

package sniproxy

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

func originalDst(*net.TCPConn) (netip.AddrPort, error) {
	return netip.AddrPort{}, errors.New("SO_ORIGINAL_DST requires Linux")
}

// OriginalDst is where a redirected connection was meant to go.
func OriginalDst(c *net.TCPConn) (netip.AddrPort, error) { return originalDst(c) }

func markedDialer(mark uint32, timeout time.Duration) *net.Dialer {
	d := &net.Dialer{Timeout: timeout}
	if mark != 0 {
		d.Control = func(_, _ string, _ syscall.RawConn) error {
			return errors.New("SO_MARK requires Linux")
		}
	}
	return d
}

type neighbors struct {
	mu      sync.Mutex
	byIP    map[netip.Addr]string
	fetched time.Time
	dump    func() (map[netip.Addr]string, error)
}

const (
	neighMaxAge   = 30 * time.Second
	neighMinRetry = time.Second
)

func (n *neighbors) mac(ip netip.Addr) string {
	ip = ip.Unmap()
	n.mu.Lock()
	defer n.mu.Unlock()
	m, ok := n.byIP[ip]
	age := time.Since(n.fetched)
	if (ok && age < neighMaxAge) || (!ok && age < neighMinRetry) {
		return m
	}
	if n.dump != nil {
		if t, err := n.dump(); err == nil {
			n.byIP = t
		}
	}
	n.fetched = time.Now()
	return n.byIP[ip]
}

func dumpNeighborList() ([]Neighbor, error) { return nil, errors.New("neighbour table requires Linux") }
