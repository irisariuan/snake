package dnsinspect

import (
	"net"
	"sync"

	"golang.org/x/sys/unix"
)

// link sends IP packets straight out of an interface, past the firewall and
// connection tracking.
type link struct {
	mu sync.RWMutex // a late Send must not use a closed descriptor
	fd int          // -1: closed
}

func openLink() (*link, error) {
	// Protocol 0: it receives nothing.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	return &link{fd: fd}, nil
}

// Send sends an IP packet out of interface ifindex to the link address hw
// (nil on a link without addresses, such as a tunnel).
func (l *link) Send(ifindex int, hw net.HardwareAddr, pkt []byte) error {
	proto := uint16(unix.ETH_P_IP)
	if pkt[0]>>4 == 6 {
		proto = unix.ETH_P_IPV6
	}
	to := &unix.SockaddrLinklayer{Protocol: proto<<8 | proto>>8, Ifindex: ifindex, Halen: uint8(len(hw))}
	copy(to.Addr[:], hw)
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.fd < 0 {
		return net.ErrClosed
	}
	return unix.Sendto(l.fd, pkt, 0, to)
}

func (l *link) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fd >= 0 {
		unix.Close(l.fd)
		l.fd = -1
	}
}

// Link is a link for others.
type Link = link

// OpenLink opens one.
func OpenLink() (*Link, error) { return openLink() }
