//go:build linux

package api

import (
	"context"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// listen opens a TCP listener that keeps the headers of each connection's
// first packet (TCP_SAVE_SYN, Linux 4.2 and later), so a handler can tell
// which DSCP value a client's packets arrive with: see synDSCP. On an
// older kernel the option fails and is left off.
func listen(addr string) (net.Listener, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		_ = c.Control(func(fd uintptr) {
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_SAVE_SYN, 1)
		})
		return nil
	}}
	// Go listens with Multipath TCP where the kernel has it, and such a
	// socket refuses the option (found by running it: ENOPROTOOPT).
	lc.SetMultipathTCP(false)
	return lc.Listen(context.Background(), "tcp", addr)
}

// synDSCP is the DSCP value of the packet that opened the connection, -1
// when it is not known (kernel without TCP_SAVE_SYN, not a TCP connection).
func synDSCP(c net.Conn) int {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return -1
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return -1
	}
	out := -1
	_ = rc.Control(func(fd uintptr) {
		// The saved headers start at the IP header.
		b, err := unix.GetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_SAVED_SYN)
		if err != nil {
			return
		}
		out = headerDSCP([]byte(b))
	})
	return out
}
