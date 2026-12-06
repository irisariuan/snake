package health

import (
	"net"
	"syscall"
	"time"
)

// markedDialer returns a dialer whose sockets carry the tunnel probe mark, so
// they are routed through the tunnel's probe table (never WAN).
func markedDialer(mark uint32, timeout time.Duration) *net.Dialer {
	return &net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, c syscall.RawConn) error {
			var serr error
			err := c.Control(func(fd uintptr) {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, int(mark))
			})
			if err != nil {
				return err
			}
			return serr
		},
	}
}
