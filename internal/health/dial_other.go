//go:build !linux

package health

import (
	"errors"
	"net"
	"syscall"
	"time"
)

func markedDialer(mark uint32, timeout time.Duration) *net.Dialer {
	d := &net.Dialer{Timeout: timeout}
	if mark != 0 {
		d.Control = func(_, _ string, _ syscall.RawConn) error {
			return errors.New("SO_MARK requires Linux")
		}
	}
	return d
}
