package system

import "syscall"

// BindTo returns a net.ListenConfig.Control that limits the socket to the
// interface that iface names when it is opened.
func BindTo(iface func() string) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			sockErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface())
		}); err != nil {
			return err
		}
		return sockErr
	}
}
