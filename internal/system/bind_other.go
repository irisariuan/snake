//go:build !linux

package system

import (
	"errors"
	"syscall"
)

// BindTo works on Linux only: elsewhere the socket is refused rather than
// opened to every network.
func BindTo(func() string) func(network, address string, c syscall.RawConn) error {
	return func(string, string, syscall.RawConn) error { return errors.ErrUnsupported }
}
