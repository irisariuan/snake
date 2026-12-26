//go:build !linux

package dnsinspect

import (
	"errors"
	"net"
)

type link struct{}

func openLink() (*link, error) { return nil, errors.New("needs Linux") }

func (*link) Send(int, net.HardwareAddr, []byte) error { return errors.New("needs Linux") }

func (*link) Close() {}
