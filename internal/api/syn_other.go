//go:build !linux

package api

import "net"

func listen(addr string) (net.Listener, error) { return net.Listen("tcp", addr) }

func synDSCP(net.Conn) int { return -1 }
