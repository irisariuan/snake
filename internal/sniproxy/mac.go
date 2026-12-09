package sniproxy

import "net/netip"

var sharedNeigh neighbors

// MAC returns a LAN client's MAC address from the kernel's neighbour
// table ("" if unknown), for callers outside the proxy.
func MAC(ip netip.Addr) string { return sharedNeigh.mac(ip) }
