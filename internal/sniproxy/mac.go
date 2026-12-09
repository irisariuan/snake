package sniproxy

import "net/netip"

var sharedNeigh neighbors

// MAC returns a LAN client's MAC address from the kernel's neighbour
// table ("" if unknown), for callers outside the proxy.
func MAC(ip netip.Addr) string { return sharedNeigh.mac(ip) }

// Neighbor is one entry of the kernel's neighbour table (ARP and NDP).
type Neighbor struct {
	IP      netip.Addr
	MAC     string
	Ifindex int
	// Stale: the kernel could not (or not yet) reach the address; the
	// link address is not to be relied on.
	Stale bool
}

// Neighbors reads the neighbour table afresh.
func Neighbors() ([]Neighbor, error) { return dumpNeighborList() }
