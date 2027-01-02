package sniproxy

import (
	"context"
	"net"
	"net/netip"
	"time"
)

var sharedNeigh neighbors

// MAC returns a LAN client's MAC address from the kernel's neighbour
// table ("" if unknown), for callers outside the proxy.
func MAC(ip netip.Addr) string { return sharedNeigh.mac(ip) }

// MACTable is MAC with a copy of the table of its own: who asks all the time
// does not make the others' older.
func MACTable() func(ip netip.Addr) string { return new(neighbors).mac }

// Neighbor is one entry of the kernel's neighbour table (ARP and NDP).
type Neighbor struct {
	IP      netip.Addr
	MAC     string
	Ifindex int
	// Stale: the kernel could not (or not yet) reach the address; the
	// link address is not to be relied on.
	Stale bool
	// Unused is how long ago the router last sent something there.
	Unused time.Duration
}

// Neighbors reads the neighbour table afresh.
func Neighbors() ([]Neighbor, error) { return dumpNeighborList() }

// SetNeighbors replaces the kernel's neighbour table as the source of
// clients' MAC addresses (the helper is told the router's table).
func (p *Proxy) SetNeighbors(table func() (map[netip.Addr]string, error)) {
	p.neigh.mu.Lock()
	p.neigh.dump = table
	p.neigh.fetched = time.Time{}
	p.neigh.mu.Unlock()
}

// SetDial replaces how the proxy connects to sites (tests of packages
// that embed the proxy).
func (p *Proxy) SetDial(dial func(ctx context.Context, mark uint32, addr string) (net.Conn, error)) {
	p.dial = dial
}
