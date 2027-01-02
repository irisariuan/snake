package engine

import (
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake/internal/sniproxy"
)

// The rules that act for one device (sessions, if:, variables) go by its address. But a
// device that asks the router over IPv6 connects to the IPv4 addresses it gets from its
// IPv4 address, and the other way round. And it may ask from an IPv6 address that it
// uses for nothing else, such as a link-local one:
//
//	fe80::23 asks for cdn.example --> 203.0.113.80   for 192.168.50.23
//	                              \-> 2001:db8:1::80 for 2001:db8::23 (each that the router knows)
//
// The table of neighbours says which addresses have one MAC address.

const (
	// deviceTableAge is how long a copy of the table counts, and deviceTableRetry how
	// long for an address that is not in it.
	deviceTableAge, deviceTableRetry = time.Second, 100 * time.Millisecond
	// maxDeviceAddrs limits the addresses of one device: each may get a rule for each
	// address of a site.
	maxDeviceAddrs = 16
)

// deviceTable is a copy of the table of neighbours. Every answer asks for it.
type deviceTable struct {
	mu   sync.Mutex
	at   time.Time
	list []sniproxy.Neighbor
}

// devicesWith is the table of neighbours, for the device at from. For devices without an
// IPv4 address there (one that slept has to be found again first) it has the one that
// the router gave them (DHCP).
func (e *Engine) devicesWith(from netip.Addr) []sniproxy.Neighbor {
	t := &e.devices
	t.mu.Lock()
	defer t.mu.Unlock()
	age := time.Since(t.at)
	if age < deviceTableRetry || age < deviceTableAge && slices.ContainsFunc(t.list, func(n sniproxy.Neighbor) bool { return plainAddr(n.IP) == from }) {
		return t.list
	}
	table, leases := e.neighbors, e.leases
	if table == nil {
		table = sniproxy.Neighbors
	}
	if leases == nil {
		leases = Clients
	}
	list, err := table()
	if err != nil {
		list = nil
	}
	list = slices.Clone(list)
	has := map[string]bool{}
	for _, n := range list {
		if plainAddr(n.IP).Is4() {
			has[strings.ToLower(n.MAC)] = true
		}
	}
	for _, c := range leases() {
		if a, err := netip.ParseAddr(c.IP); err == nil && a.Is4() && !has[strings.ToLower(c.MAC)] {
			list = append(list, sniproxy.Neighbor{IP: a, MAC: c.MAC})
		}
	}
	t.list, t.at = list, time.Now()
	return list
}

func plainAddr(a netip.Addr) netip.Addr { return a.Unmap().WithZone("") }

// sameMAC lists the addresses in the table of the device that has this one.
func sameMAC(list []sniproxy.Neighbor, from netip.Addr) (out []netip.Addr) {
	i := slices.IndexFunc(list, func(n sniproxy.Neighbor) bool { return plainAddr(n.IP) == from })
	if i < 0 {
		return nil
	}
	for _, n := range list {
		if strings.EqualFold(n.MAC, list[i].MAC) {
			out = append(out, plainAddr(n.IP))
		}
	}
	return out
}

// deviceAddrs lists the addresses of a device, the given one first. A device has one
// IPv4 address: others with its MAC address are devices behind a repeater.
func (e *Engine) deviceAddrs(from netip.Addr) []netip.Addr {
	from = plainAddr(from)
	out := []netip.Addr{from}
	for _, a := range sameMAC(e.devicesWith(from), from) {
		if len(out) == maxDeviceAddrs {
			break
		}
		if !a.IsLinkLocalUnicast() && (a.Is6() || from.Is6()) && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

// addrStrings is deviceAddrs in text.
func (e *Engine) addrStrings(client string) []string {
	from, err := netip.ParseAddr(client)
	if err != nil {
		return []string{client}
	}
	var out []string
	for _, a := range e.deviceAddrs(from) {
		out = append(out, a.String())
	}
	return out
}

// sourcesOf lists those of a device's addresses that it connects from to a kind of
// address; all are its deviceAddrs.
func sourcesOf(all []netip.Addr, v6 bool) []netip.Addr {
	out := slices.DeleteFunc(slices.Clone(all), func(a netip.Addr) bool { return a.Is6() != v6 || a.IsLinkLocalUnicast() })
	if len(out) == 0 && all[0].Is6() == v6 {
		return all[:1] // nothing better is known
	}
	return out
}

// lookPart is an address of a device and the addresses of a site that it connects to
// from there.
type lookPart struct {
	client string
	addrs  []string
}

// lookParts are those of an answer to client, for the device's addresses that covers
// has (nil: every one).
func (e *Engine) lookParts(client string, addrs []string, covers func(net.IP) bool) (out []lookPart) {
	from, err := netip.ParseAddr(client)
	if err != nil {
		return nil
	}
	all := e.deviceAddrs(from)
	for _, v6 := range []bool{false, true} {
		of := slices.DeleteFunc(slices.Clone(addrs), func(a string) bool { return isV6(a) != v6 })
		if len(of) == 0 {
			continue
		}
		for _, src := range sourcesOf(all, v6) {
			if covers == nil || covers(src.AsSlice()) {
				out = append(out, lookPart{src.String(), of})
			}
		}
	}
	return out
}

// coversLook is dnsinspect.Rules.For: covers has one of the addresses that the device
// connects from to addrs (none: one of all its addresses).
func (e *Engine) coversLook(covers func(net.IP) bool, client net.IP, addrs []net.IP) bool {
	from, ok := netip.AddrFromSlice(client)
	if !ok {
		return covers(client)
	}
	all := e.deviceAddrs(from)
	has := func(a netip.Addr) bool { return covers(a.AsSlice()) }
	if len(addrs) == 0 {
		return slices.ContainsFunc(all, has)
	}
	for _, v6 := range []bool{false, true} {
		if slices.ContainsFunc(addrs, func(a net.IP) bool { return (a.To4() == nil) == v6 }) && slices.ContainsFunc(sourcesOf(all, v6), has) {
			return true
		}
	}
	return false
}

// deviceLookedUp is lookedUp for each address of the device: the values of variables are
// kept by address.
func (e *Engine) deviceLookedUp(policy int, client string, names []string, covers func(net.IP) bool) {
	for _, c := range e.addrStrings(client) {
		if covers == nil || covers(net.ParseIP(c)) {
			e.lookedUp(policy, c, names)
		}
	}
}
