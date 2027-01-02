package engine

import (
	"cmp"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake/internal/dnsinspect"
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
	// address of a site. Old IPv6 addresses stay in the table for long.
	maxDeviceAddrs = 8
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
	has := map[string]bool{} // also the addresses: a lease may be over, and another device have it
	for _, n := range list {
		if a := plainAddr(n.IP); a.Is4() {
			has[strings.ToLower(n.MAC)], has[a.String()] = true, true
		}
	}
	for _, c := range leases() {
		if a, err := netip.ParseAddr(c.IP); err == nil && a.Is4() && !has[strings.ToLower(c.MAC)] && !has[a.String()] {
			list = append(list, sniproxy.Neighbor{IP: a, MAC: c.MAC})
		}
	}
	t.list, t.at = list, time.Now()
	return list
}

func plainAddr(a netip.Addr) netip.Addr { return a.Unmap().WithZone("") }

// sameMAC lists what the table has of the device with this address.
func sameMAC(list []sniproxy.Neighbor, from netip.Addr) (out []sniproxy.Neighbor) {
	i := slices.IndexFunc(list, func(n sniproxy.Neighbor) bool { return plainAddr(n.IP) == from })
	if i < 0 {
		return nil
	}
	for _, n := range list {
		if strings.EqualFold(n.MAC, list[i].MAC) {
			out = append(out, n)
		}
	}
	return out
}

// device is a device on the LAN.
type device struct {
	mac   string       // in lower case, "" when it is not known
	addrs []netip.Addr // the one that it asked from first
}

// coversFunc reports whether a policy is for an address of a device (forDevices).
type coversFunc func(a netip.Addr, mac string) bool

// deviceOf finds the device with an address. A device has one IPv4 address: others with
// its MAC address are devices behind a repeater.
func (e *Engine) deviceOf(from netip.Addr) device {
	from = plainAddr(from)
	d := device{addrs: []netip.Addr{from}}
	same := sameMAC(e.devicesWith(from), from)
	// IPv4, and then what was used last. Devices behind a repeater have many IPv4
	// addresses with its MAC address: they get half of the places.
	slices.SortStableFunc(same, func(a, b sniproxy.Neighbor) int {
		if x, y := plainAddr(a.IP).Is4(), plainAddr(b.IP).Is4(); x != y {
			return b2i(y) - b2i(x)
		}
		return cmp.Compare(a.Unused, b.Unused)
	})
	fours := 0
	for _, n := range same {
		d.mac = strings.ToLower(n.MAC)
		if plainAddr(n.IP).Is4() {
			if fours++; fours > maxDeviceAddrs/2 {
				continue
			}
		}
		if a := plainAddr(n.IP); len(d.addrs) < maxDeviceAddrs && (a.Is6() || from.Is6()) && !slices.Contains(d.addrs, a) {
			d.addrs = append(d.addrs, a)
		}
	}
	return d
}

// addrStrings lists the addresses of a device.
func (e *Engine) addrStrings(client string) []string {
	from, err := netip.ParseAddr(client)
	if err != nil {
		return []string{client}
	}
	var out []string
	for _, a := range e.deviceOf(from).addrs {
		out = append(out, a.String())
	}
	return out
}

// sources lists the addresses that the device connects from to a kind of address.
func (d device) sources(v6 bool) []netip.Addr {
	out := slices.DeleteFunc(slices.Clone(d.addrs), func(a netip.Addr) bool { return a.Is6() != v6 || a.IsLinkLocalUnicast() })
	if len(out) == 0 && d.addrs[0].Is6() == v6 {
		return d.addrs[:1] // nothing better is known
	}
	return out
}

// lookPart is an address of a device and the addresses of a site that it connects to
// from there.
type lookPart struct {
	client string
	addrs  []string
}

// lookParts are those of an answer to client, for the device's addresses that covers has
// (nil: every one) and that are not taken.
func (e *Engine) lookParts(client string, addrs []string, covers coversFunc, taken dnsinspect.Taken) (out []lookPart) {
	from, err := netip.ParseAddr(client)
	if err != nil {
		return nil
	}
	d := e.deviceOf(from)
	for _, v6 := range []bool{false, true} {
		of := slices.DeleteFunc(slices.Clone(addrs), func(a string) bool { return isV6(a) != v6 })
		if len(of) == 0 {
			continue
		}
		for _, src := range d.sources(v6) {
			if (covers == nil || covers(src, d.mac)) && !taken[src.String()] {
				out = append(out, lookPart{src.String(), of})
			}
		}
	}
	return out
}

// coversLook is dnsinspect.Rules.For: covers has one of the addresses that the device
// connects from to addrs (none: one of all its addresses).
func (e *Engine) coversLook(covers coversFunc, client net.IP, addrs []net.IP) bool {
	from, ok := netip.AddrFromSlice(client)
	if !ok {
		return true
	}
	d := e.deviceOf(from)
	has := func(a netip.Addr) bool { return covers(a, d.mac) }
	if len(addrs) == 0 {
		return slices.ContainsFunc(d.addrs, has)
	}
	for _, v6 := range []bool{false, true} {
		if slices.ContainsFunc(addrs, func(a net.IP) bool { return (a.To4() == nil) == v6 }) && slices.ContainsFunc(d.sources(v6), has) {
			return true
		}
	}
	return false
}

// deviceLookedUp is lookedUp for each address of the device: the values of variables are
// kept by address. The kernel knows when it returns.
func (e *Engine) deviceLookedUp(policy int, client string, names []string, covers coversFunc) {
	from, err := netip.ParseAddr(client)
	if err != nil {
		return
	}
	set := false
	d := e.deviceOf(from)
	for _, a := range d.addrs {
		if covers == nil || covers(a, d.mac) {
			set = e.lookedUp(policy, a.String(), names) || set
		}
	}
	if set {
		e.writeOwed()
	}
	if p, ok := e.runtimePolicy(policy); ok && p.Ends() {
		e.cutDue()
	}
}
