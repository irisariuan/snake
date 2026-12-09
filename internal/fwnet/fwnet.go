// Package fwnet lists the router's client networks: the main LAN and the
// extra networks the firmware creates for guest / IoT / VLAN Wi-Fi
// ("Guest Network Pro", SDN). A network is identified by its bridge
// interface, which is what iptables and the kernel see.
//
// Firmware facts this relies on. Checked in Asuswrt-Merlin (main af3b299,
// release/src/router) and in ASUS stock GPL source for three arm64 models
// (RT-AX88U Pro 3.0.0.6.102_33340, RT-AX86U Pro 102_37544, RT-BE92U
// 102_40497, asuswrt/release/src/router), where the parser is the same
// code:
//   - nvram subnet_rl holds one entry per extra subnet,
//     "<idx>ifname>addr>netmask>dhcp_enable>..." (shared/mtlan_utils.c:203-229).
//     The bridge name is whatever the firmware stored there: it is read,
//     never derived (the web UI and the app number bridges differently).
//   - nvram sdn_rl holds one entry per network,
//     "<sdn_idx>name>enable>vlan_idx>subnet_idx>apg_idx>..."
//     (shared/mtlan_utils.c:417-457). Only the first five fields are read;
//     the number of fields after them differs between firmware versions.
//   - A network whose vlan_idx or subnet_idx is 0 has no subnet of its own:
//     the firmware gives it the default LAN (lan_ifname, lan_ipaddr,
//     lan_netmask; shared/mtlan_utils.c:301-316). Its clients cannot be
//     told apart from the main LAN's by address or interface.
//
// The addresses come from the live interfaces, not from nvram, so a
// firmware without these variables (the 3004 series) still lists every
// bridge that exists; only the names are missing then.
package fwnet

import (
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// Network is one client network.
type Network struct {
	Ifname string `json:"ifname"`           // bridge interface, e.g. br0, br52 ("" when Shared)
	Name   string `json:"name"`             // the firmware's name for it, or a description
	Subnet string `json:"subnet,omitempty"` // IPv4 prefix of the interface, e.g. 192.168.52.0/24
	Main   bool   `json:"main,omitempty"`   // the main LAN
	// Shared: the network uses the main LAN's bridge and subnet, so
	// nothing can be switched for it separately.
	Shared  bool `json:"shared,omitempty"`
	Enabled bool `json:"enabled"`
}

// Iface is a live interface with its IPv4 prefixes and its IPv6 prefixes
// that identify a network (link-local ones are the same everywhere).
type Iface struct {
	Name      string
	Prefixes  []netip.Prefix
	Prefixes6 []netip.Prefix
	// Addrs are the router's own IPv4 addresses on the interface (the
	// network's gateway address), in the order of Prefixes.
	Addrs []netip.Addr
}

// Live returns the system's interfaces that are up and have an IPv4 address.
func Live() []Iface {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []Iface
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := i.Addrs()
		if err != nil {
			continue
		}
		it := Iface{Name: i.Name}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				p, err := netip.ParsePrefix(n.String())
				switch {
				case err != nil:
				case p.Addr().Is4():
					it.Prefixes = append(it.Prefixes, p.Masked())
					it.Addrs = append(it.Addrs, p.Addr())
				case !p.Addr().IsLinkLocalUnicast() && !p.Addr().IsLoopback():
					it.Prefixes6 = append(it.Prefixes6, p.Masked())
				}
			}
		}
		if len(it.Prefixes) > 0 {
			out = append(out, it)
		}
	}
	return out
}

type sdn struct {
	idx            int
	name           string
	enabled        bool
	vlan, subnetIx int
}

// Like the firmware (shared/mtlan_utils.c:436-437), parseSDN skips an
// entry whose vlan_idx or subnet_idx is empty.

func fields(entry string) []string { return strings.Split(entry, ">") }

func entries(list string) []string {
	var out []string
	for _, e := range strings.Split(list, "<") {
		if e != "" {
			out = append(out, e)
		}
	}
	return out
}

// subnetIfnames maps subnet_rl's idx to its bridge interface.
func subnetIfnames(subnetRL string) map[int]string {
	out := map[int]string{}
	for _, e := range entries(subnetRL) {
		f := fields(e)
		if len(f) < 13 { // SUBNET_LIST_BASIC_PARAM (shared/mtlan_utils.h:35): the firmware skips shorter entries
			continue
		}
		idx, err := strconv.Atoi(f[0])
		if err != nil || f[1] == "" {
			continue
		}
		out[idx] = f[1]
	}
	return out
}

func parseSDN(sdnRL string) []sdn {
	var out []sdn
	for _, e := range entries(sdnRL) {
		f := fields(e)
		if len(f) < 6 { // SDN_LIST_BASIC_PARAM (shared/mtlan_utils.h:31)
			continue
		}
		var s sdn
		var err error
		if s.idx, err = strconv.Atoi(f[0]); err != nil {
			continue
		}
		if f[3] == "" || f[4] == "" {
			continue
		}
		s.name = f[1]
		s.enabled = f[2] == "1"
		s.vlan, _ = strconv.Atoi(f[3])
		s.subnetIx, _ = strconv.Atoi(f[4])
		out = append(out, s)
	}
	return out
}

// List builds the networks from nvram (nv returns "" for a missing
// variable) and the live interfaces. The main LAN comes first.
func List(nv func(string) string, live []Iface) []Network {
	lan := nv("lan_ifname")
	if lan == "" {
		lan = "br0"
	}
	prefix := map[string]string{}
	for _, i := range live {
		prefix[i.Name] = i.Prefixes[0].String()
	}
	names := map[string]string{}
	var shared []Network
	subs := subnetIfnames(nv("subnet_rl"))
	for _, s := range parseSDN(nv("sdn_rl")) {
		if s.idx == 0 {
			continue // the default LAN itself
		}
		ifn := ""
		if s.vlan > 0 && s.subnetIx > 0 {
			if ifn = subs[s.subnetIx]; ifn == "" {
				continue // no such subnet: the firmware drops the entry too (mtlan_utils.c:444-445)
			}
		}
		if ifn == "" || ifn == lan {
			shared = append(shared, Network{Name: s.name, Shared: true, Enabled: s.enabled})
			continue
		}
		if names[ifn] == "" {
			names[ifn] = s.name
		} else if s.name != "" {
			names[ifn] += ", " + s.name
		}
	}
	out := []Network{{Ifname: lan, Name: "Main network", Subnet: prefix[lan], Main: true, Enabled: true}}
	seen := map[string]bool{lan: true}
	var extra []Network
	for _, i := range live {
		if seen[i.Name] || !strings.HasPrefix(i.Name, "br") {
			continue
		}
		seen[i.Name] = true
		n := Network{Ifname: i.Name, Name: names[i.Name], Subnet: prefix[i.Name], Enabled: true}
		if n.Name == "" {
			n.Name = "Network on " + i.Name
		}
		extra = append(extra, n)
	}
	// Configured networks whose bridge is not up right now.
	for ifn, name := range names {
		if !seen[ifn] {
			extra = append(extra, Network{Ifname: ifn, Name: name, Enabled: false})
		}
	}
	sort.Slice(extra, func(i, j int) bool { return extra[i].Ifname < extra[j].Ifname })
	out = append(out, extra...)
	return append(out, shared...)
}

// Prefixes returns the prefixes (IPv4, then IPv6) of the named networks'
// interfaces: the addresses their clients have.
func Prefixes(ifnames []string, live []Iface) []netip.Prefix {
	var out []netip.Prefix
	for _, n := range ifnames {
		for _, i := range live {
			if i.Name == n {
				out = append(out, i.Prefixes...)
				out = append(out, i.Prefixes6...)
			}
		}
	}
	return out
}
