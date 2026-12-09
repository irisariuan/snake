package engine

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/irisariuan/snake/internal/config"
)

// A VPN provider and the router's own VPN server can hand out the same
// private range (10.8.0.0/24 is OpenVPN's customary default on both sides).
// The main table then holds two routes for it, the kernel uses the first,
// and replies to the VPN server's clients leave through the tunnel: those
// clients get no Internet at all while everything else works. snake cannot
// renumber either side, so it says which two interfaces clash.

// routeClashes reports tunnels whose routes in the main table (the output
// of "ip -4 route show") overlap a network of a client interface.
func routeClashes(routes string, tunnelIfaces []string, lanPatterns []string) []string {
	isTunnel := map[string]bool{}
	for _, t := range tunnelIfaces {
		isTunnel[t] = true
	}
	isClient := func(dev string) bool {
		for _, p := range lanPatterns {
			if q, ok := strings.CutSuffix(p, "+"); ok {
				if strings.HasPrefix(dev, q) {
					return true
				}
			} else if dev == p {
				return true
			}
		}
		return false
	}
	type ifNet struct {
		dev string
		pf  netip.Prefix
	}
	var tun, cli []ifNet
	for _, l := range strings.Split(routes, "\n") {
		f := strings.Fields(l)
		if len(f) < 3 {
			continue
		}
		dst := f[0]
		if !strings.Contains(dst, "/") {
			dst += "/32"
		}
		pf, err := netip.ParsePrefix(dst)
		if err != nil || pf.Bits() == 0 || !pf.Addr().Is4() {
			continue // default, unreachable ..., IPv6
		}
		dev := ""
		for i := 1; i+1 < len(f); i++ {
			if f[i] == "dev" {
				dev = f[i+1]
				break
			}
		}
		switch {
		case isTunnel[dev]:
			tun = append(tun, ifNet{dev, pf.Masked()})
		case dev != "" && isClient(dev):
			cli = append(cli, ifNet{dev, pf.Masked()})
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, t := range tun {
		for _, c := range cli {
			if !t.pf.Overlaps(c.pf) || seen[t.dev+" "+c.dev] {
				continue
			}
			seen[t.dev+" "+c.dev] = true
			what, fix := "the network on "+c.dev, "Change that network's address range"
			if !config.L2Interface(c.dev) {
				what = "the router's VPN server on " + c.dev
				fix = "Change the VPN server's subnet (VPN > VPN Server), for example to 10.9.0.0"
			}
			out = append(out, fmt.Sprintf("tunnel interface %s (%s) uses the same address range as %s (%s): replies to that network's devices go into the tunnel, so they have no Internet. %s.",
				t.dev, t.pf, what, c.pf, fix))
		}
	}
	sort.Strings(out)
	return out
}
