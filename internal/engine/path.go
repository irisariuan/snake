package engine

import (
	"context"
	"fmt"
	"net/netip"
	"slices"

	"github.com/irisariuan/snakey-protocol/snakey/pass"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/snakey"
)

// The way behind this router, hop by hop. ClientPath tells it to the snake
// app for a policy, so the person sees which hops can be skipped and why
// the others cannot. snakeyOnward gives it to the devices of the inbound
// snakey server for their passes.

// ClientPath is where a policy's traffic goes after this router.
type ClientPath struct {
	// Tunnel is the active tunnel's id, Name its name for people and Kind
	// "snakey", "wireguard" or "openvpn". Empty without a usable tunnel.
	Tunnel string `json:"tunnel,omitempty"`
	Name   string `json:"name,omitempty"`
	Kind   string `json:"kind,omitempty"`
	// Why is why an app cannot skip this router; "" if it may try.
	Why PathWhy `json:"why,omitempty"`
	// Servers are the tunnel's server and those after it, as they tell it.
	Servers []pass.PathHop `json:"servers,omitempty"`
	// End is why Servers is empty although the tunnel is a snakey one.
	End pass.Why `json:"end,omitempty"`
}

// PathWhy is why a device cannot go past this router.
type PathWhy string

const (
	PathNoTunnel PathWhy = "none"    // no tunnel of the policy works
	PathDevices  PathWhy = "devices" // the policy is limited to some devices
	PathOther    PathWhy = "other"   // the tunnel is no snakey tunnel
	PathDown     PathWhy = "down"    // the tunnel is not connected
	PathClash    PathWhy = "clash"   // see snakey.WhyClash
)

func tunnelKind(cfg *config.Config, id string) string {
	if _, ok := cfg.SnakeyTunnel(id); ok {
		return "snakey"
	}
	if config.IsWireGuard(id) {
		return "wireguard"
	}
	return "openvpn"
}

// ClientPath returns the way behind a policy offered to apps.
func (e *Engine) ClientPath(ctx context.Context, policy int) (ClientPath, error) {
	if e.disabled.Load() {
		return ClientPath{}, fmt.Errorf("snake is disabled")
	}
	cfg := e.runtime()
	i := slices.IndexFunc(cfg.Policies, func(p config.Policy) bool { return p.ID == policy && p.Enabled && p.Offered() })
	if i < 0 {
		return ClientPath{}, fmt.Errorf("policy %d is not offered to client apps", policy)
	}
	p := cfg.Policies[i]
	active, direct := e.directTunnel(cfg, p)
	if !direct {
		// Where it goes once a device asks for a pass (ClientSync).
		if t := e.syncTarget(cfg, p); t != "" {
			active, direct = t, true
		}
	}
	if active == "" {
		return ClientPath{Why: PathNoTunnel}, nil
	}
	out := ClientPath{Tunnel: active, Name: shownTunnel(cfg, active), Kind: tunnelKind(cfg, active)}
	switch {
	case out.Kind != "snakey":
		out.Why = PathOther
		return out, nil
	case len(p.Devices) > 0:
		out.Why = PathDevices
		return out, nil // what lies behind it is for those devices
	case !direct:
		out.Why = PathDown
		return out, nil
	}
	out.Servers, out.End = e.sk.Path(ctx, active)
	switch out.End {
	case snakey.WhyClash:
		out.Why = PathClash
	case pass.WhyDown:
		out.Why = PathDown
	}
	return out, nil
}

// snakeyOnward is the way on for all the traffic of a device of the inbound
// snakey server (snakey.Server.Next). A pass for a server further on takes
// the device's connections past this router, and with them past its rules,
// so there is one only while a single policy sends everything the device
// may send to the internet into one snakey tunnel.
func (e *Engine) snakeyOnward(device netip.Addr) (*pass.Onward, error) {
	if e.disabled.Load() {
		return nil, pass.WhyLast
	}
	cfg := e.runtime()
	p, why := wholeWay(cfg, device)
	if why != "" {
		return nil, why
	}
	e.mu.Lock()
	active := e.activeTunnel(p)
	e.mu.Unlock()
	if active == "" {
		return nil, pass.WhyDown
	}
	if _, ok := cfg.SnakeyTunnel(active); !ok {
		return nil, pass.WhyOther
	}
	var own []netip.Prefix // what policies never route
	for _, s := range append(slices.Clone(netfilter.PrivateV4), netfilter.PrivateV6...) {
		own = append(own, netip.MustParsePrefix(s))
	}
	if wan := e.wanSeen.Load(); wan != nil {
		for _, s := range *wan {
			if a, err := netip.ParseAddr(s); err == nil {
				own = append(own, netip.PrefixFrom(a, a.BitLen()))
			}
		}
	}
	return e.sk.Onward(active, own)
}

// wholeWay returns the policy that routes everything a device sends to the
// internet, or why there is none. It follows the order of the firewall
// rules (netfilter.Build): the first policy that takes a connection has it,
// and the drop: rules of every policy apply.
//
// The policies' leak protection (DNS, DoT, DoH, QUIC, IPv6) is no reason. It
// keeps names and connections from going around the tunnel, and with a pass
// they all go to the tunnel's server or one after it, never out by WAN. For
// the apps at home it is the same (ClientPass). The settings that block DoT
// or DoH for everybody are a reason: they are no part of a tunnel.
func wholeWay(cfg *config.Config, device netip.Addr) (config.Policy, pass.Why) {
	var whole *config.Policy
	some := cfg.Settings.BlockDoT == config.BlockAlways || cfg.Settings.BlockDoH == config.BlockAlways
	for i := range cfg.Policies {
		p := &cfg.Policies[i]
		if !p.Enabled || p.TagOnly() {
			continue // the device's app chooses connections for these itself
		}
		to := cfg.ResolveDevices(*p)
		if len(to) > 0 && !coversDevice(to, device) || coversDevice(cfg.ResolveExcluded(*p), device) {
			continue
		}
		switch {
		case p.HasDrops() || len(p.Content) > 0:
			some = true
		case p.HasDestinations():
			some = some || whole == nil
		case whole == nil && len(to) > 0:
			whole = p
		}
	}
	if sc, on := mitmScope(cfg); whole != nil && on && cfg.InterceptsFor(*whole) && (sc.ForPolicy(whole.ID) || len(sc.Networks) > 0) {
		some = true // the router opens some of it
	}
	switch {
	case whole != nil && !some:
		return *whole, ""
	case whole == nil && !some:
		return config.Policy{}, pass.WhyLast
	}
	return config.Policy{}, pass.WhyMixed
}

// coversDevice reports whether a list of devices (addresses, networks, MACs) has an
// address in it.
func coversDevice(devices []string, a netip.Addr) bool {
	return slices.ContainsFunc(devices, func(d string) bool {
		if p, err := netip.ParsePrefix(d); err == nil {
			return p.Contains(a)
		}
		b, err := netip.ParseAddr(d)
		return err == nil && b == a
	})
}
