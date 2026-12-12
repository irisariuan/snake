package engine

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/netfilter"
)

// The snake app on a device (connected mode) leaves routing to the router
// and only says, for connections it picks itself, which policy they belong
// to. It never receives a tunnel's keys. Two ways, both limited to
// policies that carry a client tag:
//
//   - the first packet of the connection carries the policy's DSCP value
//     (rules in netfilter.ChainTag), or
//   - the app registers the connection (its own address and port, the
//     destination) before it connects: ClientFlow.

// ClientPolicy is a policy the app may choose.
type ClientPolicy struct {
	ID      int      `json:"id"`
	Name    string   `json:"name"`
	Tag     int      `json:"tag"` // DSCP value
	Tunnels []string `json:"tunnels"`
	// Restricted: the policy lists devices, and only they may use it.
	Restricted bool `json:"restricted"`
}

// ClientInfo is what the app learns from the router.
type ClientInfo struct {
	Version  string         `json:"version"`
	Policies []ClientPolicy `json:"policies"`
	// Flows: connections can be registered (ClientFlow) where the packet
	// tag does not arrive.
	Flows bool `json:"flows"`
	// FlowSeconds is how long a registered connection may take to start.
	FlowSeconds int `json:"flow_seconds"`
}

// ClientInfo lists the policies offered to client apps.
func (e *Engine) ClientInfo() ClientInfo {
	cfg := e.runtime()
	e.mu.Lock()
	flows := e.clientFlows
	e.mu.Unlock()
	info := ClientInfo{Version: Version, Policies: []ClientPolicy{}, Flows: flows, FlowSeconds: netfilter.ClientFlowTimeout}
	if e.disabled.Load() {
		info.Flows = false
		return info
	}
	for _, p := range cfg.Policies {
		if !p.Enabled || p.ClientTag == 0 {
			continue
		}
		info.Policies = append(info.Policies, ClientPolicy{ID: p.ID, Name: p.Name, Tag: p.ClientTag,
			Tunnels: append([]string{}, p.Tunnels...), Restricted: len(p.Devices) > 0})
	}
	return info
}

// ClientFlow registers a connection the device at src is about to open
// for a policy: protocol tcp or udp, the device's source port, the
// destination address. The router routes the connection by the policy if
// its first packet arrives within netfilter.ClientFlowTimeout seconds. src
// must be the address the request came from: a device registers only its
// own connections.
func (e *Engine) ClientFlow(policy int, proto string, src netip.Addr, port int, dst netip.Addr) error {
	if e.disabled.Load() {
		return errors.New("snake is disabled")
	}
	if proto != "tcp" && proto != "udp" {
		return fmt.Errorf("protocol %q: want tcp or udp", proto)
	}
	if port < 1 || port > 65535 {
		return fmt.Errorf("port %d out of range", port)
	}
	src, dst = src.Unmap(), dst.Unmap()
	if !src.IsValid() || !dst.IsValid() || src.Is4() != dst.Is4() {
		return errors.New("source and destination must be addresses of one family")
	}
	cfg := e.runtime()
	var pol *config.Policy
	for i := range cfg.Policies {
		if p := &cfg.Policies[i]; p.ID == policy && p.Enabled && p.ClientTag != 0 {
			pol = p
		}
	}
	if pol == nil {
		return fmt.Errorf("policy %d is not offered to client apps", policy)
	}
	e.mu.Lock()
	ok := e.clientFlows
	e.mu.Unlock()
	if !ok {
		return errors.New("this router cannot register connections (no hash:ip,port,ip set type)")
	}
	entry := fmt.Sprintf("%s,%s:%d,%s", src, proto, port, dst)
	return e.ipset().AddMany(netfilter.SetName(policy, netfilter.KindFlow, src.Is6()), []string{entry})
}

// clientFlowSpecs are the sets of registered connections, one per family
// for each policy with a client tag.
func clientFlowSpecs(states []netfilter.PolicyState, v6 bool) []netfilter.SetSpec {
	var specs []netfilter.SetSpec
	for _, st := range states {
		if st.Policy.ClientTag == 0 {
			continue
		}
		specs = append(specs, netfilter.SetSpec{Name: netfilter.SetName(st.Policy.ID, netfilter.KindFlow, false),
			Type: "hash:ip,port,ip", Timeout: netfilter.ClientFlowTimeout, MaxElem: 8192})
		if v6 {
			specs = append(specs, netfilter.SetSpec{Name: netfilter.SetName(st.Policy.ID, netfilter.KindFlow, true),
				Type: "hash:ip,port,ip", V6: true, Timeout: netfilter.ClientFlowTimeout, MaxElem: 8192})
		}
	}
	return specs
}

// noteClientFlows logs why connections cannot be registered (once per reason).
func (e *Engine) noteClientFlows(msg string) {
	e.mu.Lock()
	same := e.clientNote == msg
	e.clientNote = msg
	e.mu.Unlock()
	if !same {
		logx.Warnf("client apps can only use the packet tag, not registered connections: %s", msg)
	}
}
