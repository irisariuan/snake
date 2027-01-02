package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/snakey"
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
	// Active is the tunnel the policy uses right now ("" when none is
	// healthy).
	Active string `json:"active,omitempty"`
	// Direct: the active tunnel is a connected snakey tunnel, so an app
	// may ask for a pass (ClientPass) and connect to its server itself; or
	// the policy moves to one when an app asks (ClientSync).
	Direct bool `json:"direct,omitempty"`
	// Choices are the tunnels the device may pick instead of the one in
	// use, for its own connections only. A pick is used like a policy: its
	// ID goes where a policy's id does (ClientFlow, ClientPass). It has no
	// tag, so its connections are registered.
	Choices []ClientChoice `json:"choices,omitempty"`
}

// ClientChoice is a tunnel a device may pick for its connections.
type ClientChoice struct {
	ID     int    `json:"id"`
	Tunnel string `json:"tunnel"`
	Name   string `json:"name"` // the tunnel's name, for people
	// Active and Direct are as in ClientPolicy. Active is another tunnel
	// while this one cannot be used: the pick then follows the policy.
	Active string `json:"active,omitempty"`
	Direct bool   `json:"direct,omitempty"`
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
	// Path: the router tells the way behind a policy (ClientPath) and
	// takes "hops" with a request for a pass.
	Path bool `json:"path,omitempty"`
}

// ClientInfo lists the policies offered to client apps.
func (e *Engine) ClientInfo() ClientInfo {
	cfg := e.runtime()
	e.mu.Lock()
	flows := e.clientFlows
	e.mu.Unlock()
	info := ClientInfo{Version: Version, Policies: []ClientPolicy{}, Flows: flows, FlowSeconds: netfilter.ClientFlowTimeout, Path: true}
	if e.disabled.Load() {
		info.Flows = false
		return info
	}
	at := map[int]int{} // policy id: place in info.Policies
	for _, p := range cfg.Policies {
		if !p.Enabled || !p.Offered() {
			continue
		}
		if i, ok := at[p.ChoiceOf]; ok {
			if info.Flows {
				c := ClientChoice{ID: p.ID, Tunnel: p.Choice, Name: shownTunnel(cfg, p.Choice)}
				c.Active, c.Direct = e.directTunnel(cfg, p)
				info.Policies[i].Choices = append(info.Policies[i].Choices, c)
			}
			continue
		}
		at[p.ID] = len(info.Policies)
		cp := ClientPolicy{ID: p.ID, Name: p.Name, Tag: p.ClientTag,
			Tunnels: append([]string{}, p.Tunnels...), Restricted: len(p.Devices) > 0}
		cp.Active, cp.Direct = e.directTunnel(cfg, p)
		why := cp.Active
		if !cp.Direct {
			// The policy moves to a snakey tunnel when a device asks.
			if t := e.syncTarget(cfg, p); t != "" {
				why, cp.Direct = t, true
			}
		}
		e.noteDirect(cfg, p, why, cp.Direct)
		info.Policies = append(info.Policies, cp)
	}
	return info
}

// directTunnel returns the policy's active tunnel and whether an app may
// go straight to its server: the tunnel is snakey and connected, and the
// policy is open to every device (a device list names MAC addresses, which
// the router cannot check for an app that asks from outside its LAN).
func (e *Engine) directTunnel(cfg *config.Config, p config.Policy) (string, bool) {
	e.mu.Lock()
	active := e.activeTunnel(p)
	e.mu.Unlock()
	if active == "" || len(p.Devices) > 0 {
		return active, false
	}
	if _, ok := cfg.SnakeyTunnel(active); !ok {
		return active, false
	}
	up, _ := e.sk.Up(active)
	return active, up
}

// noteDirect logs, when it changes, whether apps may go straight to a
// policy's snakey server and why not: an app that is told no never asks
// for a pass, so without this nothing would say why it goes through the
// router.
func (e *Engine) noteDirect(cfg *config.Config, p config.Policy, active string, direct bool) {
	why := "apps may connect straight to the server of snakey tunnel " + active
	if !direct {
		_, snakeyActive := cfg.SnakeyTunnel(active)
		switch {
		case active == "":
			why = "apps go through the router: the policy has no healthy tunnel"
		case len(p.Devices) > 0:
			why = "apps go through the router: the policy is limited to selected devices, so it gives no passes"
		case !snakeyActive:
			why = "apps go through the router: the active tunnel " + active + " is not a snakey tunnel"
		default:
			why = "apps go through the router: snakey tunnel " + active + " is not connected"
		}
	}
	e.mu.Lock()
	if e.directWhy == nil {
		e.directWhy = map[int]string{}
	}
	old, seen := e.directWhy[p.ID]
	e.directWhy[p.ID] = why
	e.mu.Unlock()
	if seen && old == why || !seen && !direct && active == "" {
		return
	}
	e.event(p.Name, "client", "%s", why)
}

// ClientPass gets a pass from the snakey server behind a policy's active
// tunnel for an app's own keys (snakey.Manager.IssuePass). The policy
// must be offered to apps, open to every device, and use a connected
// snakey tunnel right now.
func (e *Engine) ClientPass(ctx context.Context, policy int, req snakey.PassRequest) (snakey.PassAnswer, error) {
	ans, err := e.clientPass(ctx, policy, req)
	// A policy that does not exist is not logged: any device on the LAN
	// may ask, with any number, and each number would be a new event.
	if err != nil && !errors.Is(err, errNotOffered) {
		e.passFailed(policy, req, err)
	}
	return ans, err
}

// errNotOffered: a pass was asked for a policy that does not exist.
var errNotOffered = errors.New("not in this router's configuration")

// passFailsMax caps the failed pass requests remembered at once; past it
// new failures are not logged until old ones expire.
const passFailsMax = 64

// passFailEvery is how often the same failed pass request is logged
// again: an app retries every few seconds to two minutes, and a person
// who changed something wants to see soon whether it helped.
const passFailEvery = time.Minute

// passFailed logs a refused or failed pass request as an event, so the
// person can see why an app goes through the router instead of straight
// to the server. The same failure for the same policy is logged at most
// once per passFailEvery.
func (e *Engine) passFailed(policy int, req snakey.PassRequest, err error) {
	name := fmt.Sprintf("%d", policy)
	for _, p := range e.runtime().Policies {
		if p.ID == policy {
			name = p.Name
		}
	}
	key := name + "\x00" + err.Error()
	now := time.Now()
	e.mu.Lock()
	if e.passFails == nil {
		e.passFails = map[string]time.Time{}
	}
	for k, t := range e.passFails {
		if now.Sub(t) >= passFailEvery {
			delete(e.passFails, k)
		}
	}
	_, seen := e.passFails[key]
	if !seen && len(e.passFails) >= passFailsMax {
		seen = true
	}
	if !seen {
		e.passFails[key] = now
	}
	e.mu.Unlock()
	if seen {
		return
	}
	who := "a device"
	if req.Name != "" {
		who = fmt.Sprintf("device %q", req.Name)
	}
	if req.From.IsValid() {
		who += " (" + req.From.String() + ")"
	}
	e.event("", "client", "could not give %s a pass for policy %s, so it goes through the router: %v", who, name, err)
}

func (e *Engine) clientPass(ctx context.Context, policy int, req snakey.PassRequest) (snakey.PassAnswer, error) {
	if e.disabled.Load() {
		return snakey.PassAnswer{}, errors.New("snake is disabled")
	}
	cfg := e.runtime()
	for _, p := range cfg.Policies {
		if p.ID != policy {
			continue
		}
		// A policy in the configuration: refusals are logged (bounded
		// by the configuration), so the person sees why an app set up
		// for it goes through the router.
		if !p.Enabled {
			return snakey.PassAnswer{}, errors.New("this policy is off")
		}
		if !p.Offered() {
			return snakey.PassAnswer{}, errors.New("this policy is not offered to client apps")
		}
		active, ok := e.directTunnel(cfg, p)
		issue := e.sk.IssuePass
		if !ok {
			if t := e.syncTarget(cfg, p); t != "" {
				active, ok = t, true
				issue = func(ctx context.Context, tunnel string, req snakey.PassRequest) (snakey.PassAnswer, error) {
					return e.syncPass(ctx, p, tunnel, req)
				}
			}
		}
		switch {
		case ok:
			req.Policy = p.ID
			ans, err := issue(ctx, active, req)
			if err == nil {
				e.event("", "client", "gave a device a pass to snakey tunnel %s's server (policy %s)", active, p.Name)
			}
			return ans, err
		case len(p.Devices) > 0:
			return snakey.PassAnswer{}, errors.New("this policy is limited to selected devices; go through the router")
		case active == "":
			return snakey.PassAnswer{}, errors.New("this policy has no healthy tunnel right now")
		default:
			return snakey.PassAnswer{}, fmt.Errorf("this policy uses tunnel %s now, which is not a connected snakey tunnel; go through the router", active)
		}
	}
	return snakey.PassAnswer{}, fmt.Errorf("policy %d is %w", policy, errNotOffered)
}

// passStillOK: a held pass for policy through tunnel may be renewed
// (the conditions of ClientPass still hold).
func (e *Engine) passStillOK(policy int, tunnel string) bool {
	if e.disabled.Load() {
		return false
	}
	cfg := e.runtime()
	for _, p := range cfg.Policies {
		if p.ID == policy && p.Enabled && p.Offered() {
			active, ok := e.directTunnel(cfg, p)
			return ok && active == tunnel
		}
	}
	return false
}

// ClientHeartbeat keeps passes alive; it returns the ids still held.
func (e *Engine) ClientHeartbeat(ids []string) []string { return e.sk.Heartbeat(ids) }

// ClientCancelPass ends a pass now (an app that no longer needs it).
func (e *Engine) ClientCancelPass(id string) { e.sk.CancelPass(id) }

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
		if p := &cfg.Policies[i]; p.ID == policy && p.Enabled && p.Offered() {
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
	// The same port and destination may be remembered from a connection of
	// another policy.
	var others []string
	for _, p := range cfg.Policies {
		if p.ID != policy && p.Enabled { // also one that only keeps its open ones
			others = append(others, netfilter.SetName(p.ID, netfilter.KindFlow, src.Is6()))
		}
	}
	e.ipset().DelFlow(others, src, proto, port, dst)
	return e.ipset().AddFlow(netfilter.SetName(policy, netfilter.KindFlow, src.Is6()), src, proto, port, dst, netfilter.ClientFlowTimeout)
}

// clientFlowSpecs are the sets of registered connections, one per family
// for each policy with a client tag.
func clientFlowSpecs(states []netfilter.PolicyState, v6 bool) []netfilter.SetSpec {
	var specs []netfilter.SetSpec
	for _, st := range states {
		if !st.Policy.Offered() && !st.KeptFlows {
			continue
		}
		specs = append(specs, netfilter.SetSpec{Name: netfilter.SetName(st.Policy.ID, netfilter.KindFlow, false),
			Type: "hash:ip,port,ip", Timeout: netfilter.ClientFlowKeep, MaxElem: netfilter.ClientFlowMax})
		if v6 {
			specs = append(specs, netfilter.SetSpec{Name: netfilter.SetName(st.Policy.ID, netfilter.KindFlow, true),
				Type: "hash:ip,port,ip", V6: true, Timeout: netfilter.ClientFlowKeep, MaxElem: netfilter.ClientFlowMax})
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

// shownTunnel is the name a saved tunnel has for people, else its id (the
// firmware's own clients).
func shownTunnel(cfg *config.Config, id string) string {
	name := ""
	if t, ok := cfg.WireGuardTunnel(id); ok {
		name = t.Name
	} else if t, ok := cfg.OpenVPNTunnel(id); ok {
		name = t.Name
	} else if t, ok := cfg.SnakeyTunnel(id); ok {
		name = t.Name
	}
	if name == "" {
		return id
	}
	return name
}

// CopyPolicy is a policy as the snake app on a device may copy it into
// its own policies: its rules and options, with rule lists merged in.
// Never its devices, its tunnels' settings or keys: tunnels are named
// only, so the app can pick its own tunnel of that name.
type CopyPolicy struct {
	Name       string   `json:"name"`
	Enabled    bool     `json:"enabled"`
	Tunnels    []string `json:"tunnels"` // the tunnels' names, in priority order
	KillSwitch bool     `json:"kill_switch"`
	Domains    []string `json:"domains"`
	ASNs       []int    `json:"asns"`
	CIDRs      []string `json:"cidrs"`
	Leak       CopyLeak `json:"leak"`
}

// CopyLeak is the part of a policy's leak protection a device can do.
type CopyLeak struct {
	DNSServer string `json:"dns_server,omitempty"` // only when DNS goes through the tunnel
	BlockDoT  bool   `json:"block_dot"`
	BlockDoH  bool   `json:"block_doh"`
	BlockQUIC bool   `json:"block_quic"`
	IPv6      string `json:"ipv6"` // "block" or "tunnel"
}

// CopyPolicies lists the policies, in order, for the app to copy.
// Policies only a client tag can reach (no rules of their own) are left
// out: a copy would match nothing. So are those whose rules have a mistake: a copy
// would go on blocking after the rules are corrected here. And those that ask what
// time it is, or have variables: a copy is in version 1, which cannot.
func (e *Engine) CopyPolicies() []CopyPolicy {
	cfg := e.Config()
	out := []CopyPolicy{}
	for _, p := range cfg.Policies {
		if mistake, _ := cfg.Mistake(p); mistake != "" || cfg.AsksTime(p) || cfg.VarsOf(p) != nil {
			continue
		}
		p = cfg.Expand(p)
		if p.TagOnly() {
			continue
		}
		c := CopyPolicy{Name: p.Name, Enabled: p.Enabled, Tunnels: []string{}, KillSwitch: p.KillSwitch,
			Domains: append([]string{}, p.Domains...), ASNs: append([]int{}, p.ASNs...), CIDRs: append([]string{}, p.CIDRs...),
			Leak: CopyLeak{BlockDoT: p.Leak.BlockDoT, BlockDoH: p.Leak.BlockDoH, BlockQUIC: p.Leak.BlockQUIC, IPv6: "tunnel"}}
		for _, id := range p.Tunnels {
			c.Tunnels = append(c.Tunnels, shownTunnel(cfg, id))
		}
		if p.Leak.DNSViaTunnel && p.Leak.DNSProtocol != "dot" && p.Leak.DNSProtocol != "doh" {
			c.Leak.DNSServer = p.Leak.DNSServer
		}
		if p.Leak.IPv6 == "block" {
			c.Leak.IPv6 = "block"
		}
		out = append(out, c)
	}
	return out
}
