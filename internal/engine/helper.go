package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/fwnet"
	"github.com/irisariuan/snake/internal/helper"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/mitm"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/sniproxy"
)

// The mitm experiment's helper: a second machine that intercepts in the
// router's place (package helper). The router forwards the HTTPS of the
// experiment's networks there while the helper answers its checks, and
// keeps its own proxy ready for when it does not.

// helperCheckEvery is how often the helper is checked. Two missed checks
// in a row take it out; the firewall's set would empty by itself after
// netfilter.SNIAliveTimeout if the daemon were gone.
const helperCheckEvery = 3 * time.Second

type helperState struct {
	mu sync.Mutex
	// As of the last apply.
	addr    netip.Addr
	port    int
	key     helper.Key
	on      bool
	ifaces  []string
	skipped []string // networks the helper cannot serve (it is on them itself)
	nets    []netip.Prefix
	content []helper.ContentPolicy
	// As of the last checks.
	alive    bool
	fails    int
	since    time.Time
	lastErr  string
	health   helper.Health
	linkMbps float64
	linkAt   time.Time
}

// HelperInfo is the helper's state for the UI.
type HelperInfo struct {
	Configured bool     `json:"configured"`
	Addr       string   `json:"addr,omitempty"`
	Port       int      `json:"port,omitempty"`
	Networks   []string `json:"networks,omitempty"` // forwarded to it
	Skipped    []string `json:"skipped,omitempty"`  // not forwarded: the helper is on that network
	Alive      bool     `json:"alive"`              // it takes the traffic now
	Since      string   `json:"since,omitempty"`
	Error      string   `json:"error,omitempty"`
	// RouterMBps is this router's own interception throughput, for
	// comparison (0: not measured).
	RouterMBps float64        `json:"router_mbps,omitempty"`
	LinkMbps   float64        `json:"link_mbps,omitempty"`
	Health     *helper.Health `json:"health,omitempty"`
	// RouterAPI is what the helper is started with: where it finds this
	// router.
	RouterAPI string `json:"router_api,omitempty"`
}

func (e *Engine) helperInfo() *HelperInfo {
	h := &e.helper
	h.mu.Lock()
	defer h.mu.Unlock()
	in := &HelperInfo{Configured: h.on, Networks: h.ifaces, Skipped: h.skipped, Alive: h.alive, Error: h.lastErr, LinkMbps: h.linkMbps}
	if h.on {
		in.Addr, in.Port = h.addr.String(), h.port
	}
	if !h.since.IsZero() {
		in.Since = h.since.UTC().Format(time.RFC3339)
	}
	if h.health.Version != "" {
		hc := h.health
		in.Health = &hc
	}
	e.mu.Lock()
	in.RouterMBps = e.routerBench
	e.mu.Unlock()
	if lan := e.lanAddr(); lan != "" {
		in.RouterAPI = net.JoinHostPort(lan, strconv.Itoa(e.Config().Settings.APIPort))
	}
	return in
}

// configureHelper works out what the firewall needs for the helper: its
// address and port, and the networks whose HTTPS is forwarded to it (of
// sniIfaces, the networks the experiment redirects). A network the helper
// is on itself is left to the router: its devices would be answered
// directly, past the router's address translation.
func (e *Engine) configureHelper(cfg *config.Config, sniPort int, sniIfaces []string, states []netfilter.PolicyState) (string, int, []string) {
	hc := cfg.MITM.Helper
	h := &e.helper
	_, mitmOn := mitmScope(cfg)
	addr, err := netip.ParseAddr(hc.Addr)
	if !mitmOn || !hc.On() || err != nil || sniPort == 0 || len(sniIfaces) == 0 || (!e.DryRun && !e.isDaemon()) {
		h.mu.Lock()
		was := h.on
		h.on, h.ifaces, h.skipped, h.nets, h.content, h.alive = false, nil, nil, nil, nil, false
		h.mu.Unlock()
		if was && !e.DryRun {
			_ = e.ipset().Flush(netfilter.HelperAliveSet)
		}
		return "", 0, nil
	}
	var ifaces, skipped []string
	var nets []netip.Prefix
	for _, i := range e.liveIfaces() {
		for _, n := range sniIfaces {
			if i.Name != n {
				continue
			}
			if onNet(i, addr) {
				skipped = append(skipped, n)
				continue
			}
			ifaces = append(ifaces, n)
			nets = append(nets, i.Prefixes...)
		}
	}
	sort.Strings(ifaces)
	var content []helper.ContentPolicy
	for _, st := range states {
		p := st.Policy
		if !p.Enabled || !p.HasContent() {
			continue
		}
		content = append(content, helper.ContentPolicy{ID: p.ID, Name: p.Name, Rules: p.Content, Clients: st.Clients, Excluded: st.Excluded,
			Limited: len(st.Clients) > 0, CanRoute: len(p.Tunnels) > 0})
	}
	h.mu.Lock()
	h.on = len(ifaces) > 0
	h.addr, h.port, h.key = addr, hc.ListenPort(), helper.KeyOf(hc.Token)
	h.ifaces, h.skipped, h.nets, h.content = ifaces, skipped, nets, content
	h.mu.Unlock()
	if len(ifaces) == 0 {
		return "", 0, nil
	}
	return addr.String(), hc.ListenPort(), ifaces
}

func onNet(i fwnet.Iface, a netip.Addr) bool {
	for _, p := range i.Prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// helperLoop checks the helper until ctx ends.
func (e *Engine) helperLoop(ctx context.Context) {
	t := time.NewTicker(helperCheckEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if !e.Disabled() {
				e.helperCheck(ctx)
			}
		}
	}
}

// helperCheck asks the helper whether it is ready and keeps the
// firewall's set in step: filled while it is, emptied at once when it
// stops answering, so the router's own proxy takes the next connection.
func (e *Engine) helperCheck(ctx context.Context) {
	h := &e.helper
	h.mu.Lock()
	on, key, ctl := h.on, h.key, helper.Control(h.addr, h.port)
	h.mu.Unlock()
	if !on || e.DryRun {
		return
	}
	check := e.helperHealth
	if check == nil {
		check = helper.CheckHealth
	}
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	hl, err := check(c, key, ctl)
	cancel()
	if err == nil && !hl.Ready {
		err = errors.New("the helper has not received the router's settings yet")
		if hl.Error != "" {
			err = errors.New("the helper reports: " + hl.Error)
		}
	}
	h.mu.Lock()
	was := h.alive
	if err != nil {
		h.fails++
		h.lastErr = err.Error()
		if h.fails >= 2 {
			h.alive = false
		}
	} else {
		h.fails, h.lastErr, h.health, h.alive = 0, "", hl, true
	}
	now := h.alive
	if was != now {
		h.since = time.Now()
	}
	h.mu.Unlock()
	ips := e.ipset()
	switch {
	case now:
		if rerr := ips.Refresh(netfilter.HelperAliveSet, netfilter.SNIAliveEntries(false)); rerr != nil && !was {
			logx.Warnf("helper: %v (the router keeps intercepting itself)", rerr)
		}
	case was:
		_ = ips.Flush(netfilter.HelperAliveSet)
	}
	if was != now {
		if now {
			logx.Infof("helper %s is ready: the experiment's networks are intercepted there", ctl)
		} else {
			logx.Warnf("helper %s stopped answering (%v): the router intercepts itself again", ctl, err)
		}
	}
}

// HelperBundle answers the helper's request for the router's settings.
func (e *Engine) HelperBundle(hl helper.Health) (helper.Bundle, error) {
	cfg := e.Config()
	h := &e.helper
	h.mu.Lock()
	on := h.on
	b := helper.Bundle{Nets: h.nets, Content: h.content}
	if hl.Version != "" {
		h.health = hl
	}
	h.mu.Unlock()
	if !on {
		return b, errors.New("no helper is configured for a network of the experiment")
	}
	cert, key, err := mitm.ReadCAFiles(e.mitm.Dir)
	if err != nil {
		return b, errors.New("the router has no certificate authority yet")
	}
	b.CACert, b.CAKey = cert, key
	b.Domains, b.MaxConns, b.Plain = cfg.MITM.Domains, cfg.MITM.Max(), !cfg.MITM.ECHOnly
	if lan := e.lanAddr(); lan != "" {
		b.DNS = lan + ":53"
	}
	neigh := e.neighbors
	if neigh == nil {
		neigh = sniproxy.Neighbors
	}
	if list, err := neigh(); err == nil {
		b.Neighbors = make(map[netip.Addr]string, len(list))
		for _, n := range list {
			if !n.Stale {
				b.Neighbors[n.IP] = n.MAC
			}
		}
	}
	b.Watching, b.KeepContent = e.mitm.Hub.Watching(), e.mitm.Hub.Content()
	return b, nil
}

// HelperKey returns the pairing key, if a helper is configured.
func (e *Engine) HelperKey() (helper.Key, bool) {
	hc := e.Config().MITM.Helper
	if !hc.On() || !Experimental() {
		return helper.Key{}, false
	}
	return helper.KeyOf(hc.Token), true
}

// HelperReport takes in what the helper saw: devices that accepted the
// certificate pass the join page, addresses a "route" content rule
// matched join their policy's set, and requests reach the live viewer.
func (e *Engine) HelperReport(r helper.Report) {
	for _, ip := range r.Trusted {
		if e.portal.Running() && ip.IsValid() {
			e.portal.Trusted(ip)
		}
	}
	if len(r.Learned) > 0 {
		cfg := e.Config()
		v6ok := e.Caps().IPv6
		for _, l := range r.Learned {
			for _, p := range cfg.Policies {
				if p.ID != l.Policy || !p.Enabled || len(p.Tunnels) == 0 || !l.Addr.IsValid() {
					continue
				}
				a := l.Addr.Unmap()
				if a.Is6() && !v6ok {
					continue
				}
				name := netfilter.SetName(p.ID, netfilter.KindDomain, a.Is6())
				if err := e.ipset().AddMany(name, []string{a.String()}); err != nil {
					logx.Debugf("helper: add %s to %s: %v", a, name, err)
				}
			}
		}
	}
	for _, ev := range r.Events {
		e.mitm.Hub.Remote(ev)
	}
}

// HelperTest measures the helper (its interception throughput and the
// link to it) and, for comparison, this router.
func (e *Engine) HelperTest(ctx context.Context) (*HelperInfo, error) {
	h := &e.helper
	h.mu.Lock()
	on, key, ctl := h.on, h.key, helper.Control(h.addr, h.port)
	h.mu.Unlock()
	// The router first: its number is useful without a helper too.
	if v, err := mitm.Bench(3 * time.Second); err == nil {
		e.mu.Lock()
		e.routerBench = v
		e.mu.Unlock()
	}
	if !on {
		return e.helperInfo(), nil
	}
	c, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	hl, err := helper.RunBench(c, key, ctl)
	if err != nil {
		return e.helperInfo(), err
	}
	mbps, lerr := helper.LinkSpeed(c, key, ctl, helper.SpeedBytes)
	h.mu.Lock()
	h.health = hl
	if lerr == nil {
		h.linkMbps, h.linkAt = mbps, time.Now()
	}
	h.mu.Unlock()
	return e.helperInfo(), lerr
}
