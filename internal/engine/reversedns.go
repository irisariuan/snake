package engine

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake-core/shared/rdns"
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/dnsfwd"
	"github.com/irisariuan/snake/internal/dnsinspect"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/reversedns"
)

// configureReverseDNS starts, updates or stops the queue that matches
// connections by the reverse DNS names of their addresses (matchreversedns=1,
// package reversedns). It returns the queue the rules may send new
// connections to (0: none), and whether UDP too. sniffs: the SNI proxy runs.
// Sets it needs are added to want.
func (e *Engine) configureReverseDNS(cfg *config.Config, states []netfilter.PolicyState, caps Caps, sniffs bool, ips netfilter.IPSet, want map[string]bool, errs *[]string) (queue int, udp bool) {
	c := reversedns.Config{Answered: e.dns.Answered, Refuses: e.dnsBlock.Refuses, Decided: func(policy int, client, addr string) bool {
		return e.sessionState(policy, client, []string{addr}) != ""
	}, Matched: e.reverseAction}
	for _, st := range states {
		p := st.Policy
		if p.TagOnly() || !st.ReverseDNS && !(sniffs && p.Sniffs()) {
			continue
		}
		var d dnsinspect.Devices
		d.MACs, d.Nets = splitClients(st.Clients)
		d.ExcludeMACs, d.ExcludeNets = splitClients(st.Excluded)
		if len(st.Clients) > 0 && len(d.MACs)+len(d.Nets) == 0 {
			continue // no usable device entry: the policy applies to no one here
		}
		if sniffs && p.Sniffs() {
			c.Named = append(c.Named, d)
		}
		if st.ReverseDNS {
			c.Policies = append(c.Policies, reversedns.Policy{ID: p.ID, Name: p.Name, Set: e.domainSet(p), Devices: d,
				NoIPv6: st.IPv6Mode == netfilter.V6Off, Ask: e.askThrough(cfg, st), Encrypted: p.Leak.Encrypted()})
		}
	}
	note := func(why string) {
		e.mu.Lock()
		same := e.reverseNote == why
		e.reverseNote = why
		e.mu.Unlock()
		if why != "" && !same {
			logx.Warnf("matchreversedns=1 does nothing, addresses are not matched by their names: %s", why)
		}
	}
	daemon := !e.DryRun && e.isDaemon()
	if len(c.Policies) == 0 {
		note("")
		if daemon {
			e.reverse.Stop()
			e.dns.Remember(false)
		}
		return 0, false
	}
	if !caps.NFQueue || !caps.Raw {
		note("this router's kernel cannot queue packets before connection tracking (NFQUEUE, raw table)")
		return 0, false
	}
	udp = true
	for _, v6 := range []bool{false, true} {
		if v6 && !(caps.IPv6 && caps.Raw6) {
			continue
		}
		sp := netfilter.SetSpec{Name: netfilter.ReverseFlowSet(v6), Type: "hash:ip,port,ip", V6: v6, Timeout: netfilter.QUICFlowTimeout, MaxElem: 65536}
		if err := ips.Ensure(sp); err != nil {
			// A kernel without this set type: TCP only.
			logx.Debugf("matchreversedns=1 for TCP only: %v", err)
			udp = false
			break
		}
		want[sp.Name] = true
	}
	queue = cfg.Settings.ReverseDNSQueue()
	if daemon {
		e.dns.Remember(true)
		e.reverse.Configure(c)
		if err := e.reverse.Start(uint16(queue)); err != nil {
			*errs = append(*errs, err.Error())
			note(err.Error())
			return 0, false
		}
	}
	note("")
	// Also for one-shot applies (firewall hooks), as for blockdns=1.
	return queue, udp
}

// askThrough sends DNS questions to a policy's DNS server through its active
// tunnel (nil: it has none), encrypted if the policy's lookups are. The
// socket is bound to the tunnel, so a question never leaves another way.
func (e *Engine) askThrough(cfg *config.Config, st netfilter.PolicyState) rdns.Ask {
	p := st.Policy
	if st.ActiveTunnel == "" || p.Leak.DNSServer == "" {
		return nil
	}
	d := dnsfwd.Dialer(cfg.Settings.ProbeMark(st.ActiveTunnel), config.TunnelInterface(st.ActiveTunnel), 2*time.Second)
	to := func() string { return net.JoinHostPort(p.Leak.DNSServer, "53") }
	if p.Leak.Encrypted() {
		// The forwarder on this router, which has the tunnel's socket.
		d, to = &net.Dialer{Timeout: 2 * time.Second}, func() string { return e.fwd.Endpoint(p.ID) }
	}
	return func(ctx context.Context, q []byte) []byte {
		addr := to()
		if addr == "" {
			return nil
		}
		c, err := d.DialContext(ctx, "udp", addr)
		if err != nil {
			return nil
		}
		defer c.Close()
		if t, ok := ctx.Deadline(); ok {
			_ = c.SetDeadline(t)
		}
		if _, err := c.Write(q); err != nil {
			return nil
		}
		buf := make([]byte, 4096)
		for {
			n, err := c.Read(buf)
			if err != nil {
				return nil
			}
			if n >= 2 && buf[0] == q[0] && buf[1] == q[1] {
				return buf[:n]
			}
		}
	}
}

// reverseAction is RouteAction for a connection to an address that only has
// reverse DNS names: the actions with matchreversedns=1 that take one of them
// start the device's session. It reports whether there was one.
func (e *Engine) reverseAction(policy int, client, addr string, names []string) (bool, error) {
	cfg := e.runtime()
	if cfg == nil || e.Disabled() {
		return false, nil
	}
	var set *match.Set
	for _, p := range cfg.Policies {
		if p.ID == policy && p.Enabled {
			set = e.domainSet(p)
		}
	}
	if set == nil {
		return false, nil
	}
	var live map[string]bool
	var errs []error
	for _, st := range match.ReverseSteps(set.Steps, names...) {
		if st.Route.If != nil && live == nil {
			live = e.liveDsts(client)
		}
		holds := e.condHolds(policy, st.Route, live)
		for _, n := range names {
			if a := st.Route.PickReverse(holds, n); a != nil {
				errs = append(errs, e.AddSessions(policy, client, []string{addr}, SessionRule, st.Raw(), n, a.Opts))
				break
			}
		}
	}
	return e.sessionState(policy, client, []string{addr}) != "", errors.Join(errs...)
}

// reverseNotes says what testing an address leaves out when policies have
// matchreversedns=1 rules.
func (e *Engine) reverseNotes(cfg *config.Config) []string {
	var names []string
	for _, p := range cfg.Policies {
		if p.Enabled && !p.TagOnly() && e.domainSet(p).ReverseDNS() {
			names = append(names, p.Name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	e.mu.Lock()
	why := e.reverseNote
	e.mu.Unlock()
	if why != "" {
		return []string{"matchreversedns=1 does not work on this router: addresses are not matched by their reverse DNS names"}
	}
	return []string{"this test does not look up the address's reverse DNS name; policies with matchreversedns=1 rules may still take it: " + strings.Join(names, ", ")}
}
