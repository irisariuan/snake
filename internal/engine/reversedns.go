package engine

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake-core/shared/rdns"
	"github.com/irisariuan/snake-core/shared/sendon"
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
		return e.sessionLoaded(policy, client, addr)
	}, Matched: e.reverseAction, Local: func(a netip.Addr) bool {
		return a == sendon.Addr || e.localNets.has(a) // Snake answers there itself
	}}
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
			c.Named4 = append(c.Named4, d)
			if caps.IPv6 && caps.IPv6NAT && st.IPv6Mode != netfilter.V6Off {
				c.Named6 = append(c.Named6, d)
			}
		}
		if st.ReverseDNS {
			rp := reversedns.Policy{ID: p.ID, Name: p.Name, Set: e.domainSet(p), Devices: d,
				NoIPv6: st.IPv6Mode == netfilter.V6Off, Ask: e.askThrough(cfg, st), Encrypted: p.Leak.Encrypted()}
			if rp.Encrypted {
				// The forwarder starts after the queue.
				rp.Ready = func() bool { return e.fwd.Endpoint(p.ID) != "" }
			}
			c.Policies = append(c.Policies, rp)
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
		// Flows of devices that were not read before keep their route.
		var key strings.Builder
		for _, st := range states {
			if st.ReverseDNS && !st.Policy.TagOnly() {
				fmt.Fprintf(&key, "%d %q %q %v\n", st.Policy.ID, st.Clients, st.Excluded, st.IPv6Mode == netfilter.V6Off)
			}
		}
		if k := key.String(); !e.reverse.Running() || k != e.reverseKey {
			e.reverseKey = k
			e.reverse.SetRunning(e.repliedFlows())
		}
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

// repliedFlows are the UDP flows in the connection table that had a reply.
func (e *Engine) repliedFlows() []reversedns.Flow {
	f, ok := e.conntrackTable()
	if !ok {
		return nil
	}
	defer f.Close()
	var out []reversedns.Flow
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 64*1024)
	for sc.Scan() {
		if k, ok := repliedFlow(sc.Text()); ok {
			out = append(out, k)
		}
	}
	return out
}

// repliedFlow reads a UDP flow with a reply from a connection table line.
func repliedFlow(line string) (k reversedns.Flow, ok bool) {
	fields := strings.Fields(line)
	if len(fields) < 3 || fields[2] != "udp" || slices.Contains(fields, "[UNREPLIED]") {
		return k, false
	}
	v := map[string]string{}
	for _, f := range fields {
		if n, x, ok := strings.Cut(f, "="); ok && v[n] == "" { // the first one: as the device sent it
			v[n] = x
		}
	}
	src, err1 := netip.ParseAddrPort(net.JoinHostPort(v["src"], v["sport"]))
	dst, err2 := netip.ParseAddrPort(net.JoinHostPort(v["dst"], v["dport"]))
	return reversedns.Flow{UDP: true, Src: src, Dst: dst}, err1 == nil && err2 == nil
}

// localNets are the networks on this router's interfaces. Those of IPv6
// have public addresses, and their hosts are nobody else's business.
type localNets struct {
	mu   sync.Mutex
	at   time.Time
	nets []netip.Prefix
}

// has reports whether an address is in one of the networks, which are read
// again when they are 10 seconds old.
func (l *localNets) has(a netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if time.Since(l.at) > 10*time.Second {
		if addrs, err := net.InterfaceAddrs(); err == nil {
			l.nets, l.at = l.nets[:0], time.Now()
			for _, x := range addrs {
				if p, err := netip.ParsePrefix(x.String()); err == nil && p.Bits() > 0 {
					l.nets = append(l.nets, p.Masked())
				}
			}
		}
	}
	return slices.ContainsFunc(l.nets, func(p netip.Prefix) bool { return p.Contains(a) })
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
// start the device's session. It reports whether there is one, with its rule in
// the kernel: connections made at the same moment all wait for that.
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
				_, err := e.putSessions(policy, client, []string{addr}, SessionRule, st.Raw(), n, a.Opts)
				errs = append(errs, err)
				break
			}
		}
	}
	ok, err := e.loadSession(policy, client, addr)
	return ok, errors.Join(append(errs, err)...)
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
