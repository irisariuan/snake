package engine

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/netfilter"
)

// Redirect: rules that start from an address: the firewall rewrites where the
// policy's connections to it go (netfilter.LeadChain). The address is one of
// the policy's own (config.Expand), so they are marked for its tunnel or kill
// switch before that. Where a rule leads to a name, the daemon keeps looking
// it up, as the policy asks for its names.

const (
	// leadEvery is how often the names are looked up again: when the last
	// answer is no longer kept (leadLife).
	leadEvery = leadLife + 5*time.Second
	// leadRetry is the first wait after a failed lookup of a name that has
	// no address yet.
	leadRetry = 5 * time.Second
	// leadIdle is how often such a name is asked for through a tunnel that is
	// disconnected because nothing uses it. The others wait until it is used.
	leadIdle = 15 * time.Minute
	// leadRewrite is how often the chains are written unasked, in case
	// another process did.
	leadRewrite = 5 * time.Minute
)

// leadFor is what a rule of a policy leads to.
type leadFor struct {
	policy int
	to     string
	v6     bool
}

// leadsApplied is what the lead chains in the kernel hold.
type leadsApplied struct {
	port  int
	rules map[leadChain]string
	at    time.Time
}

// leadLeft is an address in a policy's own range that a name has left: open
// connections to it would be refused from now on.
type leadLeft struct {
	policy int
	addr   netip.Addr
}

type leadChain struct {
	table  string // as in netfilter.Tables
	policy int
}

var leadTables = []string{"4/nat", "4/filter", "6/nat", "6/filter"}

func leadText(table string, id int, leads []netfilter.Lead, port int) string {
	var b strings.Builder
	name, v6 := netfilter.LeadChain(id), table[0] == '6'
	rules := netfilter.LeadRejects(leads, v6)
	if strings.HasSuffix(table, "nat") {
		rules = netfilter.LeadRules(leads, v6, port)
	}
	fmt.Fprintf(&b, ":%s - [0:0]\n", name)
	for _, r := range rules {
		fmt.Fprintf(&b, "-A %s %s\n", name, r)
	}
	return b.String()
}

func leadsIn(plan netfilter.Plan, states []netfilter.PolicyState, port int) leadsApplied {
	l := leadsApplied{port: port, rules: map[leadChain]string{}, at: time.Now()}
	for _, t := range leadTables {
		for _, st := range states {
			if id := st.Policy.ID; len(st.Leads) > 0 && strings.Contains(plan.Restore[t], ":"+netfilter.LeadChain(id)+" ") {
				l.rules[leadChain{t, id}] = leadText(t, id, st.Leads, port)
			}
		}
	}
	return l
}

// leadsOf are the leads of a runtime policy. The connections that devices send
// to one of a policy's tunnels follow the policy's.
func (e *Engine) leadsOf(cfg *config.Config, p config.Policy) []netfilter.Lead {
	if p.ChoiceOf != 0 {
		i := slices.IndexFunc(cfg.Policies, func(q config.Policy) bool { return q.ID == p.ChoiceOf })
		if i < 0 {
			return nil
		}
		p = cfg.Policies[i]
	}
	return e.leads(p.ID, e.domainSet(p))
}

// leads are the rules of a policy's set that start from an address, with what
// is known of where they lead.
func (e *Engine) leads(policy int, set *match.Set) []netfilter.Lead {
	var out []netfilter.Lead
	for _, r := range set.Redirects {
		from, err := netip.ParsePrefix(r.Value)
		if r.Kind != match.CIDR || err != nil {
			continue
		}
		l := netfilter.Lead{From: from, Browser: r.Browser}
		if a, err := netip.ParseAddr(r.To); err == nil {
			l.To = a
		} else {
			e.mu.Lock()
			l.To = e.leadTo[leadFor{policy, r.To, from.Addr().Is6()}]
			e.mu.Unlock()
		}
		out = append(out, l)
	}
	return out
}

// kickLeads has the names looked up now.
func (e *Engine) kickLeads() {
	select {
	case e.leadKick <- struct{}{}:
	default:
	}
}

// leadLoop keeps the addresses of the names that such rules lead to.
func (e *Engine) leadLoop(ctx context.Context) {
	t := time.NewTimer(leadEvery)
	defer t.Stop()
	retry := leadRetry
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-e.leadKick: // the rules were applied, or a tunnel woke
			retry = leadRetry
		}
		next := leadEvery
		if e.refreshLeads() {
			next = retry
			retry = min(2*retry, leadEvery)
		} else {
			retry = leadRetry
		}
		t.Reset(next)
	}
}

// refreshLeads looks the names up and rewrites the chains of the policies for
// which one has moved. It reports whether to try again soon.
func (e *Engine) refreshLeads() (again bool) {
	if e.DryRun || e.Disabled() {
		return false
	}
	known := map[leadFor]netip.Addr{}
	asked := map[leadFor]time.Time{}
	var left []leadLeft
	cfg := e.runtime()
	for _, p := range cfg.Policies {
		if !p.Enabled {
			continue
		}
		e.mu.Lock()
		l := e.leaders[p.ID]
		e.mu.Unlock()
		if l == nil {
			continue
		}
		for _, r := range e.domainSet(p).Redirects {
			if r.Kind != match.CIDR || r.Browser {
				continue
			}
			if _, err := netip.ParseAddr(r.To); err == nil {
				continue
			}
			k := leadFor{p.ID, r.To, strings.Contains(r.Value, ":")}
			if _, ok := known[k]; ok {
				continue
			}
			e.mu.Lock()
			was, last := e.leadTo[k], e.leadAsked[k]
			e.mu.Unlock()
			known[k], asked[k] = was, last
			// A lookup would connect a tunnel that nothing uses.
			if t := l.st.ActiveTunnel; p.Leak.DNSViaTunnel && t != "" && e.tunnelIdle(t) && (was.IsValid() || time.Since(last) < leadIdle) {
				continue
			}
			asked[k] = time.Now()
			ans, _, err := l.find(k.to, k.v6)
			if err != nil {
				logx.Debugf("redirect: %q: %s: %v", r.Raw, k.to, err)
				again = again || !was.IsValid()
				continue // the old one is still the best guess
			}
			var addrs []netip.Addr
			for _, ip := range ans.IPs {
				a, _ := netip.AddrFromSlice(ip)
				if a = a.Unmap(); !slices.ContainsFunc(config.PrivateNets, func(n netip.Prefix) bool { return n.Contains(a) }) {
					addrs = append(addrs, a)
				}
			}
			if slices.Contains(addrs, was) {
				continue
			}
			known[k] = netip.Addr{}
			if len(addrs) > 0 {
				known[k] = addrs[0]
			}
			// Connections that went to it by themselves are not translated.
			if q, ok := e.domainSet(p).Redirect("", was); ok && was.IsValid() && q.To == k.to {
				left = append(left, leadLeft{p.ID, was})
			}
		}
	}
	e.mu.Lock()
	e.leadTo, e.leadAsked = known, asked
	e.mu.Unlock()
	// Not beside an apply, which may have read the old addresses.
	e.applyMu.Lock()
	defer e.applyMu.Unlock()
	e.leadLeft = append(e.leadLeft, left...)
	if e.Disabled() || len(e.leadIn.rules) == 0 {
		e.leadLeft = nil
		return false
	}
	if err := e.writeLeads(time.Since(e.leadIn.at) >= leadRewrite); err != nil {
		logx.Warnf("redirect: %v", err)
		return true
	}
	for _, l := range e.leadLeft {
		e.flushLeft(cfg, l)
	}
	e.leadLeft = nil
	return again
}

// writeLeads brings the lead chains up to date (under applyMu), all of them
// or those that have other rules now.
func (e *Engine) writeLeads(all bool) error {
	cfg := e.runtime()
	leads := map[int][]netfilter.Lead{}
	for _, p := range cfg.Policies {
		if p.Enabled {
			leads[p.ID] = e.leadsOf(cfg, p)
		}
	}
	for i, bin := range []string{"iptables-restore", "ip6tables-restore"} {
		var in strings.Builder
		now := map[leadChain]string{}
		for _, t := range leadTables[2*i : 2*i+2] {
			var b strings.Builder
			for _, p := range cfg.Policies {
				k := leadChain{t, p.ID}
				was, ok := e.leadIn.rules[k]
				if !ok || !p.Enabled {
					continue
				}
				if s := leadText(t, p.ID, leads[p.ID], e.leadIn.port); all || s != was {
					b.WriteString(s)
					now[k] = s
				}
			}
			if b.Len() > 0 {
				in.WriteString("*" + t[2:] + "\n" + b.String() + "COMMIT\n")
			}
		}
		if in.Len() == 0 {
			continue
		}
		if _, err := e.R.RunInput(in.String(), bin, "--noflush"); err != nil {
			return err // what the kernel has now still differs: tried again
		}
		maps.Copy(e.leadIn.rules, now)
	}
	if all {
		e.leadIn.at = time.Now()
	}
	return nil
}

// flushLeads makes the open connections of the policies whose rules from an
// address changed start again: the kernel translates a connection's address
// only when it begins, and one without a translation would be refused for as
// long as its program goes on.
func (e *Engine) flushLeads(was, now *config.Config) {
	if was == nil || !now.Settings.FlushConntrack || !e.Caps().Conntrack || e.DryRun {
		return
	}
	type lead struct {
		from, to string
		browser  bool
	}
	of := func(p config.Policy) []lead {
		var out []lead
		for _, r := range p.RedirectNets() {
			out = append(out, lead{r.Value, r.To, r.Browser})
		}
		return out
	}
	old := map[int][]lead{}
	for _, p := range was.Policies {
		old[p.ID] = of(p)
	}
	for _, p := range now.Policies {
		rules := of(p)
		if p.ChoiceOf != 0 || slices.Equal(rules, old[p.ID]) {
			continue
		}
		e.flushWithPicks(now, p.ID)
	}
}

// flushLeft ends the connections that went to l.addr by themselves. Those that
// a rule led there have another address in front and go on.
func (e *Engine) flushLeft(cfg *config.Config, l leadLeft) {
	if !cfg.Settings.FlushConntrack || !e.Caps().Conntrack {
		return
	}
	family := "ipv4"
	if l.addr.Is6() {
		family = "ipv6"
	}
	for _, p := range cfg.Policies {
		if p.ID == l.policy || p.ChoiceOf == l.policy {
			e.rememberFlows(p.ID)
			m := fmt.Sprintf("0x%x/0x%x", cfg.Settings.ConnMark(p.ID), cfg.Settings.ConnMarkMask)
			_, _ = e.R.Run("conntrack", "-D", "-f", family, "--mark", m, "--orig-dst", l.addr.String(), "--reply-src", l.addr.String())
		}
	}
}

// flushWithPicks is flushConntrack for a policy and what devices send to one
// of its tunnels.
func (e *Engine) flushWithPicks(cfg *config.Config, id int) {
	for _, p := range cfg.Policies {
		if p.ID == id || p.ChoiceOf == id {
			e.flushConntrack(p.ID)
		}
	}
}

// leadNote says where a policy that takes connections to a sends them ("":
// nowhere else), and the address, if one is known.
func (e *Engine) leadNote(p config.Policy, a netip.Addr) (string, netip.Addr) {
	set := e.domainSet(p)
	r, ok := set.Redirect("", a)
	if !ok {
		return "", a
	}
	e.mu.Lock()
	ld := e.leaders[p.ID]
	e.mu.Unlock()
	if a.Is6() && ld != nil && !ld.carries(true) {
		if ld.st.IPv6Mode == netfilter.V6Off {
			return "redirect: rule: the policy does not carry IPv6 now, so connections to this address are not redirected and go out directly", a
		}
		return "", a // refused, like all its IPv6
	}
	for _, l := range e.leads(p.ID, set) {
		switch {
		case !l.From.Contains(a):
			continue
		case l.Browser:
			return fmt.Sprintf("redirect[mode=browser]: rule: web requests to this address are answered with the page's address at %s, and everything else to it is refused", r.To), netip.Addr{}
		case !l.To.IsValid():
			return fmt.Sprintf("redirect: rule: the address of %s is not known (yet), so connections to this address are refused", r.To), netip.Addr{}
		}
		return fmt.Sprintf("redirect: rule: connections to this address are made to %s instead", l.To), l.To
	}
	return "", a
}
