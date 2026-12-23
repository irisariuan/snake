package engine

import (
	"context"
	"fmt"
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

// leadEvery is how often the names are looked up again.
const leadEvery = time.Minute

// leadFor is what a rule of a policy leads to.
type leadFor struct {
	policy int
	to     string
	v6     bool
}

// leadsApplied is what the lead chains in the kernel were made with.
type leadsApplied struct {
	port   int
	chains [2]map[int]bool // the policies that have one, for each family
}

func leadsIn(plan netfilter.Plan, states []netfilter.PolicyState, port int) leadsApplied {
	l := leadsApplied{port: port}
	for f, nat := range []string{plan.Restore["4/nat"], plan.Restore["6/nat"]} {
		l.chains[f] = map[int]bool{}
		for _, st := range states {
			if len(st.Leads) > 0 && strings.Contains(nat, ":"+netfilter.LeadChain(st.Policy.ID)+" ") {
				l.chains[f][st.Policy.ID] = true
			}
		}
	}
	return l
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

// leadLoop keeps the addresses of the names that such rules lead to.
func (e *Engine) leadLoop(ctx context.Context) {
	t := time.NewTicker(leadEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-e.leadKick: // the rules were applied
		}
		e.refreshLeads()
	}
}

// refreshLeads looks the names up and rewrites the chains of the policies for
// which one has moved.
func (e *Engine) refreshLeads() {
	if e.DryRun || e.Disabled() {
		return
	}
	known := map[leadFor]netip.Addr{}
	moved := map[int]bool{}
	for _, p := range e.runtime().Policies {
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
			was := e.leadTo[k]
			e.mu.Unlock()
			known[k] = was
			ans, _, err := l.find(k.to, k.v6)
			if err != nil {
				logx.Debugf("redirect: %q: %s: %v", r.Raw, k.to, err)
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
			moved[p.ID] = moved[p.ID] || known[k] != was
		}
	}
	e.mu.Lock()
	e.leadTo = known
	e.mu.Unlock()
	if len(moved) == 0 {
		return
	}
	// Not beside an apply, which may have read the old addresses.
	e.applyMu.Lock()
	defer e.applyMu.Unlock()
	if e.Disabled() {
		return
	}
	if err := e.writeLeads(moved); err != nil {
		logx.Warnf("redirect: %v", err)
	}
}

// writeLeads rewrites the lead chains of policies (under applyMu).
func (e *Engine) writeLeads(ids map[int]bool) error {
	cfg := e.runtime()
	for _, v6 := range []bool{false, true} {
		var in strings.Builder
		for _, p := range cfg.Policies {
			if !ids[p.ID] || !p.Enabled || !e.leadIn.chains[b2i(v6)][p.ID] {
				continue
			}
			fmt.Fprintf(&in, ":%s - [0:0]\n", netfilter.LeadChain(p.ID))
			for _, r := range netfilter.LeadRules(e.leads(p.ID, e.domainSet(p)), v6, e.leadIn.port) {
				fmt.Fprintf(&in, "-A %s %s\n", netfilter.LeadChain(p.ID), r)
			}
		}
		if in.Len() == 0 {
			continue
		}
		bin := "iptables-restore"
		if v6 {
			bin = "ip6tables-restore"
		}
		if _, err := e.R.RunInput("*nat\n"+in.String()+"COMMIT\n", bin, "--noflush"); err != nil {
			return err
		}
	}
	return nil
}

// leadNote says where a policy that takes connections to a sends them ("":
// nowhere else), and the address, if one is known.
func (e *Engine) leadNote(p config.Policy, a netip.Addr) (string, netip.Addr) {
	set := e.domainSet(p)
	r, ok := set.Redirect("", a)
	if !ok {
		return "", a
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
