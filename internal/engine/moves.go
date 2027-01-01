package engine

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/netfilter"
)

// Redirect: rules that start from a name and lead to another port. The device
// is only told an address, and connects to the port it wanted. So what it was
// led to is noted as a pair of device and address, and the kernel gives its
// connections there the new port (netfilter.ChainMove). It cannot know for
// which name they are: all that the device sends to this address while the pair
// counts goes to the new port. Of two rules that lead it to one address the
// last lookup counts.
//
// The pairs are not kept over a restart of Snake. A device asks again within
// leadLife; a program that keeps the address for longer gets its old port.

const (
	// moveLife is as for interception: some programs keep an address for as
	// long as they run.
	moveLife = netfilter.LedTimeout * time.Second
	// movesMax bounds the pairs: the kernel looks through them one by one.
	movesMax = 1024
)

type move struct {
	client netip.Addr // invalid: any device, on the policy's connections
	policy int        // 0 if client is known
	addr   netip.Addr
}

type moveTo struct {
	port   uint16
	policy int // whose rule it is
	until  time.Time
}

// movePolicy is a policy with such rules.
type movePolicy struct {
	key   string // its devices: with others its pairs end
	ports map[string]int
	ids   []int // itself and its choices
}

type moves struct {
	mu   sync.Mutex
	m    map[move]moveTo
	seen uint64 // goes up with each change that the kernel is to have
	pols map[int]movePolicy

	write sync.Mutex // one writer at a time; taken before mu
	done  uint64     // seen, as the kernel has it
}

// configure is told the policies of the next apply. What a policy does not lead
// to a port any more ends.
func (m *moves) configure(states []netfilter.PolicyState) {
	pols := map[int]movePolicy{}
	for _, st := range states {
		if id := st.Policy.ID; st.Moves {
			p := movePolicy{key: fmt.Sprintf("%q %q", st.Clients, st.Excluded), ports: st.Policy.Ports, ids: []int{id}}
			for _, o := range states {
				if o.Policy.ChoiceOf == id {
					p.ids = append(p.ids, o.Policy.ID)
				}
			}
			pols[id] = p
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	maps.DeleteFunc(m.m, func(_ move, to moveTo) bool {
		p, ok := pols[to.policy]
		return !ok || p.key != m.pols[to.policy].key || !slices.Contains(slices.Collect(maps.Values(p.ports)), int(to.port))
	})
	m.pols = pols
	m.seen++
}

// note has the connections of a device (none: of all) to the addresses go to
// the port from now on, 0: to the one they say. It reports whether the kernel
// has to be told.
func (m *moves) note(policy int, clients, addrs []netip.Addr, port uint16, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.pols) == 0 {
		return false
	}
	var keys []move
	for _, a := range addrs {
		for _, c := range clients {
			keys = append(keys, move{client: c, addr: a})
		}
		if len(clients) == 0 {
			keys = append(keys, move{policy: policy, addr: a})
		}
	}
	for _, k := range keys {
		was, ok := m.m[k]
		if port == 0 {
			if ok {
				delete(m.m, k)
				m.seen++
			}
			continue
		}
		if !ok && len(m.m) >= movesMax {
			m.drop(now)
		}
		if m.m == nil {
			m.m = map[move]moveTo{}
		}
		m.m[k] = moveTo{port, policy, now.Add(moveLife)}
		if was.port != port {
			m.seen++
		}
	}
	return m.seen != m.done
}

// drop makes room: the pairs that are over go, or the oldest ones.
func (m *moves) drop(now time.Time) {
	maps.DeleteFunc(m.m, func(_ move, to moveTo) bool { return !now.Before(to.until) })
	if len(m.m) < movesMax {
		return
	}
	old := slices.SortedFunc(maps.Keys(m.m), func(a, b move) int { return m.m[a].until.Compare(m.m[b].until) })
	for _, k := range old[:movesMax/8] {
		delete(m.m, k)
	}
}

// rules is netfilter.Options.Moves. What is noted for one device comes first.
func (m *moves) rules(v6 bool) []netfilter.Move {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []netfilter.Move
	for k, to := range m.m {
		if k.addr.Is6() == v6 {
			out = append(out, netfilter.Move{Client: k.client, Addr: k.addr, Port: to.port, Policies: m.pols[to.policy].ids})
		}
	}
	slices.SortFunc(out, func(a, b netfilter.Move) int {
		return cmp.Or(b.Client.Compare(a.Client), a.Addr.Compare(b.Addr), slices.Compare(a.Policies, b.Policies)) // an invalid address is the smallest
	})
	return out
}

// port is where a device's connections to an address go, those of the policy
// (0: of none). 0: to the port they say.
func (m *moves) port(policy int, client, addr netip.Addr) uint16 {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.m) == 0 {
		return 0
	}
	addr = addr.Unmap()
	if to, ok := m.m[move{client: client.Unmap(), addr: addr}]; ok {
		return to.port
	}
	for id, p := range m.pols {
		if slices.Contains(p.ids, policy) {
			return m.m[move{policy: id, addr: addr}].port
		}
	}
	return 0
}

// noteMoves is called when a device is led to addresses, before it is told
// them: when it returns without an error the kernel knows the port.
func (l *leader) noteMoves(from netip.Addr, to string, v6 bool, addrs []netip.Addr) error {
	if l.e.DryRun || !l.e.isDaemon() {
		return nil
	}
	// A device has several IPv6 addresses that change. And one that asks over
	// IPv6 may not be known by its IPv4 address.
	var clients []netip.Addr
	if !v6 {
		clients = l.e.ledSources(from, false)
	}
	if !l.e.moves.note(l.st.Policy.ID, clients, addrs, uint16(l.st.Policy.Ports[to]), time.Now()) {
		return nil
	}
	return l.e.writeMoves(false)
}

// writeMoves brings ChainMove up to date. all: also if nothing is new, as an
// apply may have written an older state.
func (e *Engine) writeMoves(all bool) error {
	m := &e.moves
	m.write.Lock()
	defer m.write.Unlock()
	if e.DryRun || e.Disabled() {
		return nil
	}
	m.mu.Lock()
	now, same, none := m.seen, m.seen == m.done, len(m.pols) == 0
	m.mu.Unlock()
	if none || same && !all {
		return nil
	}
	var errs []error
	for _, v6 := range []bool{false, true} {
		bin := "iptables-restore"
		if v6 {
			if !e.Caps().IPv6 || !e.Caps().IPv6NAT {
				continue
			}
			bin = "ip6tables-restore"
		}
		var in strings.Builder
		fmt.Fprintf(&in, "*nat\n:%s - [0:0]\n", netfilter.ChainMove)
		for _, r := range netfilter.MoveRules(e.runtime().Settings, m.rules(v6)) {
			fmt.Fprintf(&in, "-A %s %s\n", netfilter.ChainMove, r)
		}
		in.WriteString("COMMIT\n")
		if _, err := e.R.RunInput(in.String(), bin, "--noflush"); err != nil {
			errs = append(errs, fmt.Errorf("redirect to another port: %w", err))
		}
	}
	if len(errs) == 0 {
		m.mu.Lock()
		m.done = now
		m.mu.Unlock()
	}
	return errors.Join(errs...)
}

// leadPort is the port that the policy's redirect: rules for a place lead to (0:
// none), for the connections that the proxy makes.
func leadPort(cfg *config.Config, policy int, to string) uint16 {
	for _, p := range cfg.Policies {
		if p.ID == policy {
			return uint16(p.Ports[to])
		}
	}
	return 0
}

// hasMoves reports whether a policy has redirect: rules that start from a name
// and lead to another port.
func hasMoves(p config.Policy, set *match.Set) bool {
	return len(p.Ports) > 0 && slices.ContainsFunc(set.Redirects, func(r match.Pattern) bool { return r.Kind != match.CIDR && p.Ports[r.To] > 0 })
}
