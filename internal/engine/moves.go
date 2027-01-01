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
	"github.com/irisariuan/snake/internal/dnsinspect"
	"github.com/irisariuan/snake/internal/logx"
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
	policy int    // whose rule it is
	mac    string // the client's, "": not known
	until  time.Time
}

// movePolicy is a policy with such rules.
type movePolicy struct {
	devices dnsinspect.Devices
	ports   map[string]int // config.Policy.Ports
	ids     []int          // itself and its choices
}

type moves struct {
	mu   sync.Mutex
	m    map[move]moveTo
	pols map[int]movePolicy
	live map[int]bool // those of pols whose connections pass ChainMove
	// seen goes up with each change that the kernel is to have, and done is the
	// one it has, by family (b2i).
	seen, done [2]uint64
	held       bool // an apply is writing what the chains were before

	write sync.Mutex // one writer at a time; taken before mu
}

// configure is told the policies of the next apply, before lookups are
// answered by them. What a policy does not lead to a port any more ends, and
// what is for devices that it does not have any more.
func (m *moves) configure(states []netfilter.PolicyState) {
	pols := map[int]movePolicy{}
	for _, st := range states {
		id := st.Policy.ID
		if !st.Moves {
			continue
		}
		p := movePolicy{ports: st.Policy.Ports, ids: []int{id}}
		p.devices.MACs, p.devices.Nets = splitClients(st.Clients)
		p.devices.ExcludeMACs, p.devices.ExcludeNets = splitClients(st.Excluded)
		for _, o := range states {
			if o.Policy.ChoiceOf == id {
				p.ids = append(p.ids, o.Policy.ID)
			}
		}
		pols[id] = p
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pols = pols
	maps.DeleteFunc(m.live, func(id int, _ bool) bool { _, ok := pols[id]; return !ok })
	m.end(func(k move, to moveTo) bool {
		p, ok := pols[to.policy]
		return !ok || k.client.IsValid() && !p.devices.Covers(k.client, to.mac) ||
			!slices.Contains(slices.Collect(maps.Values(p.ports)), int(to.port))
	})
}

// hold has the writers wait for release. What the kernel has is not known from
// then on.
func (m *moves) hold() {
	m.write.Lock()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.held = true
	m.seen[0]++
	m.seen[1]++
}

func (m *moves) release() {
	m.mu.Lock()
	m.held = false
	m.mu.Unlock()
	m.write.Unlock()
}

// applied is told that the kernel has the rules for what configure said.
func (m *moves) applied() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.live = map[int]bool{}
	for id := range m.pols {
		m.live[id] = true
	}
}

// end takes pairs out.
func (m *moves) end(over func(move, moveTo) bool) {
	for k, to := range m.m {
		if over(k, to) {
			delete(m.m, k)
			m.seen[b2i(k.addr.Is6())]++
		}
	}
}

// sweep ends the pairs that are over, and reports whether the kernel has to be
// told.
func (m *moves) sweep(now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.end(func(_ move, to moveTo) bool { return !now.Before(to.until) })
	return m.seen != m.done
}

var (
	errMoveRule  = errors.New("the redirect: rule has changed")
	errMoveApply = errors.New("the rules for the redirect to another port are not in force yet")
)

// note has the connections of a device (none: of all) to the addresses, which
// are of one family, go to the port from now on that the policy's rules for the
// place say; port is what the caller took it for, 0: the one they have. It
// reports whether the kernel has to be told before the device is.
func (m *moves) note(policy int, clients []netip.Addr, mac string, addrs []netip.Addr, to string, port int, now time.Time) (bool, error) {
	if len(addrs) == 0 {
		return false, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pols[policy].ports[to] != port {
		return false, errMoveRule
	}
	if port > 0 && !m.live[policy] {
		return false, errMoveApply
	}
	f := b2i(addrs[0].Is6())
	was := m.seen[f]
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
		old, ok := m.m[k]
		if port == 0 {
			if ok {
				delete(m.m, k)
				m.seen[f]++
			}
			continue
		}
		if !ok && len(m.m) >= movesMax {
			m.drop(now)
		}
		if m.m == nil {
			m.m = map[move]moveTo{}
		}
		m.m[k] = moveTo{uint16(port), policy, mac, now.Add(moveLife)}
		if old.port != uint16(port) {
			m.seen[f]++
		}
	}
	return m.seen[f] != was || port > 0 && (m.held || m.seen[f] != m.done[f]), nil
}

// drop makes room: the pairs that are over go, or the oldest ones.
func (m *moves) drop(now time.Time) {
	m.end(func(_ move, to moveTo) bool { return !now.Before(to.until) })
	if len(m.m) < movesMax {
		return
	}
	logx.Warnf("redirect to another port: more than %d devices and addresses: the oldest get the ports they ask for until they look the names up again", movesMax)
	old := slices.SortedFunc(maps.Keys(m.m), func(a, b move) int { return m.m[a].until.Compare(m.m[b].until) })
	old = old[:movesMax/8]
	m.end(func(k move, _ moveTo) bool { return slices.Contains(old, k) })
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
// them. mac is what the packet with its question said: the table of neighbours may
// still have who had the address before. When it returns without an error the kernel knows the port.
func (l *leader) noteMoves(from netip.Addr, mac, to string, v6 bool, addrs []netip.Addr) error {
	if l.e.DryRun || !l.e.isDaemon() {
		return nil
	}
	// A device has several IPv6 addresses that change. And one that asks over
	// IPv6 may not be known by its IPv4 address.
	var clients []netip.Addr
	if !v6 {
		clients = l.e.ledSources(from, false)
	}
	tell, err := l.e.moves.note(l.st.Policy.ID, clients, mac, addrs, to, l.st.Policy.Ports[to], time.Now())
	if err != nil || !tell {
		return err
	}
	return l.e.writeMoves(v6)
}

// sweepMoves ends the pairs that are over, and writes again what could not be
// written.
func (e *Engine) sweepMoves() {
	if e.moves.sweep(time.Now()) {
		if err := errors.Join(e.writeMoves(false), e.writeMoves(true)); err != nil {
			logx.Warnf("%v", err)
		}
	}
}

// writeMoves brings a family's ChainMove up to date.
func (e *Engine) writeMoves(v6 bool) error {
	e.moves.write.Lock()
	defer e.moves.write.Unlock()
	return e.putMoves(v6)
}

// putMoves is writeMoves for who has moves.write.
func (e *Engine) putMoves(v6 bool) error {
	m, f := &e.moves, b2i(v6)
	if e.DryRun || e.Disabled() {
		return nil
	}
	m.mu.Lock()
	now, same := m.seen[f], m.seen[f] == m.done[f]
	skip := len(m.live) == 0 || v6 && !(e.Caps().IPv6 && e.Caps().IPv6NAT)
	if skip {
		m.done[f] = now // there is no chain
	}
	m.mu.Unlock()
	if skip || same {
		return nil
	}
	bin := "iptables-restore"
	if v6 {
		bin = "ip6tables-restore"
	}
	var in strings.Builder
	fmt.Fprintf(&in, "*nat\n:%s - [0:0]\n", netfilter.ChainMove)
	for _, r := range netfilter.MoveRules(e.runtime().Settings, m.rules(v6)) {
		fmt.Fprintf(&in, "-A %s %s\n", netfilter.ChainMove, r)
	}
	in.WriteString("COMMIT\n")
	if _, err := e.R.RunInput(in.String(), bin, "--noflush"); err != nil {
		return fmt.Errorf("redirect to another port: %w", err)
	}
	m.mu.Lock()
	m.done[f] = now
	m.mu.Unlock()
	return nil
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
