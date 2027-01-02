package engine

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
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
	"github.com/irisariuan/snake/internal/sniproxy"
	"github.com/irisariuan/snake/internal/webrtc"
)

// Connections that are open when a rule starts to block them. The kernel's rules
// refuse the next packet of one that it handles itself, but the router's hardware
// handles most of them, and a device that only receives sends none for long. So
// they are looked for and ended:
//
//	settings saved, the time of day    Apply ----------------> cutFor  --\
//	a session that blocks starts       writeSessionChains ---> cutSoon ---> cutBlocked ---> endConns
//	a rule with cut(...)               Cut --------------------------------------------------^
//
// endConns has the kernel forget the connection, which takes it from the hardware
// too (ASUS's kernel, bcm_nf_ct_destroy), refuses what still comes of it (the cut
// sets), and asks the device for a packet, so that it learns now that it is over.
//
// It is also where a rule that was just saved learns the addresses of its sites:
// devices looked them up before and still remember them.

type openCuts struct {
	mu   sync.Mutex
	list []cutPolicy // those that block, as the kernel has them
	sets bool        // the cut sets are there
	note string
	// running: cutBlocked runs or is about to; more: once more after that.
	running, more bool

	seenMu sync.Mutex
	seen   knownOf // what devices looked up, for all policies
}

// maxLooked is how many lookups are kept. They are in memory only.
const maxLooked = 1 << 14

// cutPolicy is a policy that blocks something.
type cutPolicy struct {
	netfilter.PolicyState
	set    *match.Set
	covers coversFunc // nil: every device (forDevices)
	macs   map[string]bool
	nets   []netip.Prefix
	// Those it is not for.
	notMACs map[string]bool
	notNets []netip.Prefix
}

func newCutPolicy(st netfilter.PolicyState, set *match.Set) cutPolicy {
	c := cutPolicy{PolicyState: st, set: set, covers: forDevices(st)}
	c.macs, c.nets = splitClients(st.Clients)
	c.notMACs, c.notNets = splitClients(st.Excluded)
	return c
}

// isFor reports whether the policy is for a device. Unlike covers it says no where
// that depends on a hardware address that is not known.
func (c *cutPolicy) isFor(a netip.Addr, mac string) bool {
	has := func(nets []netip.Prefix) bool {
		return slices.ContainsFunc(nets, func(n netip.Prefix) bool { return n.Contains(a) })
	}
	if c.notMACs[mac] || has(c.notNets) || mac == "" && len(c.notMACs) > 0 {
		return false
	}
	return len(c.Clients) == 0 || c.macs[mac] || has(c.nets)
}

// looked keeps what a device looked up.
func (o *openCuts) looked(client netip.Addr, names []string, addrs []net.IP) {
	s := seen{Names: slices.Clone(names), By: client.Unmap(), At: time.Now()}
	o.seenMu.Lock()
	defer o.seenMu.Unlock()
	if o.seen.at == nil {
		o.seen.at, o.seen.max = map[netip.Addr][]seen{}, maxLooked
	}
	for _, a := range addrs {
		if a, ok := netip.AddrFromSlice(a); ok && !a.Unmap().IsUnspecified() {
			o.seen.add(a.Unmap(), s)
		}
	}
}

func (o *openCuts) lookups(a netip.Addr) []seen {
	o.seenMu.Lock()
	defer o.seenMu.Unlock()
	return slices.Clone(o.seen.at[a])
}

// blocks reports whether a policy can block something.
func blocks(st netfilter.PolicyState) bool { return st.Drops || st.Holds || st.DropSessions }

// ensureCut makes the cut sets where a policy needs them.
func (e *Engine) ensureCut(ips netfilter.IPSet, states []netfilter.PolicyState, v6 bool, want map[string]bool) bool {
	why := ""
	ok := slices.ContainsFunc(states, func(st netfilter.PolicyState) bool { return blocks(st) || st.Cuts })
	for _, six := range []bool{false, true} {
		if !ok || six && !v6 {
			break
		}
		sp := netfilter.SetSpec{Name: netfilter.CutSet(six), Type: "hash:ip,port,ip", V6: six, Timeout: netfilter.CutTimeout, MaxElem: 65536}
		if err := ips.Ensure(sp); err != nil {
			ok, why = false, err.Error()
			break
		}
		want[sp.Name] = true
	}
	e.cuts.mu.Lock()
	defer e.cuts.mu.Unlock()
	e.cuts.sets = ok
	if why != "" && why != e.cuts.note {
		logx.Warnf("connections that are open when a rule blocks them end only with their next packet: %s", why)
	}
	e.cuts.note = why
	return ok
}

// cutFor is told what the kernel's rules are now. applyMu is held.
func (e *Engine) cutFor(states []netfilter.PolicyState) {
	if e.DryRun || !e.isDaemon() {
		return
	}
	var list []cutPolicy
	for _, st := range states {
		if blocks(st) {
			list = append(list, newCutPolicy(st, e.domainSet(st.Policy)))
		}
	}
	e.cuts.mu.Lock()
	was := e.cuts.list
	e.cuts.list = list
	e.cuts.mu.Unlock()
	for _, c := range list {
		i := slices.IndexFunc(was, func(w cutPolicy) bool { return w.Policy.ID == c.Policy.ID })
		if i < 0 || !sameRules(was[i].Policy.Domains, c.Policy.Domains) || !slices.Equal(was[i].Clients, c.Clients) || !slices.Equal(was[i].Excluded, c.Excluded) || was[i].Policy.Pretends() != c.Policy.Pretends() {
			e.fillDrops(c)
		}
	}
	e.cutSoon()
}

// fillDrops puts the addresses of the sites that a policy blocks, as far as devices
// looked them up before, in its drop sets.
func (e *Engine) fillDrops(c cutPolicy) {
	if !c.Drops && !c.Holds {
		return
	}
	life := 24 * time.Hour
	if cfg := e.runtime(); cfg != nil && cfg.Settings.DomainSetTimeout > 0 {
		life = time.Duration(cfg.Settings.DomainSetTimeout) * time.Second
	}
	since := time.Now().Add(-life)
	all := map[netip.Addr][]seen{}
	e.cuts.seenMu.Lock()
	for a, list := range e.cuts.seen.at {
		for _, s := range list {
			if s.At.After(since) {
				all[a] = append(all[a], s)
			}
		}
	}
	e.cuts.seenMu.Unlock()
	add := map[string]map[netip.Addr]bool{}
	for a, list := range all {
		for _, s := range list {
			w := placesOf(c.Policy, c.set, []seen{s})
			if !w.drop && !w.hold || c.covers != nil && !e.coversLook(c.covers, s.By.AsSlice(), []net.IP{a.AsSlice()}) {
				continue
			}
			for _, k := range []string{netfilter.KindDrop, netfilter.KindHold} {
				if w.in(k) {
					if add[k] == nil {
						add[k] = map[netip.Addr]bool{}
					}
					add[k][a] = true
				}
			}
		}
	}
	if len(add) == 0 {
		return
	}
	counts := e.ipset().Counts()
	for k, addrs := range add {
		e.putIn(c.Policy, k, addrs, counts)
	}
}

// cutGap is the least time between two looks at all open connections.
const cutGap = 250 * time.Millisecond

// cutSoon has cutBlocked run on its own goroutine, at once or after the one that runs.
func (e *Engine) cutSoon() {
	if e.DryRun || !e.isDaemon() {
		return
	}
	o := &e.cuts
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.running {
		o.more = true
		return
	}
	if len(o.list) == 0 {
		return
	}
	o.running = true
	go func() {
		for {
			e.cutBlocked()
			time.Sleep(cutGap)
			o.mu.Lock()
			if !o.more {
				o.running = false
				o.mu.Unlock()
				return
			}
			o.more = false
			o.mu.Unlock()
		}
	}()
}

// openConn is a connection of a device, as the device sees it.
type openConn struct {
	src, dst netip.AddrPort
	proto    string
}

// openConns are the open connections between devices and sites that fits says yes to.
// It is asked once for each pair.
func (e *Engine) openConns(fits func(src, dst netip.Addr) bool) (out []openConn) {
	f, ok := e.conntrackTable()
	if !ok {
		return nil
	}
	defer f.Close()
	own := ownAddrs()
	asked := map[[2]string]bool{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 64*1024)
	for sc.Scan() {
		s, d, ok := webrtc.LiveFlow(sc.Text())
		if !ok {
			continue
		}
		yes, known := asked[[2]string{s, d}]
		if known && !yes {
			continue
		}
		src, err1 := netip.ParseAddr(s)
		dst, err2 := netip.ParseAddr(d)
		if err1 != nil || err2 != nil {
			continue
		}
		if !known {
			yes = !slices.Contains(own, src) && !slices.Contains(own, dst) && fits(src, dst)
			asked[[2]string{s, d}] = yes
		}
		if !yes {
			continue
		}
		if proto, sp, dp, ok := webrtc.Ports(sc.Text()); ok {
			out = append(out, openConn{netip.AddrPortFrom(src, sp), netip.AddrPortFrom(dst, dp), proto})
		}
	}
	return out
}

// cutBlocked ends the open connections that the kernel's rules refuse by now, and
// returns how many.
func (e *Engine) cutBlocked() int {
	e.cuts.mu.Lock()
	list := slices.DeleteFunc(slices.Clone(e.cuts.list), func(c cutPolicy) bool { return c.KeepsOpen })
	e.cuts.mu.Unlock()
	if len(list) == 0 || e.Disabled() {
		return 0
	}
	ips, macs := e.ipset(), sniproxy.MACTable()
	// Without netlink each question to a set would start a program.
	canAsk := ips.NL.Usable()
	refused := map[netip.Addr][]bool{} // by address, for each of list: whether it is in a drop set
	pairs := make([]map[string][]string, len(list))
	for i, c := range list {
		if c.DropSessions {
			pairs[i] = map[string][]string{}
			for _, v6 := range []bool{false, true} {
				for _, pr := range e.dropPairs(c.Policy.ID, v6) {
					pairs[i][pr.Addr] = append(pairs[i][pr.Addr], pr.Src)
				}
			}
		}
	}
	isBlocked := func(src, dst netip.Addr) bool {
		in, ok := refused[dst]
		if !ok {
			in = make([]bool, len(list))
			for i, c := range list {
				for _, k := range dropKinds(c.PolicyState) {
					for _, kind := range k {
						in[i] = in[i] || canAsk && ips.Test(netfilter.SetName(c.Policy.ID, kind, dst.Is6()), dst.String())
					}
				}
			}
			refused[dst] = in
		}
		for i, c := range list {
			specs := pairs[i][dst.String()]
			if !in[i] && len(specs) == 0 {
				continue
			}
			mac := strings.ToLower(macs(src))
			if c.isFor(src, mac) && (in[i] || slices.ContainsFunc(specs, func(s string) bool { return isSource(s, src, mac) })) {
				return true
			}
		}
		return false
	}
	// Those of the proxy first: its reset needs what the kernel knows of them. Of
	// some it knows the name though their address is not one of the rule's.
	n := e.sni.End(func(client netip.AddrPort, dst netip.Addr, name string) bool {
		if name != "" {
			if id, drops := e.sni.Drops(client.Addr(), dst, name); drops && slices.ContainsFunc(list, func(c cutPolicy) bool { return c.Policy.ID == id }) {
				return true
			}
		}
		return isBlocked(client.Addr(), dst)
	})
	n += e.endConns(e.openConns(isBlocked))
	if n > 0 {
		logx.Debugf("%d open connections ended: a rule blocks them now", n)
	}
	return n
}

// isSource reports whether a device is what a source match of shareSpecs says.
func isSource(spec string, a netip.Addr, mac string) bool {
	if m, ok := strings.CutPrefix(spec, "-m mac --mac-source "); ok {
		return mac != "" && strings.EqualFold(m, mac)
	}
	s, ok := strings.CutPrefix(spec, "-s ")
	if !ok {
		return spec == "" // every device of the policy
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Contains(a)
	}
	one, err := netip.ParseAddr(s)
	return err == nil && one == a
}

// Cut is what a rule with cut(...) asks for.
type Cut struct {
	// Policy is whose rule it is: nothing ends of devices that it is not for.
	Policy int
	// Device is an address of who started the rule. Not valid: all of the
	// policy's, as when the clock started it.
	Device netip.Addr
	// By and To are the connection that started the rule, if one did: it goes on.
	By netip.AddrPort
	To netip.Addr
	// Fits says which sites are meant, by the names that the device (or else
	// others) looked an address up by, if they are known, and the address.
	Fits func(names []string, addr netip.Addr) bool
}

// Cut ends open connections, once: nothing is blocked. It returns how many ended.
func (e *Engine) Cut(c Cut) int {
	cfg := e.runtime()
	if cfg == nil || e.DryRun || e.Disabled() {
		return 0
	}
	i := slices.IndexFunc(cfg.Policies, func(p config.Policy) bool { return p.ID == c.Policy && p.Enabled })
	if i < 0 {
		return 0
	}
	p := cfg.Policies[i]
	who := newCutPolicy(netfilter.PolicyState{Policy: p, Clients: cfg.ResolveDevices(p), Excluded: cfg.ResolveExcluded(p)}, nil)
	macs := sniproxy.MACTable()
	var device []netip.Addr
	if c.Device.IsValid() {
		device = e.deviceOf(c.Device).addrs
	}
	isOf := func(src netip.Addr) bool {
		return (device == nil || slices.Contains(device, src)) && who.isFor(src, strings.ToLower(macs(src)))
	}
	fits := func(src, dst netip.Addr) bool {
		if !isOf(src) {
			return false
		}
		all := e.cuts.lookups(dst)
		if mine := e.deviceOf(src).addrs; slices.ContainsFunc(all, func(s seen) bool { return slices.Contains(mine, s.By) }) {
			all = slices.DeleteFunc(all, func(s seen) bool { return !slices.Contains(mine, s.By) })
		}
		if len(all) == 0 {
			return c.Fits(nil, dst)
		}
		return slices.ContainsFunc(all, func(s seen) bool { return c.Fits(s.Names, dst) })
	}
	started := func(src netip.AddrPort, dst netip.Addr) bool { return src == c.By && dst == c.To }
	// Those of the proxy by the name that they say.
	named := map[[2]netip.AddrPort]bool{}
	n := e.sni.End(func(client netip.AddrPort, dst netip.Addr, name string) bool {
		if name == "" {
			return !started(client, dst) && fits(client.Addr(), dst)
		}
		named[[2]netip.AddrPort{client, netip.AddrPortFrom(dst, 0)}] = true
		return !started(client, dst) && isOf(client.Addr()) && c.Fits([]string{name}, dst)
	})
	conns := slices.DeleteFunc(e.openConns(fits), func(o openConn) bool {
		return started(o.src, o.dst.Addr()) || named[[2]netip.AddrPort{o.src, netip.AddrPortFrom(o.dst.Addr(), 0)}]
	})
	return n + e.endConns(conns)
}

// endConns ends connections that the kernel has, and returns how many.
func (e *Engine) endConns(list []openConn) int {
	if len(list) == 0 {
		return 0
	}
	e.cuts.mu.Lock()
	sets := e.cuts.sets
	e.cuts.mu.Unlock()
	ips := e.ipset()
	forget := e.Caps().Conntrack
	for _, o := range list {
		if sets {
			if err := ips.AddFlow(netfilter.CutSet(o.dst.Addr().Is6()), o.src.Addr(), o.proto, int(o.src.Port()), o.dst.Addr(), 0); err != nil {
				logx.Warnf("cut: %v", err)
				sets = false
			}
		}
		if forget {
			family := "ipv4"
			if o.src.Addr().Is6() {
				family = "ipv6"
			}
			_, _ = e.R.Run("conntrack", "-D", "-f", family, "-p", o.proto, "--orig-src", o.src.Addr().String(), "--orig-dst", o.dst.Addr().String(),
				"--sport", fmt.Sprint(o.src.Port()), "--dport", fmt.Sprint(o.dst.Port()))
		}
	}
	poke(list)
	return len(list)
}

// poke sends the device a packet of each TCP connection that it answers, whatever it
// says: a SYN, which a host with that connection open answers by telling where it is
// (RFC 9293, 3.10.7.4). That answer is refused with the reset that fits it. The router
// does not know where the connection is, so it cannot send the reset itself.
func poke(list []openConn) {
	list = slices.DeleteFunc(slices.Clone(list), func(o openConn) bool { return o.proto != "tcp" })
	if len(list) == 0 {
		return
	}
	link, err := dnsinspect.OpenLink()
	if err != nil {
		return // the next packet of the device tells it
	}
	defer link.Close()
	near, _ := sniproxy.Neighbors()
	type way struct {
		ifindex int
		hw      net.HardwareAddr
	}
	ways := map[netip.Addr]way{}
	for _, n := range near {
		if hw, err := net.ParseMAC(n.MAC); err == nil && !n.Stale {
			ways[n.IP.Unmap().WithZone("")] = way{n.Ifindex, hw}
		}
	}
	for _, o := range list {
		w, ok := ways[o.src.Addr()]
		if !ok { // as on the router's VPN servers, which have no hardware addresses
			w.ifindex = pointToPoint(o.src.Addr())
			ways[o.src.Addr()] = w
		}
		if w.ifindex == 0 {
			continue
		}
		// One of the two is ahead of where the connection is, and one behind.
		for _, seq := range []uint32{1, 1 << 31} {
			_ = link.Send(w.ifindex, w.hw, synPacket(o.dst, o.src, seq))
		}
	}
}

// pointToPoint is the interface without hardware addresses whose network a is in, 0: none.
func pointToPoint(a netip.Addr) int {
	all, _ := net.Interfaces()
	for _, i := range all {
		if len(i.HardwareAddr) > 0 || i.Flags&net.FlagLoopback != 0 || i.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, n := range addrs {
			if p, err := netip.ParsePrefix(n.String()); err == nil && p.Contains(a) {
				return i.Index
			}
		}
	}
	return 0
}

// synPacket is an IP packet with a TCP SYN.
func synPacket(from, to netip.AddrPort, seq uint32) []byte {
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:], from.Port())
	binary.BigEndian.PutUint16(tcp[2:], to.Port())
	binary.BigEndian.PutUint32(tcp[4:], seq)
	tcp[12], tcp[13] = 5<<4, 2 // its length, SYN
	binary.BigEndian.PutUint16(tcp[14:], 1024)
	s, d := from.Addr().AsSlice(), to.Addr().AsSlice()
	sum := inetSum(0, s)
	sum = inetSum(sum, d)
	sum = inetSum(sum, []byte{0, 6, 0, byte(len(tcp))})
	binary.BigEndian.PutUint16(tcp[16:], ^fold(inetSum(sum, tcp)))
	if from.Addr().Is6() {
		ip := make([]byte, 40, 60)
		ip[0], ip[5], ip[6], ip[7] = 6<<4, byte(len(tcp)), 6, 64
		copy(ip[8:], s)
		copy(ip[24:], d)
		return append(ip, tcp...)
	}
	ip := make([]byte, 20, 40)
	ip[0], ip[3], ip[6], ip[8], ip[9] = 4<<4|5, 40, 0x40, 64, 6
	copy(ip[12:], s)
	copy(ip[16:], d)
	binary.BigEndian.PutUint16(ip[10:], ^fold(inetSum(0, ip)))
	return append(ip, tcp...)
}

func inetSum(sum uint32, b []byte) uint32 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	return sum
}

func fold(sum uint32) uint16 {
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return uint16(sum)
}
