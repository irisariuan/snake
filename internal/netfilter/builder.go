package netfilter

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/irisariuan/snake/internal/config"
)

// IPv6 effective modes.
const (
	V6Route = "route" // mark + route via tunnel
	V6Block = "block" // mark + reject
	V6Off   = "off"   // untouched
)

// WebRTC effective modes.
const (
	RTCQueue = "queue" // NFQUEUE STUN learning
	RTCPorts = "ports" // fallback: STUN/TURN ports during session window
	RTCOff   = "off"
)

// PolicyState is a policy plus its runtime decisions.
type PolicyState struct {
	Policy config.Policy
	// Clients are the policy's devices, groups expanded: MAC addresses,
	// IP addresses or subnets. Empty: every client (destination policy).
	Clients []string
	// Excluded are devices the policy never handles (groups expanded):
	// they return from its chains before anything matches.
	Excluded     []string
	ActiveTunnel string // "" when no tunnel is usable
	IPv6Mode     string // V6Route / V6Block / V6Off
	WebRTCMode   string // RTCQueue / RTCPorts / RTCOff
	// Drops: the policy has drop: rules that refuse (its drop sets are
	// rejected). Holds: it has drop: rules that pretend, by their type=
	// option or its drop mode (its hold sets are discarded unanswered,
	// their TCP redirected to the drop sink).
	Drops bool
	Holds bool
	// KeepsOpen: what its drop: rules block is refused only where it begins, and
	// what was open before goes on (drop(cut: false)).
	KeepsOpen bool
	// Cuts: it has rules that end open connections (cut(...)).
	Cuts bool
	// Sessions: the policy routes device sessions (session: rules, WebRTC
	// peers) through its session chain.
	Sessions bool
	// DropSessions: the policy blocks drop sessions (drop[...]: rules)
	// through its drop session chain.
	DropSessions bool
	// HoldSessions: some of those drop sessions can pretend, so the nat
	// table has the policy's drop session chain too.
	HoldSessions bool
	// BlockDNS: the policy has rules that refuse lookups (blockdns=1).
	BlockDNS bool
	// Redirects: the policy has redirect: rules, whose lookups Snake answers.
	Redirects bool
	// Led: sites that those rules lead elsewhere may be intercepted. The
	// policy has its KindLed sets, and what is in them goes to the SNI proxy
	// (Options.SNIPort), which connects through the policy's tunnel itself.
	Led bool
	// TakenPort > 0: the HTTPS connections that the policy claims, whatever by,
	// go to this port of the SNI proxy, which may intercept them and connects
	// through the policy's tunnel itself. Those from TakenIfaces only, unless
	// that is nil. QUIC would go past the proxy and is refused.
	TakenPort   int
	TakenIfaces []string
	// Leads are the redirect: rules that start from an address, in order.
	Leads []Lead
	// Moves: the policy has redirect: rules that start from a name and lead to
	// another port (ChainMove).
	Moves bool
	// ReverseDNS: the policy has rules for reverse DNS names
	// (matchreversedns=1).
	ReverseDNS bool
	// KeptFlows: the policy is no longer offered to client apps, and
	// connections they registered for it are still open: they stay.
	KeptFlows bool
}

// clientFlows: registered connections go to the policy.
func (st PolicyState) clientFlows() bool { return st.Policy.Offered() || st.KeptFlows }

// Options describe router capabilities and existing state.
type Options struct {
	// ClientFlows: the per-policy sets of connections registered by
	// client apps exist (the kernel has the hash:ip,port,ip set type).
	ClientFlows bool
	IPv6        bool
	IPv6NAT     bool
	// Cuts: the cut sets exist, so what is in them is refused.
	Cuts bool
	// DNSQueue > 0 sends dnsmasq's UDP answers to LAN clients (and to the
	// router itself) through the DNS inspector queue.
	DNSQueue int
	// Existing chain names per "family/table" key (e.g. "4/mangle"); chains
	// that are no longer generated get deleted.
	Existing map[string][]string
	// TunnelAddrs are the addresses of each tunnel interface (both
	// families). Connections NATed out a tunnel have its address as reply
	// destination, which identifies them even when their conntrack mark is
	// lost.
	TunnelAddrs map[string][]string
	// TunnelMTUs are the usable MTUs of each tunnel interface. Used to
	// clamp inbound SYN-ACK MSS on -i <ifc> with an explicit --set-mss:
	// Linux's --clamp-mss-to-pmtu looks up the reverse route without policy
	// fwmark and sees WAN's MTU instead of the tunnel's, letting LAN clients
	// send packets larger than the tunnel MTU (e.g. post-quantum
	// ClientHellos).
	TunnelMTUs map[string]int
	// WANAddrs identify connections already NATed onto WAN. Firmware can
	// overwrite their conntrack mark with a value that resembles a policy.
	WANAddrs []string
	// SNIPort > 0 is the port of the running SNI proxy: new TCP 443
	// connections of sniffing policies' clients that no policy claimed are
	// redirected to it. 0 installs no redirect (proxy not running).
	SNIPort int
	// SNIIfaces are client interfaces (bridges of whole networks) whose
	// HTTPS goes to the SNI proxy for every client, whether or not a
	// policy sniffs for it: the networks the mitm experiment is on for.
	// No other interface's traffic is touched by them.
	SNIIfaces []string
	// PlainRest: the list for no policy has sites, whose http:// pages count
	// too. TCP 80 goes to the SNI proxy where TCP 443 of SNIIfaces does, and with
	// PlainSniffed also where that of sniffing policies' clients does.
	PlainRest, PlainSniffed bool
	// PortalPort is the mitm experiment's join page (HTTP; its trust
	// check is on the next port). Plain HTTP (TCP 80) from PortalIfaces
	// whose source is not in the join page set is redirected there while
	// the daemon is alive. 0: no join page.
	PortalPort   int
	PortalIfaces []string
	// StrictIfaces are the PortalIfaces that require the certificate:
	// from a source that is not in the join page set, only DNS and local
	// destinations are forwarded, and its HTTPS is not sent to the proxy,
	// while the daemon is alive.
	StrictIfaces []string
	// HelperAddr and HelperPort are the mitm experiment's helper: HTTPS
	// from HelperIfaces (a subset of SNIIfaces, IPv4) that would go to
	// the SNI proxy is forwarded there instead (destination NAT, the
	// device's address is kept) while HelperAliveSet is filled. When it
	// empties, the SNI proxy on the router has the traffic again.
	HelperAddr   string
	HelperPort   int
	HelperIfaces []string
	// Raw and Raw6: iptables / ip6tables have the raw table.
	Raw, Raw6 bool
	// QUICQueue > 0 is the queue the SNI proxy reads QUIC ClientHellos
	// from: UDP 443 packets of sniffing policies' clients whose flow is not
	// in the QUIC flow set are queued from the raw table (families with
	// it). Otherwise QUIC that no policy claimed is rejected for those
	// clients, so browsers fall back to TCP, which the proxy reads.
	QUICQueue int
	// QUICRefuse: the mitm experiment is on, and the proxy adds the QUIC
	// flows it would rather have over TCP to the refused QUIC sets.
	QUICRefuse bool
	// DNSBlockQueue > 0 is the queue that refuses the lookups of drop:
	// rules with blockdns=1 (PolicyState.BlockDNS). Needs the raw table.
	DNSBlockQueue int
	// ReverseDNSQueue > 0 is the queue that holds the first packets of
	// connections of the policies with matchreversedns=1 rules
	// (PolicyState.ReverseDNS) while the address's name is looked up. Needs
	// the raw table. ReverseDNSUDP: UDP too, which needs the flow sets.
	ReverseDNSQueue int
	ReverseDNSUDP   bool
	// DecideQueue > 0 is the queue that holds the first packets of the
	// devices' connections for the decide experiment, which gives them a
	// policy's mark or leaves them to the rules here. Needs the raw table.
	// DecideUDP: UDP too, which needs the flow sets.
	DecideQueue int
	DecideUDP   bool
	// SessionPairs returns the policy's current session rules in a family:
	// [source match ("-s IP", "-m mac --mac-source MAC", "" = any device
	// of the policy), address].
	SessionPairs func(id int, v6 bool) [][2]string
	// Moves returns what ChainMove holds in a family, nil: there is none.
	Moves func(v6 bool) []Move
	// DropPairs returns the policy's drop sessions in a family:
	// connections from the device to the address are rejected, or held
	// when the session pretends.
	DropPairs func(id int, v6 bool) []DropPair
	// SinkPort > 0 is the port of the running drop sink: blocked TCP
	// connections of policies whose drop mode is "pretend" are redirected
	// to it (families with NAT), so they open and then stay silent. 0, or
	// a family without NAT: those connections are discarded unanswered.
	SinkPort int
	// Snakey is the running inbound snakey server (nil: none).
	Snakey *SnakeyServer
	// LANAddr is the router's LAN IPv4 address. DNS hijacking on routed
	// client interfaces (VPN servers) DNATs to it: dnsmasq may not listen
	// on those interfaces' own addresses.
	LANAddr string
}

// Lead is a redirect: rule that starts from an address.
type Lead struct {
	From netip.Prefix
	To   netip.Addr // of the same family; invalid: not known (yet)
	Port uint16     // where TCP and UDP connections go there; 0: to the port they had
}

// Move is where a redirect: rule that starts from a name led a device, and to
// which port.
type Move struct {
	Client netip.Addr // invalid: any device, on connections of Policies
	Addr   netip.Addr
	Port   uint16
	// Policies are the one with the rule and its choices.
	Policies []int
}

// MoveRules are the rules of ChainMove.
func MoveRules(s config.Settings, moves []Move) []string {
	var out []string
	for _, m := range moves {
		if m.Client.IsValid() {
			out = append(out, toPort("-s "+m.Client.String()+" -d "+m.Addr.String(), m.Addr, m.Port)...)
			continue
		}
		for _, id := range m.Policies {
			out = append(out, toPort("-m connmark --mark "+hex(s.ConnMark(id))+"/"+hex(s.ConnMarkMask)+" -d "+m.Addr.String(), m.Addr, m.Port)...)
		}
	}
	return out
}

func toPort(at string, to netip.Addr, port uint16) []string {
	dnat := " -j DNAT --to-destination " + netip.AddrPortFrom(to, port).String()
	return []string{at + " -p tcp" + dnat, at + " -p udp" + dnat}
}

// LeadRules are the rules of a policy's LeadChain: which of its connections
// go elsewhere. Those that a lead takes and that find no rule here are refused
// in the filter table.
func LeadRules(leads []Lead, v6 bool) []string {
	var out []string
	for _, l := range leads {
		if l.From.Addr().Is6() != v6 {
			continue
		}
		at := "-d " + l.From.String()
		if l.To.IsValid() {
			if l.Port > 0 {
				out = append(out, toPort(at, l.To, l.Port)...)
			}
			out = append(out, at+" -j DNAT --to-destination "+l.To.String())
		}
		out = append(out, at+" -j RETURN") // the first rule for an address counts
	}
	return out
}

// LeadRejects are the rules of a policy's LeadChain in the filter table: what
// a lead takes and no rule of LeadRules sent elsewhere is refused. The kernel
// does not count a connection to where its lead goes anyway as translated.
func LeadRejects(leads []Lead, v6 bool) []string {
	reject := "icmp-port-unreachable"
	if v6 {
		reject = "icmp6-port-unreachable"
	}
	var out []string
	for _, l := range leads {
		if l.From.Addr().Is6() != v6 {
			continue
		}
		if l.To.IsValid() && l.From.Contains(l.To) {
			out = append(out, "-d "+l.To.String()+" -j RETURN")
		}
		no := "-d " + l.From.String() + " -m conntrack ! --ctstate DNAT"
		out = append(out, no+" -p tcp -j REJECT --reject-with tcp-reset", no+" -j REJECT --reject-with "+reject)
	}
	return out
}

// Plan is a set of iptables-restore payloads keyed by "family/table".
type Plan struct {
	Restore map[string]string
	// Hooks are the jumps from built-in chains to snake chains.
	Hooks []Hook
}

// Hook is a jump from a built-in chain.
type Hook struct {
	V6    bool
	Table string
	Chain string
	Args  []string
}

// Tables is the ordered list of family/table keys.
var Tables = []string{"4/raw", "4/mangle", "4/nat", "4/filter", "6/raw", "6/mangle", "6/nat", "6/filter"}

type table struct {
	chains []string
	seen   map[string]bool
	rules  []string
}

func (t *table) chain(name string) {
	if t.seen == nil {
		t.seen = map[string]bool{}
	}
	if !t.seen[name] {
		t.seen[name] = true
		t.chains = append(t.chains, name)
	}
}

func (t *table) add(chain string, args ...string) {
	t.rules = append(t.rules, "-A "+chain+" "+strings.Join(args, " "))
}

func (t *table) render(name string, existing []string) string {
	var b strings.Builder
	b.WriteString("*" + name + "\n")
	for _, c := range t.chains {
		b.WriteString(":" + c + " - [0:0]\n")
	}
	var stale []string
	for _, c := range existing {
		if !t.seen[c] {
			// Declaring flushes it under --noflush; then delete it.
			b.WriteString(":" + c + " - [0:0]\n")
			stale = append(stale, c)
		}
	}
	for _, r := range t.rules {
		b.WriteString(r + "\n")
	}
	sort.Strings(stale)
	for _, c := range stale {
		b.WriteString("-X " + c + "\n")
	}
	b.WriteString("COMMIT\n")
	return b.String()
}

func hex(v uint32) string { return fmt.Sprintf("0x%x", v) }

// Build generates the complete ruleset for all enabled policies.
func Build(s config.Settings, states []PolicyState, opt Options) Plan {
	plan := Plan{Restore: map[string]string{}}
	families := []bool{false}
	if opt.IPv6 {
		families = append(families, true)
	}
	for _, v6 := range families {
		fam := "4"
		if v6 {
			fam = "6"
		}
		raw, mangle, nat, filter := buildFamily(s, states, v6, opt)
		if opt.raw(v6) {
			plan.Restore[fam+"/raw"] = raw.render("raw", opt.Existing[fam+"/raw"])
			plan.Hooks = append(plan.Hooks, Hook{V6: v6, Table: "raw", Chain: "PREROUTING", Args: []string{"-j", ChainRaw}})
		}
		plan.Restore[fam+"/mangle"] = mangle.render("mangle", opt.Existing[fam+"/mangle"])
		plan.Restore[fam+"/filter"] = filter.render("filter", opt.Existing[fam+"/filter"])
		if !v6 || opt.IPv6NAT {
			plan.Restore[fam+"/nat"] = nat.render("nat", opt.Existing[fam+"/nat"])
		}
		for _, lan := range s.ClientInterfaces() {
			plan.Hooks = append(plan.Hooks, Hook{V6: v6, Table: "mangle", Chain: "PREROUTING", Args: []string{"-i", lan, "-j", ChainMain}})
		}
		plan.Hooks = append(plan.Hooks,
			Hook{V6: v6, Table: "mangle", Chain: "FORWARD", Args: []string{"-j", ChainMSS}},
			Hook{V6: v6, Table: "mangle", Chain: "OUTPUT", Args: []string{"-p", "udp", "--sport", "53", "-j", ChainDNSOut}},
			Hook{V6: v6, Table: "mangle", Chain: "OUTPUT", Args: []string{"-p", "tcp", "--sport", "53", "-j", ChainDNSOut}},
			Hook{V6: v6, Table: "filter", Chain: "FORWARD", Args: []string{"-j", ChainFwd}},
			Hook{V6: v6, Table: "filter", Chain: "INPUT", Args: []string{"-j", ChainIn}},
		)
		if !v6 || opt.IPv6NAT {
			for _, lan := range s.ClientInterfaces() {
				plan.Hooks = append(plan.Hooks, Hook{V6: v6, Table: "nat", Chain: "PREROUTING", Args: []string{"-i", lan, "-j", ChainDNS}})
			}
			plan.Hooks = append(plan.Hooks, Hook{V6: v6, Table: "nat", Chain: "POSTROUTING", Args: []string{"-j", ChainNAT}})
		}
	}
	return plan
}

// SnakeyServer describes the inbound snakey server to the firewall: its
// port is opened, and its devices (IPv4 only) are let through to the home
// network and the Internet.
type SnakeyServer struct {
	Iface string // sks1
	Port  int    // UDP (Viper), and TCP with WS (Boa)
	// NoViper leaves Viper's UDP port closed.
	NoViper bool
	WS      bool
	// MambaPort is Mamba's UDP port (0: off).
	MambaPort int
	// CobraPort is Cobra's TCP port (0: off).
	CobraPort int
	Net       string // the tunnel network, e.g. 10.99.0.0/24
	MTU       int
	// Homes are the home networks (bridge interfaces) whose devices may
	// open connections to the server's devices. The other bridges among
	// the client interfaces (guest networks) may not.
	Homes []string
}

// Bridges matches the interfaces package fwnet lists as the router's
// networks: the main one, and every live interface with this prefix.
const Bridges = "br+"

// raw reports whether the family has the raw table.
func (o Options) raw(v6 bool) bool {
	if v6 {
		return o.Raw6
	}
	return o.Raw
}

// quic reports whether QUIC is read in the family.
func (o Options) quic(v6 bool) bool { return o.QUICQueue > 0 && o.raw(v6) }

// reverse reports whether connections are read for matchreversedns=1 in the
// family.
func (o Options) reverse(v6 bool) bool { return o.ReverseDNSQueue > 0 && o.raw(v6) }

// decide reports whether the decide experiment reads the family's connections.
func (o Options) decide(v6 bool) bool { return o.DecideQueue > 0 && o.raw(v6) }

// quicRefuseJump is the rule of ChainFwd that leads to ChainQUIC.
func quicRefuseJump(v6 bool) string {
	return quicRefused(v6) + " -j " + ChainQUIC
}

func quicRefused(v6 bool) string {
	return "-p udp --dport 443 -m set --match-set " + QUICRefuseSet(v6) + " src,src,dst"
}

func buildFamily(s config.Settings, states []PolicyState, v6 bool, opt Options) (raw, mangle, nat, filter *table) {
	raw, mangle, nat, filter = &table{}, &table{}, &table{}, &table{}
	raw.chain(ChainRaw)
	mask := hex(s.MarkMask)
	rmask := hex(s.RouteMask())
	cmask := hex(s.ConnMarkMask)
	qdir := hex(config.QoSDirMask)
	lans := s.ClientInterfaces()
	for _, c := range []string{ChainMain, ChainSave, ChainRTC, ChainMSS, ChainDNSOut} {
		mangle.chain(c)
	}
	if opt.DNSQueue > 0 {
		q := fmt.Sprint(opt.DNSQueue)
		for _, lan := range lans {
			mangle.add(ChainDNSOut, "-o", lan, "-j NFQUEUE --queue-num", q, "--queue-bypass")
		}
		mangle.add(ChainDNSOut, "-o lo -j NFQUEUE --queue-num", q, "--queue-bypass")
	}
	// Client tags (see ChainTag below): the device's app can only tag
	// whole sockets, so later packets of a tagged connection carry the
	// value too. Clear it on them here, first in SNAKE, before the rules
	// that send packets of known connections on their way; the first
	// packet is cleared where it is matched.
	for _, st := range states {
		if p := st.Policy; p.Enabled && p.ClientTag != 0 && !(v6 && st.IPv6Mode == V6Off) {
			mangle.add(ChainMain, "-m dscp --dscp", fmt.Sprint(p.ClientTag), "-m conntrack ! --ctstate NEW -j DSCP --set-dscp 0")
		}
	}
	// QUIC flows that had a reply are remembered, so their packets skip
	// the queue in the raw table (which has no conntrack state to tell).
	// First in SNAKE: later rules jump away.
	if opt.quic(v6) {
		qf := QUICFlowSet(v6)
		mangle.add(ChainMain, "-p udp --dport 443 -m conntrack --ctstate ESTABLISHED -m set ! --match-set", qf,
			"src,src,dst -j SET --add-set", qf, "src,src,dst")
	}
	// The same for the flows that matchreversedns=1 has read. In a chain of
	// its own: most of a network's UDP flows do not come here.
	if opt.reverse(v6) && opt.ReverseDNSUDP {
		rf := ReverseFlowSet(v6)
		mangle.add(ChainMain, "-p udp -m conntrack --ctstate ESTABLISHED -m set ! --match-set", rf, "src,src,dst -j", ChainReverse)
	}
	if opt.decide(v6) && opt.DecideUDP {
		cf := DecideFlowSet(v6)
		mangle.add(ChainMain, "-p udp -m conntrack --ctstate ESTABLISHED -m set ! --match-set", cf, "src,src,dst -j", ChainCore)
	}
	nat.chain(ChainDNS)
	nat.chain(ChainNAT)
	filter.chain(ChainFwd)
	filter.chain(ChainIn)

	private := PrivateV4
	reject := "icmp-port-unreachable"
	if v6 {
		private = PrivateV6
		reject = "icmp6-port-unreachable"
	}

	if opt.Cuts {
		// Before all that accepts. Also what the server still sends: where no
		// address is translated it would reach the device.
		cs := CutSet(v6)
		filter.add(ChainFwd, "-p tcp --syn -m set --match-set", cs, "src,src,dst -j SET --del-set", cs, "src,src,dst")
		filter.add(ChainFwd, "-p tcp -m set --match-set", cs, "src,src,dst -j REJECT --reject-with tcp-reset")
		filter.add(ChainFwd, "-p udp -m set --match-set", cs, "src,src,dst -j REJECT --reject-with", reject)
		filter.add(ChainFwd, "-p tcp -m set --match-set", cs, "dst,dst,src -j REJECT --reject-with tcp-reset")
		filter.add(ChainFwd, "-p udp -m set --match-set", cs, "dst,dst,src -j DROP")
	}

	// Networks that require the certificate come first: nothing below may
	// accept a connection of a device that has not passed the join page.
	// It applies to both families (a device passes with all its
	// addresses), needs the join page, and stops by itself when the daemon
	// is gone (the heartbeat sets empty).
	strict := map[string]bool{}
	if opt.PortalPort > 0 {
		for _, ifc := range opt.StrictIfaces {
			for _, p := range opt.PortalIfaces {
				strict[ifc] = strict[ifc] || p == ifc
			}
		}
	}
	strictIfs := make([]string, 0, len(strict))
	for ifc, ok := range strict {
		if ok {
			strictIfs = append(strictIfs, ifc)
		}
	}
	sort.Strings(strictIfs)
	if len(strictIfs) > 0 {
		filter.chain(ChainStrict)
		for _, ifc := range strictIfs {
			filter.add(ChainFwd, "-i", ifc, "-j", ChainStrict)
		}
		filter.add(ChainStrict, "-m set --match-set", PortalSet(v6), "src -j RETURN")
		filter.add(ChainStrict, "-m set ! --match-set", SNIAliveSet(v6), "dst -j RETURN")
		filter.add(ChainStrict, "-d", strings.Join(private, ","), "-j RETURN")
		// Names must resolve for the system's sign-in check to run at all.
		filter.add(ChainStrict, "-p udp --dport 53 -j RETURN")
		filter.add(ChainStrict, "-p tcp --dport 53 -j RETURN")
		filter.add(ChainStrict, "-p tcp -j REJECT --reject-with tcp-reset")
		filter.add(ChainStrict, "-j REJECT --reject-with", reject)
	}

	// Policy ownership lives in separate conntrack bits, never in the
	// firmware's QoS category/flow-id bits. Translate explicitly below.
	// NAT identity takes precedence over shared firmware marks. A WAN flow
	// can acquire a policy-looking connmark after classification, even with
	// Adaptive QoS disabled. Restoring it would move that flow into a VPN.
	// Clear only snake's packet bits; leave the firmware's connmark alone.
	for _, addr := range opt.WANAddrs {
		ip := net.ParseIP(addr)
		if ip == nil || ip.IsUnspecified() || (ip.To4() == nil) != v6 {
			continue
		}
		mangle.chain(ChainWAN)
		mangle.add(ChainMain, "-m conntrack --ctstate ESTABLISHED,RELATED --ctrepldst", ip.String(), "-g", ChainWAN)
	}
	if mangle.seen[ChainWAN] {
		// A real QoS packet mark is preserved in full; RouteMask prevents
		// it from matching a VPN ip rule. Clear ambiguous policy-looking
		// packet bits only when no QoS direction is present.
		mangle.add(ChainWAN, "-m mark --mark 0/"+qdir, "-j MARK --set-xmark", "0/"+mask)
		mangle.add(ChainWAN, "-j RETURN")
	}
	// A connection NATed out a tunnel (reply destination = the tunnel's
	// address) stays in that tunnel even if its conntrack mark was lost:
	// other firmware components rewrite conntrack marks, and without this
	// such a connection fell through to the WAN rule below and timed out
	// (its packets left via WAN with the tunnel's source address).
	recovered := map[string]bool{}
	for _, st := range states {
		if !st.Policy.Enabled || st.ActiveTunnel == "" || (v6 && st.IPv6Mode != V6Route) {
			continue
		}
		ifc := config.TunnelInterface(st.ActiveTunnel)
		if recovered[ifc] {
			continue
		}
		recovered[ifc] = true
		for _, a := range opt.TunnelAddrs[ifc] {
			ip := net.ParseIP(a)
			if ip == nil || (ip.To4() == nil) != v6 {
				continue
			}
			mangle.add(ChainMain, "-m connmark --mark 0/"+cmask, "-m conntrack --ctstate ESTABLISHED,RELATED --ctrepldst", a, "-g", MarkChain(st.Policy.ID))
		}
	}
	for _, st := range states {
		if !st.Policy.Enabled || (v6 && st.IPv6Mode == V6Off) {
			continue
		}
		id := st.Policy.ID
		mark, conn := hex(s.PolicyMark(id)), hex(s.ConnMark(id))
		mangle.add(ChainSave, "-m mark --mark", mark+"/"+rmask, "-j CONNMARK --set-xmark", conn+"/"+cmask)
		mangle.add(ChainMain, "-m connmark --mark", conn+"/"+cmask, "-g", MarkChain(id))
		// Routing has finished at FORWARD. Reuse the existing MSS hook
		// to restore QoS classification for egress scheduling. Filter and
		// NAT policy checks use isolated connection ownership instead of
		// the now-restored QoS packet bits. Reusing the hook also keeps
		// rollback compatible with older versions' hook cleanup.
		mangle.add(ChainMSS, "-m connmark --mark", conn+"/"+cmask, "-m connmark ! --mark 0/"+qdir,
			"-j CONNMARK --restore-mark --nfmask", hex(config.AdaptiveQoSMask), "--ctmask", hex(config.AdaptiveQoSMask))
	}
	// The decide experiment's marks come from the raw table, before it is
	// known whether the packet's connection is new. One that is not keeps its
	// route (below). A new one leaves this chain at the next rule but one, so
	// it opens its device's WebRTC sessions here.
	if opt.decide(v6) {
		marked := "-m mark ! --mark 0/" + mask + " -m mark --mark 0/" + qdir
		mangle.chain(ChainCoreNew)
		mangle.chain(ChainCoreOld)
		mangle.add(ChainMain, "-m conntrack ! --ctstate NEW", marked, "-g", ChainCoreOld)
		mangle.add(ChainMain, "-m conntrack --ctstate NEW", marked, "-j", ChainCoreNew)
		for _, st := range states {
			if st.Policy.Enabled && !(v6 && st.IPv6Mode == V6Off) {
				mangle.add(ChainCoreOld, "-m mark --mark", hex(s.PolicyMark(st.Policy.ID))+"/"+rmask, "-j MARK --set-xmark", "0/"+mask)
			}
		}
	}
	// NFQUEUE repeats a new STUN packet with an explicit policy mark.
	// QoS marks must never be saved as policy ownership.
	mangle.add(ChainMain, "-m mark ! --mark 0/"+mask, "-m mark --mark 0/"+qdir, "-g", ChainSave)
	mangle.add(ChainMain, "-d", strings.Join(private, ","), "-j RETURN")
	// A connection keeps the route it started with. One that began on WAN
	// (no policy mark) must not move into a tunnel when its destination
	// joins a policy set later (e.g. a CDN address shared with a policy
	// domain): its NAT binding is WAN's, so in the tunnel it would stall.
	// Only new connections are matched against policies; failover clears
	// the conntrack entries it needs to move. INVALID and UNTRACKED packets
	// stay on their route too: on Broadcom routers many packets of
	// accelerated WAN flows are seen that way, and matching them against
	// policies pushed some into a tunnel and slowed WAN traffic (v1.0.5).
	mangle.add(ChainMain, "-m conntrack ! --ctstate NEW -j RETURN")
	mangle.add(ChainRTC, "-m mark ! --mark 0/"+mask, "-m mark --mark 0/"+qdir, "-j RETURN")

	tunnels := map[string]bool{}
	type scope struct {
		global  bool
		clients map[string]bool
	}
	scopes := map[string]*scope{} // leak feature -> scope
	// Policies with excluded devices get their own guarded chain per
	// feature instead of joining the merged scope.
	guarded := map[string][]PolicyState{}
	addScope := func(feature string, st PolicyState) {
		if len(st.Excluded) > 0 {
			guarded[feature] = append(guarded[feature], st)
			return
		}
		sc := scopes[feature]
		if sc == nil {
			sc = &scope{clients: map[string]bool{}}
			scopes[feature] = sc
		}
		if len(st.Clients) == 0 {
			sc.global = true
		}
		for _, m := range st.Clients {
			sc.clients[m] = true
		}
	}
	// who lists the match prefixes for traffic from the given clients
	// (every client when empty) on every client interface. A device that
	// cannot be matched in this family or on an interface (an IPv4
	// address in the IPv6 table, a MAC on a routed tunnel) is skipped.
	who := func(clients []string) [][]string {
		var out [][]string
		for _, lan := range lans {
			if len(clients) == 0 {
				out = append(out, []string{"-i", lan})
				continue
			}
			for _, c := range clients {
				if m, ok := clientMatch(c, v6, config.L2Interface(lan)); ok {
					out = append(out, []string{"-i", lan, m})
				}
			}
		}
		return out
	}

	// guard starts a chain with a RETURN for each excluded device.
	guard := func(t *table, chain string, excluded []string) {
		t.chain(chain)
		for _, c := range excluded {
			if m, ok := clientMatch(c, v6, true); ok {
				t.add(chain, m, "-j RETURN")
			}
		}
	}

	var leadJumps [][]string     // to the lead chains, after all else in nat
	moves, named := false, false // a redirect: rule leads to another port; one that starts from a name
	noQUIC := false              // QUIC that no policy claimed is refused
	var takenQUIC []string       // the QUIC refused for the TakenChains
	sinks := false               // a policy redirects to the drop sink in this family
	// Client tags: a connection whose first packet carries a policy's DSCP
	// value, or that the device's app registered over the API, belongs to
	// that policy. Checked before any policy's own matches: the app's
	// choice is the more specific one. The tag is cleared on the way, so
	// it never leaves the router.
	for _, st := range states {
		p := st.Policy
		if !p.Enabled || !st.clientFlows() || (v6 && st.IPv6Mode == V6Off) {
			continue
		}
		if !mangle.seen[ChainTag] {
			mangle.chain(ChainTag)
			mangle.add(ChainMain, "-j", ChainTag)
		}
		tc := TagChain(p.ID)
		guard(mangle, tc, st.Excluded)
		mangle.add(tc, "-j DSCP --set-dscp 0")
		mangle.add(tc, "-g", MarkChain(p.ID))
		from := [][]string{nil} // every device
		if len(st.Clients) > 0 {
			from = nil
			for _, m := range clientMatches(st.Clients, v6) {
				from = append(from, []string{m})
			}
		}
		for _, m := range from {
			if p.ClientTag != 0 {
				mangle.add(ChainTag, append(m, "-m dscp --dscp", fmt.Sprint(p.ClientTag), "-g", tc)...)
			}
			if opt.ClientFlows {
				// Its first packet is here: remembered from now on for the
				// set's own timeout (ClientFlowKeep).
				fs := SetName(p.ID, KindFlow, v6)
				mangle.add(ChainTag, append(m, "-m set --match-set", fs, "src,src,dst -j SET --add-set", fs, "src,src,dst --exist")...)
				mangle.add(ChainTag, append(m, "-m set --match-set", fs, "src,src,dst -g", tc)...)
			}
		}
	}

	asksExtensions := func(st PolicyState) bool {
		return st.Policy.Enabled && st.Policy.AsksExtensions() && opt.decide(v6) && !(v6 && st.IPv6Mode == V6Off)
	}
	// Before a policy can take what the kernel forgot (filled in below).
	if opt.DecideUDP && slices.ContainsFunc(states, asksExtensions) {
		mangle.chain(ChainAgain)
		mangle.add(ChainMain, "-p udp ! --dport 53 -m set --match-set", DecideFlowSet(v6), "src,src,dst -j", ChainAgain)
		mangle.add(ChainMain, "-p tcp ! --syn -j", ChainAgain)
	}

	for _, st := range states {
		p := st.Policy
		if !p.Enabled {
			continue
		}
		// drop: rules reject connections from the policy's devices (the
		// whole LAN for destination-only policies) to the drop sets. They
		// apply on IPv6 too, whatever the policy does with IPv6 traffic.
		//
		// The rules that pretend (their type= option, or the policy's drop
		// mode) fill the hold sets instead: connections to those are
		// discarded unanswered, and TCP does not get this far while the
		// drop sink runs, because the nat table redirected it there.
		begins := ""
		if st.KeepsOpen {
			begins = newOnly
		}
		if st.Drops || st.Holds {
			into := ChainFwd
			if len(st.Excluded) > 0 {
				into = GuardChain(p.ID, "drop")
				guard(filter, into, st.Excluded)
				filter.add(ChainFwd, "-j", into)
			}
			if st.Drops {
				for _, set := range []string{SetName(p.ID, KindDrop, v6), SetName(p.ID, KindDropNet, v6)} {
					for _, w := range who(st.Clients) {
						filter.add(into, append(w, begins+"-p tcp -m set --match-set", set, "dst -j REJECT --reject-with tcp-reset")...)
						filter.add(into, append(w, begins+"-m set --match-set", set, "dst -j REJECT --reject-with", reject)...)
					}
				}
			}
			if st.Holds {
				for _, set := range []string{SetName(p.ID, KindHold, v6), SetName(p.ID, KindHoldNet, v6)} {
					for _, w := range who(st.Clients) {
						filter.add(into, append(w, begins+"-m set --match-set", set, "dst -j DROP")...)
					}
				}
			}
		}
		// Drop sessions: rejected (or, for those that pretend, discarded)
		// for the device and its share= devices only. Reached for the
		// policy's devices, after excluded ones; on IPv6 too, whatever the
		// policy does with IPv6 traffic.
		var dropPairs []DropPair
		if st.DropSessions {
			dc := DropSessionChain(p.ID)
			filter.chain(dc)
			if opt.DropPairs != nil {
				dropPairs = opt.DropPairs(p.ID, v6)
			}
			for _, r := range DropSessionRules(st.Excluded, dropPairs, v6, st.KeepsOpen) {
				filter.add(dc, r)
			}
			for _, w := range who(st.Clients) {
				filter.add(ChainFwd, append(w, "-j", dc)...)
			}
		}
		// The drop sink: what pretends is redirected to it before it is
		// forwarded. Nothing but the sink's absence undoes the block: with
		// the daemon gone the port is closed and the router refuses the
		// connection itself.
		holdSessions := st.DropSessions && st.HoldSessions
		if opt.SinkPort > 0 && (st.Holds || holdSessions) && (!v6 || opt.IPv6NAT) {
			kc := SinkChain(p.ID)
			nat.chain(kc)
			sinks = true
			for _, c := range st.Excluded {
				if m, ok := clientMatch(c, v6, true); ok {
					nat.add(kc, m, "-j RETURN")
				}
			}
			// REDIRECT takes a port only in a rule that names the protocol.
			to := "-j REDIRECT --to-ports " + fmt.Sprint(opt.SinkPort)
			if st.Holds {
				for _, set := range []string{SetName(p.ID, KindHold, v6), SetName(p.ID, KindHoldNet, v6)} {
					nat.add(kc, "-p tcp -m set --match-set", set, "dst", to)
				}
			}
			if holdSessions {
				dc := DropSessionChain(p.ID)
				nat.chain(dc)
				for _, r := range SinkSessionRules(dropPairs, opt.SinkPort) {
					nat.add(dc, r)
				}
				nat.add(kc, "-j", dc)
			}
			for _, w := range who(st.Clients) {
				nat.add(ChainDNS, append(w, "-p tcp -j", kc)...)
			}
		}
		// A client tag on an IPv6 connection of a policy that leaves
		// IPv6 alone. The device's app chose the policy for this
		// connection, and IPv6 cannot be carried by it: left alone, the
		// connection would go out on WAN, outside the tunnel, with the
		// tag still on its packets. It is refused instead, so the
		// program falls back to IPv4, which the policy carries (as a
		// policy that blocks IPv6 does for its own devices). A policy
		// that would let the connection out directly in IPv4 too (no
		// usable tunnel, no kill switch) only has the tag cleared.
		if v6 && st.IPv6Mode == V6Off && st.clientFlows() {
			var matches [][]string
			if p.ClientTag != 0 {
				matches = append(matches, []string{"-m dscp --dscp", fmt.Sprint(p.ClientTag)})
			}
			if st.ActiveTunnel != "" || p.KillSwitch {
				into := ChainFwd
				if len(st.Excluded) > 0 {
					into = GuardChain(p.ID, "tag6")
					guard(filter, into, st.Excluded)
					filter.add(ChainFwd, "-j", into)
				}
				if opt.ClientFlows {
					matches = append(matches, []string{"-m set --match-set", SetName(p.ID, KindFlow, true), "src,src,dst"})
				}
				for _, m := range matches {
					for _, w := range who(st.Clients) {
						filter.add(into, append(append(append([]string(nil), w...), m...), "-p tcp -j REJECT --reject-with tcp-reset")...)
						filter.add(into, append(append(append([]string(nil), w...), m...), "-j REJECT --reject-with icmp6-adm-prohibited")...)
					}
				}
			} else if p.ClientTag != 0 {
				mangle.add(ChainMain, "-m dscp --dscp", fmt.Sprint(p.ClientTag), "-j DSCP --set-dscp 0")
			}
		}
		// Also when the policy leaves IPv6 alone: a lookup sent over IPv6
		// asks for the same name.
		if (st.BlockDNS || st.Redirects) && !st.Policy.TagOnly() {
			addScope("dnsblock", st)
		}
		if v6 && st.IPv6Mode == V6Off {
			continue
		}
		if st.ReverseDNS && !p.TagOnly() {
			addScope("reverse", st)
		}
		for _, t := range p.Tunnels {
			tunnels[config.TunnelInterface(t)] = true
		}
		id := p.ID
		mark := hex(s.PolicyMark(id))
		pc, mc := PolicyChain(id), MarkChain(id)
		mangle.chain(pc)
		mangle.chain(mc)
		mangle.add(mc, "-j MARK --set-xmark", mark+"/"+rmask)
		mangle.add(mc, "-g", ChainSave)

		dsets := []string{}
		if p.HasDomains() {
			dsets = append(dsets, SetName(id, KindDomain, v6))
		}
		if len(p.ASNs)+len(p.CIDRs) > 0 {
			dsets = append(dsets, SetName(id, KindNet, v6))
		}
		// Inside SNAKE the interface is already one of the client
		// interfaces; a MAC match simply never matches on a routed one.
		sel := clientMatches(st.Clients, v6)

		// Session refresh for WebRTC tracking: a NEW connection from a client
		// to a policy destination (re)opens that client's session window. So
		// does STUN to a server learned in an earlier session: ICE gathering
		// often starts before the first connection to a policy destination,
		// and the peers it then checks must be learned too.
		// Excluded devices leave the policy chain first; the session
		// refresh then moves into it, after them.
		refreshIn := ChainMain
		if len(st.Excluded) > 0 {
			guard(mangle, pc, st.Excluded)
			refreshIn = pc
		}
		if st.WebRTCMode != RTCOff && len(dsets) > 0 {
			sess := SetName(id, KindSession, v6)
			opens := []string{}
			for _, ds := range dsets {
				opens = append(opens, "-m conntrack --ctstate NEW -m set --match-set "+ds+" dst")
			}
			opens = append(opens, "-p udp -m conntrack --ctstate NEW -m set --match-set "+SetName(id, KindServer, v6)+" dst")
			refresh := []string{refreshIn}
			if opt.decide(v6) {
				in := ChainCoreNew
				if len(st.Excluded) > 0 {
					in = GuardChain(id, "rtc")
					guard(mangle, in, st.Excluded)
					mangle.add(ChainCoreNew, "-j", in)
				}
				refresh = append(refresh, in)
			}
			for _, in := range refresh {
				for _, base := range opens {
					if len(st.Clients) == 0 {
						mangle.add(in, base, "-j SET --add-set", sess, "src --exist")
					}
					for _, m := range sel {
						mangle.add(in, m, base, "-j SET --add-set", sess, "src --exist")
					}
				}
			}
		}

		mangle.add(ChainMain, "-j", pc)
		mangle.add(pc, "-m mark ! --mark 0/"+mask, "-m mark --mark 0/"+qdir, "-j RETURN")
		// Sessions: one rule per device + address, rewritten by the daemon
		// as sessions start and end; reached only for the policy's devices.
		if st.Sessions {
			qc := SessionChain(id)
			mangle.chain(qc)
			if opt.SessionPairs != nil {
				for _, pr := range opt.SessionPairs(id, v6) {
					if pr[0] == "" { // shared with every device of the policy
						mangle.add(qc, "-d", pr[1], "-g", mc)
					} else {
						mangle.add(qc, pr[0], "-d", pr[1], "-g", mc)
					}
				}
			}
			if len(st.Clients) == 0 {
				mangle.add(pc, "-j", qc)
			}
			for _, m := range sel {
				mangle.add(pc, m, "-j", qc)
			}
		}
		switch {
		case p.TagOnly(): // only what ChainTag sent here
		case len(st.Clients) > 0 && len(dsets) == 0: // whole device
			for _, m := range sel {
				mangle.add(pc, m, "-g", mc)
			}
		case len(st.Clients) > 0: // device + destination
			for _, m := range sel {
				for _, ds := range dsets {
					mangle.add(pc, m, "-m set --match-set", ds, "dst -g", mc)
				}
			}
		default: // destination only
			for _, ds := range dsets {
				mangle.add(pc, "-m set --match-set", ds, "dst -g", mc)
			}
		}

		// WebRTC: peers learned from a device's STUN are sessions of that
		// device (session chain above).
		if st.WebRTCMode != RTCOff && len(dsets) > 0 {
			sess := SetName(id, KindSession, v6)
			// STUN/TURN servers of learning groups routed via this policy
			// (SNK_<id>_t, kept in sync by the daemon) are routed for the
			// policy's clients even outside a session window, so binding
			// requests sent before the session opens cannot reveal the WAN
			// address.
			srv := SetName(id, KindServer, v6)
			if len(st.Clients) == 0 {
				mangle.add(pc, "-p udp -m set --match-set", srv, "dst -g", mc)
			}
			for _, m := range sel {
				mangle.add(pc, m, "-p udp -m set --match-set", srv, "dst -g", mc)
			}
			switch st.WebRTCMode {
			case RTCQueue:
				q := fmt.Sprint(s.QueueBase + id)
				mangle.add(ChainRTC, "-p udp -m conntrack --ctstate NEW -m set --match-set", sess,
					"src -j NFQUEUE --queue-num", q, "--queue-bypass")
			case RTCPorts:
				mangle.add(pc, "-p udp -m multiport --dports", s.STUNPorts, "-m set --match-set", sess, "src -g", mc)
			}
		}

		// IPv6 block: policy traffic that cannot be carried over IPv6 is rejected
		// so clients fall back to IPv4 (which goes through the tunnel).
		if v6 && st.IPv6Mode == V6Block {
			filter.add(ChainFwd, "-m connmark --mark", hex(s.ConnMark(id))+"/"+cmask, "-p tcp -j REJECT --reject-with tcp-reset")
			filter.add(ChainFwd, "-m connmark --mark", hex(s.ConnMark(id))+"/"+cmask, "-j REJECT --reject-with icmp6-adm-prohibited")
		}

		named = named || st.Moves
		moves = moves || st.Moves || slices.ContainsFunc(st.Leads, func(l Lead) bool { return l.Port > 0 })

		// Redirect: rules that start from an address: by the policy's mark, so
		// only what it takes, in the order of the policies and without the
		// excluded devices. What cannot be led elsewhere (the other site's
		// address is not known, IPv6 without NAT) is refused, never let
		// through to the old address. The policy's own drop: rules about its
		// addresses come first.
		if len(st.Leads) > 0 {
			mine := "-m connmark --mark " + hex(s.ConnMark(id)) + "/" + cmask
			ac := LeadChain(id)
			if !v6 || opt.IPv6NAT {
				nat.chain(ac)
				for _, r := range LeadRules(st.Leads, v6) {
					nat.add(ac, r)
				}
				var kinds []string
				from := st
				if p.ChoiceOf != 0 { // it has the leads of that policy
					if i := slices.IndexFunc(states, func(o PolicyState) bool { return o.Policy.ID == p.ChoiceOf }); i >= 0 {
						from = states[i]
					}
				}
				if from.Drops {
					kinds = append(kinds, KindDrop, KindDropNet)
				}
				if from.Holds {
					kinds = append(kinds, KindHold, KindHoldNet)
				}
				for _, k := range kinds {
					leadJumps = append(leadJumps, []string{mine, "-m set --match-set", SetName(from.Policy.ID, k, v6), "dst -j RETURN"})
				}
				leadJumps = append(leadJumps, []string{mine, "-j", ac})
			}
			filter.chain(ac)
			for _, r := range LeadRejects(st.Leads, v6) {
				filter.add(ac, r)
			}
			filter.add(ChainFwd, mine, "-j", ac)
		}

		// A policy that only takes connections chosen by client apps has
		// no devices or destinations of its own to protect: its leak
		// settings must not spread to the whole network.
		if p.TagOnly() {
			continue
		}
		l := p.Leak
		if l.HijackDNS {
			addScope("dns", st)
		}
		if s.DoTBlocked(p) {
			addScope("dot", st)
		}
		if s.DoHBlocked(p) {
			addScope("doh", st)
		}
		if l.BlockQUIC {
			addScope("quic", st)
		}
		if p.Sniffs() {
			addScope("sni", st)
		}
		if asksExtensions(st) {
			addScope("ext", st)
		}
	}
	mangle.add(ChainMain, "-j", ChainRTC)

	// Leak protection, scoped to the devices of the policies that asked for it
	// (or the whole LAN for destination-only policies).
	scopeWho := func(feature string) [][]string {
		sc := scopes[feature]
		if sc == nil {
			return nil
		}
		if sc.global {
			return who(nil)
		}
		clients := make([]string, 0, len(sc.clients))
		for m := range sc.clients {
			clients = append(clients, m)
		}
		sort.Strings(clients)
		return who(clients)
	}
	// emit adds a feature's rules: gen writes them into a chain for a set
	// of match prefixes. The merged scope goes straight into parent; each
	// policy with excluded devices gets a chain of its own, which returns
	// for those devices first and is jumped to from parent.
	emit := func(t *table, parent, feature, tag string, gen func(chain string, w [][]string)) {
		if w := scopeWho(feature); len(w) > 0 {
			gen(parent, w)
		}
		for _, st := range guarded[feature] {
			ch := GuardChain(st.Policy.ID, tag)
			guard(t, ch, st.Excluded)
			gen(ch, who(st.Clients))
			t.add(parent, "-j", ch)
		}
	}
	rules := func(t *table, args ...[]string) func(string, [][]string) {
		return func(chain string, ws [][]string) {
			for _, a := range args {
				for _, w := range ws {
					t.add(chain, append(append([]string(nil), w...), a...)...)
				}
			}
		}
	}
	// Router-wide overrides from Settings (block_dot / block_doh).
	for feature, mode := range map[string]string{"dot": s.BlockDoT, "doh": s.BlockDoH} {
		switch mode {
		case config.BlockAlways:
			scopes[feature] = &scope{global: true, clients: map[string]bool{}}
			delete(guarded, feature)
		case config.BlockNever:
			delete(scopes, feature)
			delete(guarded, feature)
		}
	}
	// DNS hijack: REDIRECT to dnsmasq on bridges. Routed client interfaces
	// (VPN servers) DNAT to the LAN address instead, where dnsmasq always
	// listens (IPv4 only; their IPv6 DNS is left alone).
	emit(nat, ChainDNS, "dns", "dns", func(chain string, ws [][]string) {
		for _, w := range ws {
			target := "-j REDIRECT --to-ports 53"
			if !config.L2Interface(w[1]) {
				if v6 || opt.LANAddr == "" {
					continue
				}
				target = "-j DNAT --to-destination " + opt.LANAddr + ":53"
			}
			for _, proto := range []string{"udp", "tcp"} {
				nat.add(chain, append(append([]string(nil), w...), "-p", proto, "--dport 53", target)...)
			}
		}
	})
	// A connection snake redirects is addressed to the router from then
	// on, so the firmware's INPUT chain judges it, and that chain does not
	// let every client interface in: for an OpenVPN server set to
	// "Internet only" it accepts nothing but the DNS servers it advertised,
	// and the redirected connections were dropped there (no DNS, or no
	// HTTPS with SNI sniffing, for those VPN clients). Only connections
	// with a rewritten destination are accepted: the ports themselves stay
	// as closed as the firmware has them.
	if (scopes["dns"] != nil || len(guarded["dns"]) > 0) && (!v6 || opt.IPv6NAT) {
		for _, lan := range lans {
			for _, proto := range []string{"udp", "tcp"} {
				filter.add(ChainIn, "-i", lan, "-p", proto, "--dport 53 -m conntrack --ctstate DNAT -j ACCEPT")
			}
		}
	}
	if sinks {
		for _, lan := range lans {
			filter.add(ChainIn, "-i", lan, "-p tcp --dport", fmt.Sprint(opt.SinkPort), "-m conntrack --ctstate DNAT -j ACCEPT")
		}
	}
	emit(filter, ChainFwd, "dot", "dot", rules(filter,
		[]string{"-p tcp --dport 853 -j REJECT --reject-with tcp-reset"},
		[]string{"-p udp --dport 853 -j REJECT --reject-with", reject}))
	doh := DoHSet4
	if v6 {
		doh = DoHSet6
	}
	emit(filter, ChainFwd, "doh", "doh", rules(filter,
		[]string{"-p tcp --dport 443 -m set --match-set", doh, "dst -j REJECT --reject-with tcp-reset"},
		[]string{"-p udp --dport 443 -m set --match-set", doh, "dst -j REJECT --reject-with", reject}))
	emit(filter, ChainFwd, "quic", "quic", rules(filter, []string{"-p udp --dport 443 -j REJECT --reject-with", reject}))

	// SNI sniffing: HTTPS connections no policy claimed go to the proxy,
	// which routes them by TLS server name. Only families with NAT can be
	// redirected.
	sniScope := scopes["sni"] != nil || len(guarded["sni"]) > 0
	helperIfs := append([]string(nil), opt.HelperIfaces...)
	sort.Strings(helperIfs)
	helper := !v6 && opt.HelperAddr != "" && opt.HelperPort > 0 && len(helperIfs) > 0
	sniIfaces := append([]string(nil), opt.SNIIfaces...)
	sort.Strings(sniIfaces)
	var led []PolicyState
	for _, st := range states {
		if st.Led && st.Policy.Enabled && opt.SNIPort > 0 && (!v6 || opt.IPv6NAT) {
			led = append(led, st)
		}
	}
	// exempt returns for local destinations and the router's own WAN address,
	// on both protocols. The latter is a port forward reached from the LAN
	// (NAT loopback): the proxy would dial it from the router, where the
	// forward does not apply.
	exempt := func(t *table, chain string) {
		t.add(chain, "-d", strings.Join(private, ","), "-j RETURN")
		for _, addr := range opt.WANAddrs {
			if ip := net.ParseIP(addr); ip != nil && !ip.IsUnspecified() && (ip.To4() == nil) == v6 {
				t.add(chain, "-d", ip.String(), "-j RETURN")
			}
		}
	}
	// notStrict returns for a device that has not passed on a network that
	// requires the certificate: not to the proxy, which would connect for it.
	// Its connection goes on to the forward chain, which rejects it.
	notStrict := func(chain string) {
		for _, ifc := range strictIfs {
			nat.add(chain, "-i", ifc, "-m set ! --match-set", PortalSet(v6), "src -m set --match-set", SNIAliveSet(v6), "dst -j RETURN")
		}
	}
	// refused returns for DoH resolvers and drop sets: they keep their filter
	// verdicts, which a redirected connection (now addressed to the router)
	// would skip.
	refused := func(chain string) {
		nat.add(chain, "-m set --match-set", doh, "dst -j RETURN")
		for _, st := range states {
			if !st.Policy.Enabled {
				continue
			}
			var kinds []string
			if st.Drops {
				kinds = append(kinds, KindDrop, KindDropNet)
			}
			if st.Holds {
				kinds = append(kinds, KindHold, KindHoldNet)
			}
			for _, k := range kinds {
				nat.add(chain, "-m set --match-set", SetName(st.Policy.ID, k, v6), "dst -j RETURN")
			}
		}
	}
	// toProxy sends the rest to the proxy, but only while it is alive: the
	// daemon keeps the heartbeat set filled, and it empties by itself when the
	// daemon is gone. Without this, a daemon that died left every HTTPS
	// connection of these clients refused (nothing listens on the port) until
	// it was started again.
	toProxy := func(chain string, port int) {
		nat.add(chain, "-m set ! --match-set", SNIAliveSet(v6), "dst -j RETURN")
		nat.add(chain, "-p tcp -j REDIRECT --to-ports", fmt.Sprint(port))
	}
	// notLed returns for what a redirect: rule of the policy leads elsewhere by
	// its address (LeadChain): it stays with those rules.
	notLed := func(chain string, st PolicyState) {
		for _, l := range st.Leads {
			if l.From.Addr().Is6() == v6 {
				nat.add(chain, "-m connmark --mark", hex(s.ConnMark(st.Policy.ID))+"/"+cmask, "-d", l.From.String(), "-j RETURN")
			}
		}
	}
	// Sites that a redirect: rule leads elsewhere, on connections that are to be
	// intercepted: the policy has claimed them, by the new site's address, and
	// the proxy takes them through its tunnel. Not those that another policy
	// claimed by the same address: the proxy would not know its way. Never the
	// helper's, which has no part in this.
	if len(led) > 0 {
		nat.chain(ChainLed)
		for _, st := range led {
			set := SetName(st.Policy.ID, KindLed, v6)
			for _, mark := range []string{hex(s.ConnMark(st.Policy.ID)), "0"} {
				for _, w := range who(st.Clients) {
					nat.add(ChainDNS, append(w, "-p tcp --dport 443 -m connmark --mark", mark+"/"+cmask, "-m set --match-set", set, "src,dst,dst -j", ChainLed)...)
				}
			}
			// QUIC would go past the proxy; the device falls back to TCP.
			for _, w := range who(st.Clients) {
				filter.add(ChainFwd, append(w, "-p udp --dport 443 -m set --match-set", set, "src,dst,dst -m set --match-set", SNIAliveSet(v6), "dst -j REJECT --reject-with", reject)...)
			}
			notLed(ChainLed, st)
		}
		notStrict(ChainLed)
		exempt(nat, ChainLed)
		refused(ChainLed)
		toProxy(ChainLed, opt.SNIPort)
	}
	// Connections of a policy with a list of sites to intercept, which the
	// policy claimed by its devices, sets or an app's choice. The name is only in
	// the connection, so all of them go to the proxy, which relays those to
	// other sites as they are. The port tells it the policy. On IPv6 only what
	// the tunnel carries: the rest is refused or not the policy's.
	if NeedsKept(states, opt.PlainRest, v6, opt.IPv6NAT) {
		for _, st := range states {
			if !st.Policy.Enabled || !st.DropSessions {
				continue
			}
			nat.chain(KeptChain(st.Policy.ID))
			var pairs []DropPair
			if opt.DropPairs != nil {
				pairs = opt.DropPairs(st.Policy.ID, v6)
			}
			for _, r := range KeptRules(st.Excluded, pairs, v6) {
				nat.add(KeptChain(st.Policy.ID), r)
			}
		}
	}
	for _, st := range states {
		if !st.taken(v6, opt.IPv6NAT) {
			continue
		}
		tc, mine := TakenChain(st.Policy.ID), "-m connmark --mark "+hex(s.ConnMark(st.Policy.ID))+"/"+cmask
		ifs := st.TakenIfaces
		if ifs == nil {
			ifs = lans
		}
		nat.chain(tc)
		for _, ifc := range ifs {
			nat.add(ChainDNS, "-i", ifc, "-p tcp --dport 443", mine, "-j", tc)
			filter.add(ChainIn, "-i", ifc, "-p tcp --dport", fmt.Sprint(st.TakenPort), "-m conntrack --ctstate DNAT -j ACCEPT")
		}
		notStrict(tc)
		if opt.HelperAddr != "" && !v6 { // it opens sites itself
			nat.add(tc, "-s", opt.HelperAddr, "-j RETURN")
			mine += " ! -s " + opt.HelperAddr
		}
		for _, ifc := range ifs {
			of := "-i " + ifc + " -p udp --dport 443 " + mine
			takenQUIC = append(takenQUIC, of)
			filter.add(ChainFwd, of, "-m set --match-set", SNIAliveSet(v6), "dst -j REJECT --reject-with", reject)
		}
		exempt(nat, tc)
		refused(tc)
		notLed(tc, st)
		for _, o := range states {
			if o.Policy.Enabled && o.DropSessions {
				for _, w := range who(o.Clients) {
					nat.add(tc, append(w, "-j", KeptChain(o.Policy.ID))...)
				}
			}
		}
		toProxy(tc, st.TakenPort)
	}
	sniffs := opt.SNIPort > 0 && (sniScope || len(sniIfaces) > 0) && (!v6 || opt.IPv6NAT)
	if sniffs || len(led) > 0 {
		for _, lan := range lans {
			filter.add(ChainIn, "-i", lan, "-p tcp --dport", fmt.Sprint(opt.SNIPort), "-m conntrack --ctstate DNAT -j ACCEPT")
		}
	}
	if sniffs {
		nat.chain(ChainSNI)
		emit(nat, ChainDNS, "sni", "sni", rules(nat, []string{"-p tcp --dport 443 -j", ChainSNI}))
		for _, ifc := range sniIfaces {
			nat.add(ChainDNS, "-i", ifc, "-p tcp --dport 443 -j", ChainSNI)
		}
		notStrict(ChainSNI)
		// The helper's own connections to the sites: never back to itself,
		// and not through the router's proxy either.
		if helper {
			nat.add(ChainSNI, "-s", opt.HelperAddr, "-j RETURN")
		}
		// Claimed by a policy (sets, devices, WebRTC): the kernel routes it.
		nat.add(ChainSNI, "-m connmark ! --mark 0/"+cmask, "-j RETURN")
		exempt(nat, ChainSNI)
		refused(ChainSNI)
		if opt.PlainRest {
			// The proxy refuses nothing by the name in a request, so what a
			// drop session blocks stays with the kernel.
			for _, o := range states {
				if o.Policy.Enabled && o.DropSessions {
					for _, w := range who(o.Clients) {
						nat.add(ChainSNI, append(w, "-p tcp --dport 80 -j", KeptChain(o.Policy.ID))...)
					}
				}
			}
		}
		// To the helper while it answers; everything above (local
		// destinations, policies' own traffic, devices that have not
		// passed on a strict network) applies to it as well.
		if helper {
			for _, ifc := range helperIfs {
				nat.add(ChainSNI, "-i", ifc, "-m set --match-set", HelperAliveSet, "dst -p tcp --dport 443 -j DNAT --to-destination",
					net.JoinHostPort(opt.HelperAddr, fmt.Sprint(opt.HelperPort)))
				// Between the network and the helper, whatever the
				// firmware's rules say about that network reaching the LAN.
				filter.add(ChainFwd, "-i", ifc, "-d", opt.HelperAddr, "-p tcp --dport", fmt.Sprint(opt.HelperPort), "-m conntrack --ctstate DNAT -j ACCEPT")
				filter.add(ChainFwd, "-o", ifc, "-s", opt.HelperAddr, "-p tcp --sport", fmt.Sprint(opt.HelperPort), "-m conntrack --ctstate DNAT -j ACCEPT")
			}
		}
		toProxy(ChainSNI, opt.SNIPort)
		if opt.quic(v6) && opt.QUICRefuse {
			// QUIC the proxy wants over TCP, to intercept it: refused unless
			// a policy claimed it or its TCP twin is no business of the
			// proxy. The proxy cannot check that: it reads QUIC before
			// connection tracking. The DoH and drop rules are above, so
			// their sets are no exception here: a connection they let pass
			// may be one a policy routes by name, which the proxy left
			// unrouted because it is refused.
			filter.chain(ChainQUIC)
			filter.add(ChainFwd, quicRefuseJump(v6))
			if helper {
				filter.add(ChainQUIC, "-s", opt.HelperAddr, "-j RETURN")
			}
			filter.add(ChainQUIC, "-m connmark ! --mark 0/"+cmask, "-j RETURN")
			exempt(filter, ChainQUIC)
			filter.add(ChainQUIC, "-j REJECT --reject-with", reject)
		}
		if !opt.quic(v6) {
			// QUIC cannot be read here: unclaimed QUIC is rejected so
			// browsers fall back to TCP, which is sniffed. QUIC to policy
			// destinations (connmark set) still goes through the tunnel.
			noQUIC = true
			emit(filter, ChainFwd, "sni", "sniq", rules(filter, []string{"-p udp --dport 443 -m connmark --mark 0/" + cmask, "-j REJECT --reject-with", reject}))
			for _, ifc := range sniIfaces {
				filter.add(ChainFwd, "-i", ifc, "-p udp --dport 443 -m connmark --mark 0/"+cmask, "-j REJECT --reject-with", reject)
			}
		}
	}
	// Join page: plain HTTP of devices that have not passed it. Local
	// destinations (printers, the router's own pages) are left alone, and
	// so is everything when the daemon is gone (the heartbeat sets).
	if opt.PortalPort > 0 && len(opt.PortalIfaces) > 0 && (!v6 || opt.IPv6NAT) {
		pifs := append([]string(nil), opt.PortalIfaces...)
		sort.Strings(pifs)
		nat.chain(ChainPortal)
		for _, ifc := range pifs {
			nat.add(ChainDNS, "-i", ifc, "-p tcp --dport 80 -j", ChainPortal)
			filter.add(ChainIn, "-i", ifc, "-p tcp -m multiport --dports",
				fmt.Sprintf("%d,%d", opt.PortalPort, opt.PortalPort+1), "-j ACCEPT")
		}
		nat.add(ChainPortal, "-d", strings.Join(private, ","), "-j RETURN")
		nat.add(ChainPortal, "-m set --match-set", PortalSet(v6), "src -j RETURN")
		nat.add(ChainPortal, "-m set ! --match-set", SNIAliveSet(v6), "dst -j RETURN")
		nat.add(ChainPortal, "-p tcp -j REDIRECT --to-ports", fmt.Sprint(opt.PortalPort))
	}
	// http:// pages of the sites to intercept go where their HTTPS goes. After
	// the join page, which has those of a device that has not passed it.
	for _, st := range led {
		for _, mark := range []string{hex(s.ConnMark(st.Policy.ID)), "0"} {
			for _, w := range who(st.Clients) {
				nat.add(ChainDNS, append(w, "-p tcp --dport 80 -m connmark --mark", mark+"/"+cmask, "-m set --match-set", SetName(st.Policy.ID, KindLed, v6), "src,dst,dst -j", ChainLed)...)
			}
		}
	}
	for _, st := range states {
		if !st.taken(v6, opt.IPv6NAT) {
			continue
		}
		ifs := st.TakenIfaces
		if ifs == nil {
			ifs = lans
		}
		for _, ifc := range ifs {
			nat.add(ChainDNS, "-i", ifc, "-p tcp --dport 80 -m connmark --mark", hex(s.ConnMark(st.Policy.ID))+"/"+cmask, "-j", TakenChain(st.Policy.ID))
		}
	}
	if sniffs && opt.PlainRest {
		if opt.PlainSniffed {
			emit(nat, ChainDNS, "sni", "snih", rules(nat, []string{"-p tcp --dport 80 -j", ChainSNI}))
		}
		for _, ifc := range sniIfaces {
			nat.add(ChainDNS, "-i", ifc, "-p tcp --dport 80 -j", ChainSNI)
		}
	}
	// QUIC: the first packets of new UDP 443 flows go to the SNI proxy,
	// which reads the server name from the Initial packets and releases
	// them once the destination is in the matching policy's set. Queued
	// before conntrack, so a ClientHello split over several packets
	// creates one conntrack entry. Fail-open: with the daemon down, QUIC
	// goes on as if not read.
	if opt.quic(v6) && (sniScope || len(sniIfaces) > 0) {
		emit(raw, ChainRaw, "sni", "sniq", rules(raw, []string{"-p udp --dport 443 -m set ! --match-set", QUICFlowSet(v6),
			"src,src,dst -j NFQUEUE --queue-num", fmt.Sprint(opt.QUICQueue), "--queue-bypass"}))
		for _, ifc := range sniIfaces {
			raw.add(ChainRaw, "-i", ifc, "-p udp --dport 443 -m set ! --match-set", QUICFlowSet(v6),
				"src,src,dst -j NFQUEUE --queue-num", fmt.Sprint(opt.QUICQueue), "--queue-bypass")
		}
	}

	// Redirect: rules that lead to another port. What the filter table refuses by
	// its port keeps that. So does what goes to the router's own WAN address, for
	// the firmware's port forwards, which come after these chains.
	if moves && (!v6 || opt.IPv6NAT) {
		nat.chain(ChainPorts)
		for _, addr := range opt.WANAddrs {
			if ip := net.ParseIP(addr); ip != nil && !ip.IsUnspecified() && (ip.To4() == nil) == v6 {
				nat.add(ChainPorts, "-d", ip.String(), "-j RETURN")
			}
		}
		const quic = "-p udp --dport 443"
		emit(nat, ChainPorts, "dot", "dot", rules(nat, []string{"-p tcp --dport 853 -j ACCEPT"}, []string{"-p udp --dport 853 -j ACCEPT"}))
		emit(nat, ChainPorts, "doh", "doh", rules(nat,
			[]string{"-p tcp --dport 443 -m set --match-set", doh, "dst -j ACCEPT"},
			[]string{quic, "-m set --match-set", doh, "dst -j ACCEPT"}))
		emit(nat, ChainPorts, "quic", "quic", rules(nat, []string{quic, "-j ACCEPT"}))
		alive := []string{"-m set --match-set", SNIAliveSet(v6), "dst -j ACCEPT"}
		for _, st := range led {
			nat.add(ChainPorts, append([]string{quic, "-m set --match-set", SetName(st.Policy.ID, KindLed, v6), "src,dst,dst"}, alive...)...)
		}
		for _, of := range takenQUIC {
			nat.add(ChainPorts, append([]string{of}, alive...)...)
		}
		if noQUIC {
			free := quic + " -m connmark --mark 0/" + cmask
			emit(nat, ChainPorts, "sni", "sniq", rules(nat, []string{free, "-j ACCEPT"}))
			for _, ifc := range sniIfaces {
				nat.add(ChainPorts, "-i", ifc, free, "-j ACCEPT")
			}
		}
		if opt.quic(v6) && opt.QUICRefuse {
			nat.add(ChainPorts, "-m connmark --mark 0/"+cmask, quicRefused(v6), "-j ACCEPT")
		}
		// The new port for what such rules led a device to by a name. The address
		// is the new one already. By the device and not by the policy's mark:
		// another policy may have that address too, and come first.
		if named {
			nat.chain(ChainMove)
			if opt.Moves != nil {
				for _, r := range MoveRules(s, opt.Moves(v6)) {
					nat.add(ChainMove, r)
				}
			}
			nat.add(ChainPorts, "-j", ChainMove)
		}
		nat.add(ChainDNS, "-j", ChainPorts)
	}
	for _, r := range leadJumps {
		nat.add(ChainDNS, r...)
	}

	// blockdns=1 and redirect: the devices' DNS queries, whichever server they ask.
	// Fail-open too.
	if opt.DNSBlockQueue > 0 && opt.raw(v6) {
		q := fmt.Sprint(opt.DNSBlockQueue)
		emit(raw, ChainRaw, "dnsblock", "dnsb", rules(raw,
			[]string{"-p udp --dport 53 -j NFQUEUE --queue-num", q, "--queue-bypass"},
			[]string{"-p tcp --dport 53 -j NFQUEUE --queue-num", q, "--queue-bypass"}))
	}

	// matchreversedns=1: a connection's first packets, unless it goes to
	// a private address (the daemon leaves out the networks here with public
	// ones) or is a lookup. Before connection tracking, so that the packet sent
	// again meanwhile makes no second entry. TCP connections are read once,
	// UDP flows until they had a reply. Fail-open too.
	if opt.reverse(v6) {
		q := fmt.Sprint(opt.ReverseDNSQueue)
		local := func(t *table) {
			t.chain(ChainReverse)
			t.add(ChainReverse, "-d", strings.Join(private, ","), "-j RETURN")
			for _, addr := range opt.WANAddrs {
				if ip := net.ParseIP(addr); ip != nil && !ip.IsUnspecified() && (ip.To4() == nil) == v6 {
					t.add(ChainReverse, "-d", ip.String(), "-j RETURN")
				}
			}
		}
		local(raw)
		raw.add(ChainReverse, "-p tcp -j NFQUEUE --queue-num", q, "--queue-bypass")
		jumps := [][]string{{"-p tcp --syn ! --dport 53 -j", ChainReverse}}
		if opt.ReverseDNSUDP {
			rf := ReverseFlowSet(v6)
			raw.add(ChainReverse, "-p udp -m set ! --match-set", rf, "src,src,dst -j NFQUEUE --queue-num", q, "--queue-bypass")
			jumps = append(jumps, []string{"-p udp ! --dport 53 -j", ChainReverse})
			local(mangle)
			mangle.add(ChainReverse, "-p udp ! --dport 53 -j SET --add-set", rf, "src,src,dst")
		}
		emit(raw, ChainRaw, "reverse", "rdns", rules(raw, jumps...))
	}

	// The decide experiment: the first packets of the devices' connections,
	// unless they go to a private address or are lookups. Not those an app
	// chose a policy for, which ChainTag must see without a mark. After all
	// other queues of this table: a packet that one let go on ends here, and
	// takes the rules' way. Fail-open too.
	if opt.decide(v6) {
		q := fmt.Sprint(opt.DecideQueue)
		local := func(t *table) {
			t.chain(ChainCore)
			t.add(ChainCore, "-d", strings.Join(private, ","), "-j RETURN")
			for _, addr := range opt.WANAddrs {
				if ip := net.ParseIP(addr); ip != nil && !ip.IsUnspecified() && (ip.To4() == nil) == v6 {
					t.add(ChainCore, "-d", ip.String(), "-j RETURN")
				}
			}
		}
		local(raw)
		for _, st := range states {
			p := st.Policy
			if !p.Enabled || !st.clientFlows() {
				continue
			}
			if p.ClientTag != 0 {
				raw.add(ChainCore, "-m dscp --dscp", fmt.Sprint(p.ClientTag), "-j RETURN")
			}
			if opt.ClientFlows {
				raw.add(ChainCore, "-m set --match-set", SetName(p.ID, KindFlow, v6), "src,src,dst -j RETURN")
			}
		}
		raw.add(ChainCore, "-p tcp --syn ! --dport 53 -j NFQUEUE --queue-num", q, "--queue-bypass")
		if opt.DecideUDP {
			cf := DecideFlowSet(v6)
			raw.add(ChainCore, "-p udp ! --dport 53 -m set ! --match-set", cf, "src,src,dst -j NFQUEUE --queue-num", q, "--queue-bypass")
			local(mangle)
			mangle.add(ChainCore, "-p udp ! --dport 53 -j SET --add-set", cf, "src,src,dst")
		}
		for _, lan := range lans {
			raw.add(ChainRaw, "-i", lan, "-j", ChainCore)
		}
		// Only the first packet of a TCP connection is queued, and a UDP flow
		// that had a reply skips the queue for longer than the kernel remembers
		// it. When the kernel forgot a connection of the devices that extensions
		// are asked for (a policy's are forgotten when its tunnel changes), its
		// next packet would go out directly, or by a later policy. Over TCP the
		// program has to connect again, of a UDP flow this packet is lost and
		// the next one is queued. TCP between the networks here goes on.
		if scopes["ext"] != nil || len(guarded["ext"]) > 0 {
			filter.chain(ChainAgain)
			filter.add(ChainAgain, "-d", strings.Join(private, ","), "-j RETURN")
			for _, lan := range lans {
				filter.add(ChainAgain, "-o", lan, "-j RETURN")
			}
			filter.add(ChainAgain, "-p tcp -j REJECT --reject-with tcp-reset")
			forgotten := "-m connmark --mark 0/" + cmask // without the sets: unless a later policy takes it
			if opt.DecideUDP {
				ag := AgainSet(v6)
				raw.add(ChainCore, "-p udp ! --dport 53 -m set --match-set", ag, "dst,dst,src -j NFQUEUE --queue-num", q, "--queue-bypass")
				forgotten = "-m set --match-set " + ag + " dst,dst,src"
				// An app's choice has its mark by now.
				mangle.add(ChainAgain, "-m mark ! --mark 0/"+mask, "-m mark --mark 0/"+qdir, "-j RETURN")
				mangle.add(ChainAgain, "-p udp -m set --match-set", ag, "dst,dst,src -j RETURN")
				emit(mangle, ChainAgain, "ext", "ext", rules(mangle, []string{"-j SET --add-set", ag, "dst,dst,src --exist"},
					// So that one that sends seldom does not lose the next packet too.
					[]string{"-p udp -j SET --del-set", DecideFlowSet(v6), "src,src,dst"}, []string{"-p udp -j DROP"}))
			}
			emit(filter, ChainFwd, "ext", "ext", rules(filter, []string{"-p tcp ! --syn -m conntrack --ctstate NEW", forgotten, "-j", ChainAgain}))
		}
	}

	ifaces := make([]string, 0, len(tunnels))
	for t := range tunnels {
		ifaces = append(ifaces, t)
	}
	sort.Strings(ifaces)
	for _, ifc := range ifaces {
		mangle.add(ChainMSS, "-o", ifc, "-p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu")
		if mtu := opt.TunnelMTUs[ifc]; mtu > 0 {
			hdr, minMSS := 40, 536
			if v6 {
				hdr, minMSS = 60, 1220
			}
			// No tcpmss match: --set-mss never raises an MSS, and a kernel
			// without the match would reject the whole mangle table.
			if mss := mtu - hdr; mss >= minMSS && mss < 65535 {
				mangle.add(ChainMSS, "-i", ifc, "-p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss", fmt.Sprint(mss))
				// Outbound too: the usable MTU can be below the link's
				// (WireGuard over a small WAN MTU), which is all that
				// --clamp-mss-to-pmtu sees. Without this the server was
				// still told a size that does not fit.
				mangle.add(ChainMSS, "-o", ifc, "-p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss", fmt.Sprint(mss))
			}
		}
		for _, st := range states {
			if st.Policy.Enabled && (!v6 || st.IPv6Mode != V6Off) {
				nat.add(ChainNAT, "-o", ifc, "-m connmark --mark", hex(s.ConnMark(st.Policy.ID))+"/"+cmask, "-j MASQUERADE")
				// A firmware POSTROUTING hook may erase the entire
				// connmark before first-packet NAT. The routing mark is
				// still usable when no QoS direction bits are present.
				nat.add(ChainNAT, "-o", ifc, "-m mark --mark", hex(s.PolicyMark(st.Policy.ID))+"/"+rmask, "-j MASQUERADE")
				for _, lan := range lans {
					filter.add(ChainFwd, "-i", lan, "-o", ifc, "-m connmark --mark", hex(s.ConnMark(st.Policy.ID))+"/"+cmask, "-j ACCEPT")
				}
			}
		}
		for _, lan := range lans {
			filter.add(ChainFwd, "-i", ifc, "-o", lan, "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT")
		}
	}
	if k := opt.Snakey; k != nil && k.Iface != "" && k.Port > 0 {
		// The server's port, from anywhere (the firmware's INPUT chain
		// drops what it does not know from WAN). Both families: the
		// listener takes IPv6 too, although the tunnel carries IPv4.
		if !k.NoViper {
			filter.add(ChainIn, "-p udp --dport", fmt.Sprint(k.Port), "-j ACCEPT")
		}
		if k.MambaPort > 0 {
			filter.add(ChainIn, "-p udp --dport", fmt.Sprint(k.MambaPort), "-j ACCEPT")
		}
		if k.CobraPort > 0 {
			filter.add(ChainIn, "-p tcp --dport", fmt.Sprint(k.CobraPort), "-j ACCEPT")
		}
		if k.WS {
			filter.add(ChainIn, "-p tcp --dport", fmt.Sprint(k.Port), "-j ACCEPT")
		}
		if !v6 && k.Net != "" {
			// Connected devices are trusted like the home network's:
			// they reach the router, the home network and the
			// Internet. Nothing reaches them unasked from outside.
			filter.add(ChainIn, "-i", k.Iface, "-s", k.Net, "-j ACCEPT")
			filter.add(ChainFwd, "-i", k.Iface, "-s", k.Net, "-j ACCEPT")
			filter.add(ChainFwd, "-o", k.Iface, "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT")
			// Who may open connections to them: the chosen home
			// networks, and the clients of the router's VPN servers
			// (routed interfaces, as before). The other home networks
			// are stopped here, not left to the rules after this
			// chain, which know nothing of the server's interface:
			// every other bridge (guest networks; also when the
			// bridges are not among the client interfaces) and every
			// other Ethernet-like client interface.
			for _, home := range k.Homes {
				if home != k.Iface {
					filter.add(ChainFwd, "-i", home, "-o", k.Iface, "-j ACCEPT")
				}
			}
			filter.add(ChainFwd, "-i", Bridges, "-o", k.Iface, "-j DROP")
			for _, lan := range lans {
				switch {
				case lan == k.Iface || lan == Bridges:
				case config.L2Interface(lan):
					filter.add(ChainFwd, "-i", lan, "-o", k.Iface, "-j DROP")
				default:
					filter.add(ChainFwd, "-i", lan, "-o", k.Iface, "-j ACCEPT")
				}
			}
			// Leaving for the Internet they need the router's address
			// (the firmware's own rule covers its WAN interface only
			// in some setups). Towards the home network they keep
			// their own, so devices there see who is talking.
			for _, lan := range lans {
				nat.add(ChainNAT, "-s", k.Net, "-o", lan, "-j RETURN")
			}
			nat.add(ChainNAT, "-s", k.Net, "-j MASQUERADE")
			mangle.add(ChainMSS, "-o", k.Iface, "-p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu")
			if mss := k.MTU - 40; mss >= 536 {
				mangle.add(ChainMSS, "-i", k.Iface, "-p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss", fmt.Sprint(mss))
			}
		}
	}
	return raw, mangle, nat, filter
}

// clientMatch is the iptables match for one device entry in a family: a
// MAC address (on Ethernet interfaces only), or a source address or
// subnet of that family.
func clientMatch(client string, v6, l2 bool) (string, bool) {
	if config.ClientMAC(client) {
		return "-m mac --mac-source " + client, l2
	}
	if p, err := netip.ParsePrefix(client); err == nil {
		if p.Addr().Is6() != v6 {
			return "", false
		}
		return "-s " + p.String(), true
	}
	if a, err := netip.ParseAddr(client); err == nil {
		if a.Is6() != v6 {
			return "", false
		}
		return "-s " + a.String(), true
	}
	return "", false
}

// clientMatches lists the matches of the devices usable in a family.
func clientMatches(clients []string, v6 bool) []string {
	var out []string
	for _, c := range clients {
		if m, ok := clientMatch(c, v6, true); ok {
			out = append(out, m)
		}
	}
	return out
}

// DropPair is one rule of a drop session chain.
type DropPair struct {
	// Src is the source match ("-s IP", "-m mac --mac-source MAC", "" =
	// any device of the policy); Addr is the blocked address.
	Src, Addr string
	// Pretend: the connection is opened and left unanswered instead of
	// refused (the rule's type= option, or the policy's drop mode).
	Pretend bool
}

// newOnly is the match of connections that begin.
const newOnly = "-m conntrack --ctstate NEW "

// DropSessionRules is the content of a drop session chain: a RETURN for
// each excluded device, then per pair two REJECT rules (TCP reset, ICMP
// for the rest), or one DROP rule for a pair that pretends: nothing is
// answered. keepsOpen: see PolicyState.KeepsOpen.
func DropSessionRules(excluded []string, pairs []DropPair, v6, keepsOpen bool) []string {
	reject := "icmp-port-unreachable"
	if v6 {
		reject = "icmp6-port-unreachable"
	}
	var out []string
	for _, c := range excluded {
		if m, ok := clientMatch(c, v6, true); ok {
			out = append(out, m+" -j RETURN")
		}
	}
	for _, pr := range pairs {
		src := ""
		if pr.Src != "" {
			src = pr.Src + " "
		}
		if keepsOpen {
			src += newOnly
		}
		if pr.Pretend {
			out = append(out, src+"-d "+pr.Addr+" -j DROP")
			continue
		}
		out = append(out, src+"-d "+pr.Addr+" -p tcp -j REJECT --reject-with tcp-reset", src+"-d "+pr.Addr+" -j REJECT --reject-with "+reject)
	}
	return out
}

// KeptRules is the content of a KeptChain: nothing more is done in the nat table
// with the connections of each pair. The chain is reached for the policy's
// devices.
func KeptRules(excluded []string, pairs []DropPair, v6 bool) []string {
	var out []string
	for _, c := range excluded {
		if m, ok := clientMatch(c, v6, true); ok {
			out = append(out, m+" -j RETURN")
		}
	}
	for _, pr := range pairs {
		src := ""
		if pr.Src != "" {
			src = pr.Src + " "
		}
		out = append(out, src+"-d "+pr.Addr+" -j ACCEPT")
	}
	return out
}

// taken reports whether the policy's connections of the family go to TakenPort:
// on IPv6 only those that its tunnel carries.
func (st PolicyState) taken(v6, nat6 bool) bool {
	return st.TakenPort > 0 && st.Policy.Enabled && (!v6 || nat6 && st.IPv6Mode == V6Route)
}

// Takes reports whether there are such policies, and so KeptChains.
func Takes(states []PolicyState, v6, nat6 bool) bool {
	return slices.ContainsFunc(states, func(st PolicyState) bool { return st.taken(v6, nat6) })
}

// NeedsKept reports whether the KeptChains are used: plainRest is Options.PlainRest.
func NeedsKept(states []PolicyState, plainRest, v6, nat6 bool) bool {
	return Takes(states, v6, nat6) || plainRest && (!v6 || nat6)
}

// SinkSessionRules is the content of a drop session chain in the nat
// table: the TCP connections of each pair that pretends are redirected to
// the drop sink. Excluded devices returned before the chain is reached.
func SinkSessionRules(pairs []DropPair, port int) []string {
	var out []string
	for _, pr := range pairs {
		if !pr.Pretend {
			continue
		}
		src := ""
		if pr.Src != "" {
			src = pr.Src + " "
		}
		out = append(out, src+"-d "+pr.Addr+" -p tcp -j REDIRECT --to-ports "+fmt.Sprint(port))
	}
	return out
}
