// Package netfilter builds and applies iptables/ipset state for snake.
package netfilter

import (
	"fmt"
	"strings"
)

// Set kinds.
const (
	KindDomain  = "d" // populated by dnsmasq in real time
	KindNet     = "n" // static CIDRs + ASN prefixes
	KindSession = "s" // WebRTC session window: client IPs with a live policy session
	KindPeer    = "r" // former WebRTC peer set (peers are sessions now); removed when found
	KindServer  = "t" // STUN/TURN servers of learning groups routed via the policy; routed outside sessions too
	KindDrop    = "x" // addresses answered for drop: domain rules (connections rejected)
	KindFlow    = "c" // connections a client app registered for the policy (hash:ip,port,ip: client, its port, destination)
	KindDropNet = "z" // drop:asn: and drop:cidr: ranges (connections rejected)
	KindHold    = "h" // like KindDrop, for drop: rules that pretend (connections opened and left unanswered)
	KindHoldNet = "k" // like KindDropNet, for drop: rules that pretend
	KindLed     = "m" // HTTPS that a redirect: rule leads to another site and that is intercepted (hash:ip,port,ip: device, port 443 or 80, address)
)

// SetPrefix is shared by every ipset snake owns.
const SetPrefix = "SNK_"

// DoH set names (global).
const (
	DoHSet4 = "SNK_DOH4"
	DoHSet6 = "SNK_DOH6"
)

// QUIC flow sets (global, hash:ip,port,ip): client address and port and
// server address of UDP 443 flows that had a reply recently. Their packets
// skip the QUIC queue.
const (
	QUICFlowSet4 = "SNK_QF4"
	QUICFlowSet6 = "SNK_QF6"
	// QUICFlowTimeout is how long a flow stays in the set after it was
	// added (seconds). Shorter than conntrack's UDP stream timeout, so a
	// new connection reusing the ports is queued again.
	QUICFlowTimeout = 120
)

// Flow sets for matchreversedns=1 (global, hash:ip,port,ip like the QUIC
// flow sets): UDP flows that had a reply recently. Their packets skip the
// queue.
const (
	ReverseFlowSet4 = "SNK_RF4"
	ReverseFlowSet6 = "SNK_RF6"
)

// ReverseFlowSet returns the matchreversedns=1 flow set of a family.
func ReverseFlowSet(v6 bool) string {
	if v6 {
		return ReverseFlowSet6
	}
	return ReverseFlowSet4
}

// Flow sets for the decide experiment (global, hash:ip,port,ip like the QUIC
// flow sets): UDP flows that had a reply recently. Their packets skip the
// queue.
const (
	DecideFlowSet4 = "SNK_CF4"
	DecideFlowSet6 = "SNK_CF6"
)

// DecideFlowSet returns the decide experiment's flow set of a family.
func DecideFlowSet(v6 bool) string {
	if v6 {
		return DecideFlowSet6
	}
	return DecideFlowSet4
}

// Cut sets (global, hash:ip,port,ip: device, its port, destination): connections
// that were open when a rule began to block them, or that a rule cuts. What still
// comes of them is refused. A new TCP connection from the same port takes the entry
// out with its first packet. UDP from it waits until the entry is too old.
const (
	CutSet4 = "SNK_CUT4"
	CutSet6 = "SNK_CUT6"
	// CutTimeout is for how long (seconds). Nothing tells a program that its UDP
	// flow ended, and QUIC would go on where it was: by then it has given up.
	CutTimeout = 60
	// CutTCPTimeout is that for TCP (seconds). A device that slept when its connection
	// was cut may go on with it much later, and by then the kernel would take it for a
	// new one, which the rules may send another way than before.
	CutTCPTimeout = 3600
)

// CutSet returns the cut set of a family.
func CutSet(v6 bool) string {
	if v6 {
		return CutSet6
	}
	return CutSet4
}

// Sets of what the devices of extensions connect to (global, hash:ip,port,ip,
// but server, its port, device) when the kernel forgot a connection there: for
// a moment its UDP packets are queued although its flow is in the decide flow
// set, and what follows of it over TCP is reset. By the server's port, which
// the flow sets do not know: two flows of one socket look the same there.
const (
	AgainSet4 = "SNK_AG4"
	AgainSet6 = "SNK_AG6"
	// AgainTimeout is in seconds.
	AgainTimeout = 10
)

// AgainSet returns the set of a family.
func AgainSet(v6 bool) string {
	if v6 {
		return AgainSet6
	}
	return AgainSet4
}

// Refused QUIC sets (global, hash:ip,port,ip like the flow sets): UDP 443
// flows whose TCP twin the mitm experiment would intercept. ChainQUIC
// refuses those that no policy claimed.
const (
	QUICRefuseSet4 = "SNK_QR4"
	QUICRefuseSet6 = "SNK_QR6"
	// QUICRefuseTimeout is how long a flow is refused (seconds): longer
	// than the proxy remembers its decision, after which it decides again.
	QUICRefuseTimeout = 60
)

// SNI proxy heartbeat sets (global, hash:net): they hold every address
// while the daemon's SNI proxy is accepting connections, and empty by
// themselves soon after it stops refreshing them. HTTPS is redirected to
// the proxy only while they are filled, so a daemon that died (a crash,
// the kernel's out-of-memory killer) costs the proxy's routing by server
// name for a moment instead of every HTTPS connection of its clients
// until something restarts it.
const (
	SNIAliveSet4 = "SNK_UP4"
	SNIAliveSet6 = "SNK_UP6"
	// SNIAliveTimeout is how long the sets stay filled after the last
	// refresh (seconds).
	SNIAliveTimeout = 15
)

// Join page sets (global, hash:ip with timeouts): the client addresses
// whose plain HTTP is no longer redirected to the mitm experiment's join
// page (devices that trust the authority, or chose "Not now").
const (
	// HelperAliveSet is filled (like the heartbeat sets, IPv4 only) while
	// the mitm experiment's helper answers the router's checks: the rule
	// that forwards HTTPS to the helper matches only then.
	HelperAliveSet = "SNK_HP4"
	PortalSet4     = "SNK_PK4"
	PortalSet6     = "SNK_PK6"
	// PortalSetTimeout is the sets' default entry lifetime (seconds);
	// entries are added with their own.
	PortalSetTimeout = 86400
)

// PortalSet returns the join page set of a family.
func PortalSet(v6 bool) string {
	if v6 {
		return PortalSet6
	}
	return PortalSet4
}

// SNIAliveSet returns the SNI proxy heartbeat set of a family.
func SNIAliveSet(v6 bool) string {
	if v6 {
		return SNIAliveSet6
	}
	return SNIAliveSet4
}

// SNIAliveEntries are the entries that fill a family's heartbeat set:
// two halves of the address space (a hash:net set takes no /0).
func SNIAliveEntries(v6 bool) []string {
	if v6 {
		return []string{"::/1", "8000::/1"}
	}
	return []string{"0.0.0.0/1", "128.0.0.0/1"}
}

// QUICFlowSet returns the QUIC flow set of a family.
func QUICFlowSet(v6 bool) string {
	if v6 {
		return QUICFlowSet6
	}
	return QUICFlowSet4
}

// QUICRefuseSet returns the refused QUIC set of a family.
func QUICRefuseSet(v6 bool) string {
	if v6 {
		return QUICRefuseSet6
	}
	return QUICRefuseSet4
}

// SetName returns the ipset name for a policy set.
func SetName(id int, kind string, v6 bool) string {
	fam := "4"
	if v6 {
		fam = "6"
	}
	return fmt.Sprintf("%s%d_%s%s", SetPrefix, id, kind, fam)
}

// Chain names.
const (
	ChainMain    = "SNAKE"
	ChainSave    = "SNAKE_SAVE"
	ChainWAN     = "SNAKE_WAN"
	ChainRTC     = "SNAKE_RTC"
	ChainMSS     = "SNAKE_MSS"
	ChainDNS     = "SNAKE_DNS"
	ChainSNI     = "SNAKE_SNI"    // nat: HTTPS -> SNI proxy (jumped to from SNAKE_DNS)
	ChainLed     = "SNAKE_LED"    // nat: HTTPS that a redirect: rule leads elsewhere and that is intercepted -> SNI proxy
	ChainPorts   = "SNAKE_PORTS"  // nat: redirect: rules with another port: what keeps its port, then ChainMove
	ChainMove    = "SNAKE_MOVE"   // nat: what a redirect: rule led a device to by a name goes to another port
	chainTaken   = "SNAKE_I"      // nat: HTTPS a policy claimed that may be intercepted -> SNI proxy (TakenChain)
	chainKept    = "SNAKE_J"      // nat: what a drop session blocks stays with the filter rules (KeptChain)
	ChainPortal  = "SNAKE_PORTAL" // nat: plain HTTP of devices without the authority -> join page
	ChainStrict  = "SNAKE_STRICT" // filter: networks that require the certificate: nothing for devices that have not passed
	ChainQUIC    = "SNAKE_QUIC"   // filter: QUIC whose TCP twin would be intercepted: refused unless claimed
	ChainNAT     = "SNAKE_NAT"
	ChainFwd     = "SNAKE_FWD"
	ChainAgain   = "SNAKE_AGAIN" // mangle and filter: connections of the scripts' devices whose begin nobody saw
	ChainIn      = "SNAKE_IN"    // filter INPUT: connections snake redirected to the router itself
	ChainDNSOut  = "SNAKE_DNSO"  // mangle OUTPUT: dnsmasq answers (UDP and TCP) -> DNS inspector
	ChainReverse = "SNAKE_RDNS"  // raw: new connections -> reverse DNS queue; mangle: UDP flows that skip it
	ChainRaw     = "SNAKE_RAW"   // raw PREROUTING: new QUIC flows -> SNI proxy's QUIC queue
	// ChainCore (raw) queues new connections for the decide experiment, and
	// (mangle) notes the UDP flows that skip it. Of the packets that arrive in
	// mangle with a policy's mark, those of new connections pass
	// ChainCoreNew and the others ChainCoreOld.
	ChainCore    = "SNAKE_CORE"
	ChainCoreNew = "SNAKE_CNEW"
	ChainCoreOld = "SNAKE_COLD"
	chainPolicy  = "SNAKE_P"
	chainMark    = "SNAKE_M"
)

// LedTimeout is how long (seconds) a device's connections to an address that a
// redirect: rule gave it go to the SNI proxy, after its last lookup. It is well
// above the minute for which the device may keep the address: some programs keep
// it for as long as they run.
const LedTimeout = 6 * 3600

// PolicyChain is the per-policy match chain.
func PolicyChain(id int) string { return fmt.Sprintf("%s%d", chainPolicy, id) }

// DropSessionChain is a policy's drop session chain (filter): connections
// from a device to an address it looked up via a drop[...]: rule (and from
// the devices the rule shares with) are rejected.
func DropSessionChain(id int) string { return fmt.Sprintf("SNAKE_D%d", id) }

// SinkChain is a policy's drop sink chain (nat), for the "pretend" drop
// mode: new TCP connections of the policy's devices to what its drop:
// rules block are redirected to the daemon's drop sink, which holds them.
func SinkChain(id int) string { return fmt.Sprintf("SNAKE_K%d", id) }

// SessionChain is a policy's session chain: one rule per device + address
// routed for that device only (session: rules, WebRTC peers).
func SessionChain(id int) string { return fmt.Sprintf("SNAKE_Q%d", id) }

// TakenChain (nat) sends the HTTPS connections that a policy has claimed to the
// SNI proxy, on the policy's own port (PolicyState.TakenPort).
func TakenChain(id int) string { return fmt.Sprintf("%s%d", chainTaken, id) }

// KeptChain (nat) holds the pairs of a policy's drop sessions while a TakenChain
// exists: these connections are not sent to the SNI proxy, so that
// DropSessionChain refuses and counts them.
func KeptChain(id int) string { return fmt.Sprintf("%s%d", chainKept, id) }

// GuardChain is a policy's chain for one feature (drop, dns, dot, doh,
// quic, sni, sniq) when it excludes devices: it returns for them first.
func GuardChain(id int, feature string) string {
	return fmt.Sprintf("SNAKE_X%d_%s", id, strings.ToUpper(feature))
}

// ChainTag (mangle) holds the matches of client tags: connections an app
// on a device chose a policy for.
const ChainTag = "SNAKE_TAG"

// ClientFlowTimeout is how long a connection registered by a client app
// waits for its first packet, in seconds.
const ClientFlowTimeout = 30

// ClientFlowKeep is how long, in seconds, the router remembers such a
// connection from its first packet on, and again each time the daemon sees
// it alive. It is well above the kernel's timeouts for a quiet UDP
// connection, and short because a later connection from the same port to
// the same address is taken for this one until then. The kernel can forget a connection that goes on: snake makes it
// when the policy changes tunnel, and an idle UDP one times out. Its next
// packet then counts as a new connection, and must find the policy again
// instead of going out on WAN.
const ClientFlowKeep = 600

// ClientFlowMoved is the time for the connections snake makes the kernel
// forget (the policy changed tunnel): the daemon does not see them alive
// until they send again.
const ClientFlowMoved = 3600

// ClientFlowMax is how many of them a policy remembers.
const ClientFlowMax = 65536

// TagChain is where a policy's tagged connections go: the tag is cleared,
// then the connection is marked for the policy.
func TagChain(id int) string { return fmt.Sprintf("SNAKE_T%d", id) }

// LeadChain (nat, filter) is where a policy's redirect: rules that start from an
// address send its connections elsewhere.
func LeadChain(id int) string { return fmt.Sprintf("SNAKE_A%d", id) }

// MarkChain is the per-policy mark chain.
func MarkChain(id int) string { return fmt.Sprintf("%s%d", chainMark, id) }

// ProbePref is the ip rule priority of a tunnel's probe rule.
func ProbePref(idx, merlin int) int {
	if idx <= merlin {
		return ProbePrefBase + idx
	}
	return ProbePrefExtra + idx - merlin
}

// Routing constants.
const (
	PolicyTableBase = 1000 // table = base + policy id
	ProbeTableBase  = 1300 // table = base + tunnel index
	DNSRulePrefBase = 5000 // pref = base + policy id
	ProbePrefBase   = 4980 // pref = base + tunnel index (firmware clients)
	PolicyPrefBase  = 5200 // pref = base + policy id
	// ProbePrefExtra is the base for snake's own WireGuard tunnels (tunnel
	// index 11 and up): 4980+11 would collide with the DNS rules.
	ProbePrefExtra = 5400 // pref = base + tunnel index - 10
	PrefMin        = 4980
	PrefMax        = 5499
)

// PrivateV4 are destinations never routed by policy (as config.PrivateNets).
var PrivateV4 = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32",
}

// PrivateV6 are IPv6 destinations never routed by policy.
var PrivateV6 = []string{"::1/128", "fc00::/7", "fe80::/10", "ff00::/8"}
