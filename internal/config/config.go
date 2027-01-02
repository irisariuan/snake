// Package config defines snake's persistent configuration model.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake-hiss/rulefile"
	"github.com/irisariuan/snake/internal/site"
	"github.com/irisariuan/snake/internal/system"
	"github.com/irisariuan/snake/internal/update"
)

// Tunnel names supported by Asuswrt-Merlin.
var TunnelNames = []string{
	"wgc1", "wgc2", "wgc3", "wgc4", "wgc5",
	"ovpnc1", "ovpnc2", "ovpnc3", "ovpnc4", "ovpnc5",
}

// WireGuardPrefix names the WireGuard tunnels snake runs itself, beyond
// the firmware's VPN clients: wgx1 ... wgx<MaxWireGuard>. The name is
// also the kernel interface.
const WireGuardPrefix = "wgx"

// MaxWireGuard is the number of WireGuard tunnels snake can run itself.
const MaxWireGuard = 20

// OpenVPNPrefix names the OpenVPN clients snake runs itself: ovx1 ...
// ovx<MaxOpenVPN>, also the interface name.
const OpenVPNPrefix = "ovx"

// MaxOpenVPN is the number of OpenVPN clients snake can run itself.
const MaxOpenVPN = 20

// SnakeyPrefix names the outbound snakey tunnels snake runs itself: skx1
// ... skx<MaxSnakey>, also the interface name.
const SnakeyPrefix = "skx"

// MaxSnakey is the number of outbound snakey tunnels snake can run. Their
// probe marks are the last free values between the policy ids (up to 200)
// and the other tunnels' probe marks with the default mark mask.
const MaxSnakey = 4

// SnakeyServerIface is the interface of the inbound snakey server: the
// devices connected to it are clients like those of the router's VPN
// servers.
const SnakeyServerIface = "sks1"

// MaxTunnels is the number of tunnel slots (firmware clients + snake's
// own WireGuard, OpenVPN and snakey tunnels): probe marks, probe tables
// and rule priorities are reserved for each.
var MaxTunnels = len(TunnelNames) + MaxWireGuard + MaxOpenVPN + MaxSnakey

// WireGuardName returns the tunnel name of snake's own WireGuard slot n.
func WireGuardName(n int) string { return WireGuardPrefix + strconv.Itoa(n) }

// WireGuardSlot returns n for "wgx<n>", or 0.
func WireGuardSlot(name string) int { return slot(name, WireGuardPrefix, MaxWireGuard) }

// OpenVPNName returns the tunnel name of snake's own OpenVPN slot n.
func OpenVPNName(n int) string { return OpenVPNPrefix + strconv.Itoa(n) }

// OpenVPNSlot returns n for "ovx<n>", or 0.
func OpenVPNSlot(name string) int { return slot(name, OpenVPNPrefix, MaxOpenVPN) }

// SnakeyName returns the tunnel name of snake's outbound snakey slot n.
func SnakeyName(n int) string { return SnakeyPrefix + strconv.Itoa(n) }

// SnakeySlot returns n for "skx<n>", or 0.
func SnakeySlot(name string) int { return slot(name, SnakeyPrefix, MaxSnakey) }

// SnakeTunnel reports whether snake runs the tunnel itself (wgx, ovx, skx).
func SnakeTunnel(name string) bool {
	return WireGuardSlot(name) > 0 || OpenVPNSlot(name) > 0 || SnakeySlot(name) > 0
}

func slot(name, prefix string, max int) int {
	if !strings.HasPrefix(name, prefix) {
		return 0
	}
	d := strings.TrimPrefix(name, prefix)
	n, err := strconv.Atoi(d)
	if err != nil || n < 1 || n > max || strconv.Itoa(n) != d {
		return 0
	}
	return n
}

// IsWireGuard reports whether a tunnel is WireGuard (firmware or snake's own).
func IsWireGuard(name string) bool {
	return strings.HasPrefix(name, "wgc") || WireGuardSlot(name) > 0
}

// TunnelIndex returns a stable 1-based index for a tunnel name, or 0.
// Firmware clients are 1-10, snake's WireGuard tunnels 11-30, its
// OpenVPN clients 31-50, its snakey tunnels 51-54.
func TunnelIndex(name string) int {
	for i, n := range TunnelNames {
		if n == name {
			return i + 1
		}
	}
	if n := WireGuardSlot(name); n > 0 {
		return len(TunnelNames) + n
	}
	if n := OpenVPNSlot(name); n > 0 {
		return len(TunnelNames) + MaxWireGuard + n
	}
	if n := SnakeySlot(name); n > 0 {
		return len(TunnelNames) + MaxWireGuard + MaxOpenVPN + n
	}
	return 0
}

// TunnelInterface maps a Merlin VPN client name to its kernel interface.
func TunnelInterface(name string) string {
	if strings.HasPrefix(name, "ovpnc") {
		return "tun1" + strings.TrimPrefix(name, "ovpnc")
	}
	return name
}

const (
	IPv6Tunnel = "tunnel" // route IPv6 via tunnel when it has IPv6, otherwise block
	IPv6Block  = "block"  // always block IPv6 for policy traffic
	IPv6Off    = "off"    // do nothing (IPv6 may leak)

	WebRTCOff   = "off"   // no WebRTC handling
	WebRTCTrack = "track" // session-affinity tracking (NFQUEUE STUN learning, port fallback)
)

// Leak holds per-policy leak protection toggles.
type Leak struct {
	DNSViaTunnel bool   `json:"dns_via_tunnel"` // resolve policy domains with DNSServer through the tunnel
	DNSServer    string `json:"dns_server"`     // resolver reached through the tunnel
	// DNSProtocol is how the router talks to DNSServer: udp (plain DNS),
	// dot (DNS over TLS, port 853) or doh (DNS over HTTPS, port 443).
	DNSProtocol string `json:"dns_protocol"`
	DNSTLSName  string `json:"dns_tls_name"` // certificate name of DNSServer (dot/doh)
	DNSDoHPath  string `json:"dns_doh_path"` // DoH URL path, default /dns-query
	HijackDNS   bool   `json:"hijack_dns"`   // redirect port 53 from scoped clients to the router
	BlockDoT    bool   `json:"block_dot"`    // block TCP/UDP 853 (DoT/DoQ) from scoped clients
	BlockDoH    bool   `json:"block_doh"`    // block known DoH resolvers on 443 from scoped clients
	BlockQUIC   bool   `json:"block_quic"`   // block UDP 443 from scoped clients
	// SniffSNI routes the scoped clients' HTTPS connections that no set
	// matched by their TLS server name, through snake's transparent SNI
	// proxy, so domain rules also work for devices using DoH/DoT.
	SniffSNI bool `json:"sniff_sni"`
	// ECH (with SniffSNI) is what the SNI proxy does with Encrypted Client
	// Hello connections of the policy's devices, whose real server name
	// is hidden behind a public one: ECHDrop, ECHRelay, ECHRoute or
	// ECHPassthrough.
	ECH string `json:"ech"`
	// RefuseECH is the older form of ECH == ECHDrop. It is read when ECH
	// is empty and kept in sync, so older versions keep the behaviour.
	RefuseECH bool   `json:"refuse_ech"`
	IPv6      string `json:"ipv6"`   // tunnel | block | off
	WebRTC    string `json:"webrtc"` // track | off
}

// Policy routes matched traffic through an ordered list of tunnels.
type Policy struct {
	ID      int    `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	// Exit is the id of the exit whose settings this policy has (Config.Exits),
	// "" when it has its own.
	Exit    string   `json:"exit,omitempty"`
	Tunnels []string `json:"tunnels"` // ordered by priority, failover candidates
	// Selection is how the active tunnel is chosen among the usable ones:
	// SelectPriority (list order, the default), or automatically by
	// measured performance: SelectLatency, SelectSpeed or SelectBalanced.
	Selection  string `json:"selection"`
	KillSwitch bool   `json:"kill_switch"` // drop instead of WAN when no tunnel healthy
	// DropMode is what a device sees of a connection the policy's drop
	// rules block: DropReject ("" too; refused at once) or DropPretend
	// (the connection opens and then stays silent).
	DropMode string `json:"drop_mode,omitempty"`
	// StopIdle disconnects the policy's saved WireGuard tunnels after
	// Settings.IdleStopAfter without a connection of the policy (and of
	// the other policies using the tunnel, which must all have it on). The
	// first packet reconnects them.
	StopIdle        bool     `json:"stop_idle"`
	ExpectedCountry string   `json:"expected_country"` // ISO 3166 alpha-2, optional
	Domains         []string `json:"domains"`          // domain rules, see package match for the format
	IgnoreCNAME     bool     `json:"ignore_cname"`     // match the queried name only, not its CNAME chain
	ASNs            []int    `json:"asns"`
	CIDRs           []string `json:"cidrs"`
	Devices         []string `json:"devices"` // MAC addresses or "group:<name>"
	// ForNobody: the policy is on, but its Devices are groups without any
	// device, so it does nothing. Only Runtime sets it, and turns Enabled off.
	ForNobody bool `json:"-"`
	// ExcludeDevices are never handled by this policy: not routed, not
	// blocked by its drop: rules, not under its leak protection. With no
	// Devices the policy covers every device but these.
	ExcludeDevices []string `json:"exclude_devices"`
	Lists          []string `json:"lists"` // names of rule lists merged into this policy
	Leak           Leak     `json:"leak"`
	// Content are the policy's content rules, for connections the mitm
	// experiment intercepts (experimental builds). The policies that
	// apply to the device are tried in order, as for domain rules; the
	// first one with a rule for the site takes the connection, and its
	// rules apply top to bottom.
	Content []ContentRule `json:"content,omitempty"`
	// MITM are the sites the mitm experiment opens of the connections this
	// policy takes: lines as in MITM.SiteRules. The policy's own rules open
	// none, unless MITMAuto is on.
	MITM []string `json:"mitm,omitempty"`
	// MITMLists are the names of the lists (Config.MITMLists) whose lines count
	// behind those of MITM.
	MITMLists []string `json:"mitm_lists,omitempty"`
	// ListMarks are the MITM rules of the policy's rule lists that the person said
	// yes to for it (ListsWithMITM): those of others open nothing.
	ListMarks []string `json:"mitm_agreed,omitempty"`
	// MITMTexts are the texts in version 2 or later with its MITM rules, after Expand.
	MITMTexts []string `json:"-"`
	// Ports are, after Expand, the other ports that its redirect: rules lead to,
	// by where they lead (match.Pattern.To).
	Ports map[string]int `json:"-"`
	// StarTexts are the policy's rules and lists in version 2, after Expand, if its
	// MITM rules are in version 2 and have a "*".
	StarTexts config.HissTexts `json:"-"`
	// RulesMistake and TabMistake are what is wrong with the rules in version 2 and
	// the MITM rules of a policy that is on (Mistake), after Runtime. "": nothing.
	RulesMistake, TabMistake string `json:"-"`
	// Timely is set by Runtime for rules that ask what time it is. NoClock: until that
	// is known the policy blocks as with a mistake.
	Timely *Timely `json:"-"`
	// Vars is set by Runtime for rules with variables, or with cut.
	Vars    *Vars `json:"-"`
	NoClock bool  `json:"-"`
	// KeepsOpen is set by Expand where drop leaves open connections alone (cut: false).
	KeepsOpen bool `json:"-"`
	// MITMAuto also opens the sites that the policy's redirect: rules lead
	// elsewhere, on the connections that they lead (see LedLines).
	MITMAuto bool `json:"mitm_auto,omitempty"`
	// ClientTag lets the snake app on a device choose this policy for
	// connections it picks itself (by application, for instance): the app
	// sets this DSCP value on the first packet of such a connection, or
	// tells the router about the connection over the API. 0: not offered.
	// One of ClientTags, used by one policy only. With Devices set, only
	// those devices may use it.
	ClientTag int `json:"client_tag,omitempty"`
	// ClientTunnels are the tunnels of Tunnels a device's app may pick for
	// its own connections while the policy uses another one. The tunnel in
	// use needs no entry: it is what a device that picks nothing gets.
	ClientTunnels []ClientTunnel `json:"client_tunnels,omitempty"`
	// ClientSync keeps the router and the devices on one tunnel: while a
	// device is connected straight to the server of a snakey tunnel of the
	// policy, the policy uses that tunnel. ClientTunnels are not offered
	// then.
	ClientSync bool `json:"client_sync,omitempty"`

	// ChoiceOf and Choice are set on the policies Runtime adds for
	// ClientTunnels: the id of the policy the entry belongs to, and its
	// tunnel. They are never saved.
	ChoiceOf int    `json:"-"`
	Choice   string `json:"-"`
}

// ClientTunnel is a tunnel devices may pick. ID is assigned by Normalize
// from the policies' ids: connections of a pick are marked and routed as
// a policy of their own.
type ClientTunnel struct {
	Tunnel string `json:"tunnel"`
	ID     int    `json:"id"`
}

// Offered reports whether client apps may send connections to the policy.
func (p Policy) Offered() bool { return p.ClientTag != 0 || p.ChoiceOf != 0 }

// choice is the runtime policy of the connections devices send to one of
// the policy's ClientTunnels: the same devices, kill switch and IPv6
// handling, and no destinations. Everything that looks at other traffic of
// the devices (DNS, DoH, QUIC, server names, WebRTC) stays with p alone.
func (p Policy) choice(ct ClientTunnel) Policy {
	return Policy{
		ID: ct.ID, Name: p.Name + " via " + ct.Tunnel, Enabled: p.Enabled,
		ChoiceOf: p.ID, Choice: ct.Tunnel,
		Tunnels: p.Tunnels, Selection: p.Selection, ExpectedCountry: p.ExpectedCountry,
		KillSwitch: p.KillSwitch, StopIdle: p.StopIdle,
		Devices: p.Devices, ExcludeDevices: p.ExcludeDevices,
		Leak: Leak{IPv6: p.Leak.IPv6, WebRTC: WebRTCOff},
	}
}

// ClientTags are the DSCP values a policy can carry as its ClientTag.
// They are in the ranges Apple systems send over Wi-Fi as best effort
// (0-7 and 24-31, xnu bsd/netinet/in_tclass.c default_dscp_to_wifi_ac_map),
// so a tagged packet is not queued differently, and they are odd, which
// keeps clear of the class selector and assured forwarding values and of
// 1 (lower effort, RFC 8622).
var ClientTags = []int{3, 5, 7, 25, 27, 29, 31}

// Ends reports whether a rule ends open connections (cut), after Runtime.
func (p Policy) Ends() bool {
	return p.Vars != nil && p.Vars.Setters.Ends() || p.Timely != nil && p.Timely.Starts != nil && p.Timely.Starts.Ends()
}

// TagOnly reports whether the expanded policy matches nothing by itself:
// only connections a client app chose for it belong to it.
func (p Policy) TagOnly() bool {
	return p.ChoiceOf != 0 || p.ClientTag != 0 && !p.HasDomains() && !p.HasDrops() && len(p.ASNs)+len(p.CIDRs)+len(p.Devices) == 0
}

// ValidClientTag reports whether v can be a policy's ClientTag.
func ValidClientTag(v int) bool {
	for _, t := range ClientTags {
		if t == v {
			return true
		}
	}
	return false
}

// FreeClientTag returns a tag no policy uses, 0 when all are taken.
func (c *Config) FreeClientTag() int {
	used := map[int]bool{}
	for _, p := range c.Policies {
		used[p.ClientTag] = true
	}
	for _, t := range ClientTags {
		if !used[t] {
			return t
		}
	}
	return 0
}

// RuleList is a reusable, importable/exportable set of rules (a .rules file).
type RuleList struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Source      string   `json:"source"` // URL it was imported from (for refresh)
	Domains     []string `json:"domains"`
	ASNs        []int    `json:"asns"`
	CIDRs       []string `json:"cidrs"`
}

// Group is a named set of devices.
type Group struct {
	Name string   `json:"name"`
	MACs []string `json:"macs"`
}

// Device is a friendly name for a MAC.
type Device struct {
	Name string `json:"name"`
	MAC  string `json:"mac"`
}

// Settings are global tunables.
type Settings struct {
	MarkMask uint32 `json:"mark_mask"`
	// ConnMarkMask holds the policy id in the conntrack mark. It is kept
	// apart from MarkMask: Adaptive QoS writes its category into conntrack
	// marks (0x003f0000), which snake would otherwise restore as a policy
	// mark. Conntrack marks are not read by Broadcom's packet path, so bits
	// that are unsafe in packet marks are fine here.
	ConnMarkMask     uint32 `json:"conn_mark_mask"`
	APIPort          int    `json:"api_port"`
	QueueBase        int    `json:"queue_base"`
	DomainSetTimeout int    `json:"domain_set_timeout"` // seconds, 0 = never expire
	SessionTimeout   int    `json:"session_timeout"`    // WebRTC session window, seconds
	PeerTimeout      int    `json:"peer_timeout"`       // unused: WebRTC peers are sessions now (session_ttl); kept for older versions
	// SessionTTL is how long a session (a device + address pair routed by
	// a session: rule or learned from the device's WebRTC traffic) lasts
	// after the device's last connection to that address, seconds. A new
	// connection renews it.
	SessionTTL      int      `json:"session_ttl"`
	STUNServerTTL   int      `json:"stun_server_ttl"` // learned STUN/TURN server lifetime once idle, seconds
	HealthInterval  int      `json:"health_interval"`
	HandshakeMaxAge int      `json:"handshake_max_age"`
	ProbeTargets    []string `json:"probe_targets"` // host:port, TCP
	ProbeFailures   int      `json:"probe_failures"`
	GeoURL          string   `json:"geo_url"`
	GeoCountryField string   `json:"geo_country_field"`
	GeoIPField      string   `json:"geo_ip_field"`
	GeoInterval     int      `json:"geo_interval"`
	GeoStrict       bool     `json:"geo_strict"` // unknown country counts as failure
	AutoFailback    bool     `json:"auto_failback"`
	FailbackHold    int      `json:"failback_hold"`
	// SpeedTestURL is downloaded through a tunnel to measure its
	// throughput, for policies selecting by speed or balanced. Only the
	// first 50 MB (speedtest.MaxBytes) are read.
	SpeedTestURL string `json:"speed_test_url"`
	// SpeedTestInterval is how often each such tunnel is measured,
	// seconds (also right after it becomes healthy).
	SpeedTestInterval int `json:"speed_test_interval"`
	// AutoSwitchMargin is how much better (percent of the score) another
	// tunnel must be before an automatic selection leaves a working one
	// (1-90; 0 = the default).
	AutoSwitchMargin int `json:"auto_switch_margin"`
	// AutoSwitchHold is the least time an automatic selection stays on a
	// working tunnel before switching for performance, seconds. Switching
	// moves the policy's connections to another exit, which breaks them.
	AutoSwitchHold int    `json:"auto_switch_hold"`
	ASNRefresh     int    `json:"asn_refresh"` // hours
	SaveInterval   int    `json:"save_interval"`
	STUNPorts      string `json:"stun_ports"` // multiport syntax for fallback mode
	DoHCanary      bool   `json:"doh_canary"` // answer CanaryDomains with NXDOMAIN
	PreResolve     bool   `json:"pre_resolve"`
	FlushConntrack bool   `json:"flush_conntrack"`
	// AlwaysStartTunnels runs every enabled saved tunnel (wgx, ovx), also
	// those no enabled policy uses. Off: a saved tunnel runs only while an
	// enabled policy lists it.
	AlwaysStartTunnels bool `json:"always_start_tunnels"`
	// IdleStopAfter is how long a policy with stop_idle must be without
	// connections before its tunnels are disconnected, seconds.
	IdleStopAfter int `json:"idle_stop_after"`
	// LANInterfaces are the iptables -i patterns of client traffic,
	// separated by spaces: the LAN bridges plus the router's VPN servers
	// (WireGuard wgs*, OpenVPN tun21/tun22), whose clients are covered
	// like LAN devices.
	LANInterfaces   string   `json:"lan_interfaces"`
	STUNTestServers []string `json:"stun_test_servers"`
	AutoUpdate      bool     `json:"auto_update"` // install new releases automatically
	UpdateRepo      string   `json:"update_repo"` // GitHub owner/name releases come from
	// UpdateNotices is the URL of the ntfy topic the daemon subscribes to
	// for "a release is out" notices, so it checks at once instead of at
	// the next twice-daily check; "off" = no subscription. A notice only
	// starts the normal check.
	UpdateNotices string `json:"update_notices"`
	// Router-wide DoT / DoH blocking: policy (each policy's toggle), always
	// (whole LAN) or never (overrides every policy).
	BlockDoT string `json:"block_dot"`
	BlockDoH string `json:"block_doh"`
	// DoHDomains are DoH hostnames answered with NXDOMAIN when DoH is
	// blocked for the whole LAN; DoHAddresses are resolver addresses
	// (IPs or CIDRs, both families) rejected on port 443 for devices with
	// DoH blocked; CanaryDomains are answered with NXDOMAIN with
	// DoHCanary. Each starts as its preset (DefaultDoHDomains, ...); lines
	// starting with # are comments or switched-off entries. Missing (null)
	// means the preset, an empty list means none.
	DoHDomains    []string `json:"doh_domains"`
	DoHAddresses  []string `json:"doh_addresses"`
	CanaryDomains []string `json:"canary_domains"`
	// DNSForwardPort is the preferred encrypted-DNS listener port base.
	// Occupied/reserved ports are replaced by allocated runtime endpoints.
	DNSForwardPort int `json:"dns_forward_port"`
	// SNIProxyPort is the port of the transparent SNI proxy (sniff_sni).
	SNIProxyPort int `json:"sni_proxy_port"`
}

// CurrentVersion is the configuration format version.
//
//	2: (withdrawn) moved the default mark mask to 0x3fc00000.
//	3: moves 0x3fc00000 back to 0x00ff0000: bits 22-29 are Broadcom's
//	   egress port, IPsec and policy-routing fields, and routed traffic
//	   stopped working.
//	4: conntrack marks move to their own bits (conn_mark_mask).
//	5: lan_interfaces is a list and includes the VPN servers by default.
const CurrentVersion = 5

// DefaultLANInterfaces covers the LAN bridges (br0, guest networks) and
// the clients of the router's VPN servers: WireGuard (wgs1...) and OpenVPN
// in tun mode (tun21, tun22). OpenVPN in tap mode is bridged into br0.
const DefaultLANInterfaces = "br+ wgs+ tun2+"

// ClientInterfaces returns the iptables -i patterns of client traffic.
// PortalPort is the port of the mitm experiment's join page (its trust
// check is on the next one): the two after the web interface's.
func (s Settings) PortalPort() int { return s.APIPort + 2 }

// SinkPort is the port of the drop sink, which holds the blocked
// connections of policies whose drop mode is "pretend": the one after the
// SNI proxy's. It is not validated against the other ports (a setting
// that was valid before must stay valid): if it is taken, the sink does
// not start, Status says so and those connections are discarded
// unanswered instead.
func (s Settings) SinkPort() int { return s.SNIProxyPort + 1 }

func (s Settings) ClientInterfaces() []string {
	f := strings.FieldsFunc(s.LANInterfaces, func(r rune) bool { return r == ' ' || r == ',' || r == '\t' })
	if len(f) == 0 {
		return []string{"br+"}
	}
	return dedup(f)
}

// L2Interface reports whether a pattern names interfaces with Ethernet
// headers, where clients can be matched by MAC address. Routed tunnels
// (VPN servers) carry IP packets only.
func L2Interface(pattern string) bool {
	for _, p := range []string{"wg", "tun", "ppp", "ipsec", "vti", "sk"} {
		if strings.HasPrefix(pattern, p) {
			return false
		}
	}
	return true
}

var ifacePatternRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}\+?$`)

// Mark bits.
//
// On Broadcom (HND) kernels every bit of skb->mark has a vendor meaning
// (bcm_skb_defines.h): queue 0-4, traffic class 5-10, flow id 11-18, ingress
// priority 19, egress port 20-26, WAN flag 27, IPsec 28, policy routing
// 29-31. Small values in bits 16-18 (flow id, which Merlin's VPN Director
// also uses) are harmless; the higher fields change how the packet is sent.
const (
	DefaultMarkMask uint32 = 0x00ff0000
	// BadMarkMask is the version 2 default that broke routed traffic.
	BadMarkMask uint32 = 0x3fc00000
	// BroadcomReservedMask must not be used: IPsec, WAN flag and policy
	// routing fields, and the upper egress port bits.
	BroadcomReservedMask uint32 = 0xff000000
	// AdaptiveQoSMask is the mark bits Adaptive QoS (bwdpi) classifies with.
	AdaptiveQoSMask uint32 = 0xc03fffff
	// QoSDirMask is the direction bits every Adaptive QoS mark has one of
	// (0x8... download, 0x4... upload). snake's marks never set them, and
	// its ip rules require them clear, so a QoS-marked packet never matches
	// a policy.
	QoSDirMask uint32 = 0xc0000000
	// DefaultConnMarkMask is clear of Adaptive QoS (0xc03fffff).
	DefaultConnMarkMask uint32 = 0x3fc00000
)

func maskShift(m uint32) uint {
	var shift uint
	for m != 0 && m&1 == 0 {
		m >>= 1
		shift++
	}
	return shift
}

// RouteMask is the fwmark mask of snake's ip rules: the policy bits plus
// the Adaptive QoS direction bits, which must be clear.
func (s Settings) RouteMask() uint32 { return s.MarkMask | QoSDirMask }

// ConnMark is a policy's value in the conntrack mark.
func (s Settings) ConnMark(id int) uint32 {
	return uint32(id) << maskShift(s.ConnMarkMask) & s.ConnMarkMask
}

// ConnMarkShift is the bit offset of the policy id inside ConnMarkMask.
func (s Settings) ConnMarkShift() uint { return maskShift(s.ConnMarkMask) }

// MigratedMarkMask returns the conntrack mark bits Load retired (0 if
// none). The caller should save the configuration and clear connections
// still marked in those bits.
func (c *Config) MigratedMarkMask() uint32 { return c.migratedMask }

// Router-wide blocking modes for DoT and DoH.
const (
	BlockPolicy = "policy"
	BlockAlways = "always"
	BlockNever  = "never"
)

// ECH modes: what the SNI proxy does with Encrypted Client Hello
// connections, whose real server name is hidden behind a public one
// (e.g. cloudflare-ech.com). The policies covering a device are tried in
// policy order; the first that takes the connection decides. Relay takes
// it only when its rules match the public name; the others take all.
const (
	// ECHDrop resets them, so a hidden name cannot get past drop: rules.
	ECHDrop = "drop"
	// ECHRelay routes them by the public name, like any other connection:
	// a rule for it sends them through the policy's tunnel (the default).
	ECHRelay = "relay"
	// ECHRoute sends all of them through the policy's tunnel, whatever
	// the public name. Its rules for the public name (drop: rules
	// included) still apply first; the shared CDN address is not learned.
	ECHRoute = "route"
	// ECHPassthrough relays them via WAN untouched: the policy's rules,
	// drop: rules included, are not applied to them, nor later policies'.
	ECHPassthrough = "passthrough"
)

// Tunnel selection modes (Policy.Selection).
const (
	// SelectPriority uses the first usable tunnel in list order.
	SelectPriority = "priority"
	// SelectLatency uses the usable tunnel with the lowest probe round
	// trip, weighted by probe loss.
	SelectLatency = "latency"
	// SelectSpeed uses the usable tunnel with the highest measured
	// download throughput (Settings.SpeedTestURL).
	SelectSpeed = "speed"
	// SelectBalanced weighs latency, loss and throughput together.
	SelectBalanced = "balanced"
)

// Drop modes (Policy.DropMode).
const (
	// DropReject refuses a blocked connection: TCP is reset, anything else
	// gets an ICMP "port unreachable". The device knows at once.
	DropReject = "reject"
	// DropPretend lets a blocked TCP connection open and then holds it
	// without ever answering (the daemon's drop sink accepts it); anything
	// else is discarded without an ICMP error. The device sees a server
	// that connects and stays silent.
	DropPretend = "pretend"
)

// Pretends reports whether p's blocked connections are held open instead
// of refused.
func (p Policy) Pretends() bool { return p.DropMode == DropPretend }

// AutoSelect reports whether p picks its tunnel by measured performance.
func (p Policy) AutoSelect() bool {
	return p.Selection == SelectLatency || p.Selection == SelectSpeed || p.Selection == SelectBalanced
}

// WantsSpeed reports whether p's tunnels need throughput measurements.
func (p Policy) WantsSpeed() bool {
	return p.Selection == SelectSpeed || p.Selection == SelectBalanced
}

// Upstream DNS protocols for "resolve via tunnel".
const (
	DNSUDP = config.DNSPlain
	DNSDoT = config.DNSOverTLS
	DNSDoH = config.DNSOverHTTPS
)

// Encrypted reports whether policy domains go to the resolver over DoT/DoH
// (through snake's local forwarder) rather than plain DNS.
func (l Leak) Encrypted() bool {
	return l.DNSViaTunnel && (l.DNSProtocol == DNSDoT || l.DNSProtocol == DNSDoH)
}

func blocked(mode string, policy bool) bool {
	switch mode {
	case BlockAlways:
		return true
	case BlockNever:
		return false
	}
	return policy
}

// DoTBlocked is whether DoT is blocked for p's devices.
func (s Settings) DoTBlocked(p Policy) bool { return blocked(s.BlockDoT, p.Leak.BlockDoT) }

// DoHBlocked is whether DoH is blocked for p's devices.
func (s Settings) DoHBlocked(p Policy) bool { return blocked(s.BlockDoH, p.Leak.BlockDoH) }

// Sniffs reports whether p's HTTPS connections are routed by server name:
// only policies that route by domain need it.
func (p Policy) Sniffs() bool { return p.Leak.SniffSNI && p.HasDomains() }

// DoHBlockedAnywhere is whether any device has DoH blocked (the DoH address
// set must be filled).
func (c *Config) DoHBlockedAnywhere() bool {
	switch c.Settings.BlockDoH {
	case BlockAlways:
		return true
	case BlockNever:
		return false
	}
	for _, p := range c.Policies {
		if p.Enabled && p.Leak.BlockDoH {
			return true
		}
	}
	return false
}

// DoHBlockedLANWide is whether DoH is blocked for every LAN device (by
// Settings, or by a destination-only policy). DoH hostnames are then
// blocked in DNS, which applies to the whole LAN.
func (c *Config) DoHBlockedLANWide() bool {
	switch c.Settings.BlockDoH {
	case BlockAlways:
		return true
	case BlockNever:
		return false
	}
	for _, p := range c.Policies {
		if p.Enabled && p.Leak.BlockDoH && len(p.Devices)+len(p.ExcludeDevices) == 0 {
			return true
		}
	}
	return false
}

// Extension is a script of the owner's.
type Extension = config.Extension

// ExtensionNames are the names of extensions, never nil.
func ExtensionNames(all []Extension) []string { return config.ExtensionNames(all) }

// Config is the root document.
type Config struct {
	Version   int        `json:"version"`
	Settings  Settings   `json:"settings"`
	Devices   []Device   `json:"devices"`
	Groups    []Group    `json:"groups"`
	RuleLists []RuleList `json:"rule_lists"`
	// Extensions are the scripts that extension: rules ask. Which may run is
	// in a file of its own (package extension/keep of snake-core).
	Extensions []Extension `json:"extensions,omitempty"`
	// MITMLists are lists of lines as in Policy.MITM that several policies can
	// use, or that follow an address (mitmlists.go).
	MITMLists []MITMList `json:"mitm_lists,omitempty"`
	Policies  []Policy   `json:"policies"`
	// Exits are named ways out that policies share (exits.go).
	Exits []Exit `json:"exits,omitempty"`
	// WireGuard are tunnels snake creates and runs itself (wgx1...),
	// for more VPNs than the firmware's ten clients.
	WireGuard []WireGuard `json:"wireguard"`
	// OpenVPN are OpenVPN clients snake runs itself (ovx1...).
	OpenVPN []OpenVPN `json:"openvpn"`
	// Snakey are outbound snakey tunnels snake runs itself (skx1...);
	// SnakeyServer is the inbound server devices connect to.
	Snakey       []Snakey     `json:"snakey"`
	SnakeyServer SnakeyServer `json:"snakey_server,omitzero"`
	// Experiments are the feature flags of experimental builds, by flag
	// name (experiments.go); MITM are the settings of the mitm experiment.
	// Stable builds keep both and ignore them.
	Experiments map[string]FlagScope `json:"experiments,omitempty"`
	MITM        MITM                 `json:"mitm,omitzero"`

	migratedMask uint32 // set by Load, see MigratedMarkMask
}

// List returns a rule list by name.
func (c *Config) List(name string) (RuleList, bool) {
	for _, l := range c.RuleLists {
		if l.Name == name {
			return l, true
		}
	}
	return RuleList{}, false
}

// RedirectNets are the policy's redirect: rules that start from an address.
func (p Policy) RedirectNets() []match.Pattern {
	if !slices.ContainsFunc(p.Domains, match.IsRedirect) {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(match.MustCompile(p.Domains).Redirects), func(r match.Pattern) bool { return r.Kind != match.CIDR || r.Browser })
}

// blockBrowserRules puts drop: rules in the place of redirect[mode=browser]:
// ones (match.BrowserGone). What they were about stays a destination of the
// policy, or one with nothing else would take everything.
func (p *Policy) blockBrowserRules() {
	if !slices.ContainsFunc(p.Domains, match.BrowserRedirect) {
		return
	}
	var out []string
	for _, d := range p.Domains {
		r, err := match.Parse(d)
		if err != nil || !r.Browser {
			out = append(out, d)
			continue
		}
		from, to, _ := match.CutRedirect(r.Raw)
		switch {
		case r.Kind == match.CIDR:
			out = append(out, "drop:cidr:"+r.Value)
			p.CIDRs = append(p.CIDRs, r.Value)
		default:
			drop := "drop[blockDNS=true]:" + from
			if match.MustCompile([]string{from}).MatchAny(to).Matched { // to one of its own
				name := from
				if re, ok := strings.CutPrefix(from, "re:"); ok {
					name = "/" + re + "/" // as an expression has it
				}
				// An address is not in an expression, nor in what is asked for.
				if but := "drop[blockDNS=true]:and:(" + name + ", not:=" + to + ")"; len(compileErrs([]string{but})) == 0 {
					drop = but
				}
			}
			out = append(out, drop, from)
		}
	}
	p.Domains = out
}

// Expand returns the policy with the content of its rule lists merged in, and
// blockBrowserRules applied.
// Exclusions from any list apply to the whole policy. Rules in Hiss are in
// version 1 after it, as the router carries them out.
func (c *Config) Expand(p Policy) Policy {
	var h *carried
	if IsHiss(p.Domains) {
		h = c.carry(p)
	}
	return c.merge(p, h)
}

// merge is Expand. h are the policy's rules if they are in Hiss.
func (c *Config) merge(p Policy, h *carried) Policy {
	p = p.Named()
	q, said := p, p
	if h != nil && len(h.errs) > 0 {
		p.Domains, p.Lists = blockAll, nil
	} else if h != nil {
		q.Ports = h.ports
		p.Domains, p.ASNs, p.CIDRs = h.domains, append(slices.Clone(p.ASNs), h.asns...), append(slices.Clone(p.CIDRs), h.cidrs...)
	}
	q.Domains = append([]string(nil), p.Domains...)
	q.ASNs = append([]int(nil), p.ASNs...)
	q.CIDRs = append([]string(nil), p.CIDRs...)
	for _, n := range p.Lists {
		l, ok := c.List(n)
		if !ok || IsHiss(l.Domains) || h != nil && h.lists {
			continue
		}
		q.Domains = append(q.Domains, l.Domains...)
		q.ASNs = append(q.ASNs, l.ASNs...)
		q.CIDRs = append(q.CIDRs, l.CIDRs...)
	}
	q.blockBrowserRules()
	q.Domains = dedupKeepComments(q.Domains)
	q.KeepsOpen = h != nil && len(h.errs) == 0 && h.keeps
	if h != nil && (h.timed != nil || h.vars != nil) && len(q.Domains)+len(q.ASNs)+len(q.CIDRs)+len(q.Devices) == 0 {
		q.Domains = []string{NoSite} // it only turns policies on and off, sets variables, or ends connections
	}
	sort.Ints(q.ASNs)
	q.ASNs = dedupInt(q.ASNs)
	q.CIDRs = dedup(q.CIDRs)
	q.Lists = nil
	q.MITM, q.MITMLists = c.SiteLines(p), nil
	q.MITMTexts = c.tabTexts(said)
	q.StarTexts, _ = c.starTexts(said) // with an error it is not saved
	return q
}

// Runtime returns a copy with every policy expanded, and after them one
// policy (ChoiceOf set) for each tunnel devices may pick; the engine works
// on it. A policy for device groups that are all empty is off there: without
// that it would be for every device, as one that names none.
//
// Its rules are those that count now; see RuntimeAt.
func (c *Config) Runtime() *Config { return c.RuntimeAt(Clock{time.Now(), true}) }

// RuntimeAt is Runtime for a moment.
func (c *Config) RuntimeAt(clock Clock) *Config {
	cp := *c
	cp.Policies = make([]Policy, len(c.Policies))
	keys := map[ruleKey]bool{}
	defer func() { lately.use(keys) }()
	for i, p := range c.Policies {
		var h *carried
		if IsHiss(p.Domains) {
			h = c.translateAt(p, &clock, lately.get)
			for _, k := range h.keys {
				keys[k] = true
			}
		}
		q := c.merge(p, h)
		if h != nil && (h.times != nil || h.timed != nil) {
			q.Timely = &Timely{times: h.times, Starts: h.timed}
			if h.times != nil {
				q.Timely.way, q.Timely.Ever = clock.way(h.times), c.Expand(p).Domains
				q.Timely.rest(q.Domains)
			}
		}
		if h != nil && len(h.errs) == 0 {
			q.Vars = h.vars
		}
		if p.Enabled {
			q.RulesMistake, q.TabMistake = c.Mistake(p)
			if h != nil && len(h.errs) > 0 && q.RulesMistake == "" {
				q.NoClock = true
			}
			if q.TabMistake != "" {
				q.MITM, q.MITMTexts, q.StarTexts, q.MITMAuto = nil, nil, config.HissTexts{}, false
			}
		}
		// The addresses that redirect: rules start from are the policy's, but
		// not ranges that the person wrote.
		for _, r := range q.RedirectNets() {
			q.CIDRs = append(q.CIDRs, r.Value)
		}
		q.CIDRs = dedup(q.CIDRs)
		if p.Enabled && c.EmptyGroups(p) {
			q.Enabled, q.ForNobody = false, true
		}
		cp.Policies[i] = q
	}
	for _, p := range c.Policies {
		if !p.Enabled || c.EmptyGroups(p) || p.ClientTag == 0 || p.ClientSync {
			continue
		}
		for _, ct := range p.ClientTunnels {
			cp.Policies = append(cp.Policies, p.choice(ct))
		}
	}
	return &cp
}

// pick is a policy's tunnel devices may pick.
type pick struct {
	policy int
	tunnel string
}

func (c *Config) pickIDs() map[int]pick {
	out := map[int]pick{}
	if c != nil {
		for _, p := range c.Policies {
			for _, ct := range p.ClientTunnels {
				if ct.ID > 0 {
					out[ct.ID] = pick{p.ID, ct.Tunnel}
				}
			}
		}
	}
	return out
}

// keepPickIDs gives each pick the id it has in the running configuration,
// and takes away one that is another pick's there.
func (c *Config) keepPickIDs(running *Config) {
	theirs := running.pickIDs()
	ids := map[pick]int{}
	for id, k := range theirs {
		ids[k] = id
	}
	for i := range c.Policies {
		p := &c.Policies[i]
		for j := range p.ClientTunnels {
			ct := &p.ClientTunnels[j]
			k := pick{p.ID, strings.ToLower(strings.TrimSpace(ct.Tunnel))}
			if id := ids[k]; id > 0 {
				ct.ID = id
			} else if _, taken := theirs[ct.ID]; taken {
				ct.ID = 0
			}
		}
	}
}

// normalizeClientTunnels drops the entries of tunnels a policy no longer
// has and gives each entry an id no policy (used), other entry or running pick
// (reserved) has. An
// entry keeps its id: connections and routing tables carry it.
func (c *Config) normalizeClientTunnels(used, reserved map[int]bool) {
	free := func() int {
		for id := 1; ; id++ {
			if !used[id] && !reserved[id] {
				return id
			}
		}
	}
	var unset []*ClientTunnel
	for i := range c.Policies {
		p := &c.Policies[i]
		seen := map[string]bool{}
		var keep []ClientTunnel
		for _, ct := range p.ClientTunnels {
			ct.Tunnel = strings.ToLower(strings.TrimSpace(ct.Tunnel))
			if seen[ct.Tunnel] || !slices.Contains(p.Tunnels, ct.Tunnel) {
				continue
			}
			seen[ct.Tunnel] = true
			if ct.ID < 0 || used[ct.ID] {
				ct.ID = 0
			}
			if ct.ID > 0 {
				used[ct.ID] = true
			}
			keep = append(keep, ct)
		}
		p.ClientTunnels = keep
		for j := range keep {
			if keep[j].ID == 0 {
				unset = append(unset, &keep[j])
			}
		}
	}
	for _, ct := range unset {
		ct.ID = free()
		used[ct.ID] = true
	}
}

func dedupKeepComments(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if strings.HasPrefix(s, "#") || !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// DefaultSettings returns sane defaults.
func DefaultSettings() Settings {
	return Settings{
		MarkMask:          DefaultMarkMask,
		ConnMarkMask:      DefaultConnMarkMask,
		APIPort:           8444,
		QueueBase:         4200,
		DomainSetTimeout:  0,
		SessionTimeout:    120,
		PeerTimeout:       600,
		SessionTTL:        600,
		IdleStopAfter:     300,
		STUNServerTTL:     86400,
		HealthInterval:    15,
		HandshakeMaxAge:   180,
		ProbeTargets:      []string{"1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443"},
		ProbeFailures:     3,
		GeoURL:            "https://ipinfo.io/json",
		GeoCountryField:   "country",
		GeoIPField:        "ip",
		GeoInterval:       600,
		AutoFailback:      true,
		FailbackHold:      120,
		SpeedTestURL:      "https://speed.cloudflare.com/__down?bytes=5000000",
		SpeedTestInterval: 3600,
		AutoSwitchMargin:  20,
		AutoSwitchHold:    900,
		ASNRefresh:        24,
		SaveInterval:      1800,
		STUNPorts:         "3478,3479,5349,19302:19309",
		DoHCanary:         true,
		PreResolve:        true,
		FlushConntrack:    true,
		LANInterfaces:     DefaultLANInterfaces,
		STUNTestServers:   []string{"stun:stun.l.google.com:19302", "stun:stun.cloudflare.com:3478"},
		UpdateRepo:        "irisariuan/snake",
		UpdateNotices:     update.DefaultNoticeURL,
		BlockDoT:          BlockPolicy,
		BlockDoH:          BlockPolicy,
		DoHDomains:        append([]string(nil), DefaultDoHDomains...),
		DoHAddresses:      append([]string(nil), DefaultDoHAddresses...),
		CanaryDomains:     append([]string(nil), DefaultCanaryDomains...),
		DNSForwardPort:    5350,
		SNIProxyPort:      5340,
	}
}

// DefaultLeak returns full-coverage leak protection.
func DefaultLeak() Leak {
	return Leak{
		DNSViaTunnel: true,
		DNSServer:    "9.9.9.9",
		DNSProtocol:  DNSUDP,
		HijackDNS:    true,
		BlockDoT:     true,
		BlockDoH:     true,
		BlockQUIC:    false,
		IPv6:         IPv6Tunnel,
		WebRTC:       WebRTCTrack,
	}
}

// Default returns an empty configuration.
func Default() *Config {
	return &Config{Version: CurrentVersion, Settings: DefaultSettings()}
}

// ApplyDefaults fills zero-valued settings, keeping explicit values.
func (c *Config) ApplyDefaults() {
	d := DefaultSettings()
	s := &c.Settings
	if s.MarkMask == 0 {
		s.MarkMask = d.MarkMask
	}
	if s.ConnMarkMask == 0 {
		s.ConnMarkMask = d.ConnMarkMask
	}
	setInt := func(v *int, def int) {
		if *v <= 0 {
			*v = def
		}
	}
	setInt(&s.APIPort, d.APIPort)
	setInt(&s.QueueBase, d.QueueBase)
	setInt(&s.SessionTimeout, d.SessionTimeout)
	setInt(&s.PeerTimeout, d.PeerTimeout)
	setInt(&s.SessionTTL, d.SessionTTL)
	setInt(&s.IdleStopAfter, d.IdleStopAfter)
	setInt(&s.STUNServerTTL, d.STUNServerTTL)
	setInt(&s.HealthInterval, d.HealthInterval)
	setInt(&s.HandshakeMaxAge, d.HandshakeMaxAge)
	setInt(&s.ProbeFailures, d.ProbeFailures)
	setInt(&s.GeoInterval, d.GeoInterval)
	setInt(&s.FailbackHold, d.FailbackHold)
	setInt(&s.SpeedTestInterval, d.SpeedTestInterval)
	setInt(&s.AutoSwitchHold, d.AutoSwitchHold)
	setInt(&s.AutoSwitchMargin, d.AutoSwitchMargin)
	if s.SpeedTestURL == "" {
		s.SpeedTestURL = d.SpeedTestURL
	}
	setInt(&s.ASNRefresh, d.ASNRefresh)
	setInt(&s.SaveInterval, d.SaveInterval)
	if s.DomainSetTimeout < 0 {
		s.DomainSetTimeout = 0
	}
	if len(s.ProbeTargets) == 0 {
		s.ProbeTargets = d.ProbeTargets
	}
	if s.GeoURL == "" {
		s.GeoURL, s.GeoCountryField, s.GeoIPField = d.GeoURL, d.GeoCountryField, d.GeoIPField
	}
	if s.STUNPorts == "" {
		s.STUNPorts = d.STUNPorts
	}
	if s.LANInterfaces == "" {
		s.LANInterfaces = d.LANInterfaces
	}
	if len(s.STUNTestServers) == 0 {
		s.STUNTestServers = d.STUNTestServers
	}
	if s.UpdateRepo == "" {
		s.UpdateRepo = d.UpdateRepo
	}
	if s.UpdateNotices = strings.TrimSpace(s.UpdateNotices); s.UpdateNotices == "" {
		s.UpdateNotices = d.UpdateNotices
	} else if strings.EqualFold(s.UpdateNotices, update.NoticeOff) {
		s.UpdateNotices = update.NoticeOff
	}
	if s.BlockDoT == "" {
		s.BlockDoT = d.BlockDoT
	}
	if s.BlockDoH == "" {
		s.BlockDoH = d.BlockDoH
	}
	// nil, not empty: an emptied list blocks nothing.
	if s.DoHDomains == nil {
		s.DoHDomains = d.DoHDomains
	}
	if s.DoHAddresses == nil {
		s.DoHAddresses = d.DoHAddresses
	}
	if s.CanaryDomains == nil {
		s.CanaryDomains = d.CanaryDomains
	}
	setInt(&s.DNSForwardPort, d.DNSForwardPort)
	setInt(&s.SNIProxyPort, d.SNIProxyPort)
	leak := func(l *Leak) {
		if l.IPv6 == "" {
			l.IPv6 = IPv6Tunnel
		}
		if l.WebRTC == "" {
			l.WebRTC = WebRTCOff
		}
	}
	for i := range c.Exits {
		leak(&c.Exits[i].Leak)
	}
	for i := range c.Policies {
		leak(&c.Policies[i].Leak)
	}
}

// MarkShift is the bit offset of the policy id inside MarkMask.
func (s Settings) MarkShift() uint {
	m := s.MarkMask
	var shift uint
	for m != 0 && m&1 == 0 {
		m >>= 1
		shift++
	}
	return shift
}

// MaxMarkValue is the largest id representable within MarkMask.
func (s Settings) MaxMarkValue() uint32 {
	return s.MarkMask >> s.MarkShift()
}

// PolicyMark returns the fwmark for a policy id.
func (s Settings) PolicyMark(id int) uint32 {
	return uint32(id) << s.MarkShift() & s.MarkMask
}

// ProbeMark returns the fwmark used by health probes for a tunnel. Probe marks
// occupy the top of the mark range so they never collide with policy ids:
// the firmware clients the top ten values, snake's own tunnels the values
// below them.
func (s Settings) ProbeMark(tunnel string) uint32 {
	return s.probeValue(TunnelIndex(tunnel)) << s.MarkShift() & s.MarkMask
}

func (s Settings) probeValue(idx int) uint32 {
	n := len(TunnelNames)
	if idx <= n {
		return s.MaxMarkValue() - uint32(n) + uint32(idx)
	}
	return s.MaxMarkValue() - uint32(idx)
}

// InterceptPort is the port on which the SNI proxy gets the connections that the
// firewall sorted into a policy with a list of sites to intercept: after those
// of the policies' DoT/DoH forwarders. If it is taken, that policy's
// connections stay closed.
func (s Settings) InterceptPort(id int) int { return s.DNSForwardPort + s.MaxPolicyID() + id }

// UsesPort names what else of snake listens on a TCP port ("": nothing).
func (c *Config) UsesPort(port int) string {
	s, sv := c.Settings, c.SnakeyServer
	switch {
	case port >= s.APIPort && port <= s.PortalPort()+1:
		return "the web interface"
	case port == s.SNIProxyPort || port == s.SinkPort():
		return "the SNI proxy"
	case sv.Enabled && (sv.WS && port == sv.Port || sv.Cobra && port == sv.CobraPort):
		return "the snakey server"
	}
	return ""
}

// QUICQueue is the NFQUEUE number the SNI proxy reads QUIC on: past the
// DNS inspector's (QueueBase) and the policies' WebRTC queues
// (QueueBase+id, ids up to 200).
func (s Settings) QUICQueue() int { return s.QueueBase + 255 }

// DNSBlockQueue is the NFQUEUE number the devices' DNS queries are read on
// for drop: rules with blockdns=1, below QUICQueue.
func (s Settings) DNSBlockQueue() int { return s.QueueBase + 254 }

// ReverseDNSQueue is the NFQUEUE number new connections are read on for
// rules with matchreversedns=1, below DNSBlockQueue.
func (s Settings) ReverseDNSQueue() int { return s.QueueBase + 253 }

// DecideQueue is the NFQUEUE number new connections are read on for the decide
// experiment, below ReverseDNSQueue.
func (s Settings) DecideQueue() int { return s.QueueBase + 252 }

// MaxPolicyID is the largest policy id allowed.
func (s Settings) MaxPolicyID() int {
	max := int(s.MaxMarkValue()) - len(TunnelNames)
	if max > 200 {
		max = 200 // routing tables 1000+id, priorities 5200+id
	}
	return max
}

var (
	nameRe = regexp.MustCompile(`^[A-Za-z0-9 _.\-+]{1,40}$`)
	ccRe   = regexp.MustCompile(`^[A-Z]{2}$`)
)

// NormalizeClient validates a device entry: a MAC address, an IP address or
// a subnet (for VPN server clients and other routed clients, which have no
// MAC address at the router). It returns the canonical form.
func NormalizeClient(s string) (string, error) {
	s = strings.TrimSpace(s)
	if m, err := NormalizeMAC(s); err == nil {
		return m, nil
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return a.Unmap().String(), nil
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		p = p.Masked()
		if p.Addr().Is4In6() {
			return "", fmt.Errorf("invalid device %q: use the IPv4 form", s)
		}
		return p.String(), nil
	}
	return "", fmt.Errorf("invalid device %q (MAC address, IP address or subnet)", s)
}

// ClientMAC reports whether a normalized device entry is a MAC address.
func ClientMAC(s string) bool {
	_, err := NormalizeMAC(s)
	return err == nil
}

// NormalizeMAC lowercases and validates a MAC address.
func NormalizeMAC(s string) (string, error) {
	hw, err := net.ParseMAC(strings.TrimSpace(s))
	if err != nil || len(hw) != 6 {
		return "", fmt.Errorf("invalid MAC %q", s)
	}
	return hw.String(), nil
}

// NormalizeDomain turns a plain domain (as used by Domain VPN Routing, where
// "*.example.com" means "example.com and its subdomains") into a suffix rule.
func NormalizeDomain(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	if i := strings.IndexAny(s, "/:"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimPrefix(s, ".")
	return strings.TrimSuffix(s, ".")
}

// ParseASN accepts "AS2906", "as2906" or "2906".
func ParseASN(s string) (int, error) {
	s = strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(s)), "AS")
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil || v == 0 || uint64(int(v)) != v {
		return 0, fmt.Errorf("invalid ASN %q", s)
	}
	return int(v), nil
}

// Normalize cleans user input in place (dedup, lowercase) and assigns ids.
func (c *Config) Normalize() { c.NormalizeAfter(nil) }

// NormalizeAfter is Normalize for a configuration that takes the place of
// a running one. A tunnel devices may pick keeps the id it has there, and
// no other pick or new policy gets it: connections and the apps' lists
// still carry it.
func (c *Config) NormalizeAfter(running *Config) {
	c.keepPickIDs(running)
	c.normalizeExperiments()
	used := map[int]bool{}
	for _, p := range c.Policies {
		if p.ID > 0 {
			used[p.ID] = true
		}
	}
	// A new policy does not take the id of a tunnel devices may pick:
	// connections with that id would change policy.
	picks := map[int]bool{}
	for _, cfg := range []*Config{c, running} {
		for id := range cfg.pickIDs() {
			picks[id] = true
		}
	}
	next := 1
	for i := range c.Policies {
		p := &c.Policies[i]
		if p.ID <= 0 || (used[p.ID] && countID(c.Policies[:i], p.ID) > 0) {
			for used[next] || picks[next] {
				next++
			}
			p.ID = next
			used[next] = true
		}
		p.Name = strings.TrimSpace(p.Name)
		p.Domains = normalizeLines(p.Domains)
		p.CIDRs = dedup(mapStr(p.CIDRs, strings.TrimSpace))
		p.Devices = dedup(mapStr(p.Devices, normalizeDevice))
		p.ExcludeDevices = dedup(mapStr(p.ExcludeDevices, normalizeDevice))
		normalizeWay(p)
		p.DropMode = strings.ToLower(strings.TrimSpace(p.DropMode))
		if p.DropMode == DropReject {
			p.DropMode = "" // the default is not written
		}
		sort.Ints(p.ASNs)
		p.ASNs = dedupInt(p.ASNs)
		if p.ASNs == nil {
			p.ASNs = []int{}
		}
		p.Lists = dedup(mapStr(p.Named().Lists, strings.TrimSpace))
		if len(p.MITMLists) > 0 {
			p.MITMLists = dedup(mapStr(p.MITMLists, strings.TrimSpace))
		}
	}
	c.normalizeExits(running)
	c.normalizeClientTunnels(used, picks)
	for i := range c.RuleLists {
		l := &c.RuleLists[i]
		l.Name = strings.TrimSpace(l.Name)
		l.Domains = normalizeLines(l.Domains)
		l.CIDRs = dedup(mapStr(l.CIDRs, strings.TrimSpace))
		sort.Ints(l.ASNs)
		l.ASNs = dedupInt(l.ASNs)
		if l.ASNs == nil {
			l.ASNs = []int{}
		}
	}
	if c.RuleLists == nil {
		c.RuleLists = []RuleList{}
	}
	for i := range c.Policies {
		c.keepMarks(&c.Policies[i])
	}
	// Empty lists serialise as [] rather than null for API clients.
	if c.Policies == nil {
		c.Policies = []Policy{}
	}
	if c.Groups == nil {
		c.Groups = []Group{}
	}
	c.Settings.DoHDomains = normalizeHostList(c.Settings.DoHDomains)
	c.Settings.DoHAddresses = normalizeAddrList(c.Settings.DoHAddresses)
	c.Settings.CanaryDomains = normalizeHostList(c.Settings.CanaryDomains)
	c.normalizeSnakeTunnels()
	if c.Devices == nil {
		c.Devices = []Device{}
	}
	for i := range c.Groups {
		c.Groups[i].Name = strings.TrimSpace(c.Groups[i].Name)
		c.Groups[i].MACs = dedup(mapStr(c.Groups[i].MACs, func(s string) string {
			if m, err := NormalizeClient(s); err == nil {
				return m
			}
			return strings.TrimSpace(s)
		}))
	}
	for i := range c.Devices {
		if m, err := NormalizeClient(c.Devices[i].MAC); err == nil {
			c.Devices[i].MAC = m
		}
	}
}

// normalizeWay cleans what a policy says about its way out: what an exit says.
func normalizeWay(p *Policy) {
	p.Tunnels = dedup(mapStr(p.Tunnels, func(s string) string { return strings.ToLower(strings.TrimSpace(s)) }))
	p.ExpectedCountry = strings.ToUpper(strings.TrimSpace(p.ExpectedCountry))
	p.Selection = strings.ToLower(strings.TrimSpace(p.Selection))
	if p.Selection == "" {
		p.Selection = SelectPriority
	}
	p.Leak.DNSServer = strings.TrimSpace(p.Leak.DNSServer)
	p.Leak.DNSProtocol = strings.ToLower(strings.TrimSpace(p.Leak.DNSProtocol))
	if p.Leak.DNSProtocol == "" {
		p.Leak.DNSProtocol = DNSUDP
	}
	p.Leak.DNSTLSName = strings.ToLower(strings.TrimSpace(p.Leak.DNSTLSName))
	if p.Leak.DNSTLSName == "" && p.Leak.DNSProtocol != DNSUDP {
		p.Leak.DNSTLSName = config.ResolverNames[p.Leak.DNSServer]
	}
	p.Leak.DNSDoHPath = strings.TrimSpace(p.Leak.DNSDoHPath)
	p.Leak.ECH = strings.ToLower(strings.TrimSpace(p.Leak.ECH))
	if p.Leak.ECH == "" {
		p.Leak.ECH = ECHRelay
		if p.Leak.RefuseECH {
			p.Leak.ECH = ECHDrop
		}
	}
	p.Leak.RefuseECH = p.Leak.ECH == ECHDrop
	if p.Leak.DNSProtocol == DNSDoH && p.Leak.DNSDoHPath == "" {
		p.Leak.DNSDoHPath = config.DNSPath
	}
}

func normalizeDevice(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "group:") {
		return s
	}
	if m, err := NormalizeClient(s); err == nil {
		return m
	}
	return s
}

func countID(ps []Policy, id int) int {
	n := 0
	for _, p := range ps {
		if p.ID == id {
			n++
		}
	}
	return n
}

// Validate returns all problems found in the configuration.
func (c *Config) Validate() error { return c.validate(func(textKind, string) bool { return false }) }

// validate is Validate. had says whether a mistake in this text in Hiss is not
// one of them, as it was there before (ValidateSaved).
func (c *Config) validate(had func(k textKind, text string) bool) error {
	var errs []string
	add := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }
	s := c.Settings
	if s.MarkMask == 0 || s.MaxMarkValue() < 32 {
		add("mark_mask must contain at least 6 contiguous bits")
	} else if (s.MarkMask>>s.MarkShift())&(s.MarkMask>>s.MarkShift()+1) != 0 {
		add("mark_mask bits must be contiguous")
	} else if s.MarkMask&BroadcomReservedMask != 0 {
		add("mark_mask 0x%08x uses bits 24-31, which Broadcom routers use for egress port, IPsec and policy routing (routed traffic breaks); use 0x%08x", s.MarkMask, DefaultMarkMask)
	}
	cm := s.ConnMarkMask
	switch {
	case cm == 0 || (cm>>maskShift(cm))&(cm>>maskShift(cm)+1) != 0:
		add("conn_mark_mask must be contiguous bits")
	case cm>>maskShift(cm) < s.MaxMarkValue():
		add("conn_mark_mask must have at least as many bits as mark_mask")
	case cm&AdaptiveQoSMask != 0:
		add("conn_mark_mask must not overlap Adaptive QoS bits (0x%08x)", AdaptiveQoSMask)
	}
	// ipset's maximum timeout.
	for _, t := range []struct {
		name string
		v    int
	}{{"session_timeout", s.SessionTimeout}, {"peer_timeout", s.PeerTimeout}, {"session_ttl", s.SessionTTL}, {"stun_server_ttl", s.STUNServerTTL}, {"domain_set_timeout", s.DomainSetTimeout}} {
		if t.v > 2147483 {
			add("%s must be at most 2147483 seconds", t.name)
		}
	}
	if s.APIPort < 1 || s.APIPort > 65534 {
		add("api_port out of range")
	}
	for name, v := range map[string]string{"block_dot": s.BlockDoT, "block_doh": s.BlockDoH} {
		switch v {
		case "", BlockPolicy, BlockAlways, BlockNever:
		default:
			add("%s must be policy, always or never", name)
		}
	}
	if len(strings.Fields(strings.NewReplacer(",", " ").Replace(s.LANInterfaces))) == 0 {
		add("lan_interfaces needs at least one interface pattern")
	}
	for _, p := range s.ClientInterfaces() {
		if !ifacePatternRe.MatchString(p) {
			add("lan_interfaces: %q is not an interface name or pattern (e.g. br+, wgs1)", p)
		}
	}
	if s.DNSForwardPort < 1024 || s.DNSForwardPort > 65000 {
		add("dns_forward_port must be between 1024 and 65000")
	}
	switch p := s.SNIProxyPort; {
	case p < 1024 || p > 65535:
		add("sni_proxy_port must be between 1024 and 65535")
	case p == s.APIPort:
		add("sni_proxy_port must differ from api_port")
	case p > s.APIPort && p <= s.APIPort+3:
		add("sni_proxy_port %d is one of the web interface's ports (%d-%d)", p, s.APIPort, s.APIPort+3)
	case p > s.DNSForwardPort && p <= s.DNSForwardPort+s.MaxPolicyID():
		add("sni_proxy_port %d is inside the DoT/DoH forwarder range %d-%d", p, s.DNSForwardPort+1, s.DNSForwardPort+s.MaxPolicyID())
	}
	if s.AutoSwitchMargin > 90 {
		add("auto_switch_margin %d must be 1-90 (percent)", s.AutoSwitchMargin)
	}
	if u, err := url.Parse(s.SpeedTestURL); s.SpeedTestURL != "" && (err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "") {
		add("speed_test_url %q must be an http(s) URL", s.SpeedTestURL)
	}
	if err := update.CheckNoticeURL(s.UpdateNotices); s.UpdateNotices != "" && err != nil {
		add("update_notices %v", err)
	}
	for _, t := range s.ProbeTargets {
		if _, _, err := net.SplitHostPort(t); err != nil {
			add("probe target %q must be host:port", t)
		}
	}
	validateHostList("doh_domains", s.DoHDomains, add)
	validateAddrList("doh_addresses", s.DoHAddresses, add)
	validateHostList("canary_domains", s.CanaryDomains, add)
	groups := map[string]bool{}
	for _, g := range c.Groups {
		if !nameRe.MatchString(g.Name) {
			add("group name %q invalid", g.Name)
		}
		if groups[g.Name] {
			add("duplicate group %q", g.Name)
		}
		groups[g.Name] = true
		for _, m := range g.MACs {
			if _, err := NormalizeClient(m); err != nil {
				add("group %s: %v", g.Name, err)
			}
		}
	}
	for _, d := range c.Devices {
		if _, err := NormalizeClient(d.MAC); err != nil {
			add("device %s: %v", d.Name, err)
		}
	}
	if err := config.CheckExtensions(c.Extensions); err != nil {
		add("extensions: %v", err)
	}
	lately.expect(c)
	lists, told := map[string]bool{}, map[RuleError]bool{}
	for _, l := range c.RuleLists {
		if !nameRe.MatchString(l.Name) {
			add("rule list name %q invalid (1-40 chars: letters, digits, space, _.-+)", l.Name)
		}
		if lists[l.Name] {
			add("duplicate rule list %q", l.Name)
		}
		lists[l.Name] = true
		if IsHiss(l.Domains) {
			for _, err := range listMistakes(l) {
				if !told[err] && !had(listText, hissText(l.Domains)) {
					told[err] = true
					add("%v", err)
				}
			}
			// One that a policy in Hiss uses is looked at with that.
			if len(l.ASNs)+len(l.CIDRs) > 0 || !slices.ContainsFunc(c.Policies, func(p Policy) bool { return slices.Contains(p.Lists, l.Name) && IsHiss(p.Domains) }) {
				for _, err := range checkHissList(l) {
					if err.Text == errInHiss || !told[err] && !had(listText, hissText(l.Domains)) {
						add("%v", err)
					}
				}
			}
			continue
		}
		for _, le := range compileErrs(l.Domains) {
			add("rule list %s: rule %q: %s", l.Name, le.Rule, le.Error)
		}
		for _, r := range l.Domains {
			if match.IsExtension(r) { // the list may come from elsewhere
				add("rule list %s: rule %q: %s", l.Name, r, rulefile.ErrExtension)
			}
		}
		for _, r := range match.MustCompile(l.Domains).Redirects {
			add("rule list %s: rule %q: a list cannot redirect sites: write the rule in the policy itself", l.Name, r.Raw)
		}
		for _, cidr := range l.CIDRs {
			if _, _, err := net.ParseCIDR(cidr); err != nil && net.ParseIP(cidr) == nil {
				add("rule list %s: invalid CIDR %q", l.Name, cidr)
			}
		}
	}
	snakeIDs := c.validateSnakeTunnels(add)
	names := map[string]bool{}
	ids := map[int]bool{}
	tags := map[int]string{}
	way := func(pre string, p Policy) {
		if len(p.Tunnels) == 0 {
			add("%sat least one tunnel is required", pre)
		}
		for _, t := range p.Tunnels {
			switch {
			case TunnelIndex(t) == 0:
				add(pre+"unknown tunnel %q", t)
			case SnakeTunnel(t) && !snakeIDs[t]:
				add(pre+"tunnel %q is not set up (add it under Exits → Tunnels)", t)
			}
		}
		switch p.Selection {
		case "", SelectPriority, SelectLatency, SelectSpeed, SelectBalanced:
		default:
			add(pre+"selection %q invalid (priority, latency, speed or balanced)", p.Selection)
		}
		if p.ExpectedCountry != "" && !ccRe.MatchString(p.ExpectedCountry) {
			add(pre+"expected_country %q must be a 2-letter code", p.ExpectedCountry)
		}
		switch p.Leak.IPv6 {
		case IPv6Tunnel, IPv6Block, IPv6Off:
		default:
			add(pre+"ipv6 mode %q invalid", p.Leak.IPv6)
		}
		switch p.Leak.WebRTC {
		case WebRTCTrack, WebRTCOff:
		default:
			add(pre+"webrtc mode %q invalid", p.Leak.WebRTC)
		}
		switch p.Leak.ECH {
		case "", ECHDrop, ECHRelay, ECHRoute, ECHPassthrough:
		default:
			add(pre+"ech mode %q invalid (drop, relay, route or passthrough)", p.Leak.ECH)
		}
		if p.Leak.DNSViaTunnel {
			if ip := net.ParseIP(p.Leak.DNSServer); ip == nil || ip.To4() == nil {
				add("%sdns_server must be an IPv4 address when dns_via_tunnel is on", pre)
			}
		}
		switch p.Leak.DNSProtocol {
		case "", DNSUDP:
		case DNSDoT, DNSDoH:
			if p.Leak.DNSViaTunnel && p.Leak.DNSTLSName == "" {
				add("%sdns_tls_name is required for %s (the name on %s's certificate, e.g. dns.quad9.net)", pre, p.Leak.DNSProtocol, p.Leak.DNSServer)
			}
			if p.Leak.DNSProtocol == DNSDoH && !strings.HasPrefix(p.Leak.DNSDoHPath, "/") {
				add("%sdns_doh_path must start with /", pre)
			}
		default:
			add("%sdns_protocol %q invalid (udp, dot or doh)", pre, p.Leak.DNSProtocol)
		}
	}
	c.validateExits(add, way)
	for _, p := range c.Policies {
		pre := "policy " + p.Name + ": "
		if p.ClientTag != 0 {
			switch {
			case !ValidClientTag(p.ClientTag):
				add(pre+"client_tag %d invalid (one of %v)", p.ClientTag, ClientTags)
			case tags[p.ClientTag] != "":
				add(pre+"client_tag %d is already used by policy %s", p.ClientTag, tags[p.ClientTag])
			}
			tags[p.ClientTag] = p.Name
		}
		if !nameRe.MatchString(p.Name) {
			add("policy name %q invalid (1-40 chars: letters, digits, space, _.-+)", p.Name)
		}
		if names[p.Name] {
			add("duplicate policy name %q", p.Name)
		}
		names[p.Name] = true
		if p.ID < 1 || p.ID > s.MaxPolicyID() {
			add(pre+"id %d out of range 1-%d", p.ID, s.MaxPolicyID())
		}
		if ids[p.ID] {
			add(pre+"duplicate id %d", p.ID)
		}
		ids[p.ID] = true
		way(pre, p)
		switch p.DropMode {
		case "", DropReject, DropPretend:
		default:
			add(pre+"drop_mode %q invalid (reject or pretend)", p.DropMode)
		}
		if err := c.checkVersions(p); err != nil && !(err == errTwoTexts && had(tabText, twoTexts(p))) {
			add(pre+"%v", err)
			continue
		}
		own := p.Domains
		var lines []place // of rules in Hiss
		if IsHiss(p.Domains) {
			h := c.carry(p)
			refused := false
			for _, err := range h.errs {
				if had(c.textWith(p, err)) {
					continue
				}
				refused = true
				if err.List == "" || !told[err] { // one of a list for one policy only
					told[err] = true
					add(pre+"%v", err)
				}
			}
			if refused {
				continue
			}
			own, lines = h.domains, h.from // none, if it has a mistake
		}
		for _, le := range compileErrs(own) {
			add(pre+"rule %q: %s", le.Rule, le.Error)
		}
		for i, l := range own {
			if !match.IsRedirect(l) {
				continue
			}
			r, err := match.Parse(l)
			if err != nil || r.Kind != match.CIDR || r.Browser {
				continue
			}
			why := checkRedirect(r)
			if why != "" && lines != nil {
				add(pre+"%v", RuleError{lines[i].list, lines[i].line, why})
			} else if why != "" {
				add(pre+"rule %q: %s", r.Raw, why)
			}
		}
		// share= options name groups that must exist.
		set := match.MustCompile(c.Expand(p).Domains)
		var opts []match.Opts
		for _, sp := range set.Session {
			opts = append(opts, sp.Opts)
		}
		for _, r := range set.Routes {
			for _, a := range r.Branches() {
				opts = append(opts, a.Opts)
			}
		}
		for _, dp := range set.Drop {
			opts = append(opts, dp.Opts)
		}
		for _, o := range opts {
			for _, sh := range o.Share {
				if sh != match.ShareGlobal && !match.ShareDevice(sh) && !groups[sh] {
					add(pre+"share=%s: no device group with that name", sh)
				}
			}
		}
		for _, n := range p.Lists {
			if !lists[n] {
				add(pre+"unknown rule list %q", n)
			}
		}
		for _, cidr := range p.CIDRs {
			if _, _, err := net.ParseCIDR(cidr); err != nil && net.ParseIP(cidr) == nil {
				add(pre+"invalid CIDR %q", cidr)
			}
		}
		inc := map[string]bool{}
		for _, d := range p.Devices {
			inc[d] = true
		}
		for _, d := range append(append([]string(nil), p.Devices...), p.ExcludeDevices...) {
			if strings.HasPrefix(d, "group:") {
				if !groups[strings.TrimPrefix(d, "group:")] {
					add(pre+"unknown group %q", d)
				}
			} else if _, err := NormalizeClient(d); err != nil {
				add(pre+"%v", err)
			}
		}
		for _, d := range p.ExcludeDevices {
			if inc[d] {
				add(pre+"%s is both included and excluded", d)
			}
		}
		if ep := c.Expand(p); !ep.HasDomains() && !ep.HasDrops() && len(ep.ASNs)+len(ep.CIDRs)+len(p.Devices) == 0 && p.ClientTag == 0 {
			add("%sneeds at least one domain, ASN, CIDR, device or drop: rule, or a client tag", pre)
		}
		if p.Leak.Encrypted() && s.DNSForwardPort+p.ID > 65535 {
			add("%sdns_forward_port + policy id exceeds 65535", pre)
		}
	}
	for _, p := range c.Policies {
		for _, ct := range p.ClientTunnels {
			switch {
			case !slices.Contains(p.Tunnels, ct.Tunnel):
				add("policy %s: client_tunnels: %q is not one of its tunnels", p.Name, ct.Tunnel)
			case ct.ID < 1 || ct.ID > s.MaxPolicyID():
				add("policy %s: too many policies and tunnels devices may pick (at most %d together)", p.Name, s.MaxPolicyID())
			case ids[ct.ID]:
				add("policy %s: client_tunnels: id %d is used twice", p.Name, ct.ID)
			}
			ids[ct.ID] = true
		}
	}
	c.validateExperiments(add, had)
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func compileErrs(rules []string) []match.LineError {
	_, errs := match.Compile(rules)
	return errs
}

// AsksExtensions reports whether the policy is on and has extension: rules.
// Only the decide experiment asks for those.
func (p Policy) AsksExtensions() bool {
	return p.Enabled && slices.ContainsFunc(p.Domains, match.IsExtension)
}

// ResolveDevices expands groups into device entries: MAC addresses, IP
// addresses and subnets.
func (c *Config) ResolveDevices(p Policy) []string { return c.resolve(p.Devices) }

// EmptyGroups reports whether the policy is for device groups that have no
// devices, so for nobody (see Runtime). ResolveDevices returns none then, as
// for a policy that is for every device.
func (c *Config) EmptyGroups(p Policy) bool {
	return len(p.Devices) > 0 && len(c.ResolveDevices(p)) == 0
}

// ResolveExcluded expands the policy's excluded devices.
func (c *Config) ResolveExcluded(p Policy) []string { return c.resolve(p.ExcludeDevices) }

func (c *Config) resolve(devices []string) []string {
	var out []string
	for _, d := range devices {
		if strings.HasPrefix(d, "group:") {
			name := strings.TrimPrefix(d, "group:")
			for _, g := range c.Groups {
				if g.Name == name {
					out = append(out, g.MACs...)
				}
			}
			continue
		}
		out = append(out, d)
	}
	return dedup(out)
}

func normalizeRule(s string) string {
	if t := strings.TrimSpace(s); strings.HasPrefix(t, "#") {
		return t // keep comment lines
	}
	return match.Normalize(s)
}

// HasDomains reports whether the policy has at least one domain rule
// (comment lines do not count).
// HasDomains reports whether the policy routes by domain (drop: rules do
// not count: they block, they do not decide what the policy routes).
func (p Policy) HasDomains() bool {
	for _, d := range p.Domains {
		if r := match.StripComment(d); r != "" && !isDrop(r) && !onlyBlocks(r) {
			return true
		}
	}
	return false
}

// HasSessions reports whether the policy has session: rules.
func (p Policy) HasSessions() bool {
	for _, d := range p.Domains {
		r := match.StripComment(d)
		if match.IsRoute(d) || (len(r) >= len("session") && strings.EqualFold(r[:len("session")], "session") && len(r) > 7 && (r[7] == ':' || r[7] == '[')) {
			return true
		}
	}
	return false
}

// HasDrops reports whether the policy has drop: rules.
func (p Policy) HasDrops() bool {
	for _, d := range p.Domains {
		if r := match.StripComment(d); isDrop(r) || onlyBlocks(r) {
			return true
		}
	}
	return false
}

func isDrop(rule string) bool {
	return len(rule) >= len("drop") && strings.EqualFold(rule[:4], "drop") && len(rule) > 4 && (rule[4] == ':' || rule[4] == '[')
}

// DomainRules compiles the policy's domain rules.
//
// The site in front of a redirect: rule counts as a plain rule too: what the
// device still knows of it, or finds while the lookups are not read, goes the
// policy's way.
func (p Policy) DomainRules() *match.Set {
	s := match.MustCompile(p.Domains)
	for _, r := range s.Redirects {
		if r.Kind != match.CIDR {
			s.Include = append(s.Include, r)
		}
	}
	return s
}

// PrivateNets are the destinations that no policy routes.
var PrivateNets = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("::1/128"), netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8"),
}

// Private reports whether no policy routes an address.
func Private(a netip.Addr) bool {
	return slices.ContainsFunc(PrivateNets, func(n netip.Prefix) bool { return n.Contains(a) })
}

// private reports whether some of n is private.
func private(n netip.Prefix) bool { return slices.ContainsFunc(PrivateNets, n.Overlaps) }

// HasDestinations reports whether the policy matches on destination.
func (p Policy) HasDestinations() bool {
	return p.HasDomains() || len(p.ASNs)+len(p.CIDRs) > 0
}

// Scope describes the policy match mode for display.
func (p Policy) Scope() string {
	if len(p.ExcludeDevices) > 0 && len(p.Devices) == 0 && p.HasDestinations() {
		return "destinations, some devices excluded"
	}
	switch {
	case len(p.Devices) > 0 && p.HasDestinations():
		return "devices+destinations"
	case len(p.Devices) > 0:
		return "whole-device"
	default:
		return "destinations"
	}
}

// Load reads the config file, returning defaults if it does not exist.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Default(), nil
	}
	if err != nil {
		return nil, err
	}
	c := Default()
	if err := json.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if c.Version < 4 {
		// Before version 4 conntrack marks used the packet-mark bits.
		c.migratedMask = c.Settings.MarkMask
		if c.Version == 2 && c.Settings.MarkMask == BadMarkMask {
			c.Settings.MarkMask = DefaultMarkMask
		}
	}
	if c.Version < 5 && strings.TrimSpace(c.Settings.LANInterfaces) == "br+" {
		// The old default: VPN server clients join the LAN.
		c.Settings.LANInterfaces = DefaultLANInterfaces
	}
	if c.Version < CurrentVersion {
		c.Version = CurrentVersion
	}
	if !c.MITM.QuotedSites && len(c.MITM.SiteRules) > 0 {
		c.MITM.SiteRules, c.MITM.QuotedSites = UpgradeSites(c.MITM.SiteRules), true
	}
	c.upgradeStars()
	c.shareSites()
	c.ApplyDefaults()
	return c, nil
}

// Save atomically writes the config file.
func Save(path string, c *Config) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := site.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return system.WriteFile(path, b, 0o600)
}

func mapStr(in []string, f func(string) string) []string {
	out := make([]string, 0, len(in)) // never nil
	for _, s := range in {
		if v := f(s); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func dedup(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func dedupInt(in []int) []int {
	out := in[:0]
	for i, v := range in {
		if i == 0 || v != in[i-1] {
			out = append(out, v)
		}
	}
	return out
}
