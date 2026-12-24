package config

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"

	"github.com/irisariuan/snake-core/shared/snakeyserve"

	"github.com/irisariuan/snake/internal/openvpn"
	"github.com/irisariuan/snake/internal/snakey"
	"github.com/irisariuan/snake/internal/wireguard"
)

// snake's own tunnels are saved configurations: a tunnel runs only while
// an enabled policy lists it (as its main tunnel or a failover backup).

// WireGuard is a WireGuard tunnel snake creates and runs itself, from a
// wg-quick style .conf file. Policies use it by ID like a firmware client.
type WireGuard struct {
	ID      string `json:"id"`   // wgx1 ... wgx20, also the interface name
	Name    string `json:"name"` // label shown in the web UI
	Enabled bool   `json:"enabled"`
	Conf    string `json:"conf"` // [Interface] and [Peer] sections
}

// OpenVPN is an OpenVPN client snake runs itself, from an .ovpn file with
// its certificates inline.
type OpenVPN struct {
	ID       string `json:"id"`   // ovx1 ... ovx20, also the interface name
	Name     string `json:"name"` // label shown in the web UI
	Enabled  bool   `json:"enabled"`
	Conf     string `json:"conf"`
	Username string `json:"username"` // for servers that use auth-user-pass
	Password string `json:"password"`
}

// Snakey is an outbound snakey tunnel snake runs itself: the router is a
// device of someone's snakey server.
type Snakey struct {
	ID      string `json:"id"`   // skx1 ... skx4, also the interface name
	Name    string `json:"name"` // label shown in the web UI
	Enabled bool   `json:"enabled"`
	// Conf is the tunnel's configuration (JSON, see snakey.Conf). A
	// server's invite line entered here is turned into one when saved:
	// the router makes its own key pair, whose pin the server's owner
	// must allow.
	Conf string `json:"conf"`
}

// SnakeyDevice is a device allowed to connect to the inbound server.
type SnakeyDevice struct {
	Name string `json:"name"`
	// Pin is the pin of the device's key, as the device shows it.
	Pin string `json:"pin"`
	// Address is the device's tunnel address; empty takes the next free one.
	Address string `json:"address"`
	// MambaKey is the device's Mamba public key, as the device shows it.
	// Empty keeps the device off Mamba.
	MambaKey string `json:"mamba_key,omitempty"`
	// Passes lets the device hand out passes: short-lived access to this
	// server for another device (for example, another router giving
	// its snake apps a direct way in). Off by default.
	Passes bool `json:"passes,omitempty"`
}

// What devices of the inbound snakey server send through the tunnel.
const (
	SnakeyDNSRouter = "router"
	SnakeyDNSCustom = "custom"
	SnakeyDNSNone   = "none"

	SnakeyReachAll = "all" // everything: the device's Internet traffic leaves from home
	SnakeyReachLAN = "lan" // only the home network

	// SnakeyHomeNone, alone in HomeNetworks, lets no home network open
	// connections to the server's devices.
	SnakeyHomeNone = "none"
)

// Defaults of the inbound snakey server.
const (
	DefaultSnakeyPort    = 4443
	DefaultMambaPort     = 7443 // as the snakey program's setup
	DefaultCobraPort     = 7443 // TCP; as the snakey program's setup
	DefaultSnakeyNetwork = "10.99.0.1/24"
)

// SnakeyServer is the inbound snakey server: devices outside connect to
// the router with it and are then clients of the router, like those of
// its VPN servers.
type SnakeyServer struct {
	Enabled bool `json:"enabled"`
	// Host is the name or address devices dial, written into invites.
	// Empty uses the router's DDNS name.
	Host string `json:"host"`
	// Port is the UDP port of Viper (HTTP/3) and, with WS, also the TCP
	// port of Boa (the WebSocket fallback). NoViper turns Viper off.
	Port    int  `json:"port"`
	NoViper bool `json:"no_viper,omitempty"`
	WS      bool `json:"ws"`
	// Mamba turns on Mamba (Noise over plain UDP) on MambaPort.
	Mamba     bool `json:"mamba,omitempty"`
	MambaPort int  `json:"mamba_port,omitempty"`
	// MambaNoOffload turns off UDP offload (GSO/GRO) on Mamba, which is
	// on by default: about 20% less speed, slightly lower delay under
	// load.
	MambaNoOffload bool `json:"mamba_no_offload,omitempty"`
	// Cobra turns on Cobra (Noise over plain TCP, several connections
	// per device) on TCP port CobraPort. It uses the Mamba keys.
	Cobra     bool `json:"cobra,omitempty"`
	CobraPort int  `json:"cobra_port,omitempty"`
	// Passthrough makes Mamba and Cobra encrypt only the headers of
	// packets whose payload is already encrypted (TLS, QUIC): less CPU,
	// but those bytes look the same inside the tunnel as after it. Off
	// by default.
	Passthrough bool `json:"passthrough,omitempty"`
	// Network is the router's own tunnel address with the tunnel
	// network's prefix length.
	Network string `json:"network"`
	Reach   string `json:"reach"`
	// HomeNetworks are the home networks (bridge interfaces, e.g. br0,
	// br52) whose devices may open connections to connected devices.
	// Empty: the main network only. SnakeyHomeNone alone: none. It does
	// not limit what connected devices themselves reach.
	HomeNetworks []string `json:"home_networks,omitempty"`
	// DNSMode says which resolver connected devices are told to use:
	// "router" (the router itself, at its tunnel address; the default),
	// "custom" (the DNS list) or "none" (devices keep their own).
	DNSMode string `json:"dns_mode"`
	// DNS are the resolvers for DNSMode "custom".
	DNS []string `json:"dns"`
	MTU int      `json:"mtu,omitempty"`
	// Congestion is the congestion control for what the router sends to
	// devices on the fast path: "" (none, the default) or "bbr".
	Congestion string `json:"congestion,omitempty"`
	// Cert, Key, KnockKey and WSPath are made when the server is first
	// enabled. Changing them cuts every device off until it gets a new
	// invite.
	Cert     string `json:"cert,omitempty"`
	Key      string `json:"key,omitempty"`
	KnockKey string `json:"knock_key,omitempty"`
	WSPath   string `json:"ws_path,omitempty"`
	// MambaKey is the server's Mamba private key (Mamba and Cobra), made
	// when either is first turned on; a new invite makes a new one.
	MambaKey string         `json:"mamba_key,omitempty"`
	Devices  []SnakeyDevice `json:"devices"`
}

// RouterDNS tells whether the router's own DNS server must answer on the
// server's tunnel interface.
func (s SnakeyServer) RouterDNS() bool {
	return s.Enabled && s.DNSMode == SnakeyDNSRouter
}

// Prefix returns the server's tunnel address and network.
func (s SnakeyServer) Prefix() (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(s.Network)
	return p, err == nil
}

// HomeIfaces returns the bridge interfaces whose devices may open
// connections to connected devices; main is the main network's bridge.
func (s SnakeyServer) HomeIfaces(main string) []string {
	if len(s.HomeNetworks) == 0 {
		return []string{main}
	}
	if s.HomeNetworks[0] == SnakeyHomeNone {
		return nil
	}
	return s.HomeNetworks
}

// Conf returns what the server runs with. lan are the home networks
// devices reach when Reach is "lan".
func (s SnakeyServer) Conf(lan []netip.Prefix) (*snakey.ServerConf, error) {
	c := &snakey.ServerConf{
		Self: "the router", Iface: SnakeyServerIface, Cert: s.Cert, Key: s.Key, KnockKey: s.KnockKey,
		Port: s.Port, NoViper: s.NoViper, WS: s.WS, WSPath: s.WSPath, MTU: s.MTU, Congestion: s.Congestion,
		Passthrough: s.Passthrough,
	}
	if s.Mamba {
		c.MambaPort, c.MambaKey, c.MambaNoOffload = s.MambaPort, s.MambaKey, s.MambaNoOffload
	}
	if s.Cobra {
		c.CobraPort, c.MambaKey = s.CobraPort, s.MambaKey
	}
	var err error
	if c.Address, err = netip.ParsePrefix(s.Network); err != nil {
		return nil, errString("the tunnel network must look like " + DefaultSnakeyNetwork)
	}
	if s.Reach == SnakeyReachLAN {
		c.Routes = append([]netip.Prefix{c.Address.Masked()}, lan...)
	} else {
		c.Routes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	}
	switch s.DNSMode {
	case SnakeyDNSRouter:
		c.DNS = []netip.Addr{c.Address.Addr()}
	case SnakeyDNSCustom:
		for _, d := range s.DNS {
			a, err := netip.ParseAddr(d)
			if err != nil || !a.Is4() {
				return nil, errString("DNS server " + d + " is not an IPv4 address")
			}
			c.DNS = append(c.DNS, a)
		}
		if len(c.DNS) == 0 {
			return nil, errString("enter at least one DNS server for devices, or choose another DNS option")
		}
	case SnakeyDNSNone:
	default:
		return nil, errString("unknown DNS option " + s.DNSMode)
	}
	// A DNS server devices are told to use must be reachable through the
	// tunnel: the server only carries what its routes cover.
	for _, a := range c.DNS {
		covered := false
		for _, r := range c.Routes {
			covered = covered || r.Contains(a)
		}
		if !covered {
			c.Routes = append(c.Routes, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	for _, d := range s.Devices {
		a, err := netip.ParseAddr(d.Address)
		if err != nil {
			return nil, errString("device " + d.Name + ": no valid address")
		}
		c.Devices = append(c.Devices, snakey.ServerDevice{Name: d.Name, Pin: d.Pin, Address: a, MambaKey: d.MambaKey, MayIssue: d.Passes})
	}
	return c, nil
}

// SnakeyTunnel returns snake's outbound snakey tunnel with this id.
func (c *Config) SnakeyTunnel(id string) (Snakey, bool) {
	for _, k := range c.Snakey {
		if k.ID == id {
			return k, true
		}
	}
	return Snakey{}, false
}

// WireGuardTunnel returns snake's own WireGuard tunnel with this id.
func (c *Config) WireGuardTunnel(id string) (WireGuard, bool) {
	for _, w := range c.WireGuard {
		if w.ID == id {
			return w, true
		}
	}
	return WireGuard{}, false
}

// OpenVPNTunnel returns snake's own OpenVPN client with this id.
func (c *Config) OpenVPNTunnel(id string) (OpenVPN, bool) {
	for _, o := range c.OpenVPN {
		if o.ID == id {
			return o, true
		}
	}
	return OpenVPN{}, false
}

// TunnelLabel is a tunnel's display name: "wgx1 (Tokyo)" for a named
// snake tunnel, the plain name otherwise.
func (c *Config) TunnelLabel(t string) string {
	name := ""
	if w, ok := c.WireGuardTunnel(t); ok {
		name = w.Name
	} else if o, ok := c.OpenVPNTunnel(t); ok {
		name = o.Name
	} else if k, ok := c.SnakeyTunnel(t); ok {
		name = k.Name
	}
	if name != "" {
		return t + " (" + name + ")"
	}
	return t
}

// normalizeSnakeTunnels assigns free slots to new tunnels and tidies input.
func (c *Config) normalizeSnakeTunnels() {
	if c.WireGuard == nil {
		c.WireGuard = []WireGuard{}
	}
	if c.OpenVPN == nil {
		c.OpenVPN = []OpenVPN{}
	}
	wg := make([]*string, len(c.WireGuard))
	for i := range c.WireGuard {
		w := &c.WireGuard[i]
		w.Name = strings.TrimSpace(w.Name)
		w.Conf = tidyConf(w.Conf)
		wg[i] = &w.ID
	}
	assignSlots(wg, WireGuardName, MaxWireGuard)
	ov := make([]*string, len(c.OpenVPN))
	for i := range c.OpenVPN {
		o := &c.OpenVPN[i]
		o.Name = strings.TrimSpace(o.Name)
		o.Conf = tidyConf(o.Conf)
		o.Username = strings.TrimSpace(o.Username)
		ov[i] = &o.ID
	}
	assignSlots(ov, OpenVPNName, MaxOpenVPN)
	if c.Snakey == nil {
		c.Snakey = []Snakey{}
	}
	sk := make([]*string, len(c.Snakey))
	for i := range c.Snakey {
		k := &c.Snakey[i]
		k.Name = strings.TrimSpace(k.Name)
		k.Conf = strings.TrimSpace(k.Conf) + "\n"
		if snakey.IsInvite(k.Conf) {
			// The router's key pair is made here, once: what is saved
			// is the configuration, not the invite. A bad invite stays
			// as typed and Validate reports it.
			label := k.Name
			if label == "" || !nameRe.MatchString(label) {
				label = "router"
			}
			if conf, err := snakey.Import(k.Conf, label); err == nil {
				k.Conf = conf.Text()
			}
		}
		sk[i] = &k.ID
	}
	assignSlots(sk, SnakeyName, MaxSnakey)
	c.normalizeSnakeyServer()
}

func (c *Config) normalizeSnakeyServer() {
	s := &c.SnakeyServer
	s.Host = strings.TrimSpace(s.Host)
	s.Network = strings.TrimSpace(s.Network)
	if s.Devices == nil {
		s.Devices = []SnakeyDevice{}
	}
	if s.DNS == nil {
		s.DNS = []string{}
	}
	s.DNS = dedup(mapStr(s.DNS, strings.TrimSpace))
	s.HomeNetworks = dedup(mapStr(s.HomeNetworks, strings.TrimSpace))
	sort.Strings(s.HomeNetworks)
	if len(s.HomeNetworks) == 0 {
		s.HomeNetworks = nil
	}
	if s.DNSMode == "" {
		// A list from before the option existed keeps its meaning.
		s.DNSMode = SnakeyDNSRouter
		if len(s.DNS) > 0 {
			s.DNSMode = SnakeyDNSCustom
		}
	}
	for i := range s.Devices {
		d := &s.Devices[i]
		d.Name, d.Pin, d.Address = strings.TrimSpace(d.Name), strings.TrimSpace(d.Pin), strings.TrimSpace(d.Address)
		d.MambaKey = strings.TrimSpace(d.MambaKey)
	}
	if !s.Enabled {
		return
	}
	if s.Port == 0 || (s.NoViper && !s.WS && (s.Port < 1 || s.Port > 65535)) {
		// Neither Viper nor Boa: nothing uses it, and the page hides it.
		s.Port = DefaultSnakeyPort
	}
	if s.Network == "" {
		s.Network = DefaultSnakeyNetwork
	}
	if s.Reach == "" {
		s.Reach = SnakeyReachAll
	}
	if s.Cert == "" || s.Key == "" {
		if cert, key, _, err := snakey.NewIdentity("router"); err == nil {
			s.Cert, s.Key = cert, key
		}
	}
	if s.KnockKey == "" {
		s.KnockKey, _ = snakey.NewKnockKey()
	}
	if s.WSPath == "" {
		s.WSPath, _ = snakey.NewWSPath()
	}
	if s.MambaPort == 0 {
		s.MambaPort = DefaultMambaPort
	}
	if s.CobraPort == 0 {
		s.CobraPort = DefaultCobraPort
	}
	if (s.Mamba || s.Cobra) && s.MambaKey == "" {
		s.MambaKey, _ = snakey.NewMambaKey()
	}
	if gw, ok := s.Prefix(); ok {
		c.moveSnakeyDevices(gw)
		var used []netip.Addr
		for _, d := range s.Devices {
			if a, err := netip.ParseAddr(d.Address); err == nil {
				used = append(used, a)
			}
		}
		for i := range s.Devices {
			if s.Devices[i].Address != "" {
				continue
			}
			if a, err := snakey.NextAddress(gw, used); err == nil {
				s.Devices[i].Address = a.String()
				used = append(used, a)
			}
		}
	}
	// Connected devices are clients of the router: policies select them
	// by address on the server's interface.
	covered := false
	for _, p := range c.Settings.ClientInterfaces() {
		covered = covered || p == SnakeyServerIface || (strings.HasSuffix(p, "+") && strings.HasPrefix(SnakeyServerIface, strings.TrimSuffix(p, "+")))
	}
	if !covered {
		base := strings.TrimSpace(c.Settings.LANInterfaces)
		if base == "" {
			base = DefaultLANInterfaces
		}
		c.Settings.LANInterfaces = base + " " + SnakeyServerIface
	}
}

// moveSnakeyDevices follows a change of the server's network: a device
// whose address is no longer inside it gets the address with the same
// host number in the new network (10.99.0.7 becomes 10.97.0.7), or, where
// that is not free, no address, so that the next free one is given. What
// names a moved device by its address (policies, groups, device names)
// follows it.
func (c *Config) moveSnakeyDevices(gw netip.Prefix) {
	s := &c.SnakeyServer
	network := gw.Masked()
	if !network.Addr().Is4() {
		return
	}
	taken := map[netip.Addr]bool{gw.Addr(): true, network.Addr(): true}
	var move []int
	for i, d := range s.Devices {
		a, err := netip.ParseAddr(d.Address)
		if err != nil {
			continue
		}
		if a.Is4() && !network.Contains(a) {
			move = append(move, i)
		} else {
			taken[a] = true
		}
	}
	if len(move) == 0 {
		return
	}
	base := network.Addr().As4()
	hostBits := 32 - network.Bits()
	moved := map[string]string{}
	for _, i := range move {
		old, _ := netip.ParseAddr(s.Devices[i].Address)
		o := old.As4()
		host := (uint32(o[0])<<24 | uint32(o[1])<<16 | uint32(o[2])<<8 | uint32(o[3])) & (1<<hostBits - 1)
		n := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3]) | host
		a := netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
		if taken[a] || host == 1<<hostBits-1 {
			// Not free, or the broadcast address: the next free one.
			used := make([]netip.Addr, 0, len(taken))
			for t := range taken {
				used = append(used, t)
			}
			var err error
			if a, err = snakey.NextAddress(gw, used); err != nil {
				continue // no room: Validate says so
			}
		}
		taken[a] = true
		moved[old.String()] = a.String()
		s.Devices[i].Address = a.String()
	}
	follow := func(list []string) {
		for i, v := range list {
			if n, ok := moved[strings.TrimSpace(v)]; ok {
				list[i] = n
			}
		}
	}
	for i := range c.Policies {
		follow(c.Policies[i].Devices)
		follow(c.Policies[i].ExcludeDevices)
	}
	for i := range c.Groups {
		follow(c.Groups[i].MACs)
	}
	for i := range c.Devices {
		if n, ok := moved[strings.TrimSpace(c.Devices[i].MAC)]; ok {
			c.Devices[i].MAC = n
		}
	}
}

func tidyConf(s string) string {
	return strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n")) + "\n"
}

// assignSlots gives each empty id the lowest free slot. Ids beyond the
// last slot stay empty and Validate reports them.
func assignSlots(ids []*string, name func(int) string, max int) {
	used := map[string]bool{}
	for _, id := range ids {
		*id = strings.ToLower(strings.TrimSpace(*id))
		if *id != "" {
			used[*id] = true
		}
	}
	next := 1
	for _, id := range ids {
		if *id != "" {
			continue
		}
		for next <= max && used[name(next)] {
			next++
		}
		if next > max {
			continue
		}
		*id = name(next)
		used[*id] = true
	}
}

// validateSnakeTunnels checks snake's own tunnels and returns their ids.
func (c *Config) validateSnakeTunnels(add func(string, ...any)) map[string]bool {
	s := c.Settings
	ids := map[string]bool{}
	check := func(kind, id, name string, max int, slot func(string) int, parse func() error) {
		pre := kind + " " + id + ": "
		switch {
		case id == "":
			add("at most %d %s tunnels", max, kind)
			return
		case slot(id) == 0:
			add("%s tunnel id %q invalid", kind, id)
			return
		case ids[id]:
			add("duplicate %s tunnel %q", kind, id)
		}
		ids[id] = true
		if name != "" && !nameRe.MatchString(name) {
			add(pre+"name %q invalid (1-40 chars: letters, digits, space, _.-+)", name)
		}
		if err := parse(); err != nil {
			add(pre+"%v", err)
		}
		if s.probeValue(TunnelIndex(id)) <= uint32(s.MaxPolicyID()) {
			add(pre+"mark_mask has too few bits for snake's own tunnels; use 0x%08x", DefaultMarkMask)
		}
	}
	for _, w := range c.WireGuard {
		check("WireGuard", w.ID, w.Name, MaxWireGuard, WireGuardSlot, func() error { _, err := wireguard.Parse(w.Conf); return err })
	}
	for _, o := range c.OpenVPN {
		check("OpenVPN", o.ID, o.Name, MaxOpenVPN, OpenVPNSlot, func() error {
			if strings.ContainsAny(o.Username+o.Password, "\n\r") {
				return errString("username and password must be single lines")
			}
			pc, err := openvpn.Parse(o.Conf)
			if err == nil && pc.NeedsAuth && o.Username == "" {
				return errString("the server asks for a username and password (auth-user-pass): enter them")
			}
			return err
		})
	}
	for _, k := range c.Snakey {
		check("snakey", k.ID, k.Name, MaxSnakey, SnakeySlot, func() error { _, err := snakey.Parse(k.Conf); return err })
	}
	if sv := c.SnakeyServer; sv.Enabled {
		if sv.Reach != SnakeyReachAll && sv.Reach != SnakeyReachLAN {
			add("snakey server: reach must be %q or %q", SnakeyReachAll, SnakeyReachLAN)
		}
		for _, n := range sv.HomeNetworks {
			switch {
			case n == SnakeyHomeNone:
				if len(sv.HomeNetworks) > 1 {
					add("snakey server: home_networks: %q stands alone", SnakeyHomeNone)
				}
			case !homeNetwork(n, c.Settings.ClientInterfaces()):
				add("snakey server: home_networks: %q is not the interface of a home network (a bridge like br0, or one of the client interfaces that is not a VPN server's)", n)
			}
		}
		if sv.Host != "" && strings.ContainsAny(sv.Host, " /:@") && !strings.Contains(sv.Host, "::") {
			add("snakey server: host %q must be a plain name or address, without a port", sv.Host)
		}
		for _, d := range sv.Devices {
			if !nameRe.MatchString(d.Name) {
				add("snakey server: device name %q invalid (1-40 chars: letters, digits, space, _.-+)", d.Name)
			}
		}
		own := []int{s.APIPort, s.APIPort + 1, s.SNIProxyPort, s.SinkPort(), s.PortalPort(), s.PortalPort() + 1}
		if c.SendsBrowsersOn() {
			own = append(own, s.SenderPort())
		}
		for _, p := range own {
			if sv.WS && sv.Port == p {
				add("snakey server: port %d is used by snake itself", sv.Port)
			}
		}
		if conf, err := sv.Conf(nil); err != nil {
			add("snakey server: %v", err)
		} else if err := conf.Check(); err != nil {
			if errors.Is(err, snakeyserve.ErrNoProtocol) { // which names Krait too: not offered here
				err = errString("turn on at least one protocol: Viper, Boa, Mamba or Cobra")
			}
			add("snakey server: %v", err)
		}
	}
	return ids
}

// homeNetwork reports whether n can be chosen as a home network of the
// snakey server: one interface (no pattern), a bridge by its name or an
// Ethernet-like interface among the client interfaces. Never a routed one
// (a VPN server's, the snakey server's own), and never an interface snake
// does not treat as a client's (WAN, loopback).
func homeNetwork(n string, clients []string) bool {
	if !validIfname(n) || !L2Interface(n) {
		return false
	}
	if strings.HasPrefix(n, "br") {
		return true
	}
	for _, p := range clients {
		if p == n || (strings.HasSuffix(p, "+") && strings.HasPrefix(n, strings.TrimSuffix(p, "+"))) {
			return true
		}
	}
	return false
}

type errString string

func (e errString) Error() string { return string(e) }

// SnakeyDeviceName is name in the characters a device's name may have
// (nameRe): "Ann's Büro-Mac" becomes "Anns Buro-Mac". "device" when nothing
// is left of it. The web page does the same (deviceName in snakeycode.js).
func SnakeyDeviceName(name string) string {
	var b strings.Builder
	for _, r := range norm.NFKD.String(name) {
		switch {
		case r == '\'' || r == '’' || unicode.Is(unicode.Mn, r):
		case r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("_.-+", r)):
			b.WriteRune(r)
		default:
			b.WriteByte(' ')
		}
	}
	name = strings.Join(strings.Fields(b.String()), " ")
	if len(name) > 40 {
		name = strings.TrimSpace(name[:40])
	}
	if name == "" {
		return "device"
	}
	return name
}

// FreeSnakeyDeviceName is name as SnakeyDeviceName writes it, or the first
// of name-2, name-3, … that no device of the inbound server uses yet.
func (s *SnakeyServer) FreeSnakeyDeviceName(name string) string {
	name = SnakeyDeviceName(name)
	taken := func(n string) bool {
		for _, d := range s.Devices {
			if d.Name == n {
				return true
			}
		}
		return false
	}
	if !taken(name) {
		return name
	}
	for i := 2; ; i++ {
		n := fmt.Sprintf("%s-%d", name, i)
		if len(n) > 40 {
			n = fmt.Sprintf("device-%d", i)
		}
		if !taken(n) {
			return n
		}
	}
}
