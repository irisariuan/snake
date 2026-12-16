// Package snakey runs snakey tunnels (github.com/irisariuan/snakey-protocol)
// inside the snake daemon: outbound ones a policy routes through like a
// WireGuard or OpenVPN tunnel (the router is a snakey device), and one
// inbound server that devices connect to from outside (the router is the
// snakey server).
//
// Unlike WireGuard interfaces and OpenVPN clients, these tunnels live in
// the daemon's process: they reconnect when the daemon restarts.
package snakey

import (
	"cmp"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/cdn"
	"github.com/irisariuan/snakey-protocol/snakey/cobra"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
	"github.com/irisariuan/snakey-protocol/snakey/transport"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// Conf is an outbound tunnel's configuration, kept as JSON text in the
// tunnel's conf field. It is the snakey program's client config with this
// router's key pair inside instead of in files beside it (the same text
// the snake client app keeps).
type Conf struct {
	// Name is the label of this router's key.
	Name string `json:"name"`
	// Pin identifies this router's key. The server must allow it
	// (`snakey device add`) before the tunnel connects.
	Pin string `json:"pin"`
	// Cert and Key are this router's key pair, PEM encoded.
	Cert string `json:"cert"`
	Key  string `json:"key"`
	// ServerPin is the only server key accepted.
	ServerPin string `json:"server_pin"`
	// Transports is the order to try. Each protocol has a config name
	// and a snake name, and either works: "mamba", "quic" or "viper",
	// "ws" or "boa", "cobra". Empty means every configured one, in the
	// order Mamba, Cobra, Viper, Boa (as the snakey program).
	Transports []string `json:"transports,omitempty"`
	QUIC       *QUIC    `json:"quic,omitempty"`
	WS         *WS      `json:"ws,omitempty"`
	Mamba      *Mamba   `json:"mamba,omitempty"`
	Cobra      *Cobra   `json:"cobra,omitempty"`
	// Passthrough makes Mamba and Cobra encrypt only the headers of
	// packets whose payload is already encrypted (TLS after its
	// handshake, QUIC). Off by default: those bytes then look the same
	// inside the tunnel as after it.
	Passthrough bool `json:"passthrough,omitempty"`
	// MTU must match the server's. 0 means the protocol's default.
	MTU int `json:"mtu,omitempty"`
	// Congestion is the congestion control for what this router sends
	// on the fast path: "" or "none" (the default, like WireGuard) or
	// "bbr".
	Congestion string `json:"congestion,omitempty"`
}

// QUIC is the fast path: HTTP/3 with CONNECT-IP on UDP.
type QUIC struct {
	Addr       string `json:"addr"`
	ServerName string `json:"server_name,omitempty"`
	KnockKey   string `json:"knock_key"`
}

// Mamba is Noise over plain UDP.
type Mamba struct {
	Addr string `json:"addr"`
	// ServerKey is the server's Mamba public key.
	ServerKey string `json:"server_key"`
	// Key is this router's Mamba private key.
	Key string `json:"key"`
	// Public is Key's public half, kept for display: the server's owner
	// adds it next to the router's pin.
	Public string `json:"public,omitempty"`
	// NoOffload turns off UDP offload (the kernel joining and splitting
	// datagrams: GSO and GRO). On by default where the kernel has it.
	NoOffload bool `json:"no_offload,omitempty"`
}

// Cobra is Noise over plain TCP, on several TCP connections at once. It
// uses the Mamba keys: those of the mamba block unless set here.
type Cobra struct {
	Addr      string `json:"addr"`
	ServerKey string `json:"server_key,omitempty"`
	Key       string `json:"key,omitempty"`
	Public    string `json:"public,omitempty"`
	// Lanes is how many TCP connections to use (0 = 4).
	Lanes int `json:"lanes,omitempty"`
}

// The protocols, by config name. Viper is HTTP/3 with CONNECT-IP over
// QUIC, Boa a WebSocket over TLS (TCP), Mamba Noise over plain UDP, Cobra
// Noise over plain TCP.
const (
	Viper    = "quic"
	Boa      = "ws"
	MambaUDP = "mamba"
	CobraTCP = "cobra"
)

// DefaultOrder is the order tried when a configuration names none.
var DefaultOrder = []string{MambaUDP, CobraTCP, Viper, Boa}

// TransportName turns a protocol's snake name into its config name:
// "Viper" is "quic", "Boa" is "ws". Other names come back lower case.
func TransportName(s string) string {
	switch s = strings.ToLower(strings.TrimSpace(s)); s {
	case "viper":
		return Viper
	case "boa":
		return Boa
	}
	return s
}

// ProtocolName is the snake name of a transport: Viper, Boa or Mamba.
func ProtocolName(transportName string) string { return transport.ProtocolName(transportName) }

// WS is the WebSocket transport over TCP.
type WS struct {
	URL string `json:"url"`
	// PinOuter checks the outer TLS against the server pin instead of
	// the public certificate authorities (a server without a CDN).
	PinOuter bool `json:"pin_outer,omitempty"`
}

// InvitePrefix starts an invite: the line a snakey server prints for its
// devices (cmd/snakey/setup.go in snakey-protocol). It names the server,
// holds no private key and is the same for every device.
const InvitePrefix = "snakey-invite:"

// Invite is the content of an invite line.
type Invite struct {
	Version   int    `json:"v"`
	ServerPin string `json:"server_pin"`
	KnockKey  string `json:"knock_key,omitempty"`
	// MambaKey is the server's Mamba public key.
	MambaKey  string    `json:"mamba_key,omitempty"`
	Endpoints Endpoints `json:"endpoints"`
}

// Endpoints says how devices reach a server.
type Endpoints struct {
	QUICAddr  string   `json:"quic_addr,omitempty"`
	MambaAddr string   `json:"mamba_addr,omitempty"`
	CobraAddr string   `json:"cobra_addr,omitempty"`
	WSURL     string   `json:"ws_url,omitempty"`
	PinOuter  bool     `json:"pin_outer,omitempty"`
	Order     []string `json:"order"`
}

// String is the invite as one line to copy.
func (i Invite) String() string {
	b, _ := json.Marshal(i)
	return InvitePrefix + base64.RawURLEncoding.EncodeToString(b)
}

// IsInvite reports whether text looks like a snakey invite.
func IsInvite(text string) bool {
	return strings.HasPrefix(strings.TrimSpace(text), InvitePrefix)
}

// ParseInvite reads an invite line.
func ParseInvite(line string) (Invite, error) {
	var inv Invite
	rest, ok := strings.CutPrefix(strings.TrimSpace(line), InvitePrefix)
	if !ok {
		return inv, errors.New("an invite starts with " + InvitePrefix)
	}
	raw, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil || json.Unmarshal(raw, &inv) != nil {
		return inv, errors.New("the invite is damaged; copy the whole line")
	}
	if inv.Version != 1 {
		return inv, fmt.Errorf("this invite is version %d; snake understands version 1", inv.Version)
	}
	return inv, nil
}

// Import turns a server's invite into a tunnel configuration: it makes
// this router's key pair (the private key never leaves the router). The
// result's Pin is what the server's owner must allow.
func Import(inviteLine, name string) (*Conf, error) {
	return importWith(inviteLine, name, nil)
}

// importWith is Import with keys made earlier (pairing sends their public
// halves before the invite arrives); nil makes new ones.
func importWith(inviteLine, name string, keys *deviceKeys) (*Conf, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "router"
	}
	inv, err := ParseInvite(inviteLine)
	if err != nil {
		return nil, err
	}
	c := &Conf{Name: name, ServerPin: inv.ServerPin}
	if inv.Endpoints.QUICAddr != "" {
		c.QUIC = &QUIC{Addr: inv.Endpoints.QUICAddr, KnockKey: inv.KnockKey}
	}
	if inv.Endpoints.WSURL != "" {
		c.WS = &WS{URL: inv.Endpoints.WSURL, PinOuter: inv.Endpoints.PinOuter}
	}
	if inv.Endpoints.MambaAddr != "" || inv.Endpoints.CobraAddr != "" {
		// This router's own Mamba key pair (Cobra uses it too); its
		// public half is what the server's owner adds next to the pin.
		priv, pub, err := mamba.GenerateKey()
		if keys != nil {
			priv, err = keys.mambaPriv, nil
			pub, _ = mamba.PublicKey(priv)
		}
		if err != nil {
			return nil, err
		}
		if inv.Endpoints.MambaAddr != "" {
			c.Mamba = &Mamba{Addr: inv.Endpoints.MambaAddr, ServerKey: inv.MambaKey, Key: priv.String(), Public: pub.String()}
		}
		if inv.Endpoints.CobraAddr != "" {
			c.Cobra = &Cobra{Addr: inv.Endpoints.CobraAddr}
			if c.Mamba == nil {
				c.Cobra.ServerKey, c.Cobra.Key, c.Cobra.Public = inv.MambaKey, priv.String(), pub.String()
			}
		}
	}
	// The server's preferred order, kept to what the invite offers.
	for _, t := range inv.Endpoints.Order {
		if t = TransportName(t); c.has(t) && !slices.Contains(c.Transports, t) {
			c.Transports = append(c.Transports, t)
		}
	}
	if keys != nil {
		c.Cert, c.Key, c.Pin = keys.cert, keys.key, keys.pin
	} else {
		certPEM, keyPEM, pin, err := auth.GenerateIdentity(name)
		if err != nil {
			return nil, err
		}
		c.Cert, c.Key, c.Pin = string(certPEM), string(keyPEM), pin
	}
	if _, _, err := c.build(); err != nil {
		return nil, err
	}
	return c, nil
}

// ApplyInvite brings the configuration's server details up to a newer
// invite from the same server: its pin, and the address and keys of each
// protocol it offers. Protocols it no longer offers are dropped; new ones
// are added where this router can use them (Mamba and Cobra need this
// router's Mamba key, which the server must already know). The router's
// own keys and choices stay. It reports whether anything changed.
func (c *Conf) ApplyInvite(inv Invite) bool {
	before := c.Text()
	ep := inv.Endpoints
	c.ServerPin = inv.ServerPin
	if ep.QUICAddr != "" {
		q := QUIC{}
		if c.QUIC != nil {
			q = *c.QUIC
		}
		q.Addr, q.KnockKey = ep.QUICAddr, inv.KnockKey
		c.QUIC = &q
	} else {
		c.QUIC = nil
	}
	if ep.WSURL != "" {
		w := WS{}
		if c.WS != nil {
			w = *c.WS
		}
		w.URL, w.PinOuter = ep.WSURL, ep.PinOuter
		c.WS = &w
	} else {
		c.WS = nil
	}
	key, pub := "", ""
	switch {
	case c.Mamba != nil:
		key, pub = c.Mamba.Key, c.Mamba.Public
	case c.Cobra != nil:
		key, pub = c.Cobra.Key, c.Cobra.Public
	}
	if ep.MambaAddr != "" && key != "" && inv.MambaKey != "" {
		m := Mamba{}
		if c.Mamba != nil {
			m = *c.Mamba
		}
		m.Addr, m.ServerKey, m.Key, m.Public = ep.MambaAddr, inv.MambaKey, key, pub
		c.Mamba = &m
	} else {
		c.Mamba = nil
	}
	if ep.CobraAddr != "" && key != "" && inv.MambaKey != "" {
		k := Cobra{}
		if c.Cobra != nil {
			k = *c.Cobra
		}
		k.Addr = ep.CobraAddr
		k.ServerKey, k.Key, k.Public = "", "", ""
		if c.Mamba == nil {
			k.ServerKey, k.Key, k.Public = inv.MambaKey, key, pub
		}
		c.Cobra = &k
	} else {
		c.Cobra = nil
	}
	if len(c.Transports) > 0 {
		var keep []string
		for _, t := range c.Transports {
			if c.has(TransportName(t)) {
				keep = append(keep, t)
			}
		}
		c.Transports = keep // empty: automatic
	}
	return c.Text() != before
}

// has reports whether the configuration can use a transport.
func (c *Conf) has(t string) bool {
	switch t {
	case Viper:
		return c.QUIC != nil
	case Boa:
		return c.WS != nil
	case MambaUDP:
		return c.Mamba != nil
	case CobraTCP:
		return c.Cobra != nil
	}
	return false
}

// Available lists the transports the configuration can use, in the
// default order.
func (c *Conf) Available() []string {
	var out []string
	for _, t := range DefaultOrder {
		if c.has(t) {
			out = append(out, t)
		}
	}
	return out
}

// MambaPublic is this router's Mamba public key, which the server must
// list for the router's device; empty without Mamba.
func (c *Conf) MambaPublic() string {
	key := ""
	switch {
	case c.Mamba != nil:
		key = c.Mamba.Key
	case c.Cobra != nil:
		key = c.Cobra.Key
	default:
		return ""
	}
	k, err := mamba.ParseKey(key)
	if err != nil {
		return ""
	}
	pub, err := mamba.PublicKey(k)
	if err != nil {
		return ""
	}
	return pub.String()
}

// Parse reads a tunnel's conf text and checks it.
func Parse(conf string) (*Conf, error) {
	if IsInvite(conf) {
		// Saving turns an invite into a configuration (config.Normalize);
		// one that is still an invite could not be turned into one.
		if _, err := ParseInvite(conf); err != nil {
			return nil, err
		}
		return nil, errors.New("the invite was not turned into a configuration: save it again")
	}
	var c Conf
	if err := json.Unmarshal([]byte(conf), &c); err != nil {
		return nil, errors.New("paste the invite line of a snakey server (it starts with " + InvitePrefix + ")")
	}
	if _, _, err := c.build(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Text is the configuration as the JSON text Parse reads.
func (c *Conf) Text() string {
	b, _ := json.MarshalIndent(c, "", "  ")
	return string(b) + "\n"
}

// CheckMTU returns the tunnel MTU to use, with the snakey program's
// bounds (cmd/snakey/config.go): 1372 keeps the fast path's packets within
// a 1500-byte path with IPv6 underneath.
func CheckMTU(mtu int) (int, error) {
	if mtu == 0 {
		return tunnel.DefaultMTU, nil
	}
	if mtu < 576 || mtu > 1372 {
		return 0, fmt.Errorf("mtu %d is outside 576..1372", mtu)
	}
	return mtu, nil
}

// build checks the configuration and returns what a dial needs.
func (c *Conf) build() (*tunnel.Dialer, []transport.Target, error) {
	if !auth.ValidPin(c.ServerPin) {
		return nil, nil, errors.New("no valid server pin")
	}
	id, err := tls.X509KeyPair([]byte(c.Cert), []byte(c.Key))
	if err != nil {
		return nil, nil, fmt.Errorf("this router's key: %w", err)
	}
	mtu, err := CheckMTU(c.MTU)
	if err != nil {
		return nil, nil, err
	}
	cc, err := transport.ParseCongestion(c.Congestion)
	if err != nil {
		return nil, nil, err
	}
	byName := map[string]transport.Target{}
	if c.QUIC != nil {
		knock, err := auth.ParseKnockKey(c.QUIC.KnockKey)
		if err != nil {
			return nil, nil, errors.New("no valid knock key")
		}
		if c.QUIC.Addr == "" {
			return nil, nil, errors.New("quic has no address")
		}
		byName["quic"] = transport.Target{Fast: &transport.FastTarget{Addr: c.QUIC.Addr, ServerName: c.QUIC.ServerName, Knock: knock, MTU: mtu, Congestion: cc}}
	}
	if c.WS != nil {
		if c.WS.URL == "" {
			return nil, nil, errors.New("ws has no URL")
		}
		t := &cdn.Target{URL: c.WS.URL}
		if c.WS.PinOuter {
			if t.OuterTLS, err = auth.PinOnlyTLS(c.ServerPin, ""); err != nil {
				return nil, nil, err
			}
			t.OuterTLS.NextProtos = []string{"http/1.1"}
		}
		byName["ws"] = transport.Target{WS: t}
	}
	if c.Mamba != nil {
		var t mamba.Target
		if c.Mamba.Addr == "" {
			return nil, nil, errors.New("mamba has no address")
		}
		if t.ServerKey, err = mamba.ParseKey(c.Mamba.ServerKey); err != nil {
			return nil, nil, fmt.Errorf("mamba server_key: %w", err)
		}
		if t.Key, err = mamba.ParseKey(c.Mamba.Key); err != nil {
			return nil, nil, fmt.Errorf("mamba key: %w", err)
		}
		if pub, err := mamba.PublicKey(t.Key); err != nil || (c.Mamba.Public != "" && c.Mamba.Public != pub.String()) {
			return nil, nil, errors.New("mamba public does not belong to key")
		}
		t.Addr = c.Mamba.Addr
		t.NoOffload = c.Mamba.NoOffload
		t.Passthrough = c.Passthrough
		byName[MambaUDP] = transport.Target{Mamba: &t}
	}
	if c.Cobra != nil {
		t := cobra.Target{Addr: c.Cobra.Addr, Lanes: c.Cobra.Lanes, Passthrough: c.Passthrough}
		if t.Addr == "" {
			return nil, nil, errors.New("cobra has no address")
		}
		srv, key, public := c.Cobra.ServerKey, c.Cobra.Key, c.Cobra.Public
		if key == "" && c.Mamba != nil {
			srv, key, public = cmp.Or(srv, c.Mamba.ServerKey), c.Mamba.Key, c.Mamba.Public
		}
		if t.ServerKey, err = mamba.ParseKey(srv); err != nil {
			return nil, nil, fmt.Errorf("cobra server_key: %w", err)
		}
		if t.Key, err = mamba.ParseKey(key); err != nil {
			return nil, nil, fmt.Errorf("cobra key: %w", err)
		}
		if pub, err := mamba.PublicKey(t.Key); err != nil || (public != "" && public != pub.String()) {
			return nil, nil, errors.New("cobra public does not belong to key")
		}
		if t.Lanes < 0 || t.Lanes > cobra.MaxLanes {
			return nil, nil, fmt.Errorf("cobra lanes %d is outside 1..%d", t.Lanes, cobra.MaxLanes)
		}
		byName[CobraTCP] = transport.Target{Cobra: &t}
	}
	order := c.Transports
	if len(order) == 0 {
		order = DefaultOrder
	}
	var targets []transport.Target
	for _, name := range order {
		if t, ok := byName[TransportName(name)]; ok {
			targets = append(targets, t)
		} else if len(c.Transports) > 0 {
			return nil, nil, fmt.Errorf("transport %q is listed but not configured", name)
		}
	}
	if len(targets) == 0 {
		return nil, nil, errors.New("the configuration names no way to reach the server")
	}
	return &tunnel.Dialer{Identity: id, ServerPin: c.ServerPin, Shape: shape.Default}, targets, nil
}

// Server is where the configuration connects to, for display.
func (c *Conf) Server() string {
	switch {
	case c.QUIC != nil:
		return c.QUIC.Addr
	case c.Mamba != nil:
		return c.Mamba.Addr
	case c.Cobra != nil:
		return c.Cobra.Addr
	case c.WS != nil:
		return c.WS.URL
	}
	return ""
}
