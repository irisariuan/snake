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
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/cdn"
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
	// Transports is the order to try: "quic", "ws". Empty means every
	// configured transport, fast path first.
	Transports []string `json:"transports,omitempty"`
	QUIC       *QUIC    `json:"quic,omitempty"`
	WS         *WS      `json:"ws,omitempty"`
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
	Version   int       `json:"v"`
	ServerPin string    `json:"server_pin"`
	KnockKey  string    `json:"knock_key,omitempty"`
	Endpoints Endpoints `json:"endpoints"`
}

// Endpoints says how devices reach a server.
type Endpoints struct {
	QUICAddr string   `json:"quic_addr,omitempty"`
	WSURL    string   `json:"ws_url,omitempty"`
	PinOuter bool     `json:"pin_outer,omitempty"`
	Order    []string `json:"order"`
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
	// The server's preferred order, kept to what the invite offers.
	for _, t := range inv.Endpoints.Order {
		if (t == "quic" && c.QUIC != nil) || (t == "ws" && c.WS != nil) {
			c.Transports = append(c.Transports, t)
		}
	}
	certPEM, keyPEM, pin, err := auth.GenerateIdentity(name)
	if err != nil {
		return nil, err
	}
	c.Cert, c.Key, c.Pin = string(certPEM), string(keyPEM), pin
	if _, _, err := c.build(); err != nil {
		return nil, err
	}
	return c, nil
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
	order := c.Transports
	if len(order) == 0 {
		order = []string{"quic", "ws"}
	}
	var targets []transport.Target
	for _, name := range order {
		if t, ok := byName[name]; ok {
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
	case c.WS != nil:
		return c.WS.URL
	}
	return ""
}
