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
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/shared/snakeyconf"
)

// Conf is an outbound tunnel's configuration, kept as JSON text in the
// tunnel's conf field: the same settings as in the snake apps
// (snake-core shared/snakeyconf), with this router's key pair inside.
type Conf struct{ snakeyconf.Conf }

// The protocols, by config name. Viper is HTTP/3 with CONNECT-IP over
// QUIC, Boa a WebSocket over TLS (TCP), Mamba Noise over plain UDP, Cobra
// Noise over plain TCP. Krait is Mamba to a server without an open port;
// the router uses it only as a device.
const (
	Viper    = "quic"
	Boa      = "ws"
	MambaUDP = "mamba"
	KraitUDP = "krait"
	CobraTCP = "cobra"
)

// said is a snakeyconf or snakeypair error in the router's words.
func said(err error) error {
	if err == nil {
		return nil
	}
	var version snakeyconf.VersionError
	var key *snakeyconf.KeyError
	var from, to string
	switch {
	case errors.As(err, &version):
		from, to = version.Error(), fmt.Sprintf("this invite is version %d; snake understands version 1", version.Version)
	case errors.As(err, &key):
		from, to = key.Error(), "this router's key: "+key.Err.Error()
	default:
		return err
	}
	return errors.New(strings.Replace(err.Error(), from, to, 1))
}

// IsInvite reports whether text looks like a snakey invite.
func IsInvite(text string) bool { return snakeyconf.IsInvite(text) }

// Import turns a server's invite into a tunnel configuration: it makes
// this router's key pair (the private key never leaves the router). The
// result's Pin is what the server's owner must allow.
func Import(inviteLine, name string) (*Conf, error) {
	c, err := snakeyconf.Import(inviteLine, orRouter(name), nil)
	if err != nil {
		return nil, said(err)
	}
	return served(c), nil
}

// served is a configuration as a server's invite made it. The server's
// order may name Krait; see dropKrait.
func served(sc *snakeyconf.Conf) *Conf {
	c := &Conf{*sc}
	c.dropKrait()
	return c
}

// dropKrait takes Krait out of an order that the person did not choose: an
// older snake refuses the whole router configuration for a name it does not
// know. The usual order becomes automatic, which tries Krait too; so does
// one that would be left with a single protocol, which would hold the
// tunnel to it.
func (c *Conf) dropKrait() {
	if !slices.Contains(c.Transports, KraitUDP) {
		return
	}
	without := func(l []string) []string {
		return slices.DeleteFunc(slices.Clone(l), func(t string) bool { return t == KraitUDP })
	}
	c.Transports = without(c.Transports)
	if len(c.Transports) < 2 || slices.Equal(c.Transports, without(c.Offered())) {
		c.Transports = nil
	}
}

// orRouter is the name this router goes by: name, unless it is empty.
func orRouter(name string) string {
	if name = strings.TrimSpace(name); name == "" {
		return "router"
	}
	return name
}

// Parse reads a tunnel's conf text and checks it.
func Parse(conf string) (*Conf, error) {
	if IsInvite(conf) {
		// Saving turns an invite into a configuration (config.Normalize);
		// one that is still an invite could not be turned into one.
		if _, err := snakeyconf.ParseInvite(conf); err != nil {
			return nil, said(err)
		}
		return nil, errors.New("the invite was not turned into a configuration: save it again")
	}
	var c Conf
	if err := json.Unmarshal([]byte(conf), &c); err != nil {
		return nil, errors.New("paste the invite line of a snakey server (it starts with " + snakeyconf.InvitePrefix + ")")
	}
	if _, _, err := c.Dialer(); err != nil {
		return nil, said(err)
	}
	// One spelling (viper is quic), or the server's invite would seem to
	// change the order.
	for i, t := range c.Transports {
		c.Transports[i] = snakeyconf.TransportName(t)
	}
	return &c, nil
}

// ApplyInvite is snakeyconf's, except that Krait does not join a saved
// order by itself (dropKrait).
func (c *Conf) ApplyInvite(line string) (bool, error) {
	usual := slices.Equal(c.Transports, c.Offered())
	had := slices.Contains(c.Transports, KraitUDP)
	changed, err := c.Conf.ApplyInvite(line)
	if err != nil || had || !slices.Contains(c.Transports, KraitUDP) {
		return changed, err
	}
	if c.dropKrait(); usual {
		c.Transports = nil
	}
	return changed, nil
}

// Text is the configuration as the JSON text Parse reads. The public
// halves of the Mamba key keep the name "public" that routers have always
// written: an older snake's web page shows the key from there. An order
// that names Krait but is the usual one is left out, which means the same:
// an older snake would refuse the whole configuration for the name.
func (c *Conf) Text() string {
	type mamba struct {
		snakeyconf.Mamba
		Pub    string `json:"pub,omitempty"` // hides Mamba.Pub
		Public string `json:"public,omitempty"`
	}
	type cobra struct {
		snakeyconf.Cobra
		Pub    string `json:"pub,omitempty"` // hides Cobra.Pub
		Public string `json:"public,omitempty"`
	}
	out := struct {
		snakeyconf.Conf
		Mamba *mamba `json:"mamba,omitempty"`
		Cobra *cobra `json:"cobra,omitempty"`
	}{Conf: c.Conf}
	if c.Mamba != nil {
		out.Mamba = &mamba{Mamba: *c.Mamba, Public: c.Mamba.Pub}
	}
	if c.Cobra != nil {
		out.Cobra = &cobra{Cobra: *c.Cobra, Public: c.Cobra.Pub}
	}
	if len(c.Transports) > 1 && slices.Contains(c.Transports, KraitUDP) && slices.Equal(c.Transports, c.Offered()) {
		out.Transports = nil
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	return string(b) + "\n"
}

// Server is where the configuration connects to, for display. Krait has
// no address of its own server, only the meeting point's.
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
	case c.Krait != nil:
		return c.Krait.Meet
	}
	return ""
}
