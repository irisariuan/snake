// Package wireguard runs the WireGuard interfaces snake manages itself
// (beyond the firmware's VPN clients). Their wg-quick style configuration
// files are parsed by package wgconf.
package wireguard

import "github.com/irisariuan/snake-core/shared/wgconf"

// Conf is a parsed wg-quick configuration.
type Conf = wgconf.Conf

// Peer is one [Peer] section.
type Peer = wgconf.Peer

// Defaults, see package wgconf.
const (
	DefaultMTU       = wgconf.DefaultMTU
	DefaultKeepalive = wgconf.DefaultKeepalive
)

// Parse reads a wg-quick configuration.
func Parse(text string) (*Conf, error) { return wgconf.Parse(text) }
