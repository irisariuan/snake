package wireguard

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/irisariuan/snake-core/shared/wgconf"
	"github.com/irisariuan/snake/internal/system"
)

// Tunnel is an interface to run.
type Tunnel struct {
	Name string // interface name (wgx1...)
	Conf *Conf
}

// Manager creates, configures and removes snake's WireGuard interfaces
// with `ip` and `wg`. Interfaces carry no routes of their own: snake's
// policy tables route into them, so wg-quick's AllowedIPs routing and
// DNS handling are not used.
type Manager struct {
	R system.Runner
	// Dir holds each configuration while `wg` reads it (DefaultDir when
	// empty). wg is given a file, not /dev/stdin: the firmware has no
	// /dev/stdin.
	Dir string
	// Owned reports whether an interface name is one of snake's (wgx1...).
	Owned func(name string) bool

	mu      sync.Mutex
	applied map[string]string // interface -> hash of the configuration set
}

// DefaultDir is where configurations are written for `wg` to read.
const DefaultDir = "/tmp/snake-wireguard"

// wg runs `wg <cmd> <iface> <file>` with the configuration in a private
// file that is removed afterwards.
func (m *Manager) wg(cmd, iface, conf string) error {
	dir := m.Dir
	if dir == "" {
		dir = DefaultDir
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0o700)
	p := filepath.Join(dir, iface+".conf")
	if err := os.WriteFile(p, []byte(conf), 0o600); err != nil {
		return err
	}
	defer os.Remove(p)
	_, err := m.R.Run("wg", cmd, iface, p)
	return err
}

// Sync brings the interfaces to the wanted state and removes snake's
// interfaces that are no longer wanted.
func (m *Manager) Sync(want []Tunnel) error {
	_, err := m.SyncChanged(want)
	return err
}

// SyncChanged is Sync, also returning the interfaces that were created or
// reconfigured.
func (m *Manager) SyncChanged(want []Tunnel) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.applied == nil {
		m.applied = map[string]string{}
	}
	var errs []string
	var changed []string
	keep := map[string]bool{}
	others := m.foreignPairs()
	claimed := map[keyPair]string{}
	for _, t := range want {
		if other := conflict(t.Conf, others, claimed); other != "" {
			// Not kept: a running copy is removed below.
			errs = append(errs, fmt.Sprintf("wireguard %s: not started: %s connects to the same server with the same key, "+
				"and the server keeps only one of them connected (both would keep dropping)", t.Name, other))
			continue
		}
		for _, p := range pairs(t.Conf) {
			claimed[p] = t.Name
		}
		keep[t.Name] = true
		ch, err := m.up(t)
		if err != nil {
			errs = append(errs, fmt.Sprintf("wireguard %s: %v", t.Name, err))
			delete(m.applied, t.Name)
		} else if ch {
			changed = append(changed, t.Name)
		}
	}
	for _, n := range m.existing() {
		if !keep[n] {
			if _, err := m.R.Run("ip", "link", "del", "dev", n); err != nil {
				errs = append(errs, fmt.Sprintf("wireguard %s: remove: %v", n, err))
			}
			delete(m.applied, n)
		}
	}
	if len(errs) > 0 {
		return changed, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return changed, nil
}

// keyPair identifies a connection as the VPN server sees it: the client's
// private key and the server's public key. The server keeps one endpoint
// per client key, so two interfaces with the same pair take the
// connection from each other at every packet and keepalive: both keep
// dropping. (The same key with different servers is fine: some providers
// hand out one key for all their servers.)
type keyPair struct{ priv, peer string }

func pairs(c *Conf) []keyPair {
	out := make([]keyPair, 0, len(c.Peers))
	for _, p := range c.Peers {
		out = append(out, keyPair{c.PrivateKey, p.PublicKey})
	}
	return out
}

// conflict names the interface that already uses one of c's key pairs.
func conflict(c *Conf, sets ...map[keyPair]string) string {
	for _, p := range pairs(c) {
		for _, set := range sets {
			if n, ok := set[p]; ok {
				return n
			}
		}
	}
	return ""
}

// foreignPairs reads the key pairs of the WireGuard interfaces that are
// not snake's (the firmware's clients wgc1...), from `wg show all dump`:
//
//	wgc1  <private-key>  <public-key>  <listen-port>  <fwmark>
//	wgc1  <peer-key>  <preshared-key>  <endpoint>  <allowed-ips>  <handshake>  <rx>  <tx>  <keepalive>
func (m *Manager) foreignPairs() map[keyPair]string {
	out := map[keyPair]string{}
	dump, err := m.R.Run("wg", "show", "all", "dump")
	if err != nil {
		return out
	}
	priv := map[string]string{}
	for _, l := range strings.Split(dump, "\n") {
		f := strings.Split(strings.TrimRight(l, "\r"), "\t")
		if len(f) < 2 || (m.Owned != nil && m.Owned(f[0])) {
			continue
		}
		switch len(f) {
		case 5:
			priv[f[0]] = f[1]
		case 9:
			if k := priv[f[0]]; k != "" && k != "(none)" {
				out[keyPair{k, f[1]}] = f[0]
			}
		}
	}
	return out
}

// Reresolve looks up the peers' endpoint host names again, as
// wireguard-tools' reresolve-dns does: wg resolves a name once, when the
// interface is configured, so a server whose address changed would not be
// reached again. Setting the endpoint keeps the session.
func (m *Manager) Reresolve(t Tunnel) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.applied[t.Name]; !ok {
		return // not running, or not configured by this manager
	}
	for _, p := range t.Conf.Peers {
		host, _, err := net.SplitHostPort(p.Endpoint)
		if err != nil {
			continue
		}
		if _, err := netip.ParseAddr(host); err == nil {
			continue // an address: nothing to look up
		}
		if _, err := m.R.Run("wg", "set", t.Name, "peer", p.PublicKey, "endpoint", p.Endpoint); err != nil {
			continue // the name does not resolve now: tried again at the next check
		}
	}
}

// Keepalive switches the persistent keepalive of a running interface's
// peers on (as configured) or off. Off, WireGuard sends nothing until
// there is traffic, and the server sees no client.
func (m *Manager) Keepalive(t Tunnel, on bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.applied[t.Name]; !ok || t.Conf == nil {
		return // not running, or not configured by this manager
	}
	for _, p := range t.Conf.Peers {
		ka := 0
		if on {
			if ka = p.Keepalive; ka == 0 {
				ka = DefaultKeepalive
			}
		}
		_, _ = m.R.Run("wg", "set", t.Name, "peer", p.PublicKey, "persistent-keepalive", strconv.Itoa(ka))
	}
}

// RemoveAll deletes every interface snake created.
func (m *Manager) RemoveAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, n := range m.existing() {
		_, _ = m.R.Run("ip", "link", "del", "dev", n)
	}
	m.applied = map[string]string{}
}

// Remove deletes the named interfaces of snake's, so that the next Sync
// creates and configures them from scratch.
func (m *Manager) Remove(names ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, n := range names {
		if m.Owned == nil || !m.Owned(n) {
			continue
		}
		_, _ = m.R.Run("ip", "link", "del", "dev", n)
		delete(m.applied, n)
	}
}

func (m *Manager) up(t Tunnel) (bool, error) {
	created := false
	reconfigured := false
	if _, err := m.R.Run("ip", "link", "show", "dev", t.Name); err != nil {
		if _, err := m.R.Run("ip", "link", "add", "dev", t.Name, "type", "wireguard"); err != nil {
			// The module is normally loaded on demand; try once by hand.
			_, _ = m.R.Run("modprobe", "wireguard")
			if _, err2 := m.R.Run("ip", "link", "add", "dev", t.Name, "type", "wireguard"); err2 != nil {
				return false, fmt.Errorf("create interface (does this firmware have WireGuard?): %v", err)
			}
		}
		created = true
	}
	conf := t.Conf.Setconf()
	sum := sha256.Sum256([]byte(conf))
	h := hex.EncodeToString(sum[:])
	if created || m.applied[t.Name] != h {
		// syncconf keeps the sessions of unchanged peers; setconf is the
		// fallback for old wg tools and for a fresh interface.
		var err error
		if !created {
			err = m.wg("syncconf", t.Name, conf)
		}
		if created || err != nil {
			if err = m.wg("setconf", t.Name, conf); err != nil {
				return false, fmt.Errorf("configure: %v", redact(err, t.Conf))
			}
		}
		m.applied[t.Name] = h
		reconfigured = true
	}
	if err := m.addresses(t); err != nil {
		return false, err
	}
	if _, err := m.R.Run("ip", "link", "set", "dev", t.Name, "mtu", strconv.Itoa(t.Conf.Mtu()), "up"); err != nil {
		return false, fmt.Errorf("bring up: %v", err)
	}
	return reconfigured, nil
}

// addresses makes the interface carry exactly the configured addresses
// (IPv6 link-local addresses are the kernel's and left alone).
func (m *Manager) addresses(t Tunnel) error {
	out, _ := m.R.Run("ip", "-o", "addr", "show", "dev", t.Name)
	have := map[netip.Prefix]bool{}
	for _, p := range parseAddrs(out) {
		have[p] = true
	}
	want := map[netip.Prefix]bool{}
	for _, p := range t.Conf.Addresses {
		want[p] = true
		if have[p] {
			continue
		}
		if _, err := m.R.Run("ip", "addr", "add", p.String(), "dev", t.Name); err != nil {
			return fmt.Errorf("address %s: %v", p, err)
		}
	}
	var stale []string
	for p := range have {
		if !want[p] && !p.Addr().IsLinkLocalUnicast() {
			stale = append(stale, p.String())
		}
	}
	sort.Strings(stale)
	for _, p := range stale {
		_, _ = m.R.Run("ip", "addr", "del", p, "dev", t.Name)
	}
	return nil
}

// existing lists snake's interfaces present in the kernel.
func (m *Manager) existing() []string {
	out, err := m.R.Run("ip", "-o", "link", "show")
	if err != nil {
		return nil
	}
	var names []string
	for _, n := range parseLinks(out) {
		if m.Owned != nil && m.Owned(n) {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	return names
}

// parseLinks extracts interface names from `ip -o link show`:
// "12: wgx1: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420 ...".
func parseLinks(out string) []string {
	var names []string
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || !strings.HasSuffix(f[0], ":") {
			continue
		}
		n := strings.TrimSuffix(f[1], ":")
		if i := strings.IndexByte(n, '@'); i >= 0 {
			n = n[:i]
		}
		names = append(names, n)
	}
	return names
}

// parseAddrs extracts prefixes from `ip -o addr show`:
// "12: wgx1    inet 10.2.0.2/32 scope global wgx1\       valid_lft ...".
func parseAddrs(out string) []netip.Prefix {
	var ps []netip.Prefix
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		for i := 0; i+1 < len(f); i++ {
			if f[i] != "inet" && f[i] != "inet6" {
				continue
			}
			if p, err := wgconf.ParsePrefix(f[i+1]); err == nil {
				ps = append(ps, p)
			}
			break
		}
	}
	return ps
}

// redact keeps keys out of error messages (wg echoes bad lines).
func redact(err error, c *Conf) string {
	s := err.Error()
	for _, k := range []string{c.PrivateKey} {
		if k != "" {
			s = strings.ReplaceAll(s, k, "(private key)")
		}
	}
	for _, p := range c.Peers {
		if p.PresharedKey != "" {
			s = strings.ReplaceAll(s, p.PresharedKey, "(preshared key)")
		}
	}
	return s
}
