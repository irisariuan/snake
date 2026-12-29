package engine

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strings"

	"github.com/irisariuan/snake-core/shared/snakeyconf"
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/snakey"
	"github.com/irisariuan/snake/internal/system"
)

// Snakey tunnels run inside the daemon (internal/snakey): outbound ones
// (skx1...) that policies use like snake's WireGuard and OpenVPN tunnels,
// and the inbound server (sks1) whose devices are clients of the router.
// A one-shot command (snake apply) does not run them; the daemon does.

// snakeyLog sends the snakey library's log lines to snake's log, each with
// this in front.
type snakeyLog string

func (l snakeyLog) Write(p []byte) (int, error) {
	logx.Infof("%s%s", string(l), strings.TrimSpace(string(p)))
	return len(p), nil
}

func newSnakeyLogger(prefix string) *slog.Logger {
	return slog.New(slog.NewTextHandler(snakeyLog(prefix), &slog.HandlerOptions{
		Level: slog.LevelInfo,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey || a.Key == slog.LevelKey {
				return slog.Attr{}
			}
			return a
		},
	}))
}

// neededSnakey returns the enabled outbound snakey tunnels to run: those
// enabled policies use and, with always_start_tunnels, the others.
func neededSnakey(c *config.Config) []snakey.Tunnel {
	ids := usedTunnels(c)
	if c.Settings.AlwaysStartTunnels {
		seen := map[string]bool{}
		for _, t := range ids {
			seen[t] = true
		}
		for _, k := range c.Snakey {
			if !seen[k.ID] {
				ids = append(ids, k.ID)
			}
		}
	}
	var out []snakey.Tunnel
	for _, t := range ids {
		k, ok := c.SnakeyTunnel(t)
		if !ok || !k.Enabled {
			continue
		}
		conf, err := snakey.Parse(k.Conf)
		if err != nil { // rejected by Validate; never reached with a loaded config
			logx.Warnf("snakey %s: %v", k.ID, err)
			continue
		}
		out = append(out, snakey.Tunnel{Name: k.ID, Conf: conf})
	}
	return out
}

// lanNets returns the home networks: the IPv4 networks of the client
// interfaces that are bridges (the LAN and the guest networks), read from
// the interfaces themselves.
func (e *Engine) lanNets(s config.Settings) []netip.Prefix {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	seen := map[netip.Prefix]bool{}
	for _, ifc := range ifs {
		match := false
		for _, p := range s.ClientInterfaces() {
			if !config.L2Interface(p) {
				continue
			}
			match = match || p == ifc.Name || (strings.HasSuffix(p, "+") && strings.HasPrefix(ifc.Name, strings.TrimSuffix(p, "+")))
		}
		if !match || ifc.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.To4() == nil {
				continue
			}
			ones, _ := ipn.Mask.Size()
			ip, _ := netip.AddrFromSlice(ipn.IP.To4())
			if p := netip.PrefixFrom(ip, ones).Masked(); ones > 0 && !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr().Less(out[j].Addr()) })
	return out
}

// snakeyServerConf returns what the inbound server should run with (nil:
// it is off).
func (e *Engine) snakeyServerConf(c *config.Config) (*snakey.ServerConf, error) {
	if !c.SnakeyServer.Enabled {
		return nil, nil
	}
	return c.SnakeyServer.Conf(e.lanNets(c.Settings))
}

// syncSnakey starts the needed outbound tunnels and the inbound server,
// and stops what is no longer wanted.
func (e *Engine) syncSnakey(c *config.Config) []string {
	if !e.isDaemon() {
		return nil
	}
	var errs []string
	if c.SnakeyServer.Enabled {
		e.skHost.Store(e.hostOf(c))
	}
	for _, n := range e.sk.Sync(neededSnakey(c)) {
		e.event("", "tunnel", "started snakey tunnel %s", n)
	}
	conf, err := e.snakeyServerConf(c)
	if err != nil {
		errs = append(errs, "snakey server: "+err.Error())
		conf = nil
	}
	started, err := e.sks.Apply(conf)
	if err != nil {
		errs = append(errs, err.Error())
	}
	if started {
		e.event("", "tunnel", "snakey server listening on port %d", conf.Port)
	}
	e.followSyncAway() // the server may have made its interface anew
	return errs
}

// snakeyFirewall describes the running inbound server to the firewall.
func (e *Engine) snakeyFirewall(c *config.Config) *netfilter.SnakeyServer {
	if !c.SnakeyServer.Enabled || !e.isDaemon() {
		return nil
	}
	st := e.sks.Status()
	gw, ok := c.SnakeyServer.Prefix()
	if !st.Running || !ok {
		return nil
	}
	mtu, _ := snakeyconf.CheckMTU(c.SnakeyServer.MTU)
	fw := &netfilter.SnakeyServer{Iface: config.SnakeyServerIface, Port: c.SnakeyServer.Port, NoViper: c.SnakeyServer.NoViper, WS: c.SnakeyServer.WS, Net: gw.Masked().String(), MTU: mtu}
	if c.SnakeyServer.Mamba {
		fw.MambaPort = c.SnakeyServer.MambaPort
	}
	if c.SnakeyServer.Cobra {
		fw.CobraPort = c.SnakeyServer.CobraPort
	}
	fw.Homes = c.SnakeyServer.HomeIfaces(e.mainIface())
	return fw
}

// mainIface returns the bridge of the main network: the firmware's
// lan_ifname (see package fwnet), br0 where it is not set.
func (e *Engine) mainIface() string {
	if lan := (system.NVRAM{R: e.R}).Get("lan_ifname"); config.ValidIfname(lan) {
		return lan
	}
	return "br0"
}

// SnakeyStatus is the state of the snakey tunnels.
type SnakeyStatus struct {
	// Tunnels are the running outbound tunnels, by id.
	Tunnels map[string]snakey.ClientStatus `json:"tunnels"`
	// Server is the inbound server (nil: off).
	Server *snakey.ServerStatus `json:"server,omitempty"`
}

func (e *Engine) snakeyStatus(c *config.Config) *SnakeyStatus {
	if c == nil || (len(c.Snakey) == 0 && !c.SnakeyServer.Enabled) {
		return nil
	}
	st := &SnakeyStatus{Tunnels: e.sk.Status()}
	if c.SnakeyServer.Enabled {
		s := e.sks.Status()
		st.Server = &s
	}
	return st
}

// SnakeyInvite returns the invite line for devices of the inbound server,
// and the host name it names.
func (e *Engine) SnakeyInvite() (invite, host string, err error) {
	c := e.runtime()
	if c == nil || !c.SnakeyServer.Enabled {
		return "", "", fmt.Errorf("the snakey server is off: enable and save it first")
	}
	conf, err := c.SnakeyServer.Conf(nil)
	if err != nil {
		return "", "", err
	}
	host = e.hostOf(c)
	if host == "" {
		return "", "", fmt.Errorf("no name for this router: enter the name or public address devices reach it at (the router has no DDNS name)")
	}
	invite, err = conf.Invite(host)
	return invite, host, err
}

// hostOf is the name or address devices reach the inbound server at: the
// one entered on the server's page, else the router's DDNS name.
func (e *Engine) hostOf(c *config.Config) string {
	if h := c.SnakeyServer.Host; h != "" {
		return h
	}
	nv := system.NVRAM{R: e.R}
	if nv.Get("ddns_enable_x") == "1" {
		return strings.TrimSpace(nv.Get("ddns_hostname_x"))
	}
	return ""
}

// snakeyHost is hostOf for the configuration being applied
// (snakey.Server.Host).
func (e *Engine) snakeyHost() string {
	h, _ := e.skHost.Load().(string)
	return h
}

// saveSnakeyInvite saves a tunnel configuration that took its server's
// new invite (snakey.Manager.OnInvite), so the change outlives a restart.
// The running tunnel already uses it.
func (e *Engine) saveSnakeyInvite(id string, conf *snakey.Conf) {
	_, err := e.UpdateConfig(func(c *config.Config) error {
		for i := range c.Snakey {
			if c.Snakey[i].ID == id {
				c.Snakey[i].Conf = conf.Text()
				return nil
			}
		}
		return fmt.Errorf("snakey tunnel %s is gone", id)
	})
	if err != nil {
		e.event("", "tunnel", "snakey %s: could not save the server's new invite: %v", id, err)
		return
	}
	e.event("", "tunnel", "snakey %s: saved the server's new invite (addresses, ports, protocols or keys changed)", id)
}

// snakeyClients lists the inbound server's devices for the device picker,
// like the clients of the router's VPN servers.
func snakeyClients(c *config.Config) []Client {
	if c == nil || !c.SnakeyServer.Enabled {
		return nil
	}
	var out []Client
	for _, d := range c.SnakeyServer.Devices {
		if d.Address != "" {
			out = append(out, Client{MAC: d.Address, IP: d.Address, Name: "snakey: " + d.Name})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
