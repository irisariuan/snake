package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/irisariuan/snake-core/shared/extension"
	"github.com/irisariuan/snake-core/shared/extension/keep"
	"github.com/irisariuan/snake-core/shared/extension/reach"
	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/ruleset"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/sniproxy"
)

// Extensions are scripts of the owner's that rules ask (snake-core,
// shared/extension). A policy's rules can only be answered by the decide
// experiment: the firewall cannot wait for a script. Those of the interception
// lists are asked by the mitm experiment.

// Extensions keeps them, and says which may run on this router.
func (e *Engine) Extensions() *keep.Keeper {
	e.extOnce.Do(func() {
		x := keep.New(e.P.Base, true, logx.Warnf)
		x.Changed = e.asks.Forget
		e.asks.Set(x.Host.Connection)
		e.asks.SetFunctions(x.Host.Call)
		e.mitm.SetExtensions(x.Host, e.told)
		x.Follow(e.codes)
		e.ext.Store(x)
	})
	return e.ext.Load()
}

// told is what a function of an extension answers a rule of a MITM tab, about a
// device's connection to a site that is opened.
func (e *Engine) told(client netip.Addr, site string, q *hiss.Call) ruleset.Told {
	return e.asks.Told(q, e.opened(client, site))
}

// WouldTell is told for a request that was there before: nothing that the extension
// does counts.
func (e *Engine) WouldTell(client, site string) func(*hiss.Call) ruleset.Told {
	a, err := netip.ParseAddr(client)
	if err != nil {
		return nil
	}
	look, c := e.Extensions().Look(), e.opened(a, site)
	return func(q *hiss.Call) ruleset.Told { return look.Told(q, c) }
}

func (e *Engine) opened(client netip.Addr, site string) extension.Connection {
	c := extension.Connection{Names: []string{site}, Port: 443, Protocol: "tcp", Device: client.String()}
	if n := e.deviceName(client, sniproxy.MAC(client)); n != "" {
		c.Device = n
	}
	return c
}

// carryErrands lets extensions reach sites by the policies of cfg, which are in
// force now.
func (e *Engine) carryErrands(cfg *config.Config) {
	x := e.ext.Load()
	if x == nil || e.DryRun || !e.isDaemon() {
		return
	}
	if len(cfg.Extensions) == 0 || e.Disabled() || e.stopping.Load() {
		x.Host.Carry(nil)
		return
	}
	x.Host.Carry(reach.New(e.errand, nil))
}

// endErrands ends what extensions ask for, before the rules that hold it in its
// tunnel go.
func (e *Engine) endErrands() {
	if x := e.ext.Load(); x != nil {
		x.Host.Carry(nil)
	}
	e.sni.EndErrands()
}

var errAtHome = errors.New("this site is on your own network, where extensions cannot go")

var errLedHome = errors.New("this site is on your own network, where a rewrite: line cannot lead on a router")

// errand opens a connection to a site for an extension, by the policies.
func (e *Engine) errand(ctx context.Context, _, site string) (net.Conn, error) {
	return e.sni.Errand(ctx, site, func(a netip.Addr) error {
		if e.atHome(a) {
			return errAtHome
		}
		return nil
	})
}

// atHome reports whether an address is one of the router or its networks, or
// no address of the internet.
func (e *Engine) atHome(a netip.Addr) bool { return !reach.Public(a) || e.localNets.has(a) }

// mayLeadTo refuses what a rewrite: line may not lead to: a device could reach
// networks that it is kept away from.
func (e *Engine) mayLeadTo(a netip.Addr) error {
	if e.atHome(a) {
		return errLedHome
	}
	return nil
}

// codes are those of the newest configuration.
func (e *Engine) codes() []config.Extension { return e.runtime().Extensions }

// ExtensionCodes are the saved extensions, without the copy that Config makes. They
// are not changed.
func (e *Engine) ExtensionCodes() []config.Extension { return e.codes() }

// ExtensionNames are their names, never nil.
func (e *Engine) ExtensionNames() []string { return config.ExtensionNames(e.codes()) }

// followExtensions has the saved code run, if it may.
func (e *Engine) followExtensions() { e.ext.Load().Follow(e.codes) }

// deviceName is the owner's name for a device, "" when it has none.
func (e *Engine) deviceName(_ netip.Addr, mac string) string {
	for _, d := range e.runtime().Devices {
		if m, err := config.NormalizeMAC(d.MAC); err == nil && m == mac {
			return d.Name
		}
	}
	return ""
}
