package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/irisariuan/snake-core/shared/extension/keep"
	"github.com/irisariuan/snake-core/shared/extension/reach"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/logx"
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
		e.mitm.SetExtensions(x.Host)
		x.Follow(e.codes)
		e.ext.Store(x)
	})
	return e.ext.Load()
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
