package engine

import (
	"net/netip"

	"github.com/irisariuan/snake-core/shared/extension/keep"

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
