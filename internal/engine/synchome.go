package engine

import (
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/irisariuan/snake-core/shared/control"
	"github.com/irisariuan/snake-core/shared/synchome"
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/site"
	"github.com/irisariuan/snake/internal/snakey"
	"github.com/irisariuan/snake/internal/system"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

// The sync experiment: the router keeps the policies that a person's Windows
// and Android devices share (snake-core shared/synchome). The devices leave them
// sealed, and the router has no key. Its own policies are not part of it.

const (
	// syncSaveEvery is how far apart the versions are saved at least.
	syncSaveEvery = 5 * time.Minute
	// syncMost is the largest document, as in iCloud. With the copies and the
	// one being written that is 7 MB in flash at most.
	syncMost = 1 << 20
)

type syncHome struct {
	// on is the experiment's flag as last applied.
	on   atomic.Bool
	home *synchome.Home // nil while it is off (Engine.mu)
	err  error          // why the flag could not be followed (Engine.mu)
	away syncAway
}

func (e *Engine) syncHome() *synchome.Home {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.devSync.home
}

func (e *Engine) setSyncHome(h *synchome.Home, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.devSync.home, e.devSync.err = h, err
}

// configureSync follows the experiment's flag. e.applyMu is held.
func (e *Engine) configureSync(cfg *config.Config) {
	if e.DryRun || !e.isDaemon() {
		return
	}
	defer e.followSyncAway()
	on, h := cfg.Experiment(config.FlagSync, Experimental()).Router, e.syncHome()
	e.devSync.on.Store(on)
	if !on {
		if h != nil {
			// Without the flag it is not started, so what the file says matters
			// little. Close ends the connections in any case.
			if err := h.Set(false, h.Config().Port); err != nil {
				logx.Warnf("sync: %v", err)
			}
			e.manage.waits.Stop(pair.Sync)
			h.Close()
		}
		e.setSyncHome(nil, nil)
		return
	}
	if h == nil {
		if h = e.newSyncHome(); h == nil {
			return
		}
		e.setSyncHome(h, nil)
		e.followMainNet()  // before it listens
		e.followSyncAway() // the first answer names the servers
		h.Start()
	}
	var err error
	// A file that could not be read is in the View, and was logged.
	if v := h.Manager.View(); !v.On && v.FileError == "" {
		if err = h.Set(true, v.Port); err != nil {
			logx.Errorf("sync: %v", err)
		}
	}
	e.setSyncHome(h, err)
}

func (e *Engine) newSyncHome() *synchome.Home {
	dir, settings := synchome.Paths(e.P.Config)
	// Its folder is made when it is switched on: not for a drive that is gone.
	if err := site.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		logx.Errorf("sync: %v", err)
		e.setSyncHome(nil, err)
		return nil
	}
	return synchome.NewHome(synchome.HomeOptions{
		Dir: dir, Path: settings, Tunnels: e.syncTunnels,
		SaveEvery: syncSaveEvery, Most: syncMost,
		Manager: control.ManagerOptions{
			Options: control.Options{
				// The main network only, whatever the firewall lets in. The
				// tunnels to this router have sockets of their own (syncaway.go).
				Control: system.BindTo(func() string { return e.manage.net.Load().iface }),
				Allow:   e.maySync,
				Logf:    logx.Warnf,
			},
			Name:  func() string { return e.shownName(e.runtime()) },
			Waits: &e.manage.waits,
			Pair:  e.devicePair,
			Taken: e.otherPort(ForManage),
			This:  "this router", Restart: "restart Snake",
		},
	})
}

// stopSync ends it with the daemon and saves what is only in memory.
func (e *Engine) stopSync() {
	if h := e.syncHome(); h != nil {
		h.Close()
		e.followSyncAway()
	}
}

// SyncInfo is what the page shows of the sync experiment.
type SyncInfo struct {
	synchome.HomeView
	// Pairing is the wait for a device, or the last one.
	Pairing *snakey.PairStatus `json:"pairing,omitempty"`
}

// Sync returns the devices that sync and what is kept (nil: off).
func (e *Engine) Sync() *SyncInfo {
	e.mu.Lock()
	h, err := e.devSync.home, e.devSync.err
	e.mu.Unlock()
	if !e.devSync.on.Load() || h == nil && err == nil {
		return nil
	}
	in := &SyncInfo{}
	if h != nil {
		in.HomeView = h.View()
		if in.Trouble != "" && site.Lost(e.P.Base) {
			in.Trouble, in.Damaged = site.ErrMissing.Error(), false
		}
		if st, err := h.PairStatus(""); err == nil {
			s := snakey.ShownPairing(st)
			in.Pairing = &s
		}
	}
	if err != nil && in.Status.Error == "" {
		in.Status.Error = err.Error()
	}
	return in
}

// SyncRestore puts back an earlier copy of what is kept.
func (e *Engine) SyncRestore(tag string) error {
	h := e.syncHome()
	if h == nil {
		return errManageOff
	}
	_, err := h.Store.Restore(tag, e.shownName(e.runtime()))
	return err
}

// SyncClear forgets what is kept, with its copies. The devices keep theirs.
func (e *Engine) SyncClear() error {
	h := e.syncHome()
	if h == nil {
		return errManageOff
	}
	if site.Lost(e.P.Base) { // it would make the folder in memory
		return site.ErrMissing
	}
	return h.Store.Clear()
}

// maySync: a may connect, as an address of the main network.
func (e *Engine) maySync(a netip.Addr) bool { return e.devSync.on.Load() && e.inMainNetwork(a) }
