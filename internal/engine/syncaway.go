package engine

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/irisariuan/snake-core/shared/synchome"
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/snakey"
	"github.com/irisariuan/snake/internal/system"
)

// Away from home the paired devices sync through the router's own servers: the
// snakey server and the firmware's WireGuard server. The firewall lets their
// devices reach the router already (netfilter.SnakeyServer, the firmware's chain
// WGSI). The port is opened on those interfaces alone, and only to sync: devices
// pair, and manage the router, on the main network.

// wgServer begins the names of the firmware's WireGuard servers: wgs1. Their
// settings begin with the same name.
const wgServer = "wgs"

type syncAway struct {
	mu    sync.Mutex // one followSyncAway at a time
	doors map[string]*syncDoor
	// tunnels is how the devices know their tunnels to those servers.
	tunnels atomic.Pointer[synchome.Tunnels]
}

// syncDoor is the port on one interface.
type syncDoor struct {
	home  *synchome.Home
	index int // the socket is bound to this, not to the name
	port  int
	ln    net.Listener // nil: err
	err   string
}

// followSyncAway opens the port where a server of the router runs now, and
// closes it where none does any more. An interface that was made anew needs a
// new socket.
func (e *Engine) followSyncAway() {
	a := &e.devSync.away
	a.mu.Lock()
	defer a.mu.Unlock()
	h, port := e.syncHome(), 0
	at := map[string]int{}
	if h != nil && e.devSync.on.Load() && !e.stopping.Load() && h.Config().On {
		at, port = e.serverIfaces(), h.Config().TCPPort()
	}
	for name, d := range a.doors {
		if at[name] == d.index && d.home == h && d.port == port && d.ln != nil {
			continue
		}
		if d.ln != nil {
			d.ln.Close()
			d.ln = nil
		}
		if at[name] == 0 {
			delete(a.doors, name)
		}
	}
	t := &synchome.Tunnels{}
	for _, name := range slices.Sorted(maps.Keys(at)) {
		d := a.doors[name]
		if d == nil || d.ln == nil {
			was := d
			d = &syncDoor{home: h, index: at[name], port: port}
			lc := net.ListenConfig{Control: system.BindTo(func() string { return name })}
			ln, err := lc.Listen(context.Background(), "tcp", ":"+strconv.Itoa(port))
			if err != nil {
				d.err = err.Error()
				if was == nil || was.err != d.err {
					logx.Warnf("sync: devices away from home cannot sync through %s: %v", name, err)
				}
			} else {
				d.ln = ln
				go takeSyncs(ln, h)
			}
			if a.doors == nil {
				a.doors = map[string]*syncDoor{}
			}
			a.doors[name] = d
		}
		switch {
		case d.ln == nil:
		case name == config.SnakeyServerIface:
			sv := e.runtime().SnakeyServer
			t.ServerPin, _ = snakey.PinOf(sv.Cert, sv.Key)
		default: // the first one's: a device hears of one
			t.WireGuardKey = cmp.Or(t.WireGuardKey, system.NVRAM{R: e.R}.Get(name+"_pub"))
		}
	}
	a.tunnels.Store(t)
}

// serverIfaces are the interfaces of the router's servers that run, each with
// its index.
func (e *Engine) serverIfaces() map[string]int {
	out := map[string]int{}
	for _, i := range e.liveIfaces() {
		n, wg := strings.CutPrefix(i.Name, wgServer)
		_, err := strconv.Atoi(n)
		if wg && err == nil || i.Name == config.SnakeyServerIface && e.sks.Status().Running {
			if at, err := net.InterfaceByName(i.Name); err == nil {
				out[i.Name] = at.Index
			}
		}
	}
	return out
}

// takeSyncs hands the connections over until ln is closed.
func takeSyncs(ln net.Listener, h *synchome.Home) {
	for {
		c, err := ln.Accept()
		switch {
		case err == nil:
			h.Take(c)
		case errors.Is(err, net.ErrClosed):
			return
		default:
			time.Sleep(time.Second)
		}
	}
}

// syncTunnels is for the answers to the devices.
func (e *Engine) syncTunnels() synchome.Tunnels {
	if t := e.devSync.away.tunnels.Load(); t != nil {
		return *t
	}
	return synchome.Tunnels{}
}
