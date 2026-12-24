package engine

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/snakey"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

// Pairing by icons (internal/snakey/pairing.go): one wait for a
// device on the router's own server at a time, and joins of other servers
// keyed by id.

type pairing struct {
	mu    sync.Mutex
	wait  *snakey.Waiting
	joins map[string]*snakey.Joining
}

// pairListen is where the router waits for a device; tests change it.
var pairListen = pairAll

const pairAll = ":7445"

// pairBrowseWait is how long a nearby search listens for answers.
const pairBrowseWait = 2 * time.Second

// SnakeyPairWait starts waiting for a device to join the router's own
// snakey server, or returns the wait already running.
func (e *Engine) SnakeyPairWait() (snakey.PairStatus, error) {
	e.pair.mu.Lock()
	defer e.pair.mu.Unlock()
	if w := e.pair.wait; w != nil && w.Active() {
		return w.Status(), nil
	}
	c := e.runtime()
	if c == nil || !c.SnakeyServer.Enabled {
		return snakey.PairStatus{}, errors.New("the snakey server is off: enable and save it first")
	}
	if _, _, err := e.SnakeyInvite(); err != nil {
		return snakey.PairStatus{}, err
	}
	if e.managePairs() {
		return snakey.PairStatus{}, errors.New("the router is waiting for a device that will manage it: stop that first")
	}
	var addrs []string
	if ip := e.lanAddr(); ip != "" {
		addrs = append(addrs, ip)
	}
	host := e.hostOf(c)
	if host != "" {
		addrs = append(addrs, host)
	}
	w, err := snakey.WaitForDevice(pairListen, e.shownName(c), addrs, e.addPairedDevice)
	if err != nil {
		return snakey.PairStatus{}, err
	}
	e.pair.wait = w
	return w.Status(), nil
}

// shownName is what devices nearby list the router as.
func (e *Engine) shownName(c *config.Config) string {
	name, _, _ := strings.Cut(e.hostOf(c), ".")
	if name == "" {
		return "Snake router"
	}
	return name
}

// addPairedDevice adds a device that the icons have proven to the router's own
// server, saves and applies, and returns its name and the invite.
func (e *Engine) addPairedDevice(d pair.Device) (string, string, error) {
	var name string
	_, err := e.UpdateConfig(func(c *config.Config) error {
		sv := &c.SnakeyServer
		if !sv.Enabled {
			return errors.New("the snakey server was turned off")
		}
		for _, x := range sv.Devices {
			if x.Pin == d.Pin {
				return errors.New("this device is already in the list as " + x.Name)
			}
		}
		name = sv.FreeSnakeyDeviceName(d.Name)
		dev := config.SnakeyDevice{Name: name, Pin: d.Pin}
		if sv.Mamba || sv.Cobra {
			dev.MambaKey = d.MambaKey
		}
		sv.Devices = append(sv.Devices, dev)
		return nil
	})
	if err != nil {
		return "", "", err
	}
	invite, _, err := e.SnakeyInvite()
	return name, invite, err
}

// SnakeyPairWaitStatus is the state of the current wait.
func (e *Engine) SnakeyPairWaitStatus(id string) (snakey.PairStatus, error) {
	w, err := e.pairWait(id)
	if err != nil {
		return snakey.PairStatus{}, err
	}
	return w.Status(), nil
}

// SnakeyPairWaitAnswer passes the person's verdict on the icons of an
// older device.
func (e *Engine) SnakeyPairWaitAnswer(id string, match bool) (snakey.PairStatus, error) {
	w, err := e.pairWait(id)
	if err != nil {
		return snakey.PairStatus{}, err
	}
	if err := w.Answer(match); err != nil {
		return w.Status(), err
	}
	return w.Status(), nil
}

// SnakeyPairWaitCancel stops waiting.
func (e *Engine) SnakeyPairWaitCancel(id string) (snakey.PairStatus, error) {
	w, err := e.pairWait(id)
	if err != nil {
		return snakey.PairStatus{}, err
	}
	w.Cancel()
	return w.Status(), nil
}

func (e *Engine) pairWait(id string) (*snakey.Waiting, error) {
	e.pair.mu.Lock()
	defer e.pair.mu.Unlock()
	if w := e.pair.wait; w != nil && w.Status().ID == id {
		return w, nil
	}
	return nil, errors.New("this pairing is over: start again")
}

// SnakeyPairNearby lists snakey servers waiting for a device on the LAN.
func (e *Engine) SnakeyPairNearby(ctx context.Context) []pair.Found {
	found, _ := pair.Browse(ctx, pairBrowseWait)
	return found
}

// SnakeyPairJoin connects to a server waiting for a device, as a new
// outbound tunnel named name; the state says whether to enter its icons or
// to compare them.
func (e *Engine) SnakeyPairJoin(ctx context.Context, where, name string) (snakey.PairStatus, error) {
	j, err := snakey.JoinServer(ctx, where, name)
	if err != nil {
		return snakey.PairStatus{}, err
	}
	st := j.Status()
	e.pair.mu.Lock()
	if e.pair.joins == nil {
		e.pair.joins = map[string]*snakey.Joining{}
	}
	for id, old := range e.pair.joins { // one at a time is plenty
		old.Cancel()
		delete(e.pair.joins, id)
	}
	e.pair.joins[st.ID] = j
	e.pair.mu.Unlock()
	return st, nil
}

// SnakeyPairJoinAnswer passes the person's answer. When it is right it
// waits for the server to add this router and returns the tunnel's configuration
// text, for the web UI to put into the new tunnel.
func (e *Engine) SnakeyPairJoinAnswer(id string, v snakey.Verdict) (snakey.PairStatus, string, error) {
	e.pair.mu.Lock()
	j := e.pair.joins[id]
	e.pair.mu.Unlock()
	if j == nil {
		return snakey.PairStatus{}, "", errors.New("this pairing is over: start again")
	}
	defer func() {
		e.pair.mu.Lock()
		delete(e.pair.joins, id)
		e.pair.mu.Unlock()
	}()
	c, err := j.Answer(v)
	if err != nil {
		return j.Status(), "", err
	}
	return j.Status(), c.Text(), nil
}
