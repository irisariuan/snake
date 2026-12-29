package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/irisariuan/snake-core/shared/control"
	"github.com/irisariuan/snake-core/shared/snakeypair"
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/fwnet"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/snakey"
	"github.com/irisariuan/snake/internal/system"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

// The manage experiment: the Snake Apps manage the router like a computer
// (snake-core shared/control). Devices paired by icons see its state and
// switch its policies; everything else stays with the router's page.

// manageBody is the longest request of a managing device: a switch.
const manageBody = 1 << 16

// manage lets the devices in. waits is for them and for those that sync
// (synchome.go); the snakey server's wait (pairing) uses the same port, so one
// runs at a time.
type manage struct {
	m     *control.Manager
	waits snakeypair.Waits
	// on is the experiment's flag as last applied. While it is off nobody
	// gets in, also when that could not be saved in the manager's file.
	on  atomic.Bool
	err error // why the flag could not be followed (Engine.mu)

	netMu sync.Mutex // one followMainNet at a time
	net   atomic.Pointer[mainNet]
}

// mainNet is the main network as it was last seen: a device that connects
// costs no look of its own.
type mainNet struct {
	iface string
	index int // the socket is bound to this, not to the name (0: not there)
	nets  []netip.Prefix
}

var errManageOff = errors.New("turn the experiment on and save first")

// configureManage follows the experiment's flag. e.applyMu is held.
func (e *Engine) configureManage(cfg *config.Config) {
	if e.DryRun || !e.isDaemon() {
		return
	}
	on := cfg.Experiment(config.FlagManage, Experimental()).Router
	m := e.manager()
	e.manage.on.Store(on)
	e.mu.Lock()
	e.manage.err = nil
	e.mu.Unlock()
	if m == nil {
		if !on {
			return // what the file says does not count
		}
		m = e.newManager()
		e.followMainNet()
		m.Start()
		e.mu.Lock()
		e.manage.m = m
		e.mu.Unlock()
	}
	// A file that could not be read is in the View, and was logged.
	if v := m.View(); v.On != on && v.FileError == "" {
		if err := m.Set(on, v.Port); err != nil {
			logx.Errorf("manage: %v", err)
			e.mu.Lock()
			e.manage.err = err
			e.mu.Unlock()
		}
	}
	if !on { // Set does it only when it could save that
		e.manage.waits.Stop(pair.Control)
	}
	e.followMainNet()
}

// followMainNet looks at the main network again. When the firmware made its
// bridge anew, a socket bound to the old one hears nothing more.
func (e *Engine) followMainNet() {
	e.manage.netMu.Lock()
	defer e.manage.netMu.Unlock()
	was := e.manage.net.Load()
	m, h := e.manager(), e.syncHome()
	if was != nil && h == nil && (m == nil || !m.Config().On) {
		return
	}
	now := &mainNet{iface: e.mainIface()}
	if i, err := net.InterfaceByName(now.iface); err == nil {
		now.index = i.Index
	}
	now.nets = fwnet.Prefixes([]string{now.iface}, e.liveIfaces())
	e.manage.net.Store(now)
	if was != nil && now.index != 0 && (was.index != now.index || was.iface != now.iface) {
		logx.Infof("the main network changed: listening again for the devices that manage the router or sync through it")
		if m != nil {
			m.Rebind()
		}
		if h != nil {
			h.Rebind()
		}
		e.manage.waits.NetworkChanged()
	}
}

// manager is nil until the experiment is on.
func (e *Engine) manager() *control.Manager {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.manage.m
}

func (e *Engine) newManager() *control.Manager {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(e.managedStatus())
	})
	control.PolicyRoutes(mux, e.policySwitches, e.switchPolicy)
	theirs := control.Only(mux, "GET /v1/status", "GET /v1/policies", "POST /v1/policies/{id}")
	return control.NewManager(control.ManagerOptions{
		Options: control.Options{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !e.manage.on.Load() {
					http.Error(w, "off", http.StatusForbidden)
					return
				}
				theirs.ServeHTTP(w, r)
			}),
			// The main network only, whatever the firewall lets in.
			Control: system.BindTo(func() string { return e.manage.net.Load().iface }),
			Allow:   e.onMainNetwork,
			Body:    manageBody,
			Logf:    logx.Warnf,
		},
		Path:  control.Path(e.P.Config),
		Name:  func() string { return e.shownName(e.runtime()) },
		Waits: &e.manage.waits,
		Pair:  e.devicePair,
		Taken: e.otherPort(ForSync),
		This:  "this router", Restart: "restart Snake",
	})
}

// devicePair is where the router waits for a device, and what it shows.
func (e *Engine) devicePair() snakeypair.WaitOptions {
	o := snakeypair.WaitOptions{Listen: pairListen, Self: "router"}
	if pairListen == pairAll { // not in tests: no mDNS
		o.Name = e.shownName(e.runtime())
	}
	if ip := e.lanAddr(); ip != "" {
		o.Addrs = []string{ip}
	}
	return o
}

// onMainNetwork: a may connect, as an address of the main network.
func (e *Engine) onMainNetwork(a netip.Addr) bool { return e.manage.on.Load() && e.inMainNetwork(a) }

func (e *Engine) inMainNetwork(a netip.Addr) bool {
	return slices.ContainsFunc(e.manage.net.Load().nets, func(p netip.Prefix) bool { return p.Contains(a.Unmap()) })
}

// stopManage ends it with the daemon.
func (e *Engine) stopManage() {
	e.manage.waits.Close(errors.New("Snake is shutting down"))
	if m := e.manager(); m != nil {
		m.Close()
	}
}

// ManageInfo is what the page shows of the manage experiment.
type ManageInfo struct {
	control.View
	// Pairing is the wait for a device, or the last one.
	Pairing *snakey.PairStatus `json:"pairing,omitempty"`
}

// Manage returns the paired devices and the state (nil: off).
func (e *Engine) Manage() *ManageInfo {
	e.mu.Lock()
	m, err := e.manage.m, e.manage.err
	e.mu.Unlock()
	if m == nil || !e.manage.on.Load() {
		return nil
	}
	in := &ManageInfo{View: m.View()}
	if err != nil && in.Status.Error == "" {
		in.Status.Error = err.Error()
	}
	if st, err := m.PairStatus(""); err == nil {
		s := snakey.ShownPairing(st)
		in.Pairing = &s
	}
	return in
}

// What a device pairs for: to manage the router, or to sync through it.
const (
	ForManage = "manage"
	ForSync   = "sync"
)

// devicesOf has the devices paired for that: nil while it is off. err is why it
// could not be switched on.
func (e *Engine) devicesOf(what string) (m *control.Manager, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	switch {
	case what == ForSync && e.devSync.home != nil:
		return e.devSync.home.Manager, e.devSync.err
	case what == ForManage:
		return e.manage.m, e.manage.err
	}
	return nil, e.devSync.err
}

// isOn: the flag of that experiment, as last applied.
func (e *Engine) isOn(what string) bool {
	if what == ForSync {
		return e.devSync.on.Load()
	}
	return e.manage.on.Load()
}

// otherPort refuses the port that the devices use which pair for the other.
func (e *Engine) otherPort(other string) func(int) error {
	return func(port int) error {
		if m, _ := e.devicesOf(other); m != nil && e.isOn(other) && m.Config().TCPPort() == port {
			return fmt.Errorf("port %d is in use by the experiment %q: choose another", port, other)
		}
		return nil
	}
}

// managed runs do on the devices paired for what and returns the pairing it
// answers.
func (e *Engine) managed(what string, do func(*control.Manager) (snakeypair.Status, error)) (snakey.PairStatus, error) {
	m, err := e.devicesOf(what)
	if m == nil {
		if err == nil {
			err = errManageOff
		}
		return snakey.PairStatus{}, err
	}
	st, err := do(m)
	return snakey.ShownPairing(st), err
}

// DevicePair starts waiting for a device that may manage the router, or sync
// through it.
func (e *Engine) DevicePair(what string) (snakey.PairStatus, error) {
	return e.managed(what, func(m *control.Manager) (snakeypair.Status, error) {
		if !e.isOn(what) {
			return snakeypair.Status{}, errManageOff
		}
		if _, err := e.devicesOf(what); err != nil {
			return snakeypair.Status{}, err
		}
		e.pair.mu.Lock()
		busy := e.pair.wait != nil && e.pair.wait.Active()
		e.pair.mu.Unlock()
		if busy {
			return snakeypair.Status{}, errors.New("the snakey server is waiting for a device: stop that first")
		}
		st, err := m.PairWait("", true)
		if err == nil && !e.isOn(what) { // switched off just now
			m.PairCancel(st.ID)
			return snakeypair.Status{}, errManageOff
		}
		return st, err
	})
}

// DevicePairStatus is the state of that wait.
func (e *Engine) DevicePairStatus(what, id string) (snakey.PairStatus, error) {
	return e.managed(what, func(m *control.Manager) (snakeypair.Status, error) { return m.PairStatus(id) })
}

// DevicePairAnswer passes the person's verdict on an older device's icons.
func (e *Engine) DevicePairAnswer(what, id string, match bool) (snakey.PairStatus, error) {
	return e.managed(what, func(m *control.Manager) (snakeypair.Status, error) { return m.PairAnswer(id, match) })
}

// DevicePairCancel stops waiting.
func (e *Engine) DevicePairCancel(what, id string) (snakey.PairStatus, error) {
	return e.managed(what, func(m *control.Manager) (snakeypair.Status, error) { return m.PairCancel(id) })
}

// devicePairs: a wait for one of these devices has the port.
func (e *Engine) devicePairs() bool {
	return slices.ContainsFunc([]string{ForManage, ForSync}, func(what string) bool {
		st, err := e.DevicePairStatus(what, "")
		return err == nil && (st.State == snakey.PairWaiting || st.State == snakey.PairIcons || st.State == snakey.PairOther)
	})
}

// DeviceRemove takes a device off the list.
func (e *Engine) DeviceRemove(what, name string) error {
	m, _ := e.devicesOf(what)
	if m == nil {
		return errManageOff
	}
	if err := m.Remove(name); !errors.Is(err, control.ErrNoController) { // gone already
		return err
	}
	return nil
}

// The state as the apps read a computer's (snake-core daemon.Status, with
// the texts of daemon/way.go, which the apps translate). Without a
// config_revision they offer the policies' switches and nothing else.
type managedStatus struct {
	Version string `json:"version"`
	// Router tells the apps that it is no computer.
	Router bool `json:"router"`
	// RouterKey is the key the apps save it by, ServerPin that of its snakey
	// server: a device shows the router, the tunnel to it and this as one.
	System    string          `json:"system"`
	RouterKey string          `json:"router_key,omitempty"`
	ServerPin string          `json:"server_pin,omitempty"`
	Running   bool            `json:"running"`
	Stopped   bool            `json:"stopped,omitempty"`
	Mode      string          `json:"mode"`
	Interface string          `json:"interface"`
	Features  []string        `json:"features"`
	Tunnels   []managedTunnel `json:"tunnels"`
	Policies  []managedPolicy `json:"policies"`
	Stats     managedStats    `json:"stats"`
}

type managedTunnel struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Running bool   `json:"running"`
	Error   string `json:"error,omitempty"`
	// LastHandshake is when it was last known to work.
	LastHandshake *time.Time `json:"last_handshake,omitempty"`
	Rx            uint64     `json:"rx"`
	Tx            uint64     `json:"tx"`
}

type managedPolicy struct {
	ID     int    `json:"id"`
	State  string `json:"state"`
	Tunnel string `json:"tunnel,omitempty"`
	Text   string `json:"text"`
}

// managedStats: the router does not count connections, but older apps
// expect the fields.
type managedStats struct{ Direct, Tunnel, Blocked, Failed, DNS uint64 }

func (e *Engine) managedStatus() managedStatus {
	cfg := e.runtime()
	off := e.Disabled()
	st := managedStatus{Version: Version, Router: true, System: runtime.GOOS, Running: !off, Stopped: off, Mode: "router", Features: []string{},
		Tunnels: []managedTunnel{}, Policies: e.managedPolicies(cfg)}
	if e.AppKey != nil {
		st.RouterKey = e.AppKey()
	}
	if sv := cfg.SnakeyServer; sv.Cert != "" {
		st.ServerPin, _ = snakey.PinOf(sv.Cert, sv.Key)
	}
	snap := e.mon.Snapshot()
	for _, id := range usedTunnels(cfg) {
		h := snap[id]
		t := managedTunnel{ID: id, Name: shownTunnel(cfg, id), Type: tunnelType(id), Running: !off && (h.Healthy || e.tunnelIdle(id))} // idle: ready, no failure
		if t.Running {
			at := h.Handshake
			if at.IsZero() && h.Healthy {
				at = h.LastChecked
			}
			if !at.IsZero() {
				t.LastHandshake = &at
			}
			ifc := config.TunnelInterface(id)
			t.Rx, t.Tx = ifaceBytes(ifc, "rx"), ifaceBytes(ifc, "tx")
		} else if !off {
			t.Error = "This tunnel is not connected." // the apps' words
		}
		st.Tunnels = append(st.Tunnels, t)
	}
	return st
}

// tunnelType is the apps' name for the kind of a tunnel.
func tunnelType(id string) string {
	switch {
	case config.IsWireGuard(id):
		return "wireguard"
	case config.SnakeySlot(id) > 0:
		return "snakey"
	}
	return "openvpn"
}

func ifaceBytes(iface, dir string) uint64 {
	b, _ := os.ReadFile("/sys/class/net/" + iface + "/statistics/" + dir + "_bytes")
	n, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return n
}

// managedPolicies says how each policy's connections go right now.
func (e *Engine) managedPolicies(cfg *config.Config) []managedPolicy {
	off := e.Disabled()
	out := []managedPolicy{}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, p := range cfg.Policies {
		if p.ChoiceOf != 0 {
			continue // belongs to another one
		}
		w := managedPolicy{ID: p.ID}
		active := e.activeTunnel(p)
		switch {
		case p.ForNobody && !off:
			w.State, w.Text = "off", "Does nothing: its device groups are empty"
		case off || !p.Enabled:
			w.State, w.Text = "off", "Off"
		case active != "":
			w.State, w.Tunnel, w.Text = "tunnel", active, "Connected to tunnel “"+shownTunnel(cfg, active)+"”"
		case p.KillSwitch && len(p.Tunnels) == 0:
			w.State, w.Text = "block", "Blocked: no tunnel is chosen"
		case p.KillSwitch:
			w.State, w.Text = "block", "Blocked: no tunnel is up"
		case len(p.Tunnels) == 0:
			w.State, w.Text = "direct", "Not tunnelled: no tunnel is chosen"
		default:
			w.State, w.Text = "direct", "Not tunnelled: no tunnel is up"
		}
		out = append(out, w)
	}
	return out
}

func (e *Engine) policySwitches() []control.PolicySwitch {
	cfg := e.runtime()
	text := map[int]string{}
	for _, w := range e.managedPolicies(cfg) {
		text[w.ID] = w.Text
	}
	out := []control.PolicySwitch{}
	for _, p := range cfg.Policies {
		if p.ChoiceOf == 0 {
			out = append(out, control.PolicySwitch{ID: p.ID, Name: p.Name, On: p.Enabled || p.ForNobody, Text: text[p.ID]})
		}
	}
	return out
}

func (e *Engine) switchPolicy(id int, on bool) error {
	name := ""
	_, err := e.UpdateConfig(func(c *config.Config) error {
		i := slices.IndexFunc(c.Policies, func(p config.Policy) bool { return p.ID == id })
		if i < 0 {
			return control.ErrNoPolicy
		}
		if c.Policies[i].Enabled == on {
			return errAlready
		}
		c.Policies[i].Enabled, name = on, c.Policies[i].Name
		return nil
	})
	if errors.Is(err, errAlready) {
		return nil
	}
	var apply *ApplyError
	if err == nil || errors.As(err, &apply) {
		if on {
			e.event(name, "client", "a device that manages the router turned the policy on")
		} else {
			e.event(name, "client", "a device that manages the router turned the policy off")
		}
	}
	if apply != nil { // its text tells of tunnels and other policies
		return errors.New("the change is saved, but the router could not apply everything: look at its page")
	}
	return err
}

var errAlready = errors.New("nothing to change")
