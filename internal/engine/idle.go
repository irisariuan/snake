package engine

import (
	"bufio"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/webrtc"
	"github.com/irisariuan/snake/internal/wireguard"
)

// Stop when idle (a policy's stop_idle switch): a saved WireGuard tunnel
// whose policies all have the switch on is disconnected once none of them
// has had a connection for idle_stop_after seconds.
//
// Disconnected means silent, not removed: the interface, its routes and
// its rules stay, the keepalive is switched off and health checks pause,
// so nothing is sent and the VPN server sees no client. WireGuard
// handshakes by itself on the next packet, so the first connection goes
// through the tunnel as usual: nothing has to notice the traffic first,
// and nothing can leak to WAN in between. The daemon sees the tunnel send
// again within idleTick and resumes the keepalive and the health checks.
//
// OpenVPN clients and the firmware's own clients hold a session for as
// long as they run and are not covered.

const (
	// idleTick is how often idle tunnels are checked for traffic.
	idleTick = 5 * time.Second
	// idleScanEvery is how often connections are counted for tunnels that
	// are connected.
	idleScanEvery = 20 * time.Second
	// idleSettle is how long after disconnecting a tunnel its sent bytes
	// are not read as traffic: the answers to the last health probe make
	// WireGuard send a keepalive of its own about ten seconds later.
	idleSettle = 30 * time.Second
)

type idleState struct {
	mu       sync.Mutex
	last     map[string]time.Time // tunnel: last time one of its policies had a connection
	idle     map[string]bool      // tunnel: disconnected
	since    map[string]time.Time // idle tunnel: when it was disconnected
	tx       map[string]uint64    // idle tunnel: bytes sent when it was last looked at
	lastScan time.Time
	sni      map[int]uint64 // SNI proxy connections per policy at the last scan
}

// idleTunnels maps the tunnels that may disconnect when idle to the
// policies using them.
func idleTunnels(c *config.Config) map[string][]int {
	out := map[string][]int{}
	never := map[string]bool{}
	for _, p := range c.Policies {
		if !p.Enabled {
			continue
		}
		for _, t := range p.Tunnels {
			if !p.StopIdle {
				never[t] = true
				continue
			}
			if w, ok := c.WireGuardTunnel(t); ok && w.Enabled && config.WireGuardSlot(t) > 0 {
				out[t] = append(out[t], p.ID)
			}
		}
	}
	for t := range never {
		delete(out, t)
	}
	return out
}

// IdleTunnels lists the tunnels disconnected for being idle.
func (e *Engine) IdleTunnels() []string {
	e.idle.mu.Lock()
	defer e.idle.mu.Unlock()
	out := []string{}
	for t := range e.idle.idle {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// idleForget drops what is known about tunnels that were just created
// again (a restart): they are connected, with their keepalive on, and
// their health is checked from the next check on.
func (e *Engine) idleForget(tunnels ...string) {
	st := &e.idle
	st.mu.Lock()
	defer st.mu.Unlock()
	now := time.Now()
	for _, t := range tunnels {
		if st.idle[t] {
			delete(st.idle, t)
			delete(st.tx, t)
			delete(st.since, t)
			st.last[t] = now
		}
	}
}

func (e *Engine) tunnelIdle(t string) bool {
	e.idle.mu.Lock()
	defer e.idle.mu.Unlock()
	return e.idle.idle[t]
}

// txBytes reads how many bytes an interface has sent.
func (e *Engine) txBytes(iface string) (uint64, bool) {
	if e.ifaceTx != nil {
		return e.ifaceTx(iface)
	}
	b, err := os.ReadFile("/sys/class/net/" + iface + "/statistics/tx_bytes")
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return n, err == nil
}

// idleCheckNow runs idleCheck with the kernel's connection table.
func (e *Engine) idleCheckNow() {
	if e.DryRun || e.Disabled() {
		return
	}
	e.idleCheck(time.Now(), func() (io.ReadCloser, bool) { return e.conntrackTable() })
}

// idleCheck wakes idle tunnels that send again and disconnects tunnels
// whose policies have had no connection for the grace period. conntrack
// opens the connection table (false: it cannot be read).
func (e *Engine) idleCheck(now time.Time, conntrack func() (io.ReadCloser, bool)) {
	cfg := e.runtime()
	elig := idleTunnels(cfg)
	wgs, _ := neededTunnels(cfg)
	running := map[string]wireguard.Tunnel{}
	for _, t := range wgs {
		running[t.Name] = t
	}
	for t := range elig {
		if _, ok := running[t]; !ok {
			delete(elig, t)
		}
	}
	st := &e.idle
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.last == nil {
		st.last, st.since, st.idle, st.tx, st.sni = map[string]time.Time{}, map[string]time.Time{}, map[string]bool{}, map[string]uint64{}, map[int]uint64{}
	}
	var woke, slept []string
	wake := func(t string) {
		if w, ok := running[t]; ok {
			e.wg.Keepalive(w, true)
		}
		delete(st.idle, t)
		delete(st.tx, t)
		st.last[t] = now
		woke = append(woke, t)
	}
	// Tunnels the switch no longer covers.
	for t := range st.last {
		if _, ok := elig[t]; !ok {
			if st.idle[t] {
				wake(t)
			}
			delete(st.last, t)
		}
	}
	if len(elig) == 0 {
		st.lastScan = time.Time{}
		e.idleReport(woke, nil)
		return
	}
	// Idle tunnels: any byte sent is traffic (nothing of snake's sends
	// into an idle tunnel).
	for t := range elig {
		if !st.idle[t] || now.Sub(st.since[t]) < idleSettle {
			continue
		}
		tx, ok := e.txBytes(config.TunnelInterface(t))
		if !ok {
			wake(t) // cannot tell: stay connected
			continue
		}
		if base, seen := st.tx[t]; !seen {
			st.tx[t] = tx
		} else if tx != base {
			wake(t)
		}
	}
	// Connected tunnels: count their policies' connections.
	if now.Sub(st.lastScan) >= idleScanEvery {
		st.lastScan = now
		active, ok := map[int]bool{}, false
		if f, opened := conntrack(); opened {
			ok = true
			s := cfg.Settings
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 64*1024), 64*1024)
			for sc.Scan() {
				if c, marked := webrtc.ParseConntrack(sc.Text(), s.ConnMarkMask, s.ConnMarkShift()); marked {
					active[c.ID] = true
				}
			}
			f.Close()
		}
		// Connections relayed by the SNI proxy carry no policy mark.
		// They count while they are open, like conntrack entries do, and
		// when one came and went between two scans.
		sni := e.sni.Stats()
		if e.sniStats != nil {
			sni = e.sniStats()
		}
		by := sni.ByPolicy
		for id, n := range by {
			if n != st.sni[id] {
				active[id] = true
			}
		}
		for id, n := range sni.OpenByPolicy {
			if n > 0 {
				active[id] = true
			}
		}
		st.sni = by
		if st.sni == nil {
			st.sni = map[int]uint64{}
		}
		grace := time.Duration(cfg.Settings.IdleStopAfter) * time.Second
		for t, ids := range elig {
			if st.idle[t] {
				continue
			}
			busy := !ok // connections cannot be counted: stay connected
			for _, id := range ids {
				busy = busy || active[id]
			}
			if _, seen := st.last[t]; busy || !seen {
				st.last[t] = now
				continue
			}
			if now.Sub(st.last[t]) >= grace {
				e.wg.Keepalive(running[t], false)
				st.idle[t] = true
				st.since[t] = now
				delete(st.tx, t)
				slept = append(slept, t)
			}
		}
	}
	e.idleReport(woke, slept)
}

func (e *Engine) idleReport(woke, slept []string) {
	sort.Strings(woke)
	sort.Strings(slept)
	for _, t := range slept {
		e.event("", "tunnel", "%s idle: disconnected until its policies have traffic again", t)
	}
	for _, t := range woke {
		e.event("", "tunnel", "%s in use again: reconnected", t)
	}
	if len(woke) > 0 && e.isDaemon() {
		go func() { // after the handshake the traffic or the keepalive started
			time.Sleep(2 * time.Second)
			e.Kick()
			e.kickLeads()
		}()
	}
}
