package engine

import (
	"bufio"
	"io"
	"strings"
	"time"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/webrtc"
)

// Connections registered by client apps (ClientFlow) belong to their policy
// for as long as they live, also when the kernel forgets them in between
// (netfilter.ClientFlowKeep).

// keepFlowsEvery is how often the live ones are renewed, well within
// ClientFlowKeep.
const keepFlowsEvery = 10 * time.Minute

// keepFlowsNow renews the live registered connections, every
// keepFlowsEvery. Only the daemon's loop calls it.
func (e *Engine) keepFlowsNow(now time.Time) {
	if e.DryRun || e.Disabled() || now.Sub(e.flowsKept) < keepFlowsEvery {
		return
	}
	e.flowsKept = now
	e.keepFlows()
}

func (e *Engine) keepFlows() {
	cfg, ips := e.runtime(), e.ipset()
	counts := ips.Counts()
	known := map[string]map[string]bool{} // set: its connections
	for _, p := range cfg.Policies {
		if !p.Enabled || !p.Offered() {
			continue
		}
		for _, v6 := range []bool{false, true} {
			n := netfilter.SetName(p.ID, netfilter.KindFlow, v6)
			if counts[n] == 0 {
				continue
			}
			known[n] = map[string]bool{}
			for _, m := range ips.Members(n, 0) {
				flow, _, _ := strings.Cut(m, " ")
				known[n][flow] = true
			}
		}
	}
	if len(known) == 0 {
		return
	}
	f, ok := e.conntrackTable()
	if !ok {
		return
	}
	defer f.Close()
	for n, flows := range liveFlows(f, cfg.Settings, known) {
		_ = ips.AddMany(n, flows)
	}
}

// liveFlows returns the connections of known that are in the connection
// table with the mark of the policy they are registered for.
func liveFlows(conntrack io.Reader, s config.Settings, known map[string]map[string]bool) map[string][]string {
	live := map[string][]string{}
	sc := bufio.NewScanner(conntrack)
	sc.Buffer(make([]byte, 64*1024), 64*1024)
	for sc.Scan() {
		c, ok := webrtc.ParseConntrack(sc.Text(), s.ConnMarkMask, s.ConnMarkShift())
		if !ok {
			continue
		}
		n := netfilter.SetName(c.ID, netfilter.KindFlow, c.V6)
		if flows := known[n]; flows != nil {
			if flow := flowEntry(c, sc.Text()); flows[flow] {
				live[n] = append(live[n], flow)
			}
		}
	}
	return live
}

// flowEntry is the set entry of a connection table line (extended format:
// family, its number, protocol, its number, ...).
func flowEntry(c webrtc.Conn, line string) string {
	fields := strings.Fields(line)
	if len(fields) < 3 {
		return ""
	}
	for _, f := range fields {
		if port, ok := strings.CutPrefix(f, "sport="); ok { // the first one: as the device sent it
			return c.Src + "," + fields[2] + ":" + port + "," + c.Dst
		}
	}
	return ""
}

// movePicks hands the connections of tunnels that devices may pick no
// longer to the policy the pick belonged to. Left alone they would belong
// to nothing once the rules follow the new configuration, and go out on
// WAN. was is the runtime configuration before; applyMu is held.
func (e *Engine) movePicks(was *config.Config) {
	if was == nil || e.DryRun || e.Disabled() {
		return
	}
	now := map[int]config.Policy{}
	for _, p := range e.runtime().Policies {
		now[p.ID] = p
	}
	ips := e.ipset()
	for _, old := range was.Policies {
		if old.ChoiceOf == 0 || now[old.ID].ChoiceOf == old.ChoiceOf {
			continue
		}
		if p := now[old.ChoiceOf]; !p.Enabled || !p.Offered() {
			continue // the policy itself was turned off or removed
		}
		for _, v6 := range []bool{false, true} {
			from, to := netfilter.SetName(old.ID, netfilter.KindFlow, v6), netfilter.SetName(old.ChoiceOf, netfilter.KindFlow, v6)
			if flows := ips.Members(from, 0); len(flows) > 0 { // each with the time it has left
				_ = ips.AddMany(to, flows)
				_ = ips.Flush(from)
			}
		}
		e.dropConntrack(old.ID)
	}
}
