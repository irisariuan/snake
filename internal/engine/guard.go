package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/dnsmasq"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/system"
)

// The kill switch without snake. When snake lives on a USB drive (package
// site), the router can run without it: until the drive is mounted after a
// boot, and for as long as it is missing. For that time the launcher in
// flash applies what is written here: the rules snake itself would have
// while no tunnel is up, for the policies with a kill switch and only for
// them. So what the kernel can tell by itself is blocked: whole devices,
// address ranges, networks, and sites (dnsmasq fills their sets by plain
// names; the addresses learned by other rules are those known at the last
// save). What needs the running daemon is not: sites that are told only by
// the name in the connection, and device sessions.
//
// Files, all read by site/launcher.sh:
//
//	sets          ipset restore
//	rules         "family priority fwmark mark/mask table": unreachable tables
//	4.mangle ...  iptables-restore --noflush, by family and table
//	hooks         "family table chain match...": jumps from the built-in chains
//	dnsmasq.conf  dnsmasq's part

// guardMu keeps the two writers of the folder apart.
var guardMu sync.Mutex

// guardConfig is the configuration with only what the guard covers.
func guardConfig(cfg *config.Config) *config.Config {
	c := *cfg
	c.Policies = nil
	for _, p := range cfg.Policies {
		if p.Enabled && p.KillSwitch {
			c.Policies = append(c.Policies, p)
		}
	}
	c.SnakeyServer = config.SnakeyServer{} // does not run without the daemon
	return &c
}

func (e *Engine) guardStates(cfg *config.Config, caps Caps) []netfilter.PolicyState {
	states := e.states(cfg, caps)
	for i := range states {
		st := &states[i]
		st.ActiveTunnel = ""
		if st.IPv6Mode == netfilter.V6Route {
			st.IPv6Mode = netfilter.V6Block
		}
		if st.WebRTCMode == netfilter.RTCQueue {
			st.WebRTCMode = netfilter.RTCPorts // no daemon reads a queue
		}
		st.Sessions, st.DropSessions, st.HoldSessions = false, false, false
		st.BlockDNS, st.Redirects, st.Led, st.ReverseDNS = false, false, false, false
		st.Leads, st.TakenPort, st.TakenIfaces, st.KeptFlows = nil, 0, nil, false
	}
	return states
}

// WriteGuard writes the whole guard for the loaded configuration.
func (e *Engine) WriteGuard() error {
	cfg, caps := e.runtime(), e.Caps()
	return joinErrs(e.writeGuard(cfg, caps), e.writeGuardSets(cfg, caps))
}

func joinErrs(errs ...error) error {
	var out []string
	for _, err := range errs {
		if err != nil {
			out = append(out, err.Error())
		}
	}
	if len(out) == 0 {
		return nil
	}
	return fmt.Errorf("%s", strings.Join(out, "; "))
}

// writeGuard writes everything but the learned addresses, on every apply:
// files that did not change are left alone.
func (e *Engine) writeGuard(cfg *config.Config, caps Caps) error {
	if e.DryRun || e.P.Guard == "" {
		return nil
	}
	guardMu.Lock()
	defer guardMu.Unlock()
	if err := os.MkdirAll(e.P.Guard, 0o700); err != nil {
		return err
	}
	g := guardConfig(cfg)
	s := g.Settings
	states := e.guardStates(g, caps)
	files := map[string]string{}

	fams := []bool{false}
	if caps.IPv6 {
		fams = append(fams, true)
	}
	var rules strings.Builder
	for _, st := range states {
		for _, v6 := range fams {
			if v6 && st.IPv6Mode == netfilter.V6Off {
				continue
			}
			fmt.Fprintf(&rules, "%s %d fwmark 0x%x/0x%x %d\n", famName(v6), netfilter.PolicyPrefBase+st.Policy.ID,
				s.PolicyMark(st.Policy.ID), s.RouteMask(), netfilter.PolicyTableBase+st.Policy.ID)
		}
	}
	files["rules"] = rules.String()

	plan := netfilter.Build(s, states, netfilter.Options{IPv6: caps.IPv6, IPv6NAT: caps.IPv6NAT, LANAddr: e.lanAddr()})
	for key, payload := range plan.Restore {
		files[strings.Replace(key, "/", ".", 1)] = payload
	}
	var hooks strings.Builder
	for _, h := range plan.Hooks {
		fmt.Fprintf(&hooks, "%s %s %s %s\n", famName(h.V6), h.Table, h.Chain, strings.Join(h.Args, " "))
	}
	files["hooks"] = hooks.String()
	files["dnsmasq.conf"] = dnsmasq.GenerateWith(g, false, dnsmasq.Options{}, dnsUpstreams(states, nil))

	var errs []error
	for name, content := range files {
		if _, err := system.WriteIfChanged(filepath.Join(e.P.Guard, name), []byte(content), 0o600); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 {
		// Tables that are no longer generated (IPv6 turned off).
		if list, err := os.ReadDir(e.P.Guard); err == nil {
			for _, f := range list {
				if _, ok := files[f.Name()]; !ok && f.Name() != "sets" {
					_ = os.Remove(filepath.Join(e.P.Guard, f.Name()))
				}
			}
		}
	}
	if e.guardLacks(g, states) {
		errs = append(errs, e.writeGuardSetsLocked(g, states, caps))
	}
	return joinErrs(errs...)
}

func famName(v6 bool) string {
	if v6 {
		return "6"
	}
	return "4"
}

// guardLacks reports whether a set that the rules name is not in the saved
// ones: iptables refuses a whole table that names a set that does not exist.
func (e *Engine) guardLacks(g *config.Config, states []netfilter.PolicyState) bool {
	b, err := os.ReadFile(filepath.Join(e.P.Guard, "sets"))
	if err != nil {
		return true
	}
	have := string(b)
	return slices.ContainsFunc(guardSpecs(g, states, e.Caps()), func(sp netfilter.SetSpec) bool {
		return !strings.Contains(have, "create "+sp.Name+" ")
	})
}

func guardSpecs(g *config.Config, states []netfilter.PolicyState, caps Caps) []netfilter.SetSpec {
	return append(setSpecs(g, states, caps.IPv6), clientFlowSpecs(states, caps.IPv6)...)
}

// writeGuardSets writes the sets as they are now: as often as snake saves
// the learned addresses, to spare the flash.
func (e *Engine) writeGuardSets(cfg *config.Config, caps Caps) error {
	if e.DryRun || e.P.Guard == "" || e.Disabled() {
		return nil
	}
	guardMu.Lock()
	defer guardMu.Unlock()
	if err := os.MkdirAll(e.P.Guard, 0o700); err != nil {
		return err
	}
	g := guardConfig(cfg)
	return e.writeGuardSetsLocked(g, e.guardStates(g, caps), caps)
}

func (e *Engine) writeGuardSetsLocked(g *config.Config, states []netfilter.PolicyState, caps Caps) error {
	var b strings.Builder
	for _, sp := range guardSpecs(g, states, caps) {
		out, err := e.R.Run("ipset", "save", sp.Name)
		if err != nil {
			logx.Warnf("kill switch for a missing USB drive: set %s: %v", sp.Name, err)
			continue
		}
		b.WriteString(savedSet(sp.Name, out))
	}
	_, err := system.WriteIfChanged(filepath.Join(e.P.Guard, "sets"), []byte(b.String()), 0o600)
	return err
}

// savedSet is the output of "ipset save" in an order that does not change,
// without the time each entry has left: it gets the set's whole time again.
// Sets that hold devices or connections are kept empty.
func savedSet(name, out string) string {
	var create string
	var adds []string
	learned := true
	for _, k := range []string{netfilter.KindSession, netfilter.KindFlow} {
		learned = learned && !strings.HasSuffix(name[:len(name)-1], "_"+k)
	}
	for _, l := range strings.Split(out, "\n") {
		switch l = strings.TrimSpace(l); {
		case strings.HasPrefix(l, "create "):
			create = l
		case strings.HasPrefix(l, "add ") && learned:
			f := strings.Fields(l)
			if i := slices.Index(f, "timeout"); i >= 0 && i+1 < len(f) {
				f = slices.Delete(f, i, i+2)
			}
			adds = append(adds, strings.Join(f, " "))
		}
	}
	if create == "" {
		return ""
	}
	sort.Strings(adds)
	return strings.Join(append([]string{create}, adds...), "\n") + "\n"
}
