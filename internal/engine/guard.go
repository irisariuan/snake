package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/dnsmasq"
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
		st.BlockDNS, st.Redirects, st.Led, st.Moves, st.ReverseDNS = false, false, false, false, false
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
	errs = append(errs, e.writeSets(g, states, caps, false))
	return joinErrs(errs...)
}

func famName(v6 bool) string {
	if v6 {
		return "6"
	}
	return "4"
}

// writeGuardSets writes the addresses learned until now: as often as snake
// saves them elsewhere, to spare the flash.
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
	return e.writeSets(g, e.guardStates(g, caps), caps, true)
}

// writeSets writes the sets. What the settings say is always as they are now.
// The learned addresses are read from the kernel when learned is set, and
// otherwise, or when they are not there, stay as they were saved.
func (e *Engine) writeSets(g *config.Config, states []netfilter.PolicyState, caps Caps, learned bool) error {
	path := filepath.Join(e.P.Guard, "sets")
	fixed := e.fixedEntries(g, states)
	saved := map[string][]string{}
	if b, err := os.ReadFile(path); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Fields(l); len(f) == 3 && f[0] == "add" {
				saved[f[1]] = append(saved[f[1]], f[2])
			}
		}
	}
	// All sets come first: the rules name them, and one entry that the
	// kernel refuses must not keep the other sets away.
	var b, adds strings.Builder
	for _, sp := range append(setSpecs(g, states, caps.IPv6), clientFlowSpecs(states, caps.IPv6)...) {
		entries, ok := fixed[sp.Name]
		if !ok && !passing(sp.Name) {
			entries = saved[sp.Name]
			if learned {
				if out, err := e.R.Run("ipset", "save", sp.Name); err == nil {
					entries = setEntries(out)
				}
			}
		}
		b.WriteString(sp.Create() + "\n")
		for _, m := range entries {
			adds.WriteString("add " + sp.Name + " " + m + "\n")
		}
	}
	_, err := system.WriteIfChanged(path, []byte(b.String()+adds.String()), 0o600)
	return err
}

// fixedEntries are the members of the sets that only the settings and the
// lists of AS numbers decide, as Apply fills them.
func (e *Engine) fixedEntries(g *config.Config, states []netfilter.PolicyState) map[string][]string {
	out := map[string][]string{}
	put := func(name4, name6 string, entries []string) {
		out[name4], out[name6] = netfilter.SplitFamilies(entries)
	}
	put(netfilter.DoHSet4, netfilter.DoHSet6, config.Active(g.Settings.DoHAddresses))
	for _, st := range states {
		p := st.Policy
		for _, k := range dropKinds(st) {
			asns, cidrs := e.domainSet(p).DropNets(k[1] == netfilter.KindHoldNet, p.Pretends())
			put(netfilter.SetName(p.ID, k[1], false), netfilter.SetName(p.ID, k[1], true), e.netEntriesOf(asns, cidrs))
		}
		put(netfilter.SetName(p.ID, netfilter.KindNet, false), netfilter.SetName(p.ID, netfilter.KindNet, true), e.netEntries(p))
	}
	return out
}

// passing: the set holds sessions or connections, which do not outlive a boot.
func passing(name string) bool {
	return strings.HasSuffix(name[:len(name)-1], "_"+netfilter.KindSession) || strings.HasSuffix(name[:len(name)-1], "_"+netfilter.KindFlow)
}

// setEntries are the members in the output of "ipset save", sorted, without
// the time each has left: it gets the set's whole time again.
func setEntries(out string) []string {
	var entries []string
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) >= 3 && f[0] == "add" {
			entries = append(entries, f[2])
		}
	}
	sort.Strings(entries)
	return entries
}
