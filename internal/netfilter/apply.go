package netfilter

import (
	"bufio"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/system"
)

// Applier pushes a Plan into the kernel.
type Applier struct {
	R system.Runner
}

func bin(v6 bool, base string) string {
	if v6 {
		return "ip6" + base
	}
	return "ip" + base
}

// ExistingChains lists snake-owned chains currently present.
func (a Applier) ExistingChains(v6 bool) map[string][]string {
	out := map[string][]string{}
	fam := "4"
	if v6 {
		fam = "6"
	}
	for _, t := range []string{"raw", "mangle", "nat", "filter"} {
		s, err := a.R.Run(bin(v6, "tables"), "-t", t, "-S")
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(strings.NewReader(s))
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) == 2 && f[0] == "-N" && strings.HasPrefix(f[1], ChainMain) {
				out[fam+"/"+t] = append(out[fam+"/"+t], f[1])
			}
		}
	}
	return out
}

// Apply loads the plan atomically per table and installs hooks.
func (a Applier) Apply(p Plan) error {
	var errs []string
	for _, key := range Tables {
		payload, ok := p.Restore[key]
		if !ok {
			continue
		}
		v6 := strings.HasPrefix(key, "6/")
		if _, err := a.R.RunInput(payload, bin(v6, "tables-restore"), "--noflush"); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", key, err))
		}
	}
	for _, h := range p.Hooks {
		if err := a.ensureHook(h); err != nil {
			errs = append(errs, err.Error())
		}
	}
	// Interface hooks of patterns no longer configured (lan_interfaces
	// changed), added after the new ones so coverage has no gap.
	want := map[string]bool{}
	fams := map[bool]bool{}
	for _, h := range p.Hooks {
		fams[h.V6] = true
		if iface := hookIface(h.Args); iface != "" {
			want[ifaceHookKey(h.V6, h.Table, h.Chain, iface, hookTarget(h.Args))] = true
		}
	}
	for v6 := range fams {
		a.removeIfaceHooks(v6, func(table, chain, iface, target string) bool {
			return !want[ifaceHookKey(v6, table, chain, iface, target)]
		})
	}
	if len(errs) > 0 {
		return fmt.Errorf("netfilter: %s", strings.Join(errs, "; "))
	}
	return nil
}

// ifaceHooks are the built-in chains snake hooks per client interface,
// with the snake chain they jump to.
var ifaceHooks = []struct{ table, chain, target string }{
	{"mangle", "PREROUTING", ChainMain},
	{"nat", "PREROUTING", ChainDNS},
}

func ifaceHookKey(v6 bool, table, chain, iface, target string) string {
	return fmt.Sprintf("%v/%s/%s/%s/%s", v6, table, chain, iface, target)
}

func hookIface(args []string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-i" {
			return args[i+1]
		}
	}
	return ""
}

func hookTarget(args []string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-j" || args[i] == "-g" {
			return args[i+1]
		}
	}
	return ""
}

// removeIfaceHooks deletes the per-interface jumps into snake chains for
// which drop returns true.
func (a Applier) removeIfaceHooks(v6 bool, drop func(table, chain, iface, target string) bool) {
	b := bin(v6, "tables")
	for _, ih := range ifaceHooks {
		out, err := a.R.Run(b, "-t", ih.table, "-S", ih.chain)
		if err != nil {
			continue
		}
		for _, l := range strings.Split(out, "\n") {
			f := strings.Fields(l)
			if len(f) < 3 || f[0] != "-A" || f[1] != ih.chain {
				continue
			}
			args := f[2:]
			if hookTarget(args) != ih.target || !drop(ih.table, ih.chain, hookIface(args), ih.target) {
				continue
			}
			_, _ = a.R.Run(b, append([]string{"-t", ih.table, "-D", ih.chain}, args...)...)
		}
	}
}

// RefusesQUIC reports whether the family's rules refuse the flows in the
// refused QUIC set. They may be gone without the daemon having removed
// them: a one-shot apply, a disable, a firewall restart.
func (a Applier) RefusesQUIC(v6 bool) bool {
	for _, rule := range []string{"FORWARD -j " + ChainFwd, ChainFwd + " " + quicRefuseJump(v6)} {
		if _, err := a.R.Run(bin(v6, "tables"), append([]string{"-t", "filter", "-C"}, strings.Fields(rule)...)...); err != nil {
			return false
		}
	}
	return true
}

func (a Applier) ensureHook(h Hook) error {
	b := bin(h.V6, "tables")
	if h.Table == "raw" {
		return a.ensureLast(b, h)
	}
	args := append([]string{"-t", h.Table, "-C", h.Chain}, h.Args...)
	if _, err := a.R.Run(b, args...); err == nil {
		return nil
	}
	args = append([]string{"-t", h.Table, "-I", h.Chain, "1"}, h.Args...)
	_, err := a.R.Run(b, args...)
	return err
}

// KeepLast moves the raw hooks behind rules that other programs added since.
func (a Applier) KeepLast(hooks []Hook) error {
	var errs []error
	for _, h := range hooks {
		if h.Table == "raw" {
			errs = append(errs, a.ensureHook(h))
		}
	}
	return errors.Join(errs...)
}

// ensureLast puts a hook behind the chain's other rules. A packet that a
// queue lets go on skips the rest of the chain, and a firewall add-on may
// block addresses there.
func (a Applier) ensureLast(b string, h Hook) error {
	mine := "-A " + h.Chain + " " + strings.Join(h.Args, " ")
	out, err := a.R.Run(b, "-t", h.Table, "-S", h.Chain)
	if err != nil {
		return err
	}
	rules := strings.Split(strings.TrimSpace(out), "\n")
	extra := 0
	for _, r := range rules {
		if r == mine {
			extra++
		}
	}
	if rules[len(rules)-1] == mine {
		extra--
	} else if _, err := a.R.Run(b, append([]string{"-t", h.Table, "-A", h.Chain}, h.Args...)...); err != nil {
		return err
	}
	for ; extra > 0; extra-- { // -D takes the first
		if _, err := a.R.Run(b, append([]string{"-t", h.Table, "-D", h.Chain}, h.Args...)...); err != nil {
			return err
		}
	}
	return nil
}

// CheckHooks reports whether every hook is installed (used to detect a
// firewall restart that wiped our jumps), and whether the raw ones stand last
// in their chains (KeepLast). It runs every 30 s, so it reads each family's
// rules with one command and asks for a hook by itself only when it does not
// find it there.
func (a Applier) CheckHooks(hooks []Hook) (present, last bool) {
	rules := map[bool]map[string][]string{} // family: "table/chain": rules
	last = true
	for _, h := range hooks {
		if rules[h.V6] == nil {
			out, err := a.R.Run(bin(h.V6, "tables-save"))
			if err != nil {
				out = ""
			}
			rules[h.V6] = parseSave(out)
		}
		chain := rules[h.V6][h.Table+"/"+h.Chain]
		mine := strings.Join(h.Args, " ")
		n := 0
		for _, r := range chain {
			if r == mine {
				n++
			}
		}
		if h.Table == "raw" && (n != 1 || chain[len(chain)-1] != mine) {
			last = false
		}
		if n > 0 {
			continue
		}
		args := append([]string{"-t", h.Table, "-C", h.Chain}, h.Args...)
		if _, err := a.R.Run(bin(h.V6, "tables"), args...); err != nil {
			return false, false
		}
	}
	return true, last
}

// parseSave returns the rules of the built-in chains in the output of
// iptables-save, by "table/chain", without the match the tool adds to a
// protocol ("-p udp -m udp --sport 53").
func parseSave(out string) map[string][]string {
	rules := map[string][]string{}
	builtIn := map[string]bool{}
	table := ""
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		l := sc.Text()
		switch {
		case strings.HasPrefix(l, "*"):
			table = l[1:]
		case strings.HasPrefix(l, ":"): // ":PREROUTING ACCEPT [0:0]"; a chain of its own has the policy "-"
			if f := strings.Fields(l[1:]); len(f) > 1 && f[1] != "-" {
				builtIn[table+"/"+f[0]] = true
			}
		case strings.HasPrefix(l, "-A "):
			chain, rule, _ := strings.Cut(l[3:], " ")
			if key := table + "/" + chain; builtIn[key] {
				rule = strings.Replace(rule, "-p udp -m udp ", "-p udp ", 1)
				rules[key] = append(rules[key], strings.Replace(rule, "-p tcp -m tcp ", "-p tcp ", 1))
			}
		}
	}
	return rules
}

// Teardown removes every hook and chain snake owns. lan is the configured
// lan_interfaces; hooks of other interfaces are found and removed too.
func (a Applier) Teardown(ipv6 bool, lan string) {
	fams := []bool{false}
	if ipv6 {
		fams = append(fams, true)
	}
	for _, v6 := range fams {
		hooks := []Hook{
			{V6: v6, Table: "mangle", Chain: "FORWARD", Args: []string{"-j", ChainMSS}},
			{V6: v6, Table: "mangle", Chain: "OUTPUT", Args: []string{"-p", "udp", "--sport", "53", "-j", ChainDNSOut}},
			{V6: v6, Table: "mangle", Chain: "OUTPUT", Args: []string{"-p", "tcp", "--sport", "53", "-j", ChainDNSOut}},
			{V6: v6, Table: "filter", Chain: "FORWARD", Args: []string{"-j", ChainFwd}},
			{V6: v6, Table: "filter", Chain: "INPUT", Args: []string{"-j", ChainIn}},
			{V6: v6, Table: "nat", Chain: "POSTROUTING", Args: []string{"-j", ChainNAT}},
			{V6: v6, Table: "raw", Chain: "PREROUTING", Args: []string{"-j", ChainRaw}},
		}
		for _, l := range (config.Settings{LANInterfaces: lan}).ClientInterfaces() {
			hooks = append(hooks,
				Hook{V6: v6, Table: "mangle", Chain: "PREROUTING", Args: []string{"-i", l, "-j", ChainMain}},
				Hook{V6: v6, Table: "nat", Chain: "PREROUTING", Args: []string{"-i", l, "-j", ChainDNS}})
		}
		for _, h := range hooks {
			for i := 0; i < 10; i++ {
				args := append([]string{"-t", h.Table, "-D", h.Chain}, h.Args...)
				if _, err := a.R.Run(bin(v6, "tables"), args...); err != nil {
					break
				}
			}
		}
		a.removeIfaceHooks(v6, func(_, _, _, _ string) bool { return true })
		ex := a.ExistingChains(v6)
		fam := "4"
		if v6 {
			fam = "6"
		}
		for _, t := range []string{"raw", "mangle", "nat", "filter"} {
			chains := ex[fam+"/"+t]
			if len(chains) == 0 {
				continue
			}
			var b strings.Builder
			b.WriteString("*" + t + "\n")
			for _, c := range chains {
				b.WriteString(":" + c + " - [0:0]\n")
			}
			for _, c := range chains {
				b.WriteString("-X " + c + "\n")
			}
			b.WriteString("COMMIT\n")
			_, _ = a.R.RunInput(b.String(), bin(v6, "tables-restore"), "--noflush")
		}
	}
}

// Counters returns packets/bytes for the mark chain jump of each policy
// (how much traffic each policy has captured since the rules were loaded).
func (a Applier) Counters(v6 bool) map[string][2]uint64 {
	out := map[string][2]uint64{}
	s, err := a.R.Run(bin(v6, "tables"), "-t", "mangle", "-L", "-vnx")
	if err != nil {
		return out
	}
	sc := bufio.NewScanner(strings.NewReader(s))
	var cur string
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "Chain ") {
			cur = strings.Fields(line)[1]
			continue
		}
		if !strings.HasPrefix(cur, chainMark) {
			continue
		}
		f := strings.Fields(line)
		if len(f) >= 3 && f[2] == "MARK" {
			pk, _ := strconv.ParseUint(f[0], 10, 64)
			by, _ := strconv.ParseUint(f[1], 10, 64)
			out[cur] = [2]uint64{pk, by}
		}
	}
	return out
}
