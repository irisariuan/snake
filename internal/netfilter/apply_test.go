package netfilter

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/irisariuan/snake/internal/system"
)

func hasCmd(r *system.Recorder, cmd string) bool {
	for _, c := range r.Commands {
		if c == cmd {
			return true
		}
	}
	return false
}

func TestApplyRemovesHooksOfDroppedInterfaces(t *testing.T) {
	rec := &system.Recorder{Responses: map[string]string{
		"iptables -t mangle -S PREROUTING": "-P PREROUTING ACCEPT\n-A PREROUTING -i br0 -j SNAKE\n-A PREROUTING -i br+ -j SNAKE\n-A PREROUTING -i br0 -j OTHER\n",
		"iptables -t nat -S PREROUTING":    "-P PREROUTING ACCEPT\n-A PREROUTING -i wgs+ -j SNAKE_DNS\n-A PREROUTING -i br+ -j SNAKE_DNS\n",
	}}
	plan := Plan{Hooks: []Hook{
		{Table: "mangle", Chain: "PREROUTING", Args: []string{"-i", "br+", "-j", ChainMain}},
		{Table: "nat", Chain: "PREROUTING", Args: []string{"-i", "br+", "-j", ChainDNS}},
	}}
	if err := (Applier{R: rec}).Apply(plan); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"iptables -t mangle -D PREROUTING -i br0 -j SNAKE",
		"iptables -t nat -D PREROUTING -i wgs+ -j SNAKE_DNS",
	} {
		if !hasCmd(rec, want) {
			t.Errorf("missing %q in %v", want, rec.Commands)
		}
	}
	for _, keep := range []string{"-D PREROUTING -i br+", "-j OTHER"} {
		for _, c := range rec.Commands {
			if strings.Contains(c, keep) && strings.Contains(c, " -D ") {
				t.Errorf("removed a hook it should keep: %s", c)
			}
		}
	}
}

func TestTeardownRemovesEveryInterfaceHook(t *testing.T) {
	rec := &system.Recorder{Responses: map[string]string{
		"iptables -t mangle -S PREROUTING": "-A PREROUTING -i tun21 -j SNAKE\n",
	}}
	(Applier{R: rec}).Teardown(false, "br+")
	if !hasCmd(rec, "iptables -t mangle -D PREROUTING -i tun21 -j SNAKE") {
		t.Errorf("hook of an unlisted interface left behind: %v", rec.Commands)
	}
}

func TestIPSetCounts(t *testing.T) {
	rec := &system.Recorder{Responses: map[string]string{"ipset list -t": "Name: SNK_1_d4\nType: hash:net\nRevision: 6\nHeader: family inet hashsize 1024 maxelem 131072 timeout 86400\nSize in memory: 1432\nReferences: 2\nNumber of entries: 17\n\n" +
		"Name: other\nType: hash:ip\nNumber of entries: 5\n\n" +
		"Name: SNK_DOH4\nType: hash:net\nReferences: 1\n\n" + // an ipset too old to print the count
		"Name: SNK_2_s6\nType: hash:ip\nNumber of entries: 0\n"}}
	got := IPSet{R: rec}.Counts()
	want := map[string]int{"SNK_1_d4": 17, "SNK_DOH4": 0, "SNK_2_s6": 0}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if n, ok := got[k]; !ok || n != v {
			t.Errorf("%s: got %d (%v), want %d", k, n, ok, v)
		}
	}
	if len(rec.Commands) != 1 {
		t.Errorf("commands: %v", rec.Commands)
	}
	if c := (IPSet{R: &system.Recorder{Fail: map[string]bool{"ipset list -t": true}}}).Counts(); c != nil {
		t.Errorf("unreadable listing: %v", c)
	}
}

func TestIPSetEnsureAll(t *testing.T) {
	specs := []SetSpec{
		{Name: "SNK_1_d4", Type: "hash:net", Timeout: 600, MaxElem: 131072},
		{Name: "SNK_1_d6", Type: "hash:net", V6: true, Timeout: 600, MaxElem: 131072},
		{Name: "SNK_DOH4", Type: "hash:net"},
	}
	rec := &system.Recorder{}
	if errs := (IPSet{R: rec}).EnsureAll(specs); len(errs) != 0 {
		t.Fatal(errs)
	}
	want := "ipset -exist restore <<EOF\n" +
		"create SNK_1_d4 hash:net family inet maxelem 131072 timeout 600\n" +
		"create SNK_1_d6 hash:net family inet6 maxelem 131072 timeout 600\n" +
		"create SNK_DOH4 hash:net family inet\nEOF"
	if len(rec.Commands) != 1 || rec.Commands[0] != want {
		t.Errorf("commands:\n%s\nwant:\n%s", rec.Joined(), want)
	}

	// A set that exists with other parameters makes the batch fail: each
	// set is then ensured by itself, which swaps that one for a new set.
	rec = &system.Recorder{Fail: map[string]bool{"ipset -exist restore": true, "ipset -exist create SNK_1_d6": true}}
	if errs := (IPSet{R: rec}).EnsureAll(specs); len(errs) != 0 {
		t.Fatal(errs)
	}
	for _, c := range []string{
		"ipset -exist create SNK_1_d4 hash:net family inet maxelem 131072 timeout 600",
		"ipset create SNK_1_d6_t hash:net family inet6 maxelem 131072 timeout 600",
		"ipset swap SNK_1_d6_t SNK_1_d6",
		"ipset -exist create SNK_DOH4 hash:net family inet",
	} {
		if !hasCmd(rec, c) {
			t.Errorf("missing %q in\n%s", c, rec.Joined())
		}
	}
	rec = &system.Recorder{Fail: map[string]bool{"ipset -exist restore": true, "ipset -exist create SNK_1_d6": true, "ipset swap": true}}
	if errs := (IPSet{R: rec}).EnsureAll(specs); len(errs) != 1 {
		t.Errorf("errors: %v", errs)
	}
	if errs := (IPSet{R: rec}).EnsureAll(nil); errs != nil || len(rec.Commands) == 0 {
		t.Errorf("no specs: %v", errs)
	}
}

// chain is a runner with one iptables chain.
type chain struct {
	rules []string
	fail  string // the option whose next command fails
}

func (c *chain) RunInput(string, string, ...string) (string, error) { return "", nil }

func (c *chain) Run(_ string, args ...string) (string, error) {
	op, rule := args[2], "-A "+strings.Join(args[3:], " ")
	if op == c.fail {
		c.fail = ""
		return "", errors.New("locked")
	}
	switch op {
	case "-S":
		return "-P PREROUTING ACCEPT\n" + strings.Join(c.rules, "\n") + "\n", nil
	case "-A":
		c.rules = append(c.rules, rule)
	case "-D":
		i := slices.Index(c.rules, rule)
		c.rules = slices.Delete(c.rules, i, i+1)
	}
	return "", nil
}

func TestRawHookStaysLast(t *testing.T) {
	const mine, other = "-A PREROUTING -j SNAKE_RAW", "-A PREROUTING -j DROP"
	hooks := []Hook{{Table: "raw", Chain: "PREROUTING", Args: []string{"-j", ChainRaw}}, {Table: "nat", Chain: "PREROUTING"}}
	for _, before := range [][]string{nil, {mine}, {other}, {mine, other}, {mine, other, mine}, {mine, mine}} {
		for _, fail := range []string{"", "-S", "-A", "-D"} {
			c := &chain{rules: slices.Clone(before), fail: fail}
			a := Applier{R: c}
			_ = a.KeepLast(hooks)
			if err := a.KeepLast(hooks); err != nil {
				t.Error(err)
			}
			want := []string{mine}
			if slices.Contains(before, other) {
				want = []string{other, mine}
			}
			if !slices.Equal(c.rules, want) {
				t.Errorf("%q with a failed %q: %q", before, fail, c.rules)
			}
		}
	}
}

// saveRunner is a firewall for CheckHooks: iptables-save prints save, and
// iptables -C finds the hooks in found.
type saveRunner struct {
	save, found string
	cmds        []string
}

func (r *saveRunner) Run(name string, args ...string) (string, error) {
	line := name + " " + strings.Join(args, " ")
	r.cmds = append(r.cmds, line)
	if name == "iptables-save" && r.save != "" {
		return r.save, nil
	}
	if r.found != "" && strings.Contains(line, r.found) {
		return "", nil
	}
	return "", errors.New("exit status 1")
}

func (r *saveRunner) RunInput(_, name string, args ...string) (string, error) {
	return r.Run(name, args...)
}

func TestCheckHooks(t *testing.T) {
	hooks := []Hook{
		{Table: "raw", Chain: "PREROUTING", Args: []string{"-j", ChainRaw}},
		{Table: "mangle", Chain: "PREROUTING", Args: []string{"-i", "br+", "-j", ChainMain}},
		{Table: "mangle", Chain: "OUTPUT", Args: []string{"-p", "udp", "--sport", "53", "-j", ChainDNSOut}},
	}
	const save = `# Generated by iptables-save v1.4.15
*raw
:PREROUTING ACCEPT [10:600]
:SNAKE_RAW - [0:0]
-A PREROUTING -i eth0 -j DROP
-A PREROUTING -j SNAKE_RAW
-A SNAKE_RAW -j RETURN
COMMIT
*mangle
:PREROUTING ACCEPT [10:600]
:OUTPUT ACCEPT [10:600]
:SNAKE - [0:0]
-A PREROUTING -i br+ -j SNAKE
-A OUTPUT -p udp -m udp --sport 53 -j SNAKE_DNSO
COMMIT
`
	for _, c := range []struct {
		name          string
		save, found   string
		present, last bool
		cmds          int
	}{
		{"all there", save, "", true, true, 1},
		{"another rule after ours", strings.Replace(save, "-A SNAKE_RAW", "-A PREROUTING -j ACCEPT\n-A SNAKE_RAW", 1), "", true, false, 1},
		{"ours twice", strings.Replace(save, "-A SNAKE_RAW", "-A PREROUTING -j SNAKE_RAW\n-A SNAKE_RAW", 1), "", true, false, 1},
		{"one gone", strings.Replace(save, "-A PREROUTING -i br+ -j SNAKE\n", "", 1), "", false, false, 2},
		{"only in another chain", strings.Replace(save, "-A PREROUTING -i br+ -j SNAKE\n", "-A SNAKE -i br+ -j SNAKE\n", 1), "", false, false, 2},
		{"printed in another way", strings.Replace(save, "-i br+ -j SNAKE\n", "-i br+ -g SNAKE\n", 1), "-C PREROUTING -i br+", true, true, 2},
		{"no iptables-save", "", "-C", true, false, 4},
		{"nothing answers", "", "", false, false, 2},
	} {
		r := &saveRunner{save: c.save, found: c.found}
		present, last := Applier{R: r}.CheckHooks(hooks)
		if present != c.present || last != c.last || len(r.cmds) != c.cmds {
			t.Errorf("%s: present %v, last %v, commands %q", c.name, present, last, r.cmds)
		}
	}
	if present, last := (Applier{R: &saveRunner{}}).CheckHooks(nil); !present || !last {
		t.Error("something is missing where there are no hooks")
	}
}
