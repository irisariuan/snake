//go:build integration

package netfilter

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake/internal/system"
)

func TestIntegrationIPSetNetlink(t *testing.T) {
	if os.Getuid() != 0 || os.Getenv("SNAKE_INTEGRATION") == "" {
		t.Skip("set SNAKE_INTEGRATION=1 and run as root inside `unshare -n`")
	}
	run := func(c string) string {
		out, err := exec.Command("sh", "-c", c).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v %s", c, err, out)
		}
		return string(out)
	}
	run("ipset destroy NLT4 2>/dev/null; ipset destroy NLT6 2>/dev/null; ipset create NLT4 hash:net timeout 600; ipset create NLT6 hash:ip family inet6")
	defer exec.Command("sh", "-c", "ipset destroy NLT4; ipset destroy NLT6").Run()
	nl, err := OpenNL()
	if err != nil {
		t.Fatal(err)
	}
	defer nl.Close()
	if err := nl.Add("NLT4", []net.IP{net.ParseIP("203.0.113.5"), net.ParseIP("203.0.113.6")}); err != nil {
		t.Fatal(err)
	}
	// re-add refreshes instead of failing
	run("ipset -exist add NLT4 203.0.113.5 timeout 5")
	if err := nl.Add("NLT4", []net.IP{net.ParseIP("203.0.113.5")}); err != nil {
		t.Fatal(err)
	}
	l := run("ipset list NLT4")
	var left int
	for _, line := range strings.Split(l, "\n") {
		if strings.HasPrefix(line, "203.0.113.5 timeout ") {
			left, _ = strconv.Atoi(strings.TrimPrefix(line, "203.0.113.5 timeout "))
		}
	}
	if left < 500 || !strings.Contains(l, "203.0.113.6") {
		t.Fatalf("re-add did not reset the timeout (%d):\n%s", left, l)
	}
	if err := nl.Add("NLT6", []net.IP{net.ParseIP("2001:db8::7")}); err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]bool{"203.0.113.6": true, "203.0.113.9": false} {
		if in, err := nl.Test("NLT4", net.ParseIP(ip)); err != nil || in != want {
			t.Errorf("test %s = %v %v", ip, in, err)
		}
	}
	if in, err := nl.Test("NLT6", net.ParseIP("2001:db8::7")); err != nil || !in {
		t.Errorf("v6 test %v %v", in, err)
	}
	if err := nl.Add("NOPE", []net.IP{net.ParseIP("203.0.113.5")}); err == nil {
		t.Error("missing set accepted")
	}
	// IPSet uses it, and keeps working (CLI) for missing sets
	x := IPSet{R: system.Exec{Timeout: 5 * time.Second}, NL: nl}
	if err := x.AddMany("NLT4", []string{"198.51.100.1"}); err != nil || !x.Test("NLT4", "198.51.100.1") {
		t.Fatalf("IPSet via netlink: %v", err)
	}
	if err := x.AddMany("NOPE", []string{"198.51.100.1"}); err == nil {
		t.Error("missing set: no error")
	}
	if !nl.Usable() {
		t.Error("netlink disabled after a missing-set error")
	}

	const n = 200
	s := time.Now()
	for i := 0; i < n; i++ {
		_ = nl.Add("NLT4", []net.IP{net.IPv4(198, 18, 1, byte(i))})
	}
	tn := time.Since(s) / n
	cli := IPSet{R: system.Exec{Timeout: 5 * time.Second}}
	s = time.Now()
	for i := 0; i < n; i++ {
		_ = cli.AddMany("NLT4", []string{net.IPv4(198, 18, 2, byte(i)).String()})
	}
	tc := time.Since(s) / n
	t.Logf("per add: netlink %v, ipset tool %v (%.0fx)", tn, tc, float64(tc)/float64(tn))
}

// Registered connections (hash:ip,port,ip) over netlink, against the
// running kernel: the entries read back as the ipset tool writes them,
// match as the firewall asks (src,src,dst), refresh their timeout, and a
// full or missing set leaves netlink in use.
func TestIntegrationIPSetNetlinkFlows(t *testing.T) {
	if os.Getuid() != 0 || os.Getenv("SNAKE_INTEGRATION") == "" {
		t.Skip("set SNAKE_INTEGRATION=1 and run as root inside `unshare -n`")
	}
	run := func(c string) string {
		out, err := exec.Command("sh", "-c", c).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v %s", c, err, out)
		}
		return string(out)
	}
	clean := "for s in NLF4 NLF6 NLFULL; do ipset destroy $s 2>/dev/null; done; true"
	run(clean)
	defer exec.Command("sh", "-c", clean).Run()
	run("ipset create NLF4 hash:ip,port,ip timeout 30 maxelem 8192")
	run("ipset create NLFULL hash:ip,port,ip timeout 30 maxelem 2")
	v6 := exec.Command("sh", "-c", "ipset create NLF6 hash:ip,port,ip family inet6 timeout 30").Run() == nil
	nl, err := OpenNL()
	if err != nil {
		t.Fatal(err)
	}
	defer nl.Close()
	x := IPSet{R: system.Exec{Timeout: 5 * time.Second}, NL: nl}
	addr := netip.MustParseAddr
	src, dst := addr("192.168.50.10"), addr("203.0.113.9")

	if err := x.AddFlow("NLF4", src, "tcp", 40001, dst, 0); err != nil {
		t.Fatal(err)
	}
	if err := x.AddFlow("NLF4", addr("::ffff:192.168.50.10"), "udp", 53, dst, 0); err != nil {
		t.Fatal(err)
	}
	l := run("ipset list NLF4")
	for _, want := range []string{"192.168.50.10,tcp:40001,203.0.113.9 timeout ", "192.168.50.10,udp:53,203.0.113.9 timeout "} {
		if !strings.Contains(l, want) {
			t.Errorf("the set lacks %q:\n%s", want, l)
		}
	}
	// What the firewall's `-m set --match-set ... src,src,dst` asks.
	run("ipset test NLF4 192.168.50.10,tcp:40001,203.0.113.9")
	for _, other := range []string{"192.168.50.10,udp:40001,203.0.113.9", "192.168.50.10,tcp:40002,203.0.113.9", "192.168.50.11,tcp:40001,203.0.113.9", "192.168.50.10,tcp:40001,203.0.113.8"} {
		if exec.Command("ipset", "test", "NLF4", other).Run() == nil {
			t.Errorf("%s is in the set", other)
		}
	}
	// Registering again starts the timeout again.
	run("ipset -exist add NLF4 192.168.50.10,tcp:40001,203.0.113.9 timeout 3")
	if err := x.AddFlow("NLF4", src, "tcp", 40001, dst, 0); err != nil {
		t.Fatal(err)
	}
	left := 0
	for _, line := range strings.Split(run("ipset list NLF4"), "\n") {
		if rest, ok := strings.CutPrefix(line, "192.168.50.10,tcp:40001,203.0.113.9 timeout "); ok {
			left, _ = strconv.Atoi(rest)
		}
	}
	if left < 25 {
		t.Errorf("registering again left the timeout at %d s", left)
	}
	if v6 {
		if err := x.AddFlow("NLF6", addr("fd00::10"), "tcp", 40001, addr("2001:db8::9"), 0); err != nil {
			t.Fatal(err)
		}
		run("ipset test NLF6 fd00::10,tcp:40001,2001:db8::9")
	} else {
		t.Log("no IPv6 sets on this kernel: IPv6 entries not tested")
	}
	// A full set and a missing set are errors, start no process and leave
	// netlink in use.
	for i := 0; i < 2; i++ {
		if err := x.AddFlow("NLFULL", src, "tcp", 1000+i, dst, 0); err != nil {
			t.Fatal(err)
		}
	}
	noTool := IPSet{R: &system.Recorder{Fail: map[string]bool{"ipset": true}}, NL: nl}
	if err := noTool.AddFlow("NLFULL", src, "tcp", 2000, dst, 0); err == nil || !strings.Contains(err.Error(), "full") {
		t.Errorf("third entry of a set for two: %v", err)
	}
	if err := noTool.AddFlow("NOPE", src, "tcp", 40001, dst, 0); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("missing set: %v", err)
	}
	if n := len(noTool.R.(*system.Recorder).Commands); n != 0 {
		t.Errorf("a full and a missing set started %d processes", n)
	}
	if !nl.Usable() || nl.flowFaults.Load() != 0 {
		t.Error("netlink disabled after a full or missing set")
	}

	const n = 200
	s := time.Now()
	for i := 0; i < n; i++ {
		if err := x.AddFlow("NLF4", src, "tcp", 10000+i, dst, 0); err != nil {
			t.Fatal(err)
		}
	}
	tn := time.Since(s) / n
	cli := IPSet{R: system.Exec{Timeout: 5 * time.Second}}
	s = time.Now()
	for i := 0; i < n; i++ {
		if err := cli.AddFlow("NLF4", src, "tcp", 20000+i, dst, 0); err != nil {
			t.Fatal(err)
		}
	}
	tc := time.Since(s) / n
	t.Logf("per registered connection: netlink %v, ipset tool %v (%.0fx)", tn, tc, float64(tc)/float64(tn))
}

// A kernel that keeps refusing the netlink request for a connection gets
// the ipset tool for those entries after nlFaultLimit tries in a row;
// one refusal between successes changes nothing, and the other netlink
// calls stay as they are.
func TestIntegrationIPSetNetlinkFlowFaults(t *testing.T) {
	if os.Getuid() != 0 || os.Getenv("SNAKE_INTEGRATION") == "" {
		t.Skip("set SNAKE_INTEGRATION=1 and run as root inside `unshare -n`")
	}
	clean := "ipset destroy NLFF4 2>/dev/null; true"
	exec.Command("sh", "-c", clean).Run()
	defer exec.Command("sh", "-c", clean).Run()
	if out, err := exec.Command("ipset", "create", "NLFF4", "hash:ip,port,ip", "timeout", "30").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	nl, err := OpenNL()
	if err != nil {
		t.Fatal(err)
	}
	defer nl.Close()
	x := IPSet{R: system.Exec{Timeout: 5 * time.Second}, NL: nl}
	addr := netip.MustParseAddr
	// An IPv6 entry for an IPv4 set: the kernel refuses the request as
	// such (it is not an answer about the entry or the set).
	refused := func() {
		t.Helper()
		if err := x.AddFlow("NLFF4", addr("fd00::10"), "tcp", 40001, addr("2001:db8::9"), 0); err == nil {
			t.Fatal("IPv6 entry accepted by an IPv4 set")
		}
	}
	good := func(port int) {
		t.Helper()
		if err := x.AddFlow("NLFF4", addr("192.168.50.10"), "tcp", port, addr("203.0.113.9"), 0); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 2*nlFaultLimit; i++ {
		refused()
		good(41000 + i)
	}
	if n := nl.flowFaults.Load(); n != 0 {
		t.Fatalf("%d faults counted after a success", n)
	}
	for i := 0; i < nlFaultLimit; i++ {
		refused()
	}
	if n := nl.flowFaults.Load(); n != nlFaultLimit {
		t.Fatalf("%d faults counted, want %d", n, nlFaultLimit)
	}
	// From here on the tool adds the entries; plain addresses stay on netlink.
	good(42000)
	if n := nl.flowFaults.Load(); n != nlFaultLimit || !nl.Usable() {
		t.Fatalf("after the limit: %d faults, netlink usable %v", n, nl.Usable())
	}
	if out, err := exec.Command("ipset", "test", "NLFF4", "192.168.50.10,tcp:42000,203.0.113.9").CombinedOutput(); err != nil {
		t.Fatalf("the tool did not add the entry: %v %s", err, out)
	}
}

// Plain addresses: a full and a missing set are answered over netlink
// without the ipset tool and leave netlink on; one refused request between
// successes changes nothing (it used to turn netlink off until the daemon
// restarted, and every DNS answer then started a process); nlFaultLimit
// refusals in a row hand over to the tool.
func TestIntegrationIPSetNetlinkFaults(t *testing.T) {
	if os.Getuid() != 0 || os.Getenv("SNAKE_INTEGRATION") == "" {
		t.Skip("set SNAKE_INTEGRATION=1 and run as root inside `unshare -n`")
	}
	clean := "ipset destroy NLA4 2>/dev/null; ipset destroy NLAFULL 2>/dev/null; true"
	exec.Command("sh", "-c", clean).Run()
	defer exec.Command("sh", "-c", clean).Run()
	for _, c := range []string{"ipset create NLA4 hash:ip", "ipset create NLAFULL hash:ip maxelem 2"} {
		if out, err := exec.Command("sh", "-c", c).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", c, err, out)
		}
	}
	nl, err := OpenNL()
	if err != nil {
		t.Fatal(err)
	}
	defer nl.Close()
	rec := &system.Recorder{Fail: map[string]bool{"ipset": true}}
	noTool := IPSet{R: rec, NL: nl}
	if err := noTool.AddMany("NLAFULL", []string{"203.0.113.1", "203.0.113.2"}); err != nil {
		t.Fatal(err)
	}
	if err := noTool.AddMany("NLAFULL", []string{"203.0.113.3"}); err == nil || !strings.Contains(err.Error(), "full") {
		t.Errorf("third entry of a set for two: %v", err)
	}
	if err := noTool.AddMany("NOPE", []string{"203.0.113.3"}); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("missing set: %v", err)
	}
	if len(rec.Commands) != 0 || !nl.Usable() || nl.faults.Load() != 0 {
		t.Fatalf("a full and a missing set: %d processes, netlink usable %v, %d faults", len(rec.Commands), nl.Usable(), nl.faults.Load())
	}

	// The zero address, which blocking resolvers answer with: the set
	// cannot hold it. That is about the entry, not a fault.
	for i := 0; i < 2*nlFaultLimit; i++ {
		if err := noTool.AddMany("NLA4", []string{"0.0.0.0"}); err == nil {
			t.Fatal("0.0.0.0 accepted by a hash set")
		}
	}
	if len(rec.Commands) != 0 || !nl.Usable() || nl.faults.Load() != 0 {
		t.Fatalf("zero addresses: %d processes, netlink usable %v, %d faults", len(rec.Commands), nl.Usable(), nl.faults.Load())
	}

	tool := &countingRunner{Runner: system.Exec{Timeout: 5 * time.Second}}
	x := IPSet{R: tool, NL: nl}
	// An IPv6 address for an IPv4 set: the kernel answers with a protocol
	// error, as it does to a request it cannot read. The tool is asked
	// (it refuses the address too).
	refused := func() {
		t.Helper()
		before := tool.n
		if err := x.AddMany("NLA4", []string{"2001:db8::9"}); err == nil {
			t.Fatal("IPv6 address accepted by an IPv4 set")
		}
		if tool.n != before+1 {
			t.Fatalf("the tool ran %d times for a refused request", tool.n-before)
		}
	}
	for i := 0; i < 2*nlFaultLimit; i++ {
		refused()
		if err := x.AddMany("NLA4", []string{net.IPv4(198, 51, 100, byte(i)).String()}); err != nil {
			t.Fatal(err)
		}
	}
	if !nl.Usable() || nl.faults.Load() != 0 || tool.n != 2*nlFaultLimit {
		t.Fatalf("after refusals between successes: netlink usable %v, %d faults, the tool ran %d times", nl.Usable(), nl.faults.Load(), tool.n)
	}
	for i := 0; i < nlFaultLimit; i++ {
		refused()
	}
	if nl.Usable() {
		t.Fatalf("netlink still in use after %d refusals in a row", nlFaultLimit)
	}
	if err := x.AddMany("NLA4", []string{"198.51.100.200"}); err != nil || !x.Test("NLA4", "198.51.100.200") {
		t.Fatalf("the tool after netlink was given up: %v", err)
	}
}

// countingRunner counts the commands it runs.
type countingRunner struct {
	system.Runner
	n int
}

func (c *countingRunner) Run(name string, args ...string) (string, error) {
	c.n++
	return c.Runner.Run(name, args...)
}

func (c *countingRunner) RunInput(input, name string, args ...string) (string, error) {
	c.n++
	return c.Runner.RunInput(input, name, args...)
}
