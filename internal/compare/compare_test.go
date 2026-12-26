package compare

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	shared "github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-core/shared/ruleset"
	"github.com/irisariuan/snake/internal/dnsinspect"
)

const (
	phone  = "192.168.50.10"
	phone6 = "2001:db8:50::10"
	tv     = "192.168.50.20"
	wan    = "203.0.113.7"
)

func rules(lines ...string) *ruleset.Rules { return ruleset.Compile("", lines, nil, nil, nil) }

func with(policies ...Policy) *Config {
	for i := range policies {
		if p := &policies[i]; p.Rules != nil {
			p.Remembers = p.Rules.Remembers()
		}
	}
	return &Config{Policies: policies, Mask: 0xff00, Shift: 8,
		Clients: []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24"), netip.MustParsePrefix("2001:db8:50::/64")},
		Own:     []netip.Addr{netip.MustParseAddr("192.168.50.1")}, WAN: []netip.Addr{netip.MustParseAddr(wan)},
		MAC: func(a netip.Addr) string {
			switch a.String() {
			case phone, phone6:
				return "aa:aa:aa:aa:aa:aa"
			case tv:
				return "bb:bb:bb:bb:bb:bb"
			}
			return ""
		}}
}

// table builds connection tables: every line is a new connection.
type table struct {
	b    strings.Builder
	port int
}

func (t *table) add(src, dst string, policy int) *table {
	back := wan
	if policy != 0 {
		back = "10.9.0.2" // its tunnel's address
	}
	return t.nat("tcp", src, dst, dst, back, policy)
}

func (t *table) nat(proto, src, dst, from, back string, policy int) *table {
	t.port++
	port := 40000 + t.port
	fam, state := "ipv4     2", " ESTABLISHED"
	if strings.Contains(src, ":") {
		fam = "ipv6     10"
	}
	if proto == "udp" {
		state = ""
	}
	fmt.Fprintf(&t.b, "%s %s      6 431999%s src=%s dst=%s sport=%d dport=443 packets=3 bytes=1 src=%s dst=%s sport=443 dport=%d packets=1 bytes=1 [ASSURED] mark=%d use=2\n",
		fam, proto, state, src, dst, port, from, back, port, policy<<8|0x3)
	return t
}

func answer1(c *Comparer, client, addr string, names ...string) {
	c.Answer(netip.MustParseAddr(client), names, []net.IP{net.ParseIP(addr)})
}

func check(t *testing.T, c *Comparer, want string) {
	t.Helper()
	s := c.Stats()
	got := fmt.Sprintf("same=%d differ=%d noname=%d", s.Same, s.Differ, s.NoName)
	if n := s.Sessions + s.Calls + s.Apps + s.ECH + s.Skipped; n > 0 {
		got += fmt.Sprintf(" sessions=%d calls=%d apps=%d ech=%d skipped=%d", s.Sessions, s.Calls, s.Apps, s.ECH, s.Skipped)
	}
	for _, d := range s.Diffs {
		got += fmt.Sprintf(" [%s %s:%t %s:%t %s %t %d]", d.Site, d.Router, d.RouterDrop, d.Core, d.CoreDrop, d.Rule, d.Shared, d.Count)
	}
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func scan(c *Comparer, t *table) { c.Scan(strings.NewReader(t.b.String())) }

// started returns a comparer that has seen its first table.
func started(cfg *Config) *Comparer {
	c := &Comparer{}
	c.Configure(cfg)
	c.Scan(strings.NewReader(""))
	return c
}

func TestScan(t *testing.T) {
	stream := Policy{ID: 1, Name: "stream", Names: true, Rules: rules("video.example", "!own.video.example"), Tunnel: true}
	tab := (&table{}).add(phone, "198.51.100.1", 0)

	c := &Comparer{}
	scan(c, tab) // off
	if c.Stats() != nil {
		t.Fatal("counts while off")
	}
	c.Configure(with(stream))
	answer1(c, phone, "198.51.100.1", "www.video.example")
	scan(c, tab) // it was there before: how it was decided is not known
	check(t, c, "same=0 differ=0 noname=0")
	tab.add(phone, "198.51.100.1", 1) // agrees
	scan(c, tab)
	scan(c, tab) // each connection once
	check(t, c, "same=1 differ=0 noname=0")
	tab.add(phone, "198.51.100.1", 0) // the router left it out
	tab.add(tv, "198.51.100.1", 1)    // another device's lookup does not count
	tab.add(tv, "198.51.100.2", 0)    // nor is a direct one an agreement
	scan(c, tab)
	check(t, c, "same=1 differ=1 noname=2 [www.video.example :false stream:false video.example false 1]")

	// The same rules again: the counts go on, the connections so far are not
	// judged.
	c.Configure(with(stream))
	tab.add(phone, "198.51.100.1", 1)
	scan(c, tab)
	check(t, c, "same=1 differ=1 noname=2 [www.video.example :false stream:false video.example false 1]")
	// While rules change nothing is compared, nor what was handed in then.
	c.Pause()
	tab.add(phone, "198.51.100.1", 1)
	scan(c, tab)
	c.Proxied(netip.MustParseAddr(phone), netip.MustParseAddr("198.51.100.1"), "x.example", 0, false)
	c.Configure(with(stream))
	scan(c, tab)
	scan(c, tab)
	check(t, c, "same=1 differ=1 noname=2 [www.video.example :false stream:false video.example false 1]")
	// Other rules: the counts start again.
	c.Configure(with())
	check(t, c, "same=0 differ=0 noname=0")

	c.Configure(nil)
	if c.On() || c.names != nil || c.in.answers != nil || c.diffs != nil || c.seen != nil {
		t.Error("something is kept after it was turned off")
	}
}

func TestScanLeavesOut(t *testing.T) {
	c := started(with(Policy{ID: 1, Name: "all", Rules: rules(), Whole: true, Tunnel: true}))
	tab := &table{}
	tab.add(phone, "192.168.50.20", 0)                                // at home
	tab.add("192.168.50.1", "198.51.100.1", 0)                        // the router itself
	tab.add("2001:db8:50::1", "2001:db8:ffff::1", 0)                  // the same over IPv6
	tab.add("198.51.100.9", "198.51.100.1", 0)                        // from outside
	tab.nat("tcp", phone, "198.51.100.1", "192.168.50.1", phone, 0)   // redirected to the proxy
	tab.nat("icmp", phone, "198.51.100.1", "198.51.100.1", phone, 0)  // no ports
	tab.b.WriteString("ipv4 2 tcp 6 1 SYN_SENT src=bad dst= dport=1") // cut short
	scan(c, tab)
	check(t, c, "same=0 differ=0 noname=0")
	tab.b.Reset()
	tab.add(phone, "198.51.100.1", 1)
	tab.nat("tcp", phone6, "2001:db8:ffff::1", "2001:db8:ffff::1", phone6, 1)
	scan(c, tab)
	check(t, c, "same=2 differ=0 noname=0")
}

// The firmware's marks: a connection that left by WAN is not the policy's
// while its tunnel is up.
func TestScanFirmwareMark(t *testing.T) {
	p := Policy{ID: 1, Name: "a", Names: true, Rules: rules("a.example"), Tunnel: true}
	c := started(with(p))
	answer1(c, phone, "198.51.100.1", "b.example")
	tab := (&table{}).nat("tcp", phone, "198.51.100.1", "198.51.100.1", wan, 1)
	tab.nat("tcp", phone, "198.51.100.1", "198.51.100.1", wan, 7) // no such policy
	scan(c, tab)
	check(t, c, "same=2 differ=0 noname=0")
	// With no tunnel up the policy's connections do leave by WAN.
	p.Tunnel = false
	c = started(with(p))
	answer1(c, phone, "198.51.100.1", "a.example")
	scan(c, tab)
	check(t, c, "same=1 differ=1 noname=0 [a.example :false a:false a.example false 1]")
}

func TestNames(t *testing.T) {
	c := started(with(Policy{ID: 1, Name: "a", Names: true, Rules: rules("a.example"), Tunnel: true}, Policy{ID: 2, Name: "q", QuestionOnly: true, Names: true, Rules: rules("cdn.example")}))
	tab := &table{}
	// Asked over IPv4, connected over IPv6: the same device.
	answer1(c, phone, "2001:db8:ffff::1", "www.example", "a.example")
	tab.nat("tcp", phone6, "2001:db8:ffff::1", "2001:db8:ffff::1", phone6, 1)
	// A policy that ignores CNAMEs.
	answer1(c, phone, "198.51.100.2", "www.example", "cdn.example")
	tab.add(phone, "198.51.100.2", 0)
	scan(c, tab)
	check(t, c, "same=2 differ=0 noname=0")
	// Two names at one address: the last one counts, and the page says why
	// the router did otherwise.
	answer1(c, phone, "198.51.100.3", "a.example")
	answer1(c, phone, "198.51.100.3", "other.example")
	tab.add(phone, "198.51.100.3", 1)
	scan(c, tab)
	check(t, c, "same=2 differ=1 noname=0 [other.example a:false :false  true 1]")
	// The same when another device looked the other name up.
	answer1(c, tv, "198.51.100.4", "a.example")
	answer1(c, phone, "198.51.100.4", "mine.example")
	tab.add(phone, "198.51.100.4", 1)
	scan(c, tab)
	if d := c.Stats().Diffs[0]; d.Site != "mine.example" || !d.Shared {
		t.Errorf("%+v", d)
	}
}

// An address decides, but a name that is not known may be left out.
func TestExcludedName(t *testing.T) {
	c := started(with(Policy{ID: 1, Name: "net", Names: true, Rules: ruleset.Compile("", []string{"!x.example"}, nil, []string{"198.51.100.0/24"}, nil)}))
	tab := (&table{}).add(phone, "198.51.100.1", 1)
	scan(c, tab)
	check(t, c, "same=0 differ=0 noname=1")
	answer1(c, phone, "198.51.100.1", "y.example")
	scan(c, tab.add(phone, "198.51.100.1", 1))
	check(t, c, "same=1 differ=0 noname=1")
	// Or refused, by a policy for all a device does.
	c = started(with(Policy{ID: 1, Name: "all", Names: true, DropNames: true, Whole: true, Rules: rules("drop:x.example")}))
	scan(c, (&table{}).add(phone, "198.51.100.1", 1))
	check(t, c, "same=0 differ=0 noname=1")
	c = started(with(Policy{ID: 1, Name: "drops", Names: true, Rules: rules("!x.example", "drop:cidr:198.51.100.0/24")}))
	scan(c, (&table{}).add(phone, "198.51.100.1", 0))
	check(t, c, "same=0 differ=0 noname=1")
}

// Lost answers may have told newer names, and after a table that is too long
// it is not certain which connections are new.
func TestNotCertain(t *testing.T) {
	c := started(with(Policy{ID: 1, Name: "a", Names: true, Rules: rules("a.example")}))
	for range maxPending + 1 {
		answer1(c, phone, "198.51.100.1", "b.example")
	}
	tab := (&table{}).add(phone, "198.51.100.1", 0)
	scan(c, tab)
	check(t, c, "same=0 differ=0 noname=0 sessions=0 calls=0 apps=0 ech=0 skipped=1")
	var long strings.Builder
	for i := range maxFlows + 1 {
		fmt.Fprintf(&long, "ipv4 2 tcp 6 9 src=1.1.1.1 dst=2.2.2.2 sport=%d dport=%d src=2.2.2.2 dst=1.1.1.1 mark=0\n", i%65536, i/65536)
	}
	c.Scan(strings.NewReader(long.String()))
	scan(c, tab.add(phone, "198.51.100.1", 0))
	if s := c.Stats(); s.Same+s.NoName != 0 {
		t.Errorf("%+v", s)
	}
	scan(c, tab.add(phone, "198.51.100.1", 0)) // its lookup was before the loss
	if s := c.Stats(); s.NoName != 1 {
		t.Errorf("%+v", s)
	}
	answer1(c, phone, "198.51.100.1", "b.example")
	scan(c, tab.add(phone, "198.51.100.1", 0))
	if s := c.Stats(); s.Same != 1 {
		t.Errorf("%+v", s)
	}
}

func TestNotCompared(t *testing.T) {
	calls := Policy{ID: 2, Name: "calls", Names: true, Rules: rules("meet.example"), Calls: true, ECH: true, Tunnel: true}
	app := Policy{ID: 3, Name: "app", Apps: true, Tunnel: true}
	c := started(with(calls, app))
	answer1(c, phone, "198.51.100.1", "chat.example")
	tab := (&table{}).add(phone, "198.51.100.1", 3)
	tab.nat("udp", phone, "198.51.100.1", "198.51.100.1", "10.9.0.2", 2)
	quic := tab.b.String()
	tab.b.Reset()
	tab.b.WriteString(strings.ReplaceAll(quic, "=443", "=3478") + quic)
	tab.add(phone, "198.51.100.1", 2) // calls are UDP
	scan(c, tab)
	// (The app's connection is there twice, with two ports.)
	check(t, c, "same=0 differ=1 noname=0 sessions=0 calls=1 apps=2 ech=1 skipped=0 [chat.example calls:false :false  false 1]")

	// A rule that remembers before the policy that decides.
	c = started(with(Policy{ID: 1, Name: "if", Names: true, Rules: rules("if:game.example;then:route:a.example")}, Policy{ID: 2, Name: "a", Names: true, Rules: rules("a.example", "b.example")}))
	answer1(c, phone, "198.51.100.1", "a.example")
	tab = (&table{}).add(phone, "198.51.100.1", 0).add(phone, "198.51.100.1", 1).add(phone, "198.51.100.1", 2)
	scan(c, tab)
	check(t, c, "same=1 differ=0 noname=0 sessions=2 calls=0 apps=0 ech=0 skipped=0")
}

func TestProxied(t *testing.T) {
	mac := map[string]bool{"aa:aa:aa:aa:aa:aa": true}
	c := started(with(
		Policy{ID: 1, Name: "phone", Devices: dnsinspect.Devices{MACs: mac}, Sniffs: true, NoIPv6: true, Names: true, Rules: rules("a.example", "drop:ads.example")},
		Policy{ID: 2, Name: "rest", Sniffs: true, Names: true, Rules: rules("a.example")},
		Policy{ID: 3, Name: "names", Names: true, Rules: rules("looked.example")}))
	p := func(client, dst, name string, policy int, drop bool) {
		c.Proxied(netip.MustParseAddr(client), netip.MustParseAddr(dst), name, policy, drop)
	}
	p(phone, "198.51.100.1", "a.example", 1, false)
	p(phone, "198.51.100.1", "ads.example", 1, true)
	p(phone6, "2001:db8:ffff::1", "a.example", 2, false) // policy 1 leaves IPv6 alone
	p(phone6, "2001:db8:ffff::1", "ads.example", 1, true)
	p(tv, "198.51.100.1", "a.example", 2, false)
	p(tv, "198.51.100.1", "", 0, false) // no name, nothing to compare
	scan(c, &table{})
	check(t, c, "same=5 differ=0 noname=0")
	// Where server names are not read, the lookup counts.
	answer1(c, tv, "198.51.100.5", "looked.example")
	p(tv, "198.51.100.5", "sni.example", 0, false)
	scan(c, &table{})
	check(t, c, "same=5 differ=1 noname=0 [sni.example :false names:false looked.example false 1]")
	// Without one the policy that reads no server names cannot be asked.
	p(tv, "198.51.100.6", "looked.example", 0, false)
	scan(c, &table{})
	check(t, c, "same=5 differ=1 noname=1 [sni.example :false names:false looked.example false 1]")
}

func TestBounds(t *testing.T) {
	c := started(with(Policy{ID: 1, Name: "a", Names: true, Rules: rules("a.example")}))
	tab := &table{}
	for i := range 3 * maxDiffs {
		addr := netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)}).String()
		answer1(c, phone, addr, fmt.Sprintf("s%d.a.example", i))
		tab.add(phone, addr, 0)
	}
	scan(c, tab)
	if s := c.Stats(); len(s.Diffs) != maxDiffs || s.Differ != 3*maxDiffs {
		t.Errorf("%d kinds kept of %d", len(s.Diffs), s.Differ)
	}
	for i := range maxNamed + maxPending {
		if i%maxPending == 0 {
			c.Scan(strings.NewReader(""))
		}
		answer1(c, phone, netip.AddrFrom4([4]byte{9, byte(i >> 16), byte(i >> 8), byte(i)}).String(), "x.example")
	}
	c.Scan(strings.NewReader(""))
	if len(c.names) > maxNamed || len(c.names) < maxNamed/2 {
		t.Errorf("%d addresses kept", len(c.names))
	}
	for range 2 * maxPending {
		answer1(c, phone, "9.9.9.9", "x.example")
	}
	for range 2 * maxProxied {
		c.Proxied(netip.MustParseAddr(phone), netip.MustParseAddr("9.9.9.9"), "x.example", 0, false)
	}
	if len(c.in.answers) > maxPending || len(c.in.proxied) > maxProxied {
		t.Errorf("%d answers and %d connections wait", len(c.in.answers), len(c.in.proxied))
	}
}

// Lookups do not wait for a scan, however long its comparisons take, and a scan
// ends in time.
func TestScanHoldsNobodyUp(t *testing.T) {
	var lines []string
	for i := range 4000 {
		lines = append(lines, fmt.Sprintf("/x%d[a-z]+y/", i))
	}
	c := started(with(Policy{ID: 1, Name: "a", Names: true, Rules: rules(lines...)}))
	tab := &table{}
	for i := range 3000 {
		addr := netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)}).String()
		answer1(c, phone, addr, fmt.Sprintf("some-long-name-%d.cdn.example.com", i))
		tab.add(phone, addr, 0)
	}
	done := make(chan time.Duration)
	go func() {
		at := time.Now()
		scan(c, tab)
		done <- time.Since(at)
	}()
	longest := time.Duration(0)
	for {
		select {
		case took := <-done:
			if s := c.Stats(); took > 10*maxTime || s.Same+s.Skipped != 3000 {
				t.Errorf("took %v: %+v", took, s)
			}
			t.Logf("scan %v, longest answer %v, %d skipped", took, longest, c.Stats().Skipped)
			if longest > maxTime/2 {
				t.Errorf("an answer waited %v", longest)
			}
			return
		default:
			at := time.Now()
			answer1(c, tv, "9.9.9.9", "x.example")
			longest = max(longest, time.Since(at))
		}
	}
}

func BenchmarkScan(b *testing.B) {
	c := started(with(Policy{ID: 1, Name: "a", Names: true, Rules: rules("a.example")}))
	tab := &table{}
	for i := range 10000 {
		tab.add(phone, netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)}).String(), 0)
	}
	s := tab.b.String()
	b.ReportAllocs()
	for b.Loop() {
		c.Scan(strings.NewReader(s))
	}
}

// Both sides are asked once per device which policies are for it.
func TestCompareDevices(t *testing.T) {
	is := func(mac string) func(netip.Addr, string) bool {
		return func(_ netip.Addr, m string) bool { return m == mac }
	}
	of := func(mac string) dnsinspect.Devices { return dnsinspect.Devices{MACs: map[string]bool{mac: true}} }
	a, b := "aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb"
	var c Comparer
	c.Configure(with(
		Policy{ID: 1, Name: "same", Whole: true, Rules: rules(), Devices: of(a), Covers: is(a)},
		Policy{ID: 2, Name: "other", Rules: rules("x.example"), Devices: of(a), Covers: is(b)},
		Policy{ID: 3, Name: "not asked", Rules: rules("x.example"), Devices: of(a)}))
	c.Scan(strings.NewReader(""))
	var tab table
	c.Scan(strings.NewReader(tab.add("192.168.50.30", "198.51.100.1", 0).b.String()))
	if s := c.Stats(); s.Devices != 1 || len(s.DevicesDiffer) != 0 {
		t.Fatalf("%+v", s)
	}
	c.Scan(strings.NewReader(tab.add(phone, "198.51.100.1", 1).add(phone, "198.51.100.2", 1).b.String()))
	if s := c.Stats(); s.Devices != 2 || len(s.DevicesDiffer) != 1 || s.DevicesDiffer[0] != "other" {
		t.Fatalf("%+v", s)
	}
	// With nothing to ask, nothing agrees.
	empty := Policy{ID: 1, Name: "empty group", Whole: true, Rules: rules()}
	look := func(p ...Policy) *Stats {
		c.Configure(with(p...))
		c.Scan(strings.NewReader(tab.b.String()))
		c.Scan(strings.NewReader(tab.add(phone, "198.51.100.3", 1).b.String()))
		return c.Stats()
	}
	if s := look(empty); s.Devices != 0 {
		t.Errorf("%+v", s)
	}
	// A policy that can be asked now is asked about the devices known.
	same := Policy{ID: 2, Name: "same", Rules: rules("x.example"), Devices: of(a), Covers: is(a)}
	if s := look(empty, same); s.Devices != 1 || s.DevicesDiffer != nil {
		t.Errorf("%+v", s)
	}
	empty.Covers = is(b)
	if s := look(empty, same); s.Devices != 1 || len(s.DevicesDiffer) != 1 {
		t.Errorf("%+v", s)
	}
}

// Which policy comes first is also asked of snake-core.
func TestCompareOrder(t *testing.T) {
	ps := []Policy{{ID: 1, Name: "a", Rules: rules("x.example")}, {ID: 2, Name: "b", Rules: rules("x.example", "y.example")}}
	candidates := func(ids ...int) func(netip.Addr, string) []decide.Candidate {
		s := shared.Default()
		for _, id := range ids {
			s.Policies = append(s.Policies, shared.Policy{ID: id, Enabled: true})
		}
		e := decide.NewCompiled(s, nil, func(id int) *ruleset.Rules { return ps[id-1].Rules })
		return func(netip.Addr, string) []decide.Candidate { return e.Candidates(shared.App{}, "") }
	}
	for _, tt := range []struct {
		ids    []int
		differ uint64
	}{{[]int{1, 2}, 0}, {[]int{2, 1}, 1}, {[]int{1}, 1}, {nil, 2}} {
		var c Comparer
		cfg := with(ps...)
		cfg.Candidates = candidates(tt.ids...)
		c.Configure(cfg)
		c.Scan(strings.NewReader(""))
		answer1(&c, phone, "198.51.100.1", "x.example")
		answer1(&c, phone, "198.51.100.2", "y.example")
		var tab table
		// Of the third no name is known, so nothing can be said.
		c.cfg.Policies[0].Names = true
		c.Scan(strings.NewReader(tab.add(phone, "198.51.100.3", 0).add(phone, "198.51.100.1", 1).add(phone, "198.51.100.2", 2).b.String()))
		if s := c.Stats(); s.Same != 2 || s.NoName != 1 || s.Order != 2 || s.OrderDiffer != tt.differ {
			t.Errorf("%v: %+v", tt.ids, s)
		}
	}
}
