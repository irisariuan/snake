package decide

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/ruleset"
	router "github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/settings"
)

// config is that of policies for every device; one that is Whole, or named in
// devices, is for those (all that the tests use, if none is said).
func config(devices map[int]string, ps ...Policy) *Config {
	var pols []router.Policy
	rules := map[int]*ruleset.Rules{}
	for _, p := range ps {
		x := router.Policy{ID: p.ID, Enabled: true}
		if d := devices[p.ID]; d != "" {
			x.Devices = []string{d}
		} else if p.Whole {
			x.Devices = []string{"192.168.1.0/24", "fd00::/8"}
		}
		pols = append(pols, x)
		if p.Rules != nil {
			rules[p.ID] = p.Rules
		}
	}
	return &Config{Policies: ps, Mask: 0xc0ff0000,
		Candidates: settings.Candidates(router.Default(), pols, func(id int) *ruleset.Rules { return rules[id] })}
}

func pol(id int, domains, cidrs []string) Policy {
	return Policy{ID: id, Mark: uint32(id) << 16, Rules: ruleset.Compile("", domains, nil, cidrs, nil)}
}

func on(ps ...Policy) *Decider {
	d := &Decider{}
	d.Configure(config(nil, ps...))
	return d
}

func (d *Decider) lookedUp(addr string, names ...string) {
	d.Answer(names, []net.IP{net.ParseIP(addr)})
}

// syn is the start of a connection from 192.168.1.2 (or fd00::2) to dst.
func syn(dst string) []byte {
	a := netip.MustParseAddr(dst)
	if a.Is6() {
		b := make([]byte, 60)
		b[0], b[6], b[7] = 0x60, 6, 64
		binary.BigEndian.PutUint16(b[4:], 20)
		src := netip.MustParseAddr("fd00::2").As16()
		to := a.As16()
		copy(b[8:], src[:])
		copy(b[24:], to[:])
		binary.BigEndian.PutUint16(b[40:], 40000)
		binary.BigEndian.PutUint16(b[42:], 443)
		b[52] = 5 << 4
		return b
	}
	b := make([]byte, 40)
	b[0], b[8], b[9] = 0x45, 64, 6
	binary.BigEndian.PutUint16(b[2:], 40)
	copy(b[12:], []byte{192, 168, 1, 2})
	to := a.As4()
	copy(b[16:], to[:])
	binary.BigEndian.PutUint16(b[20:], 40000)
	binary.BigEndian.PutUint16(b[22:], 443)
	b[32] = 5 << 4
	return b
}

const blocked = -1

// goes is the policy a connection is marked for, 0 when it is left alone.
func (d *Decider) goes(t testing.TB, dst string) int {
	t.Helper()
	v := d.decide(syn(dst), "", 0x80010005)
	if v.ask != nil {
		v = v.ask()
	}
	if v.drop {
		return blocked
	}
	if v.own {
		return 0
	}
	m := v.mark
	if m&0xc000ffff != 5 {
		t.Errorf("%s: mark %#x: the other bits changed, or the QoS direction stayed", dst, m)
	}
	return int(m >> 16)
}

func TestDecide(t *testing.T) {
	first := pol(1, []string{"example.com", "drop:ads.example.com", "!own.example.com"}, []string{"198.51.100.0/24"})
	second := pol(2, []string{"example.org"}, nil)
	d := on(first, second)
	d.lookedUp("203.0.113.1", "www.example.com")
	d.lookedUp("203.0.113.2", "www.example.org")
	d.lookedUp("203.0.113.3", "example.net")
	d.lookedUp("203.0.113.4", "ads.example.com")
	d.lookedUp("203.0.113.5", "shop.example.net", "cdn.example.com")
	d.lookedUp("2001:db8::1", "www.example.com")
	for dst, want := range map[string]int{
		"203.0.113.1": 1, "203.0.113.2": 2, "203.0.113.3": 0, "203.0.113.4": 0, "203.0.113.5": 1,
		"203.0.113.9": 0, "198.51.100.7": 1, "2001:db8::1": 1,
	} {
		if got := d.goes(t, dst); got != want {
			t.Errorf("%s: policy %d, want %d", dst, got, want)
		}
	}
	if s := d.Stats(); s == nil || s.Routed != 5 || s.Left != 3 {
		t.Errorf("stats %+v", s)
	}

	// The settings are changing: the firewall's rules decide.
	d.Pause()
	if d.goes(t, "203.0.113.1") != 0 {
		t.Error("decided while paused")
	}
	d.Stop()
	if d.Stats() != nil || d.names != nil {
		t.Error("something is kept after Stop")
	}
}

// The three cases in which the apps decide otherwise: as the firewall's sets,
// which hold addresses, do.
func TestLikeTheFirewall(t *testing.T) {
	// Two sites share an address: any name counts, not the last one only.
	d := on(pol(1, []string{"example.com"}, nil))
	d.lookedUp("203.0.113.1", "example.com")
	d.lookedUp("203.0.113.1", "example.net")
	if d.goes(t, "203.0.113.1") != 1 {
		t.Error("a site left the tunnel because another one shares its address")
	}
	// An address range routes a site that a name leaves out.
	d = on(pol(1, []string{"!own.example.com"}, []string{"198.51.100.0/24"}))
	d.lookedUp("198.51.100.1", "own.example.com")
	if d.goes(t, "198.51.100.1") != 1 {
		t.Error("the address range does not route the site")
	}
	// A later policy blocks what an earlier one routes: the mark does not
	// matter, the firewall refuses it (TestIntegrationDecide). Blocked by
	// the policy itself: left to the firewall.
	d = on(pol(1, []string{"example.com", "drop:ads.example.com"}, []string{"203.0.113.0/24"}))
	d.lookedUp("203.0.113.1", "ads.example.com")
	if d.goes(t, "203.0.113.1") != 0 {
		t.Error("a blocked site was routed")
	}
}

func TestLeftToTheFirewall(t *testing.T) {
	second := pol(2, []string{"example.com"}, nil)
	none := pol(1, []string{"example.org"}, nil)
	device := ""
	try := func(what string, change func(p *Policy), want int) {
		t.Helper()
		p := none
		change(&p)
		d := &Decider{}
		d.Configure(config(map[int]string{1: device}, p, second))
		d.lookedUp("203.0.113.1", "example.com")
		if got := d.goes(t, "203.0.113.1"); got != want {
			t.Errorf("%s: policy %d, want %d", what, got, want)
		}
	}
	try("nothing special", func(p *Policy) {}, 2)
	try("rules that remember", func(p *Policy) { p.Remembers = true }, 0)
	try("in the first policy's set", func(p *Policy) { p.Holds = func(netip.Addr, string, netip.Addr, bool) bool { return true } }, 0)
	try("only for apps", func(p *Policy) { p.Rules, p.Remembers = nil, true }, 2)
	try("leads elsewhere", func(p *Policy) { p.Rules = pol(1, []string{"redirect:203.0.113.1;to:203.0.113.2"}, nil).Rules }, 0)
	empty, but, drops := pol(1, nil, nil).Rules, pol(1, []string{"!other.example"}, nil).Rules, pol(1, []string{"drop:example.com"}, nil).Rules
	device = "192.168.1.2"
	try("all of the device", func(p *Policy) { p.Whole, p.Rules = true, empty }, 1)
	try("all but what the firewall blocks", func(p *Policy) { p.Whole, p.Rules = true, drops }, 0)
	try("a device, and only sites that are left out", func(p *Policy) { p.Rules = but }, 2)
	device = "192.168.1.9"
	try("another device's policy that remembers", func(p *Policy) { p.Remembers = true }, 2)
	try("all of another device", func(p *Policy) { p.Whole, p.Rules = true, empty }, 2)

	six := second
	six.NoIPv6 = true
	d := on(six)
	d.lookedUp("2001:db8::1", "example.com")
	if d.goes(t, "2001:db8::1") != 0 {
		t.Error("IPv6 routed for a policy that leaves it alone")
	}
	cname := pol(1, []string{"cdn.example.com"}, nil)
	cname.QuestionOnly = true
	d = on(cname)
	d.lookedUp("203.0.113.1", "example.net", "cdn.example.com")
	if d.goes(t, "203.0.113.1") != 0 {
		t.Error("a CNAME counted for a policy that ignores them")
	}
	if v := d.decide([]byte{0x45, 0}, "", 0); !v.own {
		t.Error("decided about a broken packet")
	}
}

func TestForget(t *testing.T) {
	d := on(pol(1, []string{"example.com"}, nil))
	see := func(what string, want int) {
		t.Helper()
		if got := d.goes(t, "203.0.113.1"); got != want {
			t.Errorf("%s: policy %d, want %d", what, got, want)
		}
	}
	d.lookedUp("203.0.113.1", "example.com")
	d.Forget([]string{"203.0.113.2"})
	see("another address forgotten", 1)
	d.Forget([]string{"203.0.113.1"})
	see("forgotten", 0)
	d.lookedUp("203.0.113.1", "example.com")
	see("looked up again", 1)
	d.Forget(nil)
	see("all forgotten", 0)
	d.lookedUp("203.0.113.1", "example.com")
	c := *d.cfg.Load()
	c.Life = time.Hour
	d.Configure(&c)
	see("the sets are new", 0)
	d.lookedUp("203.0.113.1", "example.com")
	see("not old yet", 1)
	c.Life = time.Nanosecond
	d.Configure(&c)
	d.lookedUp("203.0.113.1", "example.com")
	time.Sleep(time.Millisecond)
	see("too old", 0)
}

func TestNamesAreBounded(t *testing.T) {
	d := on()
	for i := range maxAddrs + 100 {
		d.Answer([]string{"example.com"}, []net.IP{{10, byte(i >> 16), byte(i >> 8), byte(i)}})
	}
	if n := len(d.names); n > maxAddrs || n < maxAddrs/2 {
		t.Errorf("%d addresses kept", n)
	}
	last := netip.AddrFrom4([4]byte{10, 0, byte((maxAddrs + 99) >> 8), byte((maxAddrs + 99) & 255)})
	if d.names[last] == nil {
		t.Error("the latest lookup is gone")
	}
	for i := range 20 {
		d.lookedUp("203.0.113.1", fmt.Sprintf("n%d.example.com", i%10))
	}
	l := d.names[netip.MustParseAddr("203.0.113.1")]
	if len(l) != perAddr || l[len(l)-1].names[0] != "n9.example.com" {
		t.Errorf("names of one address: %v", l)
	}
}

func BenchmarkDecide(b *testing.B) {
	var rules []string
	for i := range 20000 {
		rules = append(rules, fmt.Sprintf("site%d.example.com", i))
	}
	d := on(pol(1, rules, nil), pol(2, rules, nil), pol(3, []string{"example.org"}, nil))
	for i := range perAddr {
		d.lookedUp("203.0.113.1", fmt.Sprintf("n%d.example.net", i))
	}
	raw := syn("203.0.113.1")
	for b.Loop() {
		d.decide(raw, "", 0)
	}
}
