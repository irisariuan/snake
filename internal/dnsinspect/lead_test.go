package dnsinspect

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/packet"
	"github.com/irisariuan/snake/internal/system"
)

func queryOf(t *testing.T, name string, typ dnsmessage.Type) []byte {
	t.Helper()
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: 77, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Type: typ, Class: dnsmessage.ClassINET}}}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLead(t *testing.T) {
	var asked []string
	var fail error
	p := BlockPolicy{Name: "p", Set: match.MustCompile([]string{"redirect:old.example;to:new.example", "!keep.old.example", "drop:bad.old.example"}),
		Lead: func(client, rule, name, to string, v6 bool) ([]netip.Addr, time.Duration, error) {
			asked = append(asked, client+" "+name+" "+to)
			if v6 {
				return nil, time.Hour, fail
			}
			return []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}, time.Hour, fail
		}}
	p.Set.Include = append(p.Set.Include, p.Set.Redirects...) // as config.Policy.DomainRules
	b := blocker(p)
	ask := func(name string, typ dnsmessage.Type) (m dnsmessage.Message, led bool) {
		t.Helper()
		answer, later, drop := b.refuse(from("192.168.1.20", "192.168.1.1", queryOf(t, name, typ)), "")
		if drop != (later != nil || answer != nil) || later != nil && answer != nil {
			t.Fatalf("%s: %x, drop %v", name, answer, drop)
		}
		if !drop {
			return m, false
		}
		if later != nil {
			answer = later()
		}
		pk, ok := packet.Parse(answer)
		if !ok || !pk.Dst.Equal(net.IPv4(192, 168, 1, 20)) || pk.DstPort != 4000 || m.Unpack(pk.Payload) != nil || m.ID != 77 || !m.Response || len(m.Questions) != 1 {
			t.Fatalf("%s: %+v %+v", name, pk, m)
		}
		return m, true
	}
	m, _ := ask("WWW.old.example", dnsmessage.TypeA)
	if len(m.Answers) != 2 || m.Answers[1].Body.(*dnsmessage.AResource).A != [4]byte{192, 0, 2, 2} || m.Answers[0].Header.TTL != 60 || m.RCode != 0 {
		t.Errorf("A: %+v", m)
	}
	if !slices.Equal(asked, []string{"192.168.1.20 www.old.example new.example"}) {
		t.Errorf("asked %q", asked)
	}
	for _, typ := range []dnsmessage.Type{dnsmessage.TypeAAAA, typeHTTPS, typeSVCB} {
		if m, led := ask("old.example", typ); !led || len(m.Answers) != 0 || m.RCode != 0 {
			t.Errorf("%v: %v %+v", typ, led, m)
		}
	}
	if _, led := ask("old.example", dnsmessage.TypeTXT); led {
		t.Error("TXT: led")
	}
	for _, name := range []string{"keep.old.example", "bad.old.example", "new.example", "example"} {
		if _, led := ask(name, dnsmessage.TypeA); led {
			t.Errorf("%s: led", name)
		}
	}
	fail = errors.New("no tunnel")
	if m, _ := ask("old.example", dnsmessage.TypeA); m.RCode != dnsmessage.RCodeServerFailure {
		t.Errorf("no tunnel: %+v", m)
	}
	// The other site's lookup is refused as well.
	fail, asked = nil, nil
	b = blocker(p, BlockPolicy{Name: "q", Set: match.MustCompile([]string{"drop[blockdns=1]:new.example"})})
	if m, led := ask("old.example", dnsmessage.TypeA); !led || m.RCode != dnsmessage.RCodeNameError || asked != nil {
		t.Errorf("blockdns of the other site: %+v, asked %q", m, asked)
	}
	b = blocker(p)
	// Browsers are sent on by Snake itself, at its own address.
	q := BlockPolicy{Name: "p", Set: match.MustCompile([]string{"redirect[mode=browser]:old.example;to:new.example"}), Lead: p.Lead, SendsOn: true}
	q.Set.Include = append(q.Set.Include, q.Set.Redirects...)
	b = blocker(q)
	if m, led := ask("old.example", dnsmessage.TypeA); !led || len(m.Answers) != 1 || m.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{198, 19, 0, 1} {
		t.Errorf("browser: %+v", m)
	}
	if m, led := ask("old.example", dnsmessage.TypeAAAA); !led || len(m.Answers) != 0 || m.RCode != 0 {
		t.Errorf("browser, IPv6: %+v", m)
	}
	q.SendsOn = false
	b = blocker(q)
	if m, _ := ask("old.example", dnsmessage.TypeA); m.RCode != dnsmessage.RCodeServerFailure {
		t.Errorf("nothing answers there: %+v", m)
	}
	b = blocker(p)
	// Over TCP the device connects again, and nobody else is asked.
	b.refuse(querySeg(99, packet.FlagSYN, nil), "")
	msg := queryOf(t, "old.example", dnsmessage.TypeA)
	if answer, _, drop := b.refuse(querySeg(100, packet.FlagACK, append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...)), ""); !drop || answer == nil {
		t.Error("TCP: let through")
	}

	// The first policy with a rule for the name decides, as for any other.
	phone := Devices{Nets: []netip.Prefix{netip.MustParsePrefix("192.168.1.20/32")}}
	other := Devices{Nets: []netip.Prefix{netip.MustParsePrefix("192.168.1.21/32")}}
	for name, c := range map[string]struct {
		before BlockPolicy
		led    bool
	}{
		"rule for it":       {BlockPolicy{Set: match.MustCompile([]string{"old.example"}), Devices: phone}, false},
		"rule for another":  {BlockPolicy{Set: match.MustCompile([]string{"x.example"}), Devices: phone}, true},
		"another's":         {BlockPolicy{Set: match.MustCompile([]string{"old.example"}), Devices: other}, true},
		"takes everything":  {BlockPolicy{Set: match.MustCompile(nil), Devices: phone, All: true}, false},
		"everything, other": {BlockPolicy{Set: match.MustCompile(nil), Devices: other, All: true}, true},
	} {
		b = blocker(c.before, p)
		if _, led := ask("old.example", dnsmessage.TypeA); led != c.led {
			t.Errorf("%s: led %v", name, led)
		}
	}
}

// The addresses join the sets of the redirect's policy, and those of any other
// with a rule about the site it leads to.
func TestLed(t *testing.T) {
	i := &Inspector{IPSet: netfilter.IPSet{R: &system.Recorder{}}}
	i.SetRules([]Rules{
		{ID: 1, Set: match.MustCompile([]string{"drop:new.example"}), Set4: "one", DropSet4: "drop"},
		{ID: 2, Set: match.MustCompile([]string{"redirect:old.example;to:new.example"}), Set4: "two"},
		{ID: 3, Set: match.MustCompile([]string{"other.example"}), Set4: "three"},
	})
	led := func(policy int, ip string) error {
		return i.Led(policy, "redirect:old.example;to:new.example", "old.example", net.IPv4(192, 168, 1, 20), Answer{Question: "new.example", IPs: []net.IP{net.ParseIP(ip)}})
	}
	if err := led(2, "192.0.2.1"); err != nil {
		t.Error(err)
	}
	var added []string
	for _, r := range i.AllRecords() {
		added = append(added, r.Set+" "+r.Addr+" "+r.Name)
	}
	slices.Sort(added)
	if !slices.Equal(added, []string{"drop 192.0.2.1 new.example", "two 192.0.2.1 old.example"}) {
		t.Errorf("added %q", added)
	}
	// An if: rule about the site in front goes by where it led.
	var cond []string
	i.SetRules([]Rules{{ID: 2, Set: match.MustCompile([]string{"redirect:old.example;to:new.example", "if:old.example;then:drop:x.example"}), Set4: "two",
		Cond: func(addrs []string, _ []match.CondHit) { cond = append(cond, addrs...) }}})
	if err := led(2, "192.0.2.1"); err != nil || !slices.Equal(cond, []string{"192.0.2.1"}) {
		t.Errorf("condition: %q %v", cond, err)
	}
	// The device must not get an address that did not join the set.
	if led(9, "192.0.2.1") == nil {
		t.Error("a policy that is not in force")
	}
	if led(2, "2001:db8::1") == nil {
		t.Error("a policy without a set for IPv6")
	}
	i.IPSet.R = &system.Recorder{Fail: map[string]bool{"ipset": true}}
	if led(2, "192.0.2.7") == nil {
		t.Error("the set did not take the address")
	}
}

func TestLeads(t *testing.T) {
	no, yes := func(*match.Route) bool { return false }, func(*match.Route) bool { return true }
	for rule, want := range map[string][2]bool{ // led without and with the condition
		"other.example":                       {true, true},
		"!old.example":                        {false, false},
		"drop:old.example":                    {false, false},
		"drop[type=pretend]:old.example":      {false, false},
		"drop[ttl=10m]:old.example":           {false, false},
		"drop[ttl=-1]:old.example":            {false, false},
		"route[ttl=10m]:old.example":          {true, true},
		"if:x.example;then:drop:old.example":  {true, false},
		"if:x.example;then:route:old.example": {true, true},
		"if:x.example;then:drop[ttl=-1]:old.example;else:drop[ttl=-1;set=0]:old.example": {true, false},
		"if:old.example;then:drop:x.example":                                             {true, true},
		"drop[ttl=10m]:old.example\nold.example":                                         {false, false},
	} {
		s, errs := match.Compile(append(strings.Split(rule, "\n"), "redirect:old.example;to:new.example"))
		if len(errs) > 0 {
			t.Fatal(rule, errs)
		}
		s.Include = append(s.Include, s.Redirects...)
		_, a := Leads(s, "old.example", no)
		_, b := Leads(s, "old.example", yes)
		if a != want[0] || b != want[1] {
			t.Errorf("%s: %v %v", rule, a, b)
		}
	}
}

func TestLeadSlots(t *testing.T) {
	var s leadSlots
	take := func(d string) (n int) {
		for s.take(d) {
			n++
		}
		return
	}
	if n := take("a"); n != leadsEach {
		t.Errorf("one device has %d", n)
	}
	if n := take("b"); n != leadsEach {
		t.Errorf("another has %d", n)
	}
	for range leadsEach {
		s.free("a")
	}
	if len(s.dev) != 1 || s.n != leadsEach {
		t.Errorf("left %v, %d", s.dev, s.n)
	}
}
