package dnsinspect

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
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
		if answer != nil || drop != (later != nil) {
			t.Fatalf("%s: %x, drop %v", name, answer, drop)
		}
		if later == nil {
			return m, false
		}
		pk, ok := packet.Parse(later())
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
	// Over TCP the device connects again, and nobody else is asked.
	b.refuse(querySeg(99, packet.FlagSYN, nil), "")
	q := queryOf(t, "old.example", dnsmessage.TypeA)
	if answer, _, drop := b.refuse(querySeg(100, packet.FlagACK, append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)), ""); !drop || answer == nil {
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
	i.Led(2, "redirect:old.example;to:new.example", "old.example", net.IPv4(192, 168, 1, 20), Answer{Question: "new.example", IPs: []net.IP{net.IPv4(192, 0, 2, 1)}})
	var added []string
	for _, r := range i.AllRecords() {
		added = append(added, r.Set+" "+r.Addr+" "+r.Name)
	}
	slices.Sort(added)
	if !slices.Equal(added, []string{"drop 192.0.2.1 new.example", "two 192.0.2.1 old.example"}) {
		t.Errorf("added %q", added)
	}
}
