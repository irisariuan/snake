package dnsinspect

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/system"
)

// An answer matching a session: rule starts a session for the device it
// goes to; nothing is added to the policy's sets or recorded.
func TestSessionAnswer(t *testing.T) {
	rec := &system.Recorder{}
	var got []string
	i := &Inspector{IPSet: netfilter.IPSet{R: rec}, CacheTTL: time.Hour}
	i.SetRules([]Rules{{ID: 1, Name: "p", Set: match.MustCompile([]string{"netflix.com", "session:**.akamaized.net"}), FollowCNAME: true, Set4: "SNK_1_d4",
		Session: func(client string, addrs []string, rule, name string, _ match.Opts, _ Taken) (bool, error) {
			got = append(got, client+" "+strings.Join(addrs, ",")+" "+rule+" "+name)
			return true, nil
		}}})
	w := i.handle(answerPacket("a1.akamaized.net", net.IPv4(203, 0, 113, 80)))
	if w == nil {
		t.Fatal("no work: the answer would be released before the session exists")
	}
	if len(got) != 0 {
		t.Fatal("session started before the work ran")
	}
	w()
	if len(got) != 1 || got[0] != "192.168.50.10 203.0.113.80 session:**.akamaized.net a1.akamaized.net" {
		t.Fatalf("sessions %q", got)
	}
	if rec.Joined() != "" || len(i.AllRecords()) != 0 {
		t.Fatalf("session answer added to sets or recorded: %q", rec.Joined())
	}
	// A plain rule still goes to the set.
	if w := i.handle(answerPacket("www.netflix.com", net.IPv4(203, 0, 113, 1))); w != nil {
		w()
	}
	if !strings.Contains(rec.Joined(), "SNK_1_d4") && i.Stats().Added == 0 {
		t.Fatalf("plain answer not added: %q", rec.Joined())
	}
	if s := i.Stats(); s.Sessions != 1 || s.Matched != 2 {
		t.Fatalf("stats %+v", s)
	}
}

func TestRouteAnswer(t *testing.T) {
	rec := &system.Recorder{}
	var conds, routes []string
	act := ""
	i := &Inspector{IPSet: netfilter.IPSet{R: rec}, CacheTTL: time.Hour}
	i.SetRules([]Rules{{ID: 1, Name: "p", Set: match.MustCompile([]string{"if:and:(netflix.com, not:=help.netflix.com);then:route:**.akamaized.net"}), FollowCNAME: true, Set4: "SNK_1_d4",
		Cond: func(addrs []string, hits []match.CondHit) {
			conds = append(conds, fmt.Sprintf("%s %d", strings.Join(addrs, ","), hits[0].Atom))
		},
		Route: func(client string, addrs []string, rule, name, matched string, all []string, _ Taken) (string, error) {
			routes = append(routes, client+" "+strings.Join(addrs, ",")+" "+name+" "+matched+" "+strings.Join(all, ","))
			return act, nil
		}}})
	// if: name: recorded and routed like a plain rule.
	if w := i.handle(answerPacket("www.netflix.com", net.IPv4(198, 51, 100, 10))); w != nil {
		w()
	}
	// negated if: atom: recorded (atom 2) and routed by netflix.com.
	if w := i.handle(answerPacket("help.netflix.com", net.IPv4(198, 51, 100, 20))); w != nil {
		w()
	}
	if strings.Join(conds, "|") != "198.51.100.10 1|198.51.100.20 1" {
		t.Fatalf("conditions recorded %q", conds)
	}
	if !strings.Contains(rec.Joined(), "SNK_1_d4") && i.Stats().Added == 0 {
		t.Fatalf("if: answer not routed: %q", rec.Joined())
	}
	added := i.Stats().Added
	// route: name: the condition decides; never the set.
	w := i.handle(answerPacket("e1.akamaized.net", net.IPv4(203, 0, 113, 80)))
	if w == nil {
		t.Fatal("route answer released before the condition was checked")
	}
	w()
	if len(routes) != 1 || routes[0] != "192.168.50.10 203.0.113.80 e1.akamaized.net e1.akamaized.net e1.akamaized.net" || i.Stats().Added != added {
		t.Fatalf("route %q, added %d -> %d", routes, added, i.Stats().Added)
	}
	// The branch's action is counted.
	dropped := i.Stats().Dropped
	act = match.ActDrop
	if w := i.handle(answerPacket("e2.akamaized.net", net.IPv4(203, 0, 113, 81))); w != nil {
		w()
	}
	if i.Stats().Dropped != dropped+1 || i.Stats().Added != added {
		t.Fatalf("drop branch: stats %+v", i.Stats())
	}
}

// A plain rule counts where no branch acts, for every device.
func TestPlainBesideRoute(t *testing.T) {
	rec := &system.Recorder{}
	i := &Inspector{IPSet: netfilter.IPSet{R: rec}, CacheTTL: time.Hour}
	asked := ""
	route := func(id string) func(string, []string, string, string, string, []string, Taken) (string, error) {
		return func(string, []string, string, string, string, []string, Taken) (string, error) {
			asked += id
			return "", nil
		}
	}
	set := match.MustCompile([]string{"**", "if:a.example;then:drop:b.example"})
	i.SetRules([]Rules{{ID: 1, Name: "p", Set: set, Set4: "SNK_1_d4", Route: route("1")}, {ID: 2, Name: "q", Set: set, Set4: "SNK_2_d4", Route: route("2")}})
	w := i.handle(answerPacket("b.example", net.IPv4(203, 0, 113, 9)))
	if w == nil {
		t.Fatal("answer released before the address was added")
	}
	w()
	// The next policy is asked where no branch of the first acts; plain rules count in each.
	if s := i.Stats(); asked != "12" || s.Added != 2 || s.Matched != 2 {
		t.Fatalf("asked %q, stats %+v", asked, s)
	}
}

// A rule for one device is asked for the devices of its policy, and the first
// that does something counts.
func TestRouteForDevices(t *testing.T) {
	asked := ""
	act := map[string]string{}
	rules := func(id int, name, device string) Rules {
		return Rules{ID: id, Name: name, Set: match.MustCompile([]string{"if:a.example;then:drop:b.example"}), For: func(c net.IP, _ []net.IP) bool { return device == "" || c.String() == device },
			Route: func(c string, _ []string, _, _, _ string, _ []string, taken Taken) (string, error) {
				if taken[c] {
					return "", nil
				}
				asked += name
				taken[c] = act[name] != ""
				return act[name], nil
			},
			LookedUp: func(string, []string) { asked += " " + name }}
	}
	i := &Inspector{}
	i.SetRules([]Rules{rules(1, "x", "192.168.50.99"), rules(2, "y", "192.168.50.10"), rules(3, "z", "")})
	for _, c := range []struct{ act, want string }{{"", "yz y z"}, {match.ActDrop, "y y z"}} {
		asked, act["y"] = "", c.act
		if w := i.handle(answerPacket("b.example", net.IPv4(203, 0, 113, 9))); w != nil {
			w()
		}
		if asked != c.want {
			t.Errorf("%q: %q, want %q", c.act, asked, c.want)
		}
	}
}

// A site without an address was looked up too.
func TestLookedUpWithoutAddress(t *testing.T) {
	var got []string
	i := &Inspector{}
	i.SetRules([]Rules{{ID: 1, Set: match.MustCompile([]string{"x.example"}), FollowCNAME: true, LookedUp: func(c string, names []string) { got = append(got, c+" "+strings.Join(names, ",")) }}})
	ask := func(typ dnsmessage.Type, rcode dnsmessage.RCode) []byte {
		m := dnsmessage.Message{Header: dnsmessage.Header{Response: true, RCode: rcode}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("Start.example."), Type: typ, Class: dnsmessage.ClassINET}}}
		b, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, c := range []struct {
		msg    []byte
		client string
		want   bool
	}{
		{ask(dnsmessage.TypeA, dnsmessage.RCodeNameError), "192.168.50.10", true},
		{ask(dnsmessage.TypeAAAA, dnsmessage.RCodeSuccess), "192.168.50.10", true},
		{BuildAnswer(t, "start.example", nil, "0.0.0.0"), "192.168.50.10", true},
		{ask(dnsmessage.TypeA, dnsmessage.RCodeServerFailure), "192.168.50.10", false},
		{ask(dnsmessage.TypeTXT, dnsmessage.RCodeNameError), "192.168.50.10", false},
		{ask(dnsmessage.TypeA, dnsmessage.RCodeNameError), "127.0.0.1", false},
	} {
		got = nil
		if w := i.handleMsg(net.ParseIP(c.client), c.msg, false); w != nil {
			w()
		}
		if ok := len(got) == 1 && got[0] == "192.168.50.10 start.example"; ok != c.want {
			t.Errorf("%+v: %q", c, got)
		}
	}
}

func TestDropSessionAnswer(t *testing.T) {
	rec := &system.Recorder{}
	var got []string
	i := &Inspector{IPSet: netfilter.IPSet{R: rec}, CacheTTL: time.Hour}
	i.SetRules([]Rules{{ID: 1, Name: "p", Set: match.MustCompile([]string{"drop[share=kids]:ads.example.com"}), Set4: "SNK_1_d4", DropSet4: "SNK_1_x4",
		Route: func(client string, addrs []string, rule, name, matched string, all []string, _ Taken) (string, error) {
			got = append(got, client+" "+strings.Join(addrs, ",")+" "+rule)
			return match.ActDrop, nil
		}}})
	w := i.handle(answerPacket("x.ads.example.com", net.IPv4(203, 0, 113, 9)))
	if w == nil {
		t.Fatal("answer released before the block was in place")
	}
	w()
	if len(got) != 1 || got[0] != "192.168.50.10 203.0.113.9 drop[share=kids]:ads.example.com" || strings.Contains(rec.Joined(), "SNK_1_x4") {
		t.Fatalf("drop session %q, sets %q", got, rec.Joined())
	}
}
