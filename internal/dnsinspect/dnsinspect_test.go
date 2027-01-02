package dnsinspect

import (
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/system"
)

// BuildAnswer builds a DNS response with an optional CNAME chain.
func BuildAnswer(t *testing.T, q string, chain []string, ips ...string) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{Response: true, RecursionAvailable: true})
	b.EnableCompression()
	qn := dnsmessage.MustNewName(q + ".")
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: qn, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	_ = b.StartAnswers()
	owner := qn
	for _, c := range chain {
		cn := dnsmessage.MustNewName(c + ".")
		_ = b.CNAMEResource(dnsmessage.ResourceHeader{Name: owner, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.CNAMEResource{CNAME: cn})
		owner = cn
	}
	for _, s := range ips {
		ip := net.ParseIP(s)
		h := dnsmessage.ResourceHeader{Name: owner, Class: dnsmessage.ClassINET, TTL: 60}
		if v4 := ip.To4(); v4 != nil {
			var a [4]byte
			copy(a[:], v4)
			_ = b.AResource(h, dnsmessage.AResource{A: a})
		} else {
			var a [16]byte
			copy(a[:], ip)
			_ = b.AAAAResource(h, dnsmessage.AAAAResource{AAAA: a})
		}
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func TestParseAnswer(t *testing.T) {
	msg := BuildAnswer(t, "WWW.Netflix.com", []string{"www.dradis.netflix.com", "edge.akamaized.net"}, "203.0.113.1", "2001:db8::1")
	a, ok := ParseAnswer(msg)
	if !ok || a.Question != "www.netflix.com" || len(a.Chain) != 2 || a.Chain[1] != "edge.akamaized.net" || len(a.IPs) != 2 {
		t.Fatalf("%+v %v", a, ok)
	}
	if _, ok := ParseAnswer(msg[:10]); ok {
		t.Fatal("truncated message accepted")
	}
}

func TestDecide(t *testing.T) {
	rules := []Rules{
		{ID: 1, Name: "nf", Set: match.MustCompile([]string{"netflix.com", "!=ads.netflix.com"}), FollowCNAME: true},
		{ID: 2, Name: "cdn", Set: match.MustCompile([]string{"**.akamaized.net"}), FollowCNAME: true},
		{ID: 3, Name: "strict", Set: match.MustCompile([]string{"~partner"}), FollowCNAME: false},
	}
	cases := []struct {
		q     string
		chain []string
		want  int
	}{
		{"www.netflix.com", nil, 1},
		{"ads.netflix.com", nil, 0},
		{"ads.netflix.com", []string{"x.akamaized.net"}, 2}, // excluded from 1, matched by 2 via CNAME
		{"tv.partner.com", []string{"x.akamaized.net"}, 2},  // policy order: 2 before 3
		{"tv.partner.com", []string{"y.unrelated.net"}, 3},
		{"other.com", []string{"tv.partner.com"}, 0}, // 3 does not follow CNAMEs
	}
	for _, c := range cases {
		r, _, ok := Decide(rules, Answer{Question: c.q, Chain: c.chain})
		got := 0
		if ok {
			got = r.ID
		}
		if got != c.want {
			t.Errorf("%s %v: policy %d, want %d", c.q, c.chain, got, c.want)
		}
	}
}

// A rule shared by two policies fills the sets of both: each policy's set
// is matched against its own devices only.
func TestDecideAll(t *testing.T) {
	rules := []Rules{
		{ID: 1, Name: "a", Set: match.MustCompile([]string{"*.example.com", "!skip.example.com"}), FollowCNAME: true},
		{ID: 2, Name: "b", Set: match.MustCompile([]string{"*.example.com", "drop:ads.example.com"}), FollowCNAME: true},
		{ID: 3, Name: "c", Set: match.MustCompile([]string{"other.org"}), FollowCNAME: true},
	}
	ids := func(q string) (out []int, drops []bool) {
		for _, d := range DecideAll(rules, Answer{Question: q}) {
			out = append(out, d.Rules.ID)
			drops = append(drops, d.Result.Drop)
		}
		return
	}
	if got, _ := ids("www.example.com"); len(got) != 2 || got[0] != 1 || got[1] != 2 {
		t.Errorf("shared rule: policies %v, want [1 2]", got)
	}
	if got, _ := ids("skip.example.com"); len(got) != 1 || got[0] != 2 {
		t.Errorf("excluded in the first policy: policies %v, want [2]", got)
	}
	// Routed by the first policy, blocked by the second: each for its devices.
	if got, drops := ids("ads.example.com"); len(got) != 2 || drops[0] || !drops[1] {
		t.Errorf("route in one, drop in the other: %v drop %v", got, drops)
	}
	if got, _ := ids("nothing.net"); len(got) != 0 {
		t.Errorf("no match: %v", got)
	}
}

// One answer goes into the sets of every matching policy; a session rule
// acts once, for the first policy that has one.
func TestAnswerReachesEveryMatchingPolicy(t *testing.T) {
	rec := &system.Recorder{}
	sessions := map[int]int{}
	session := func(id int) func(string, []string, string, string, match.Opts, Taken) (bool, error) {
		return func(c string, _ []string, _, _ string, _ match.Opts, taken Taken) (bool, error) {
			if taken[c] {
				return false, nil
			}
			sessions[id]++
			taken[c] = true
			return true, nil
		}
	}
	in := &Inspector{IPSet: netfilter.IPSet{R: rec}}
	in.SetRules([]Rules{
		{ID: 1, Name: "a", Set: match.MustCompile([]string{"*.example.com"}), Set4: "SNK_1_d4"},
		{ID: 2, Name: "b", Set: match.MustCompile([]string{"*.example.com", "drop:ads.example.com"}), Set4: "SNK_2_d4", DropSet4: "SNK_2_x4"},
		{ID: 3, Name: "c", Set: match.MustCompile([]string{"session:*.example.com"}), Set4: "SNK_3_d4", Session: session(3)},
		{ID: 4, Name: "d", Set: match.MustCompile([]string{"session:*.example.com"}), Set4: "SNK_4_d4", Session: session(4)},
	})
	run := func(q, ip string) string {
		rec.Commands = nil
		if w := in.handleMsg(net.ParseIP("192.168.50.23"), BuildAnswer(t, q, nil, ip), false); w != nil {
			w()
		}
		return rec.Joined()
	}
	out := run("www.example.com", "203.0.113.7")
	for _, set := range []string{"SNK_1_d4", "SNK_2_d4"} {
		if !strings.Contains(out, set) {
			t.Errorf("answer not added to %s:\n%s", set, out)
		}
	}
	if strings.Contains(out, "SNK_3_d4") || strings.Contains(out, "SNK_4_d4") {
		t.Errorf("session rule filled a set:\n%s", out)
	}
	if sessions[3] != 1 || sessions[4] != 0 {
		t.Errorf("sessions started: %v, want one in policy 3 only", sessions)
	}
	// Routed by policy 1, blocked by policy 2.
	out = run("ads.example.com", "203.0.113.8")
	if !strings.Contains(out, "SNK_1_d4") || !strings.Contains(out, "SNK_2_x4") || strings.Contains(out, "SNK_2_d4") {
		t.Errorf("route in one policy, drop in the other:\n%s", out)
	}
}

// A blocking resolver answers 0.0.0.0 (or ::) for a name it blocks. That
// is no address to route: nothing is added for it, and a real address in
// the same answer still is.
func TestZeroAddressNotRouted(t *testing.T) {
	rec := &system.Recorder{}
	var conds [][]string
	in := &Inspector{IPSet: netfilter.IPSet{R: rec}}
	in.SetRules([]Rules{{ID: 1, Name: "a", Set: match.MustCompile([]string{"*.example.com", "route:other.example; if:example.com"}), Set4: "SNK_1_d4", Set6: "SNK_1_d6",
		Cond: func(addrs []string, _ []match.CondHit) { conds = append(conds, addrs) }}})
	run := func(ips ...string) string {
		rec.Commands = nil
		if w := in.handleMsg(net.ParseIP("192.168.50.23"), BuildAnswer(t, "www.example.com", nil, ips...), false); w != nil {
			w()
		}
		return rec.Joined()
	}
	before := in.Stats().Answers
	for _, zero := range []string{"0.0.0.0", "::"} {
		if out := run(zero); out != "" {
			t.Errorf("an answer of %s ran:\n%s", zero, out)
		}
	}
	if n := in.Stats().Answers; n != before {
		t.Errorf("blocked answers counted as %d answers", n-before)
	}
	out := run("0.0.0.0", "203.0.113.7")
	if !strings.Contains(out, "add SNK_1_d4 203.0.113.7") || strings.Contains(out, "0.0.0.0") {
		t.Errorf("an answer with a zero and a real address:\n%s", out)
	}
	if len(conds) != 1 {
		t.Fatalf("the condition was told of %d answers, want only the one with a real address: %v", len(conds), conds)
	}
	for _, a := range conds[0] {
		if a == "0.0.0.0" || a == "::" {
			t.Errorf("a zero address reached a condition: %v", conds[0])
		}
	}
}

func TestAnswered(t *testing.T) {
	in := &Inspector{}
	looked := netip.MustParseAddr("203.0.113.9")
	answer := func(client, ip string) {
		if w := in.handleMsg(net.ParseIP(client), BuildAnswer(t, "www.example.com", nil, ip), false); w != nil {
			w()
		}
	}
	answer("192.168.50.23", "203.0.113.9")
	if in.Answered(looked) {
		t.Error("kept without Remember")
	}
	in.Remember(true)
	answer("127.0.0.1", "203.0.113.9")
	if in.Answered(looked) {
		t.Error("the router's own lookup counts")
	}
	answer("192.168.50.23", "203.0.113.9")
	in.Remember(true) // again: keeps what is there
	if !in.Answered(looked) || in.Answered(netip.MustParseAddr("203.0.113.10")) {
		t.Error("the looked up address, and only it, counts")
	}
	// Full: room is made, the newest stays.
	for n := range maxAnswered {
		in.answered[netip.AddrFrom4([4]byte{100, byte(n >> 16), byte(n >> 8), byte(n)})] = time.Now().Add(time.Hour)
	}
	answer("192.168.50.23", "203.0.113.11")
	if len(in.answered) > maxAnswered || !in.Answered(netip.MustParseAddr("203.0.113.11")) {
		t.Errorf("%d kept", len(in.answered))
	}
	in.Remember(false)
	if in.Answered(looked) {
		t.Error("kept after it was turned off")
	}
}

// Who asks is told of each answer, with the names of it, and of what was led elsewhere with
// the rule.
func TestSeen(t *testing.T) {
	var got []string
	in := &Inspector{IPSet: netfilter.IPSet{R: &system.Recorder{}}}
	in.SetRules([]Rules{{ID: 1, Set: match.MustCompile([]string{"redirect:old.example;to:new.example"}), Set4: "SNK_1_d4",
		Seen: func(led string, names []string, addrs []net.IP) {
			got = append(got, led+" "+strings.Join(names, ",")+" "+addrs[0].String())
		}}})
	if w := in.handleMsg(net.ParseIP("192.168.50.23"), BuildAnswer(t, "www.example.com", []string{"cdn.example"}, "203.0.113.7"), false); w != nil {
		w()
	}
	if err := in.Led(1, "redirect:old.example;to:new.example", "old.example", net.ParseIP("192.168.50.23"), Answer{Question: "new.example", IPs: []net.IP{net.ParseIP("203.0.113.8")}}); err != nil {
		t.Fatal(err)
	}
	if want := []string{" www.example.com,cdn.example 203.0.113.7", " new.example 203.0.113.8", "redirect:old.example;to:new.example old.example 203.0.113.8"}; !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
}
