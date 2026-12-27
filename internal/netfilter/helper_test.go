package netfilter

import (
	"strings"
	"testing"
)

func TestHelperRules(t *testing.T) {
	c, st := states(t)
	opt := Options{IPv6: true, SNIPort: 5340, SNIIfaces: []string{"br52", "br53"},
		HelperAddr: "192.168.50.9", HelperPort: 5350, HelperIfaces: []string{"br52"}}
	plan := Build(c.Settings, st, opt)
	n4, n6, f4, f6 := plan.Restore["4/nat"], plan.Restore["6/nat"], plan.Restore["4/filter"], plan.Restore["6/filter"]
	for _, l := range strings.Split(n4, "\n") {
		if strings.HasPrefix(l, "-A SNAKE_SNI") {
			t.Log(l)
		}
	}
	mustContain(t, n4,
		"-A SNAKE_SNI -s 192.168.50.9 -j RETURN",
		"-A SNAKE_SNI -i br52 -m set --match-set SNK_HP4 dst -p tcp --dport 443 -j DNAT --to-destination 192.168.50.9:5350",
	)
	mustContain(t, f4,
		"-A SNAKE_FWD -i br52 -d 192.168.50.9 -p tcp --dport 5350 -m conntrack --ctstate DNAT -j ACCEPT",
		"-A SNAKE_FWD -o br52 -s 192.168.50.9 -p tcp --sport 5350 -m conntrack --ctstate DNAT -j ACCEPT",
	)
	// Only the helper's networks, and only IPv4.
	for _, s := range []string{n4, f4} {
		if strings.Contains(s, "br53 -m set --match-set SNK_HP4") || strings.Contains(s, "-i br53 -d 192.168.50.9") {
			t.Errorf("a network outside the helper's is forwarded:\n%s", s)
		}
	}
	for _, s := range []string{n6, f6} {
		if strings.Contains(s, "SNK_HP") || strings.Contains(s, "192.168.50.9") {
			t.Errorf("helper rules in IPv6:\n%s", s)
		}
	}
	// The helper's own connections are never taken, and the forward to it
	// comes before the router's own redirect: that one is the fallback.
	idx := func(sub string) int {
		i := strings.Index(n4, sub)
		if i < 0 {
			t.Fatalf("missing %q in\n%s", sub, n4)
		}
		return i
	}
	own := idx("-A SNAKE_SNI -s 192.168.50.9 -j RETURN")
	dnat := idx("-j DNAT --to-destination 192.168.50.9:5350")
	redirect := idx("-j REDIRECT --to-ports 5340")
	if !(own < dnat && dnat < redirect) {
		t.Errorf("order: own %d, forward %d, redirect %d\n%s", own, dnat, redirect, n4)
	}
	// Without a helper nothing of it appears.
	plain := Build(c.Settings, st, Options{IPv6: true, SNIPort: 5340, SNIIfaces: []string{"br52"}})
	for k, s := range plain.Restore {
		if strings.Contains(s, "SNK_HP") || strings.Contains(s, "DNAT --to-destination 192") {
			t.Errorf("%s has helper rules without a helper", k)
		}
	}
}
