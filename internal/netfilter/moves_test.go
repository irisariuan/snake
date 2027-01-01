package netfilter

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/irisariuan/snake/internal/config"
)

// What the filter table refuses by its port keeps it: nat comes first.
func TestMovesKeepRefusedPorts(t *testing.T) {
	c := config.Default()
	st := PolicyState{Policy: config.Policy{ID: 3, Enabled: true, Domains: []string{"x.example"}, Leak: config.Leak{BlockDoT: true, BlockDoH: true, BlockQUIC: true}}, Moves: true}
	plan := Build(c.Settings, []PolicyState{st}, Options{WANAddrs: []string{"198.51.100.1"}, Moves: func(bool) []Move {
		return []Move{{Client: netip.MustParseAddr("192.168.1.2"), Addr: netip.MustParseAddr("203.0.113.1"), Port: 8443}, {Addr: netip.MustParseAddr("203.0.113.2"), Port: 9000, Policies: []int{3, 4}}}
	}})
	nat := plan.Restore["4/nat"]
	at := -1
	for _, want := range []string{"-A SNAKE_PORTS -d 198.51.100.1 -j RETURN", "-p tcp --dport 853 -j ACCEPT", "-p udp --dport 853 -j ACCEPT",
		"-p tcp --dport 443 -m set --match-set SNK_DOH4 dst -j ACCEPT", "-p udp --dport 443 -m set --match-set SNK_DOH4 dst -j ACCEPT", "-p udp --dport 443 -j ACCEPT",
		"-A SNAKE_PORTS -j SNAKE_MOVE", "-A SNAKE_DNS -j SNAKE_PORTS"} {
		i := strings.Index(nat, want)
		if i < at || i < 0 {
			t.Errorf("%q is missing or too early:\n%s", want, nat)
		}
		at = i
	}
	for _, want := range []string{"-A SNAKE_MOVE -s 192.168.1.2 -d 203.0.113.1 -p udp -j DNAT --to-destination 203.0.113.1:8443\n", "-d 203.0.113.2 -p tcp -j DNAT --to-destination 203.0.113.2:9000\n"} {
		if !strings.Contains(nat, want) {
			t.Errorf("%q is missing:\n%s", want, nat)
		}
	}
	sniff := PolicyState{Policy: config.Policy{ID: 5, Enabled: true, Domains: []string{"y.example"}, Leak: config.Leak{SniffSNI: true}}}
	if nat := Build(c.Settings, []PolicyState{st, sniff}, Options{SNIPort: 1111}).Restore["4/nat"]; !strings.Contains(nat, "-p udp --dport 443 -m connmark --mark 0/") {
		t.Errorf("unclaimed QUIC that is refused moves:\n%s", nat)
	}
	st.Moves = false
	if nat := Build(c.Settings, []PolicyState{st}, Options{}).Restore["4/nat"]; strings.Contains(nat, ChainPorts) {
		t.Error("there although nothing moves")
	}
}
