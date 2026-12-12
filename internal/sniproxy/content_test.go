package sniproxy

import (
	"net/netip"
	"testing"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/inspect"
)

// Content rules resolve like domain rules: of the policies that apply to
// the device, in policy order, the first with a rule for the site.
func TestContentFor(t *testing.T) {
	set := func(id int, sites ...string) *inspect.Set {
		return inspect.Compile(id, "", []config.ContentRule{{Sites: sites, Direction: "upload", Where: "url", Pattern: "x", Action: "record"}})
	}
	phone, laptop, guest := netip.MustParseAddr("192.168.50.10"), netip.MustParseAddr("192.168.50.20"), netip.MustParseAddr("192.168.52.30")
	p := &Proxy{}
	p.neigh.dump = func() (map[netip.Addr]string, error) {
		return map[netip.Addr]string{phone: "aa:aa:aa:aa:aa:01", laptop: "aa:aa:aa:aa:aa:02"}, nil
	}
	pols := []Policy{
		{ID: 1, Content: set(1, "example.com"), MACs: map[string]bool{"aa:aa:aa:aa:aa:01": true}},                         // the phone only
		{ID: 2, Content: set(2, "example.com", "other.example"), ExcludeMACs: map[string]bool{"aa:aa:aa:aa:aa:02": true}}, // everyone but the laptop
		{ID: 3, Content: set(3), Nets: []netip.Prefix{netip.MustParsePrefix("192.168.52.0/24")}},                          // the guest network, every site
		{ID: 4, Content: set(4)}, // everyone, every site
	}
	p.content.Store(&pols)
	for _, c := range []struct {
		who  netip.Addr
		name string
		want int
	}{
		{phone, "www.example.com", 1},  // its own policy comes first
		{phone, "other.example", 2},    // policy 1 has no rule for the site
		{phone, "third.example", 4},    // nor has 2; 3 is not its network
		{laptop, "www.example.com", 4}, // 1 is not its policy, 2 excludes it
		{guest, "www.example.com", 2},  // policy order, not "most specific"
		{guest, "third.example", 3},
	} {
		got := p.contentFor(c.who, c.name)
		if got == nil || got.PolicyID != c.want {
			t.Errorf("%s to %s: policy %v, want %d", c.who, c.name, got, c.want)
		}
	}
	p.content.Store(&[]Policy{pols[0]})
	if got := p.contentFor(laptop, "www.example.com"); got != nil {
		t.Errorf("a device no policy applies to got rules of policy %d", got.PolicyID)
	}
}
