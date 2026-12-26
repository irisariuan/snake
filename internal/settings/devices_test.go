package settings

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"

	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-core/shared/ruleset"
	"github.com/irisariuan/snake/internal/config"
)

func TestCovers(t *testing.T) {
	c := config.Default()
	c.Groups = []config.Group{
		{Name: "Kids", MACs: []string{"aa:aa:aa:aa:aa:01", "10.8.0.0/24"}},
		{Name: "TV", MACs: []string{"aa:aa:aa:aa:aa:02"}},
		{Name: "None"},
	}
	type dev struct{ addr, mac string }
	devs := []dev{
		{"192.168.50.1", "aa:aa:aa:aa:aa:01"}, {"2001:db8::1", "aa:aa:aa:aa:aa:01"}, {"192.168.50.2", "aa:aa:aa:aa:aa:02"},
		{"192.168.50.3", "aa:aa:aa:aa:aa:03"}, {"192.168.50.3", ""}, {"10.8.0.6", ""}, {"10.9.0.6", ""}, {"2001:db8::9", ""},
	}
	for _, tt := range []struct {
		name         string
		devices, but []string
		want         string // of devs
	}{
		{"everyone", nil, nil, "11111111"},
		{"hardware address", []string{"aa:aa:aa:aa:aa:03"}, nil, "00010000"},
		{"address", []string{"192.168.50.3"}, nil, "00011000"},
		{"range", []string{"10.9.0.0/16"}, nil, "00000010"},
		{"IPv6 range", []string{"2001:db8::/64"}, nil, "01000001"},
		{"group", []string{"group:Kids"}, nil, "11000100"},
		{"group and device", []string{"group:TV", "192.168.50.3"}, nil, "00111000"},
		{"left out", nil, []string{"group:Kids"}, "00111011"},
		{"left out of a group", []string{"group:Kids"}, []string{"10.8.0.6", "2001:db8::1"}, "10000000"},
		{"empty group", []string{"group:None"}, nil, "00000000"},
		{"empty group and device", []string{"group:None", "aa:aa:aa:aa:aa:02"}, nil, "00100000"},
		{"empty group left out", nil, []string{"group:None"}, "11111111"},
	} {
		covers := Covers(c, []config.Policy{{ID: 7, Name: tt.name, Enabled: true, Devices: tt.devices, ExcludeDevices: tt.but}})[0]
		got := ""
		if covers != nil {
			for _, d := range devs {
				if covers(netip.MustParseAddr(d.addr), d.mac) {
					got += "1"
				} else {
					got += "0"
				}
			}
		}
		if got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}

func BenchmarkCovers(b *testing.B) {
	c := config.Default()
	c.Groups = []config.Group{{Name: "Kids", MACs: []string{"aa:aa:aa:aa:aa:01", "10.8.0.0/24"}}}
	covers := Covers(c, []config.Policy{{ID: 7, Enabled: true, Devices: []string{"group:Kids", "192.168.50.3"}}})[0]
	for b.Loop() {
		covers(netip.MustParseAddr("192.168.50.9"), "aa:aa:aa:aa:aa:01")
	}
}

// At random: the policies for a device, their order and what each does are those
// of the router's own walk.
func TestCandidates(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	pick := func(from ...string) (out []string) {
		for _, s := range from {
			if r.IntN(4) == 0 {
				out = append(out, s)
			}
		}
		return out
	}
	devs := []string{"aa:aa:aa:aa:aa:01", "aa:aa:aa:aa:aa:02", "192.168.50.3", "192.168.50.0/29", "2001:db8::/64", "group:Kids", "group:None"}
	names := []string{"a.example", "b.example", "ads.a.example", "c.example"}
	for range 3000 {
		c := config.Default()
		c.Groups = []config.Group{{Name: "Kids", MACs: pick("aa:aa:aa:aa:aa:01", "10.8.0.0/24", "192.168.50.3")}, {Name: "None"}}
		var pols []config.Policy
		rules := map[int]*ruleset.Rules{}
		for id := range 1 + r.IntN(4) {
			p := config.Policy{ID: 9 - id, Enabled: true, Devices: pick(devs...), ExcludeDevices: pick(devs...),
				Domains: pick("a.example", "b.example", "!ads.a.example", "drop:ads.a.example", "drop:b.example"), CIDRs: pick("203.0.113.0/24")}
			pols = append(pols, p)
			if r.IntN(6) > 0 {
				rules[p.ID] = ruleset.Compile("", p.Domains, nil, p.CIDRs, nil)
			}
		}
		list := Candidates(c, pols, func(id int) *ruleset.Rules { return rules[id] })
		for _, d := range [][2]string{{"192.168.50.1", "aa:aa:aa:aa:aa:01"}, {"192.168.50.20", "aa:aa:aa:aa:aa:02"}, {"192.168.50.3", ""}, {"10.8.0.6", ""}, {"2001:db8::9", ""}, {"10.9.0.1", ""}} {
			client, mac := netip.MustParseAddr(d[0]), d[1]
			got := list(client, mac)
			for _, p := range pols {
				to, but := c.ResolveDevices(p), c.ResolveExcluded(p)
				if rules[p.ID] == nil || c.EmptyGroups(p) || within(but, client, mac) || len(to) > 0 && !within(to, client, mac) {
					continue
				}
				if len(got) == 0 || got[0].ID != p.ID {
					t.Fatalf("%v of %+v: %v, want policy %d next", d, pols, got, p.ID)
				}
				for _, n := range names {
					f := decide.Flow{Names: []string{n}, Dst: netip.MustParseAddr([]string{"203.0.113.1", "198.51.100.1"}[r.IntN(2)]), NoSteps: true}
					want := ruleset.Match(p.ID, []*ruleset.Rules{rules[p.ID]}, ruleset.Flow{Names: f.Names, Dst: f.Dst, NoSteps: true})
					if want.What == ruleset.None && len(to) > 0 && !rules[p.ID].Routes() {
						want.What, want.Rule = ruleset.Route, "app"
					}
					if a := got[0].Takes(f); a.What != want.What || a.Rule != want.Rule {
						t.Fatalf("%s for %+v: %+v, want %+v", n, p, a, want)
					}
				}
				got = got[1:]
			}
			if len(got) > 0 {
				t.Fatalf("%v of %+v: also %v", d, pols, got)
			}
		}
	}
}

// A device with the address of another one is not taken for it.
func TestCandidatesOfNextDevice(t *testing.T) {
	pols := []config.Policy{{ID: 1, Enabled: true, Devices: []string{"aa:aa:aa:aa:aa:01"}}}
	list := Candidates(config.Default(), pols, func(int) *ruleset.Rules { return ruleset.Compile("", nil, nil, nil, nil) })
	a := netip.MustParseAddr("192.168.50.3")
	for i, mac := range []string{"aa:aa:aa:aa:aa:01", "aa:aa:aa:aa:aa:02", "aa:aa:aa:aa:aa:01", ""} {
		if got := len(list(a, mac)); got != []int{1, 0, 1, 0}[i] {
			t.Errorf("%q: %d policies", mac, got)
		}
	}
}

func within(list []string, client netip.Addr, mac string) bool {
	return slices.ContainsFunc(list, func(s string) bool {
		p, err := netip.ParsePrefix(s)
		return s == mac || s == client.String() || err == nil && p.Contains(client)
	})
}
