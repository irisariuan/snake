package settings

import (
	"net/netip"
	"testing"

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
		want         string // of devs; "": not asked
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
		{"empty group", []string{"group:None"}, nil, ""},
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
