package settings

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	shared "github.com/irisariuan/snake-core/shared/config"

	"github.com/irisariuan/snake/internal/config"
)

// fill gives every field below v a value of its own.
func fill(v reflect.Value, n *int) {
	*n++
	switch v.Kind() {
	case reflect.Struct:
		for i := range v.NumField() {
			if f := v.Type().Field(i); f.IsExported() && f.Tag.Get("json") != "-" {
				fill(v.Field(i), n)
			}
		}
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem(), n)
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 2, 2))
		fill(v.Index(0), n)
		fill(v.Index(1), n)
	case reflect.Map:
		v.Set(reflect.MakeMap(v.Type()))
		e := reflect.New(v.Type().Elem()).Elem()
		fill(e, n)
		v.SetMapIndex(reflect.ValueOf(fmt.Sprint("k", *n)), e)
	case reflect.String:
		v.SetString(fmt.Sprint("v", *n))
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int64:
		v.SetInt(int64(*n))
	case reflect.Uint32:
		v.SetUint(uint64(*n))
	default:
		panic(v.Type().String())
	}
}

// Every setting that the router has comes back, also one that is new and has
// no place of its own in the apps' format.
func TestEverySetting(t *testing.T) {
	var full config.Config
	n := 0
	fill(reflect.ValueOf(&full).Elem(), &n)
	full.Policies[0].Leak.IPv6, full.Policies[0].Leak.WebRTC = config.IPv6Tunnel, config.WebRTCTrack
	full.Policies[1].Leak.IPv6, full.Policies[1].Leak.WebRTC = config.IPv6Off, config.WebRTCOff
	full.Policies[1].Leak.DNSViaTunnel = false // the server stays
	full.Policies[1].Selection = config.SelectPriority
	full.Exits[0].Leak, full.Exits[1].Leak, full.Exits[1].Selection = full.Policies[0].Leak, full.Policies[1].Leak, config.SelectPriority

	for name, c := range map[string]*config.Config{"full": &full, "off": off(t, &full)} {
		s, err := To(c)
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		var read shared.Config
		if err := json.Unmarshal(b, &read); err != nil {
			t.Fatal(err)
		}
		back, err := From(&read)
		if err != nil {
			t.Fatal(err)
		}
		if where, err := differ(c, back); err != nil || where != "" {
			t.Errorf("%s: %s is lost (%v)", name, where, err)
		}
	}

	// What the comparison is worth: it sees each single setting.
	s, _ := To(&full)
	back, _ := From(s)
	back.Policies[1].Leak.DNSServer = ""
	if where, _ := differ(&full, back); where != "policies[1].leak.dns_server" {
		t.Errorf("found %q", where)
	}
}

// off is c with every switch the other way.
func off(t *testing.T, c *config.Config) *config.Config {
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	out := &config.Config{}
	if err := json.Unmarshal([]byte(strings.ReplaceAll(string(b), ":true", ":false")), out); err != nil {
		t.Fatal(err)
	}
	return out
}

func sample() *config.Config {
	c := config.Default()
	c.Devices = []config.Device{{Name: "TV", MAC: "02:00:00:00:00:01"}, {Name: "Office", MAC: "10.8.0.0/24"}}
	c.Groups = []config.Group{{Name: "Kids", MACs: []string{"02:00:00:00:00:01"}}}
	c.RuleLists = []config.RuleList{{Name: "Video", Domains: []string{"# films", "example.com", "drop:ads.example.com"}, ASNs: []int{64500}, CIDRs: []string{"192.0.2.0/24"}}}
	c.Policies = []config.Policy{
		{Name: "Stream", Enabled: true, Tunnels: []string{"wgc1", "ovpnc2"}, KillSwitch: true, Selection: config.SelectBalanced, ExpectedCountry: "jp",
			Domains: []string{"example.org", "if:(example.net);then:route[share=Kids]:~cdn"}, Lists: []string{"Video"},
			Devices: []string{"group:Kids", "10.8.0.0/24"}, ExcludeDevices: []string{"02:00:00:00:00:09"}, ClientTag: 3,
			ClientTunnels: []config.ClientTunnel{{Tunnel: "ovpnc2"}}, StopIdle: true,
			MITM: []string{"example.org"},
			Leak: config.Leak{DNSViaTunnel: true, DNSServer: "9.9.9.9", DNSProtocol: "doh", HijackDNS: true, ECH: config.ECHRoute, SniffSNI: true}},
		{Name: "Off", Tunnels: []string{"wgc5"}, CIDRs: []string{"198.51.100.7"}, Leak: config.Leak{DNSServer: "1.1.1.1", IPv6: config.IPv6Off}},
	}
	c.Settings.DoHDomains = []string{}
	c.Extensions = []config.Extension{{Name: "Clock", Code: "function decide() {}"}}
	c.Experiments = map[string]config.FlagScope{config.FlagMITM: {Policies: []int{2, 1, 2}, Networks: []string{"br0"}}}
	c.ApplyDefaults()
	c.Normalize()
	return c
}

func TestEncode(t *testing.T) {
	c := sample()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	b, err := Encode(c)
	if err != nil {
		t.Fatal(err)
	}
	back, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := back.Validate(); err != nil {
		t.Error(err)
	}
	if len(back.Settings.DoHDomains) != 0 {
		t.Error("an emptied list came back as the preset")
	}
	s := shared.Default()
	if err := json.Unmarshal(b, s); err != nil {
		t.Fatal(err)
	}
	// An app refuses the file.
	if err := s.Validate(); !errors.Is(err, shared.ErrNetwork) {
		t.Errorf("an app: %v", err)
	}
	p := s.Policies[0]
	if got := strings.Join(append(p.Apps, p.ExcludeApps...), " "); got != "group:Kids device:10.8.0.0/24 device:02:00:00:00:00:09" {
		t.Errorf("devices: %s", got)
	}
	if r := p.Leak.Encrypted(); r.Name != "dns.quad9.net" || !shared.On(p.KillSwitch) {
		t.Errorf("DNS %+v", r)
	}
	// Saved, not used.
	if s.Policies[1].Leak.DNSServer != "" || back.Policies[1].Leak.DNSServer != "1.1.1.1" {
		t.Error("a DNS server that is not in use")
	}
	none := config.Default()
	none.Normalize()
	if _, err := Encode(none); err != nil {
		t.Errorf("no settings yet: %v", err)
	}
}

func TestEncodeProblems(t *testing.T) {
	c := sample()
	c.Policies[0].Tunnels = append(c.Policies[0].Tunnels, "wgx7") // not set up
	if _, err := Encode(c); err == nil || !strings.Contains(err.Error(), `unknown tunnel "wgx7"`) {
		t.Errorf("a tunnel that is gone: %v", err)
	}
	c = sample()
	c.Policies[0].Name = " spaces "
	if _, err := Encode(c); !errors.Is(err, ErrLost) {
		t.Errorf("settings that are not normalized: %v", err)
	}
}

// An empty list makes {} of a part that is left out without the list.
func TestEmptyIsNone(t *testing.T) {
	a, b := config.Default(), config.Default()
	a.MITM.Domains, b.MITM.Domains = []string{}, nil
	for _, c := range [][2]*config.Config{{a, b}, {b, a}} {
		if where, err := differ(c[0], c[1]); err != nil || where != "" {
			t.Error(where, err)
		}
	}
	a.MITM.Domains = []string{"example.com"}
	if where, _ := differ(b, a); where != "mitm" {
		t.Errorf("differs at %q", where)
	}
}

// The page gets every setting and gives it back, changed or not.
func TestShowTake(t *testing.T) {
	var full config.Config
	n := 0
	fill(reflect.ValueOf(&full).Elem(), &n)
	full.Policies[0].Leak.IPv6, full.Policies[0].Leak.WebRTC = config.IPv6Tunnel, config.WebRTCTrack
	full.Policies[1].Leak.IPv6, full.Policies[1].Leak.WebRTC = config.IPv6Off, config.WebRTCOff
	full.Policies[1].Leak.DNSViaTunnel = false
	full.Exits[0].Leak, full.Exits[1].Leak = full.Policies[0].Leak, full.Policies[1].Leak
	for name, c := range map[string]*config.Config{"full": &full, "sample": sample(), "default": config.Default()} {
		s, err := Show(c)
		if err != nil {
			t.Fatal(name, err)
		}
		b, _ := json.Marshal(s)
		back, err := Take(b)
		if err != nil {
			t.Fatal(name, err)
		}
		if where, err := differ(c, back); err != nil || where != "" {
			t.Errorf("%s: %s is lost (%v)", name, where, err)
		}
	}

	s, _ := Show(sample())
	b, _ := json.Marshal(s)
	change := func(old, new string) (*config.Config, error) {
		t.Helper()
		if !strings.Contains(string(b), old) {
			t.Fatalf("no %s in %s", old, b)
		}
		return Take([]byte(strings.Replace(string(b), old, new, 1)))
	}
	// Another tunnel of the firmware, and a policy with little in it.
	c, err := change(`"tunnels":["wgc1","ovpnc2"]`, `"tunnels":["wgc4"]`)
	if err != nil || c.Policies[0].Tunnels[0] != "wgc4" {
		t.Error(err)
	}
	c, err = change(`"policies":[`, `"policies":[{"name":"New","enabled":false,"selection":"","kill_switch":true,"leak":{"block_dot":true,"block_doh":true,"block_quic":false,"webrtc":false},"mitm":[],"tunnels":["wgc1"]},`)
	if err != nil || len(c.Policies) != 3 || c.Policies[0].Name != "New" {
		t.Error(err)
	}
	// The page adds a tunnel at the end, whatever its type.
	mixed := config.Default()
	mixed.Snakey = []config.Snakey{{ID: "skx1", Conf: "a"}}
	mixed.OpenVPN = []config.OpenVPN{{ID: "ovx1", Conf: "b"}}
	ms, _ := Show(mixed)
	ms.Tunnels = append(ms.Tunnels, shared.Tunnel{ID: "wgx1", Type: shared.TypeWireGuard, Conf: "c"}, shared.Tunnel{ID: "ovx2", Type: shared.TypeOpenVPN, Conf: "d"})
	mb, _ := json.Marshal(ms)
	if c, err = Take(mb); err != nil || len(c.WireGuard) != 1 || len(c.OpenVPN) != 2 || c.OpenVPN[1].ID != "ovx2" || len(c.Snakey) != 1 {
		t.Error(c, err)
	}
	for what, l := range map[string][2]string{
		"policies[0].action":       {`"policies":[{`, `"policies":[{"action":"block",`},
		"folders":                  {`"policies":[`, `"folders":[{"name":"x"}],"policies":[`},
		"nonsense":                 {`"policies":[`, `"nonsense":1,"policies":[`},
		"policies[0].platform.new": {`"platform":{"client_tag"`, `"platform":{"new":true,"client_tag"`},
		"are not complete":         {`"kill_switch":true,`, ``},
		"is no device":             {`"device:10.8.0.0/24"`, `"name:curl"`},
	} {
		if _, err := change(l[0], l[1]); err == nil || !strings.Contains(err.Error(), what) {
			t.Errorf("%s: %v", what, err)
		}
	}
}
