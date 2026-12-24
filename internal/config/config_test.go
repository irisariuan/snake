package config

import (
	"encoding/json"
	"fmt"
	"github.com/irisariuan/snake/internal/update"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func load(t *testing.T) *Config {
	t.Helper()
	b, err := os.ReadFile("../../testdata/config.json")
	if err != nil {
		t.Fatal(err)
	}
	c := Default()
	if err := json.Unmarshal(b, c); err != nil {
		t.Fatal(err)
	}
	c.ApplyDefaults()
	c.Normalize()
	return c
}

func TestNormalizeAndValidate(t *testing.T) {
	c := load(t)
	if err := c.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	p := c.Policies[0]
	if p.ID != 1 || c.Policies[1].ID != 2 || c.Policies[2].ID != 3 {
		t.Fatalf("ids not assigned: %d %d %d", p.ID, c.Policies[1].ID, c.Policies[2].ID)
	}
	want := []string{"# Netflix", "netflix.com", "**.nflxvideo.net", "nflximg.net", `/^ipv4-c\d+-.*\.oca\.nflxvideo\.net$/`, "~nflxso", "!=customerevents.netflix.com"}
	if strings.Join(p.Domains, ",") != strings.Join(want, ",") {
		t.Fatalf("domains = %v", p.Domains)
	}
	if p.ExpectedCountry != "US" {
		t.Fatalf("country = %q", p.ExpectedCountry)
	}
	if got := c.ResolveDevices(c.Policies[1]); len(got) != 2 || got[0] != "aa:bb:cc:00:00:01" {
		t.Fatalf("group expansion = %v", got)
	}
	if c.Policies[1].Scope() != "devices+destinations" || c.Policies[2].Scope() != "whole-device" || p.Scope() != "destinations" {
		t.Fatal("scope detection wrong")
	}
}

func TestValidateErrors(t *testing.T) {
	c := load(t)
	c.Policies[0].Tunnels = []string{"wgc9"}
	c.Policies[1].Devices = []string{"group:nope"}
	c.Policies[2].Leak.IPv6 = "maybe"
	c.Policies[1].Domains = append(c.Policies[1].Domains, "/bad(regex/")
	c.Policies = append(c.Policies, Policy{Name: "empty", ID: 4, Tunnels: []string{"wgc1"}, Leak: Leak{IPv6: "off", WebRTC: "off"}})
	err := c.Validate()
	if err == nil {
		t.Fatal("expected errors")
	}
	for _, s := range []string{"unknown tunnel", "unknown group", "ipv6 mode", "needs at least one", "bad regex"} {
		if !strings.Contains(err.Error(), s) {
			t.Errorf("missing %q in %v", s, err)
		}
	}
}

func TestMarks(t *testing.T) {
	s := DefaultSettings()
	if s.MarkShift() != 16 || s.MaxMarkValue() != 0xff {
		t.Fatalf("shift %d max %x", s.MarkShift(), s.MaxMarkValue())
	}
	if s.PolicyMark(3) != 0x30000 {
		t.Fatalf("mark %x", s.PolicyMark(3))
	}
	seen := map[uint32]bool{}
	for id := 1; id <= s.MaxPolicyID(); id++ {
		seen[s.PolicyMark(id)] = true
	}
	for _, tn := range TunnelNames {
		m := s.ProbeMark(tn)
		if seen[m] || m&^s.MarkMask != 0 || m == 0 {
			t.Fatalf("probe mark %x for %s collides or escapes mask", m, tn)
		}
		seen[m] = true
	}
	if TunnelInterface("ovpnc3") != "tun13" || TunnelInterface("wgc2") != "wgc2" {
		t.Fatal("interface mapping")
	}
}

func TestParseASN(t *testing.T) {
	for in, want := range map[string]int{"AS2906": 2906, "as40027": 40027, " 13335 ": 13335} {
		if got, err := ParseASN(in); err != nil || got != want {
			t.Errorf("ParseASN(%q) = %d, %v", in, got, err)
		}
	}
	if _, err := ParseASN("ASX"); err == nil {
		t.Error("expected error")
	}
}

func TestRuleListsExpand(t *testing.T) {
	c := Default()
	c.RuleLists = []RuleList{
		{Name: "nf", Domains: []string{"netflix.com", "!=ads.netflix.com"}, ASNs: []int{2906}, CIDRs: []string{"23.246.0.0/18"}},
		{Name: "dis", Domains: []string{"disneyplus.com", "netflix.com"}},
	}
	c.Policies = []Policy{
		{Name: "only lists", Enabled: true, Tunnels: []string{"wgc1"}, Lists: []string{"nf", "dis"}, Leak: Leak{IPv6: "off", WebRTC: "off"}},
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("a policy whose rules all come from lists is valid: %v", err)
	}
	rt := c.Runtime()
	p := rt.Policies[0]
	if strings.Join(p.Domains, ",") != "netflix.com,!=ads.netflix.com,disneyplus.com" || len(p.ASNs) != 1 || len(p.CIDRs) != 1 || p.Lists != nil {
		t.Fatalf("expanded = %+v", p)
	}
	if len(c.Policies[0].Domains) != 0 {
		t.Fatal("Runtime must not modify the stored config")
	}
	c.Policies[0].Lists = []string{"missing"}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "unknown rule list") {
		t.Fatalf("err = %v", err)
	}
	c.Policies[0].Lists = nil
	c.RuleLists = append(c.RuleLists, RuleList{Name: "nf", Domains: []string{"bad domain"}})
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "duplicate rule list") || !strings.Contains(err.Error(), "invalid domain") {
		t.Fatalf("err = %v", err)
	}
}

func TestSTUNServerTTL(t *testing.T) {
	c := Default()
	c.ApplyDefaults()
	if c.Settings.STUNServerTTL != 86400 {
		t.Fatalf("default ttl %d", c.Settings.STUNServerTTL)
	}
	c.Settings.STUNServerTTL = 3000000
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "stun_server_ttl") {
		t.Fatalf("over ipset max accepted: %v", err)
	}
}

func TestDropRulesDoNotChangeScope(t *testing.T) {
	p := Policy{Devices: []string{"aa:bb:cc:00:00:01"}, Domains: []string{"# c", "drop:ads.example.com", "drop:asn:1234"}}
	if p.HasDomains() || !p.HasDrops() || p.HasDestinations() || p.Scope() != "whole-device" {
		t.Fatalf("domains=%v drops=%v dest=%v scope=%s", p.HasDomains(), p.HasDrops(), p.HasDestinations(), p.Scope())
	}
	c := Default()
	c.Policies = []Policy{{Name: "blocklist", Enabled: true, Tunnels: []string{"wgc1"}, Domains: []string{"DROP:Ads.Example.com", "drop:cidr:10.1.2.3"}, Leak: Leak{IPv6: "off", WebRTC: "off"}}}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("drop-only policy rejected: %v", err)
	}
	if c.Policies[0].Domains[0] != "drop:ads.example.com" {
		t.Fatalf("normalized %v", c.Policies[0].Domains)
	}
	c.Policies[0].Domains = append(c.Policies[0].Domains, "!drop:x.example")
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "cannot be combined") {
		t.Fatalf("!drop: accepted: %v", err)
	}
}

func TestEncryptedDNSConfig(t *testing.T) {
	c := Default()
	c.Policies = []Policy{{Name: "p", Enabled: true, Tunnels: []string{"wgc1"}, Domains: []string{"example.com"},
		Leak: Leak{DNSViaTunnel: true, DNSServer: "1.1.1.1", DNSProtocol: "DoH", IPv6: "off", WebRTC: "off"}}}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	l := c.Policies[0].Leak
	if l.DNSProtocol != DNSDoH || l.DNSTLSName != "cloudflare-dns.com" || l.DNSDoHPath != "/dns-query" || !l.Encrypted() {
		t.Fatalf("defaults not filled: %+v", l)
	}
	c.Policies[0].Leak = Leak{DNSViaTunnel: true, DNSServer: "203.0.113.5", DNSProtocol: DNSDoT, IPv6: "off", WebRTC: "off"}
	c.Normalize()
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "dns_tls_name") {
		t.Fatalf("unknown resolver without a name should fail: %v", err)
	}
	c.Policies[0].Leak.DNSProtocol = "quic"
	if err := c.Validate(); err == nil {
		t.Fatal("bad protocol accepted")
	}
	c.Policies[0].Leak.DNSProtocol = DNSUDP
	c.Settings.BlockDoT = "sometimes"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "block_dot") {
		t.Fatalf("bad block_dot accepted: %v", err)
	}
}

func TestMigrateMarkMask(t *testing.T) {
	dir := t.TempDir()
	p := dir + "/config.json"
	load := func(js string) *Config {
		t.Helper()
		if err := os.WriteFile(p, []byte(js), 0o644); err != nil {
			t.Fatal(err)
		}
		c, err := Load(p)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	// The broken version 2 default goes back to the working mask.
	c := load(`{"version":2,"settings":{"mark_mask":1069547520}}`)
	if c.Settings.MarkMask != DefaultMarkMask || c.MigratedMarkMask() != BadMarkMask || c.Version != CurrentVersion {
		t.Fatalf("not migrated: mask %#x migrated %#x version %d", c.Settings.MarkMask, c.MigratedMarkMask(), c.Version)
	}
	// Legacy packet masks stay unchanged; their conntrack bits are retired.
	for _, js := range []string{`{"version":1,"settings":{"mark_mask":16711680}}`, `{"version":2,"settings":{"mark_mask":65280}}`} {
		c := load(js)
		if c.MigratedMarkMask() != c.Settings.MarkMask || c.Version != CurrentVersion || (c.Settings.MarkMask != DefaultMarkMask && c.Settings.MarkMask != 0xff00) {
			t.Fatalf("%s: mask %#x migrated %#x", js, c.Settings.MarkMask, c.MigratedMarkMask())
		}
	}
	// Broadcom's reserved bits are rejected.
	c = Default()
	c.Settings.MarkMask = BadMarkMask
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "Broadcom") {
		t.Fatalf("reserved bits accepted: %v", err)
	}
	if DefaultMarkMask&BroadcomReservedMask != 0 || DefaultMarkMask&0xf000 != 0 {
		t.Fatal("default mask overlaps reserved bits or VPN Director")
	}
}

func TestConnectionMaskRejectsQoSOverlap(t *testing.T) {
	for _, mask := range []uint32{0xff0000, 0xff00, 0xff000000} {
		c := Default()
		c.Settings.ConnMarkMask = mask
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "Adaptive QoS") {
			t.Errorf("connection mask %#x should reject QoS overlap: %v", mask, err)
		}
	}
	c := Default()
	if c.Settings.ConnMarkMask&AdaptiveQoSMask != 0 || c.Settings.ConnMarkMask&0xf000 != 0 {
		t.Fatal("default connection ownership overlaps QoS or VPN Director")
	}
}

func TestSNIProxyPort(t *testing.T) {
	c := Default()
	if c.Settings.SNIProxyPort != 5340 {
		t.Fatalf("default port %d", c.Settings.SNIProxyPort)
	}
	for _, port := range []int{80, c.Settings.APIPort, c.Settings.DNSForwardPort + 1, c.Settings.DNSForwardPort + 200} {
		c.Settings.SNIProxyPort = port
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "sni_proxy_port") {
			t.Errorf("port %d accepted: %v", port, err)
		}
	}
	c.Settings.SNIProxyPort = c.Settings.DNSForwardPort // below the forwarder range (it starts at +1)
	if err := c.Validate(); err != nil {
		t.Error(err)
	}
	p := Policy{Domains: []string{"netflix.com"}, Leak: Leak{SniffSNI: true}}
	if !p.Sniffs() {
		t.Error("domain policy does not sniff")
	}
	p.Domains = []string{"drop:ads.example.com"}
	if p.Sniffs() {
		t.Error("drop-only policy sniffs")
	}
}

func TestClientDevices(t *testing.T) {
	for in, want := range map[string]string{
		"AA:BB:CC:DD:EE:FF": "aa:bb:cc:dd:ee:ff",
		" 10.6.0.2 ":        "10.6.0.2",
		"10.8.0.7/24":       "10.8.0.0/24",
		"fd00:6::2":         "fd00:6::2",
		"::ffff:10.6.0.2":   "10.6.0.2",
	} {
		got, err := NormalizeClient(in)
		if err != nil || got != want {
			t.Errorf("%q: %q %v, want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "10.6.0", "host.lan", "fe80::1%br0", "::ffff:10.0.0.0/104"} {
		if _, err := NormalizeClient(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if !ClientMAC("aa:bb:cc:dd:ee:ff") || ClientMAC("10.6.0.2") || ClientMAC("fd00::1:2:3:4") {
		t.Error("ClientMAC")
	}
	c := Default()
	c.Groups = []Group{{Name: "vpn", MACs: []string{"10.6.0.0/24", "AA:BB:CC:DD:EE:01"}}}
	c.Policies = []Policy{{Name: "p", Enabled: true, Tunnels: []string{"wgc1"}, Devices: []string{"group:vpn", "10.8.0.5"},
		Leak: Leak{IPv6: IPv6Off, WebRTC: WebRTCOff}}}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.ResolveDevices(c.Policies[0]), " "); got != "10.6.0.0/24 aa:bb:cc:dd:ee:01 10.8.0.5" {
		t.Errorf("resolved %q", got)
	}
	c.Policies[0].Devices = []string{"10.8.0.300"}
	if err := c.Validate(); err == nil {
		t.Error("invalid device accepted")
	}
}

func TestLANInterfaces(t *testing.T) {
	s := DefaultSettings()
	if got := strings.Join(s.ClientInterfaces(), ","); got != "br+,wgs+,tun2+" {
		t.Fatalf("default %q", got)
	}
	s.LANInterfaces = "br0, wgs1  br0"
	if got := strings.Join(s.ClientInterfaces(), ","); got != "br0,wgs1" {
		t.Fatalf("parsed %q", got)
	}
	if L2Interface("wgs+") || L2Interface("tun21") || !L2Interface("br+") {
		t.Error("L2Interface")
	}
	c := Default()
	for _, bad := range []string{"br+ bad;rule", "averyverylongname0", "-j"} {
		c.Settings.LANInterfaces = bad
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "lan_interfaces") {
			t.Errorf("%q accepted: %v", bad, err)
		}
	}
}

func TestMigrateLANInterfaces(t *testing.T) {
	dir := t.TempDir()
	for name, tc := range map[string]struct {
		version int
		lan     string
		want    string
	}{
		"old default":    {4, "br+", DefaultLANInterfaces},
		"customised":     {4, "br0", "br0"},
		"current":        {5, "br+", "br+"},
		"v3 old default": {3, "br+", DefaultLANInterfaces},
	} {
		p := dir + "/" + strings.ReplaceAll(name, " ", "_") + ".json"
		if err := os.WriteFile(p, []byte(fmt.Sprintf(`{"version": %d, "settings": {"lan_interfaces": %q, "mark_mask": 16711680, "conn_mark_mask": 1069547520}}`, tc.version, tc.lan)), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(p)
		if err != nil {
			t.Fatal(err)
		}
		if c.Settings.LANInterfaces != tc.want || c.Version != CurrentVersion {
			t.Errorf("%s: %q v%d", name, c.Settings.LANInterfaces, c.Version)
		}
		if tc.version >= 4 && c.MigratedMarkMask() != 0 {
			t.Errorf("%s: mark migration triggered for version %d", name, tc.version)
		}
	}
}

func TestExcludeDevices(t *testing.T) {
	c := load(t)
	p := &c.Policies[0] // destinations only
	p.ExcludeDevices = []string{" AA:BB:CC:00:00:09 ", "group:living-room", "10.8.0.0/24", "aa:bb:cc:00:00:09"}
	c.Normalize()
	if got := strings.Join(p.ExcludeDevices, ","); got != "aa:bb:cc:00:00:09,group:living-room,10.8.0.0/24" {
		t.Fatalf("normalized %s", got)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := c.ResolveExcluded(*p); len(got) < 3 || p.Scope() != "destinations, some devices excluded" {
		t.Fatalf("resolved %v, scope %q", got, p.Scope())
	}
	// DoH blocking is no longer LAN-wide in DNS when devices are excluded.
	for i := range c.Policies {
		c.Policies[i].Leak.BlockDoH = false
	}
	p.Leak.BlockDoH = true
	if c.DoHBlockedLANWide() {
		t.Error("DoH blocked LAN-wide despite excluded devices")
	}
	p.ExcludeDevices, p.Leak.BlockDoH = nil, true
	if !c.DoHBlockedLANWide() {
		t.Error("destination-only policy without exclusions should block DoH LAN-wide")
	}
	p.ExcludeDevices = []string{"aa:bb:cc:00:00:09"}
	p.ExcludeDevices = append(p.ExcludeDevices, "group:nope", "not-a-device")
	q := &c.Policies[1]
	q.ExcludeDevices = append([]string(nil), q.Devices[0])
	err := c.Validate()
	for _, s := range []string{`unknown group "group:nope"`, `invalid device "not-a-device"`, "both included and excluded"} {
		if err == nil || !strings.Contains(err.Error(), s) {
			t.Errorf("missing %q in %v", s, err)
		}
	}
}

func TestECHModes(t *testing.T) {
	c := load(t)
	// Old configs: refuse_ech true becomes drop, false becomes relay.
	c.Policies[0].Leak.ECH, c.Policies[0].Leak.RefuseECH = "", true
	c.Policies[1].Leak.ECH, c.Policies[1].Leak.RefuseECH = "", false
	// Set: ech wins and refuse_ech follows it (older versions read it).
	c.Policies[2].Leak.ECH, c.Policies[2].Leak.RefuseECH = " Passthrough ", true
	c.Normalize()
	for i, want := range []struct {
		mode   string
		refuse bool
	}{{ECHDrop, true}, {ECHRelay, false}, {ECHPassthrough, false}} {
		if l := c.Policies[i].Leak; l.ECH != want.mode || l.RefuseECH != want.refuse {
			t.Errorf("policy %d: ech %q refuse_ech %v, want %q %v", i, l.ECH, l.RefuseECH, want.mode, want.refuse)
		}
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.Policies[0].Leak.ECH = "block"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), `ech mode "block" invalid`) {
		t.Fatalf("err = %v", err)
	}
}

// Saved rules in the old route:EXPR;if:COND form are rewritten on load.
func TestLegacyRouteConverted(t *testing.T) {
	c := Default()
	c.Policies = []Policy{{Name: "p", Enabled: true, Tunnels: []string{"wgc1"},
		Domains: []string{"route[ttl=5m]:**.akamaized.net;", "if:netflix.com", "plain.example"}}}
	c.RuleLists = []RuleList{{Name: "L", Domains: []string{"route:a.example;if:b.example"}}}
	c.ApplyDefaults()
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if d := c.Policies[0].Domains; len(d) != 2 || d[0] != "if:netflix.com;\nthen:route[ttl=5m]:**.akamaized.net" {
		t.Fatalf("policy rules %q", d)
	}
	if d := c.RuleLists[0].Domains; len(d) != 1 || d[0] != "if:b.example;then:route:a.example" {
		t.Fatalf("list rules %q", d)
	}
	if !c.Policies[0].HasSessions() {
		t.Error("conditional rules start sessions")
	}
}

func TestUpdateNotices(t *testing.T) {
	c := load(t)
	c.Settings.UpdateNotices = ""
	c.Normalize()
	c.ApplyDefaults()
	if c.Settings.UpdateNotices != update.DefaultNoticeURL {
		t.Errorf("default update_notices = %q", c.Settings.UpdateNotices)
	}
	for in, want := range map[string]string{" OFF ": "off", " https://ntfy.example/t ": "https://ntfy.example/t"} {
		c.Settings.UpdateNotices = in
		c.Normalize()
		c.ApplyDefaults()
		if err := c.Validate(); err != nil || c.Settings.UpdateNotices != want {
			t.Errorf("update_notices %q -> %q, %v; want %q", in, c.Settings.UpdateNotices, err, want)
		}
	}
	c.Settings.UpdateNotices = "ntfy.sh/topic"
	c.Normalize()
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "update_notices") {
		t.Errorf("bad update_notices accepted: %v", err)
	}
}

func TestTunnelSelection(t *testing.T) {
	c := load(t)
	c.Policies[0].Selection = ""
	c.Policies[1].Selection = " Balanced "
	c.Settings.AutoSwitchMargin, c.Settings.SpeedTestURL, c.Settings.SpeedTestInterval = 0, "", 0
	c.Normalize()
	c.ApplyDefaults()
	if c.Policies[0].Selection != SelectPriority || c.Policies[0].AutoSelect() {
		t.Errorf("default selection %q", c.Policies[0].Selection)
	}
	if p := c.Policies[1]; p.Selection != SelectBalanced || !p.AutoSelect() || !p.WantsSpeed() {
		t.Errorf("balanced: %+v", p.Selection)
	}
	d := DefaultSettings()
	if s := c.Settings; s.AutoSwitchMargin != d.AutoSwitchMargin || s.SpeedTestURL != d.SpeedTestURL || s.SpeedTestInterval != d.SpeedTestInterval {
		t.Errorf("defaults not applied: %d %q %d", s.AutoSwitchMargin, s.SpeedTestURL, s.SpeedTestInterval)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.Policies[0].Selection = "random"
	c.Settings.AutoSwitchMargin = 95
	c.Settings.SpeedTestURL = "ftp://example.com/x"
	err := c.Validate()
	for _, s := range []string{`selection "random" invalid`, "auto_switch_margin 95", `speed_test_url "ftp://example.com/x"`} {
		if err == nil || !strings.Contains(err.Error(), s) {
			t.Errorf("missing %q in %v", s, err)
		}
	}
}

func TestDoHBlockListsEditable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.json")
	// An older configuration without the lists gets the presets.
	if err := os.WriteFile(path, []byte(`{"version":5,"settings":{"api_port":8444}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(c.Settings.CanaryDomains, "mask.icloud.com") || !slices.Contains(c.Settings.DoHAddresses, "2620:fe::fe") || !slices.Contains(c.Settings.DoHDomains, "dns.google") {
		t.Fatalf("presets not applied: %+v", c.Settings)
	}
	// Switched-off entries and comments are kept but not in force; custom
	// entries are cleaned; an emptied list stays empty.
	c.Settings.CanaryDomains = []string{"# iCloud", "#mask.icloud.com", " Use-Application-DNS.net. ", "use-application-dns.net"}
	c.Settings.DoHAddresses = []string{"203.0.113.7", "198.51.100.9/24", "2001:DB8::1"}
	c.Settings.DoHDomains = []string{}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := Active(c.Settings.CanaryDomains); !slices.Equal(got, []string{"use-application-dns.net"}) {
		t.Errorf("active canaries = %v", got)
	}
	if got := c.Settings.CanaryDomains; len(got) != 3 || got[1] != "#mask.icloud.com" {
		t.Errorf("comments not kept: %v", got)
	}
	if got := c.Settings.DoHAddresses; !slices.Equal(got, []string{"203.0.113.7", "198.51.100.0/24", "2001:db8::1"}) {
		t.Errorf("addresses = %v", got)
	}
	if err := Save(path, c); err != nil {
		t.Fatal(err)
	}
	c2, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c2.Settings.DoHDomains == nil || len(c2.Settings.DoHDomains) != 0 {
		t.Errorf("emptied list came back as %v", c2.Settings.DoHDomains)
	}
	if !slices.Equal(c2.Settings.CanaryDomains, c.Settings.CanaryDomains) {
		t.Errorf("canaries not saved: %v", c2.Settings.CanaryDomains)
	}

	c2.Settings.DoHAddresses = []string{"1.1.1.1", "not-an-ip", "#comment ok"}
	c2.Settings.CanaryDomains = []string{"bad/host"}
	err = c2.Validate()
	if err == nil || !strings.Contains(err.Error(), `"not-an-ip"`) || !strings.Contains(err.Error(), `"bad/host"`) || strings.Contains(err.Error(), "comment") {
		t.Errorf("validation: %v", err)
	}
}

func TestDoHPresetsValid(t *testing.T) {
	c := Default()
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	p := DefaultDoHPresets()
	p.CanaryDomains[0] = "changed"
	if DefaultCanaryDomains[0] == "changed" || c.Settings.CanaryDomains[0] == "changed" {
		t.Error("presets share storage")
	}
}

func pickConfig() *Config {
	c := Default()
	c.Policies = []Policy{
		{ID: 1, Name: "TV", Enabled: true, KillSwitch: true, Tunnels: []string{"wgc1", "wgc2", "ovpnc1"}, Domains: []string{"example.com"},
			ClientTag: 3, Devices: []string{"192.168.1.5"}, Leak: DefaultLeak(),
			ClientTunnels: []ClientTunnel{{Tunnel: "WGC2 "}, {Tunnel: "wgc2"}, {Tunnel: "wgc5"}, {Tunnel: "ovpnc1", ID: 9}}},
		{ID: 2, Name: "Other", Enabled: true, Tunnels: []string{"wgc1"}, Domains: []string{"example.org"}, Leak: DefaultLeak()},
	}
	return c
}

// Tunnels devices may pick: each gets an id of its own and keeps it; those
// the policy does not have are dropped.
func TestClientTunnelIDs(t *testing.T) {
	c := pickConfig()
	c.Normalize()
	want := []ClientTunnel{{"wgc2", 3}, {"ovpnc1", 9}}
	if got := c.Policies[0].ClientTunnels; !slices.Equal(got, want) {
		t.Fatalf("client tunnels = %v, want %v", got, want)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	// A new policy does not take a pick's id, and a policy that has one
	// keeps it: the pick moves.
	c.Policies = append(c.Policies, Policy{Name: "New", Enabled: true, Tunnels: []string{"wgc1"}, Domains: []string{"a.example"}, Leak: DefaultLeak()},
		Policy{ID: 9, Name: "Nine", Enabled: true, Tunnels: []string{"wgc1"}, Domains: []string{"b.example"}, Leak: DefaultLeak()})
	c.Normalize()
	if c.Policies[2].ID != 4 || c.Policies[0].ClientTunnels[0].ID != 3 || c.Policies[0].ClientTunnels[1].ID != 5 {
		t.Fatalf("ids: new policy %d, picks %v", c.Policies[2].ID, c.Policies[0].ClientTunnels)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.Policies[0].ClientTunnels[0].ID = 2
	if c.Validate() == nil {
		t.Error("an id used twice was accepted")
	}
	c.Policies[0].ClientTunnels[0] = ClientTunnel{"wgc4", 3}
	if c.Validate() == nil {
		t.Error("a tunnel the policy does not have was accepted")
	}
}

// Runtime adds a policy for each pick, for the same devices and with the
// same kill switch, that takes no traffic by itself.
func TestClientTunnelRuntime(t *testing.T) {
	c := pickConfig()
	c.Normalize()
	rt := c.Runtime()
	if len(rt.Policies) != 4 || len(c.Policies) != 2 {
		t.Fatalf("%d runtime and %d saved policies", len(rt.Policies), len(c.Policies))
	}
	v := rt.Policies[2]
	if v.ID != 3 || v.ChoiceOf != 1 || v.Choice != "wgc2" || !v.KillSwitch || !v.Offered() || !v.TagOnly() || v.ClientTag != 0 ||
		len(v.Devices) != 1 || v.HasDestinations() || v.HasDrops() || v.Sniffs() || v.Leak.HijackDNS || v.Leak.BlockDoH || v.Leak.DNSViaTunnel {
		t.Fatalf("pick policy %+v", v)
	}
	c.Policies[0].ClientTag = 0
	if n := len(c.Runtime().Policies); n != 2 {
		t.Errorf("a policy that is not offered: %d runtime policies, want 2", n)
	}
}

// Tunnels devices may pick keep their ids when the owner ticks others: an
// id never comes to mean another tunnel from one save to the next.
func TestClientTunnelIDsAfter(t *testing.T) {
	running := pickConfig()
	running.Normalize() // wgc2: 3, ovpnc1: 9
	next := func(ts ...ClientTunnel) []ClientTunnel {
		c := pickConfig()
		c.Policies[0].ClientTunnels = ts
		c.Policies = append(c.Policies, Policy{Name: "New", Enabled: true, Tunnels: []string{"wgc1"}, Domains: []string{"a.example"}, Leak: DefaultLeak()})
		c.NormalizeAfter(running)
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		if id := c.Policies[2].ID; id != 4 {
			t.Errorf("the new policy has id %d, want 4 (3 is a running pick)", id)
		}
		return c.Policies[0].ClientTunnels
	}
	if got := next(ClientTunnel{Tunnel: "wgc1"}); !slices.Equal(got, []ClientTunnel{{"wgc1", 5}}) {
		t.Errorf("another tunnel: %v", got)
	}
	if got := next(ClientTunnel{Tunnel: "wgc1", ID: 3}, ClientTunnel{Tunnel: "wgc2"}); !slices.Equal(got, []ClientTunnel{{"wgc1", 5}, {"wgc2", 3}}) {
		t.Errorf("an id moved to another tunnel: %v", got)
	}
}

// A drop: rule with an expression is one rule, over several lines too, and
// changes nothing of what the policy routes.
func TestDropExpression(t *testing.T) {
	c := Default()
	c.Policies = []Policy{{Name: "p", Enabled: true, Tunnels: []string{"wgc1"}, Domains: []string{"DROP:or:(", "a.example,", "b.example", ")", "drop:or:(c.example, d.example)"}, Leak: Leak{IPv6: "off", WebRTC: "off"}}}
	c.Normalize()
	if err := c.Validate(); err != nil && strings.Contains(err.Error(), "rule") {
		t.Fatal(err)
	}
	p := c.Policies[0]
	if len(p.Domains) != 2 || p.Domains[0] != "drop:or:(\na.example,\nb.example\n)" || p.HasDomains() || !p.HasDrops() {
		t.Fatalf("%q", p.Domains)
	}
	for rule, want := range map[string]string{"or:(a.example, b.example)": "go after drop: or route:", "drop:or:(a.example, cidr:10.0.0.0/8)": "about names"} {
		c.Policies[0].Domains = []string{rule}
		c.Normalize()
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", rule, err)
		}
	}
}

func TestRedirectRules(t *testing.T) {
	c := load(t)
	c.Policies[0].Domains = []string{"Redirect[mode=connect]:Old.example;to:new.example", "!keep.old.example"}
	c.Normalize()
	if err := c.Validate(); err != nil || c.Policies[0].Domains[0] != "redirect:old.example;to:new.example" {
		t.Fatalf("%v %q", err, c.Policies[0].Domains)
	}
	// The site in front is the policy's.
	s := c.Policies[0].DomainRules()
	if !c.Policies[0].HasDomains() || !s.MatchAny("www.old.example").Matched || s.MatchAny("keep.old.example").Matched || s.MatchAny("new.example").Matched {
		t.Error("matches")
	}
	for rule, want := range map[string]string{
		"redirect[mode=browser]:a.example;to:b.example":   "",
		"redirect:192.0.2.1;to:b.example":                 "",
		"redirect:192.0.2.0/24;to:203.0.113.1":            "",
		"redirect[mode=browser]:192.0.2.1;to:b.example":   "",
		"redirect:192.168.1.7;to:b.example":               "internet addresses only",
		"redirect:192.0.2.1;to:10.0.0.1":                  "internet addresses only",
		"redirect:0.0.0.0/0;to:203.0.113.1":               "internet addresses only",
		"redirect:192.0.2.1;to:2001:db8::1":               "IPv4 address to an IPv6",
		"redirect[mode=browser]:2001:db8::1;to:b.example": "",
	} {
		c.Policies[0].Domains = []string{rule}
		if err := c.Validate(); (err != nil) != (want != "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", rule, err)
		}
	}
	// The address in front is the policy's too.
	rc := Default()
	rc.Policies = []Policy{{Domains: []string{"redirect:192.0.2.0/24;to:203.0.113.1", "x.example"}, CIDRs: []string{"198.51.100.0/24"}}}
	if p := rc.Expand(rc.Policies[0]); len(p.CIDRs) != 1 {
		t.Errorf("a copy has the ranges %q", p.CIDRs)
	}
	p := rc.Runtime().Policies[0]
	if !slices.Equal(p.CIDRs, []string{"198.51.100.0/24", "192.0.2.0/24"}) {
		t.Errorf("ranges %q", p.CIDRs)
	}
	// The browser mode is gone: such a rule stays as it is written, and blocks.
	for from, blocked := range map[string]string{
		"a.example": "www.a.example", `/^ads[0-9]+\.example$/`: "ads1.example", "~ads": "myads.example", "*.a.example": "x.a.example", "=a.example": "a.example",
		"*": "host", "b.example": "b.example", "192.0.2.1": "", "192.0.2.0/24": "", "2001:db8::1": "",
	} {
		q := Policy{Devices: []string{"192.168.1.5"}, Domains: []string{"redirect[mode=browser]:" + from + ";to:www.b.example # why"}}
		p := rc.Expand(q)
		if q.Scope() != p.Scope() {
			t.Errorf("%s: %s became %s", from, q.Scope(), p.Scope())
		}
		s := p.DomainRules()
		if len(compileErrs(p.Domains)) != 0 || blocked != "" && !s.MatchAny(blocked).Drop || blocked == "" && !strings.HasPrefix(p.Domains[0], "drop:cidr:") {
			t.Errorf("%s: %q", from, p.Domains)
		}
		if s.MatchAny("www.b.example").Drop {
			t.Errorf("%s: the other site is blocked: %q", from, p.Domains)
		}
	}
	for d, blocked := range map[string]string{`redirect[mode=browser]:re:^(ads|www)\.b\.example$;to:www.b.example`: "ads.b.example", "redirect[mode=browser]:**;to:192.0.2.10": "a.example",
		"redirect[mode=browser]:/./;to:192.0.2.10 # why": "a.example"} {
		p := rc.Expand(Policy{Devices: []string{"192.168.1.5"}, Domains: []string{d}})
		if s := p.DomainRules(); !s.MatchAny(blocked).Drop || s.MatchAny("www.b.example").Drop && strings.Contains(d, "www") {
			t.Errorf("%s: %q", d, p.Domains)
		}
	}
	c.Policies[0].Domains = []string{"a.example"}
	c.RuleLists = []RuleList{{Name: "far", Domains: []string{"redirect:bank.example;to:evil.example"}}}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "a list cannot redirect") {
		t.Errorf("list: %v", err)
	}
}
