package dnsmasq

import (
	"fmt"
	"strings"
	"testing"

	"github.com/irisariuan/snake/internal/config"
)

func TestGenerate(t *testing.T) {
	c := config.Default()
	var many []string
	for i := 0; i < 30; i++ {
		many = append(many, fmt.Sprintf("d%d.example.com", i))
	}
	c.Policies = []config.Policy{
		{ID: 1, Name: "nf", Enabled: true, Domains: []string{"netflix.com", "nflxvideo.net"}, Leak: config.Leak{DNSViaTunnel: true, DNSServer: "9.9.9.9", BlockDoH: true}},
		{ID: 2, Name: "big", Enabled: true, Domains: many},
		{ID: 3, Name: "off", Enabled: false, Domains: []string{"x.com"}},
	}
	out := Generate(c, true)
	for _, s := range []string{
		"ipset=/netflix.com/nflxvideo.net/SNK_1_d4,SNK_1_d6",
		"server=/netflix.com/nflxvideo.net/9.9.9.9",
		"local=/dns.google/dns.google.com/",
		"local=/use-application-dns.net/",
	} {
		if !strings.Contains(out, s) {
			t.Errorf("missing %q", s)
		}
	}
	if strings.Contains(out, "/x.com/") || strings.Contains(out, "policy 3") {
		t.Error("disabled policy rendered")
	}
}

func TestChunking(t *testing.T) {
	c := config.Default()
	var many []string
	for i := 0; i < 30; i++ {
		many = append(many, fmt.Sprintf("d%d.example.com", i))
	}
	c.Policies = []config.Policy{{ID: 2, Name: "big", Enabled: true, Domains: many}}
	if n := strings.Count(Generate(c, true), "SNK_2_d4"); n != 3 {
		t.Errorf("30 domains should split into 3 lines, got %d", n)
	}
}

func TestGenerateRuleKinds(t *testing.T) {
	c := config.Default()
	c.Policies = []config.Policy{
		{ID: 1, Name: "mixed", Enabled: true, Domains: []string{"netflix.com", "**.nflxvideo.net", `/^x\d\.edge\.example\.org$/`, "~keyword"},
			Leak: config.Leak{DNSViaTunnel: true, DNSServer: "9.9.9.9"}},
		{ID: 2, Name: "excl", Enabled: true, Domains: []string{"disneyplus.com", "!=ads.disneyplus.com"}},
	}
	out := Generate(c, true)
	for _, s := range []string{
		"ipset=/netflix.com/SNK_1_d4,SNK_1_d6",                       // only the plain rule is native
		"server=/netflix.com/nflxvideo.net/edge.example.org/9.9.9.9", // bases of every rule kind
	} {
		if !strings.Contains(out, s) {
			t.Errorf("missing %q in\n%s", s, out)
		}
	}
	if strings.Contains(out, "SNK_2_d4") {
		t.Error("policy with exclusions must not use dnsmasq ipset while the inspector runs")
	}
	if !strings.Contains(Generate(c, false), "ipset=/disneyplus.com/SNK_2_d4") {
		t.Error("degraded mode should fall back to plain rules")
	}
}

func TestGenerateDrop(t *testing.T) {
	c := config.Default()
	c.Policies = []config.Policy{
		{ID: 1, Name: "nf", Enabled: true, Domains: []string{"netflix.com", "drop:ads.netflix.com", "drop:**.tracker.example", "drop:asn:1234"},
			Leak: config.Leak{DNSViaTunnel: true, DNSServer: "9.9.9.9"}},
		{ID: 2, Name: "block", Enabled: true, Devices: []string{"aa:bb:cc:00:00:01"}, Domains: []string{"drop:games.example"}},
		{ID: 3, Name: "excl", Enabled: true, Domains: []string{"x.example", "drop:ads.x.example", "!=ok.ads.x.example"}},
		{ID: 4, Name: "expr", Enabled: true, Devices: []string{"aa:bb:cc:00:00:01"}, Domains: []string{"drop:or:(\none.example,\ntwo.example,\n~three\n)", "drop:and:(four.example, not:ok.four.example)"}},
	}
	out := Generate(c, true)
	for _, s := range []string{
		"ipset=/netflix.com/SNK_1_d4,SNK_1_d6",
		"ipset=/ads.netflix.com/SNK_1_x4,SNK_1_x6",
		"ipset=/games.example/SNK_2_x4,SNK_2_x6",
		"ipset=/one.example/two.example/SNK_4_x4,SNK_4_x6",
		"server=/netflix.com/9.9.9.9",
	} {
		if !strings.Contains(out, s) {
			t.Errorf("missing %q in\n%s", s, out)
		}
	}
	for _, s := range []string{"four.example", "tracker.example", "ads.netflix.com/9.9.9.9", "SNK_2_d4", "ads.x.example/SNK_3_x4"} {
		if strings.Contains(out, s) {
			t.Errorf("unexpected %q in\n%s", s, out)
		}
	}
	// degraded (no inspector): plain drops even with exclusions
	if out := Generate(c, false); !strings.Contains(out, "ipset=/ads.x.example/SNK_3_x4,SNK_3_x6") {
		t.Errorf("degraded:\n%s", out)
	}
}

func TestGenerateEncryptedUpstream(t *testing.T) {
	c := config.Default()
	c.Policies = []config.Policy{
		{ID: 4, Name: "dot", Enabled: true, Domains: []string{"netflix.com"}, Leak: config.Leak{DNSViaTunnel: true, DNSServer: "9.9.9.9", DNSProtocol: config.DNSDoT, DNSTLSName: "dns.quad9.net"}},
		{ID: 5, Name: "plain", Enabled: true, Domains: []string{"hulu.com"}, Leak: config.Leak{DNSViaTunnel: true, DNSServer: "1.1.1.1", DNSProtocol: config.DNSUDP}},
	}
	out := Generate(c, true, map[int]string{4: "127.0.0.1#34567", 5: "1.1.1.1@wgc2"})
	for _, s := range []string{"server=/netflix.com/127.0.0.1#34567", "server=/hulu.com/1.1.1.1@wgc2"} {
		if !strings.Contains(out, s) {
			t.Errorf("missing %q in\n%s", s, out)
		}
	}
	if strings.Contains(out, "netflix.com/9.9.9.9") {
		t.Error("DoT policy also sent to the resolver in plain DNS")
	}
	// DoH blocking from Settings alone fills the DoH set.
	c.Settings.BlockDoH = config.BlockAlways
	if !strings.Contains(Generate(c, true), "local=/dns.google/") {
		t.Error("block_doh=always did not block DoH hostnames")
	}
}

func TestFailedForwarderDoesNotPublishDeadPort(t *testing.T) {
	c := config.Default()
	c.Policies = []config.Policy{
		{ID: 3, Name: "failed", Enabled: true, Domains: []string{"failed.example"}, Leak: config.Leak{DNSViaTunnel: true, DNSServer: "9.9.9.9", DNSProtocol: config.DNSDoH}},
		{ID: 4, Name: "ready", Enabled: true, Domains: []string{"ready.example"}, Leak: config.Leak{DNSViaTunnel: true, DNSServer: "9.9.9.9", DNSProtocol: config.DNSDoT}},
	}
	out := Generate(c, true, map[int]string{3: "", 4: "127.0.0.1#34567"})
	if !strings.Contains(out, "local=/failed.example/") || !strings.Contains(out, "server=/ready.example/127.0.0.1#34567") {
		t.Fatal(out)
	}
	if strings.Contains(out, "#5353") || strings.Contains(out, "failed.example/9.9.9.9") {
		t.Fatal("failed policy pointed at a dead or unencrypted resolver")
	}
	if preview := Generate(c, true); strings.Contains(preview, "server=/failed.example/") {
		t.Fatal("unbound encrypted listener published without readiness information")
	}
}

func TestDoHHostnamesNotLearned(t *testing.T) {
	// DoH hostnames such as dns.google.com share addresses with ordinary
	// sites: their answers must never feed the DoH block set.
	c := config.Default()
	c.Policies = []config.Policy{{ID: 1, Name: "lan", Enabled: true, Domains: []string{"netflix.com"}, Leak: config.Leak{BlockDoH: true}}}
	if out := Generate(c, true); strings.Contains(out, "SNK_DOH") {
		t.Errorf("DoH answers added to the block set:\n%s", out)
	}
	// Device-scoped policies only: DNS answers reach every device, so DoH
	// hostnames stay resolvable (the dedicated resolver addresses are
	// still blocked for those devices by the firewall).
	c.Policies[0].Devices = []string{"aa:bb:cc:00:00:01"}
	if out := Generate(c, true); strings.Contains(out, "local=/dns.google/") {
		t.Errorf("device-scoped DoH blocking refused DoH hostnames LAN-wide:\n%s", out)
	}
	c.Settings.BlockDoH = config.BlockNever
	if out := Generate(c, true); strings.Contains(out, "dns.google") || strings.Contains(out, "use-application-dns") {
		t.Errorf("block_doh=never still blocks:\n%s", out)
	}
}

func TestEditedDoHLists(t *testing.T) {
	c := config.Default()
	c.Settings.BlockDoH = config.BlockAlways
	c.Settings.CanaryDomains = []string{"use-application-dns.net", "# iCloud Private Relay", "# mask.icloud.com"}
	c.Settings.DoHDomains = []string{"# Google", "# dns.google", "doh.example.net"}
	out := Generate(c, true)
	if strings.Contains(out, "mask.icloud.com") || strings.Contains(out, "dns.google") || strings.Contains(out, "local=/#") {
		t.Errorf("switched-off entries rendered:\n%s", out)
	}
	for _, s := range []string{"local=/use-application-dns.net/", "local=/doh.example.net/"} {
		if !strings.Contains(out, s) {
			t.Errorf("missing %q:\n%s", s, out)
		}
	}
	c.Settings.CanaryDomains = []string{}
	c.Settings.DoHDomains = []string{"# all off"}
	if out := Generate(c, true); strings.Contains(out, "canaries") || strings.Contains(out, "DoH resolvers") {
		t.Errorf("empty lists still render sections:\n%s", out)
	}
}

// With the mitm experiment in use, iCloud Private Relay's names are
// refused even when no DoH is blocked, and never twice.
func TestNoPrivateRelay(t *testing.T) {
	c := config.Default()
	if got := Generate(c, true); strings.Contains(got, "mask.icloud.com") {
		t.Fatalf("relay names refused without a reason:\n%s", got)
	}
	got := GenerateWith(c, true, Options{NoPrivateRelay: true})
	for _, n := range PrivateRelayNames {
		if strings.Count(got, "local=/"+n+"/\n") != 1 {
			t.Errorf("%s: want one line in:\n%s", n, got)
		}
	}
	c.Settings.BlockDoH = "always"
	got = GenerateWith(c, true, Options{NoPrivateRelay: true})
	for _, n := range PrivateRelayNames {
		if strings.Count(got, "local=/"+n+"/\n") != 1 {
			t.Errorf("%s with DoH blocked: want one line in:\n%s", n, got)
		}
	}
}

// Plain drop: suffixes go to the drop set or, when they pretend (type= or
// the policy's drop mode), to the hold set.
func TestDropTypeSets(t *testing.T) {
	c := config.Default()
	c.Policies = []config.Policy{
		{ID: 1, Name: "a", Enabled: true, Domains: []string{"drop:ads.example", "drop[type=pretend]:spy.example"}},
		{ID: 2, Name: "b", Enabled: true, DropMode: config.DropPretend, Domains: []string{"drop:ads.example", "drop[type=reject]:loud.example"}},
	}
	out := GenerateWith(c, true, Options{})
	for _, want := range []string{
		"ipset=/ads.example/SNK_1_x4,SNK_1_x6\n",
		"ipset=/spy.example/SNK_1_h4,SNK_1_h6\n",
		"ipset=/ads.example/SNK_2_h4,SNK_2_h6\n",
		"ipset=/loud.example/SNK_2_x4,SNK_2_x6\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
}

func TestGenerateSnakeyRouterDNS(t *testing.T) {
	c := config.Default()
	want := "interface=sks1\nno-dhcp-interface=sks1\n"
	if strings.Contains(Generate(c, false), "sks1") {
		t.Fatal("a server that is off changed dnsmasq")
	}
	c.SnakeyServer.Enabled = true
	c.Normalize()
	if got := Generate(c, false); !strings.Contains(got, want) {
		t.Fatalf("no interface lines:\n%s", got)
	}
	c.SnakeyServer.DNSMode = config.SnakeyDNSNone
	if strings.Contains(Generate(c, false), "sks1") {
		t.Fatal("dnsmasq answers in the tunnel without the option")
	}
}
