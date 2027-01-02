package netfilter

import (
	"encoding/json"
	"net/netip"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/irisariuan/snake/internal/config"
)

func states(t *testing.T) (*config.Config, []PolicyState) {
	b, err := os.ReadFile("../../testdata/config.json")
	if err != nil {
		t.Fatal(err)
	}
	c := config.Default()
	if err := json.Unmarshal(b, c); err != nil {
		t.Fatal(err)
	}
	c.ApplyDefaults()
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c, []PolicyState{
		{Policy: c.Policies[0], ActiveTunnel: "wgc1", IPv6Mode: V6Route, WebRTCMode: RTCQueue},
		{Policy: c.Policies[1], Clients: c.ResolveDevices(c.Policies[1]), ActiveTunnel: "wgc2", IPv6Mode: V6Block, WebRTCMode: RTCPorts},
		{Policy: c.Policies[2], Clients: c.ResolveDevices(c.Policies[2]), ActiveTunnel: "", IPv6Mode: V6Off, WebRTCMode: RTCOff},
	}
}

func mustContain(t *testing.T, s string, subs ...string) {
	t.Helper()
	for _, x := range subs {
		if !strings.Contains(s, x) {
			t.Errorf("missing %q in:\n%s", x, s)
		}
	}
}

func TestBuild(t *testing.T) {
	c, st := states(t)
	plan := Build(c.Settings, st, Options{IPv6: true, IPv6NAT: true, Existing: map[string][]string{"4/mangle": {"SNAKE", "SNAKE_P9", "SNAKE_M9"}}})
	m4 := plan.Restore["4/mangle"]
	mustContain(t, m4,
		"-A SNAKE -m connmark --mark 0x400000/0x3fc00000 -g SNAKE_M1",
		"-A SNAKE -m mark ! --mark 0/0xff0000 -m mark --mark 0/0xc0000000 -g SNAKE_SAVE",
		"-A SNAKE -m conntrack ! --ctstate NEW -j RETURN",
		"-A SNAKE_M1 -j MARK --set-xmark 0x10000/0xc0ff0000",
		"-A SNAKE_P1 -m set --match-set SNK_1_d4 dst -g SNAKE_M1",
		"-A SNAKE_P1 -m set --match-set SNK_1_n4 dst -g SNAKE_M1",
		// session refresh + learned peers + nfqueue
		"-m conntrack --ctstate NEW -m set --match-set SNK_1_d4 dst -j SET --add-set SNK_1_s4 src --exist",
		"-A SNAKE_RTC -p udp -m conntrack --ctstate NEW -m set --match-set SNK_1_s4 src -j NFQUEUE --queue-num 4201 --queue-bypass",
		// learned STUN servers: routed outside sessions and open the window
		"-A SNAKE_P1 -p udp -m set --match-set SNK_1_t4 dst -g SNAKE_M1",
		"-A SNAKE -p udp -m conntrack --ctstate NEW -m set --match-set SNK_1_t4 dst -j SET --add-set SNK_1_s4 src --exist",
		// device + destination
		"-A SNAKE_P2 -m mac --mac-source aa:bb:cc:00:00:01 -m set --match-set SNK_2_d4 dst -g SNAKE_M2",
		"-A SNAKE_P2 -p udp -m multiport --dports 3478,3479,5349,19302:19309 -m set --match-set SNK_2_s4 src -g SNAKE_M2",
		// whole device
		"-A SNAKE_P3 -m mac --mac-source aa:bb:cc:00:00:09 -g SNAKE_M3",
		"-A SNAKE_MSS -o tun12 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
		// stale chains deleted
		"-X SNAKE_M9", "-X SNAKE_P9",
	)
	// learning groups routed via a ports-fallback policy still apply
	mustContain(t, m4, "-A SNAKE_P2 -m mac --mac-source aa:bb:cc:00:00:01 -p udp -m set --match-set SNK_2_t4 dst -g SNAKE_M2")
	if strings.Contains(m4, "SNK_3_t4") {
		t.Error("server set for a policy without WebRTC tracking")
	}
	if strings.Contains(m4, "-X SNAKE\n") {
		t.Error("live chain deleted")
	}
	// policy order: P1 before P2 before P3, RTC last
	i1, i2, i3, ir := strings.Index(m4, "-A SNAKE -j SNAKE_P1"), strings.Index(m4, "-A SNAKE -j SNAKE_P2"), strings.Index(m4, "-A SNAKE -j SNAKE_P3"), strings.Index(m4, "-A SNAKE -j SNAKE_RTC")
	if !(i1 >= 0 && i1 < i2 && i2 < i3 && i3 < ir) {
		t.Errorf("policy order wrong: %d %d %d %d", i1, i2, i3, ir)
	}
	n4 := plan.Restore["4/nat"]
	// policies 1 (global) and 2 (devices) both hijack: global wins, no per-mac duplicates
	mustContain(t, n4, "-A SNAKE_DNS -i br+ -p udp --dport 53 -j REDIRECT --to-ports 53", "-A SNAKE_NAT -o wgc1 -m connmark --mark 0x400000/0x3fc00000 -j MASQUERADE")
	if strings.Contains(n4, "--mac-source") {
		t.Error("global DNS hijack should not need per-MAC rules")
	}
	f4 := plan.Restore["4/filter"]
	mustContain(t, f4,
		"-A SNAKE_FWD -i br+ -p tcp --dport 853 -j REJECT --reject-with tcp-reset",
		"-A SNAKE_FWD -i br+ -p tcp --dport 443 -m set --match-set SNK_DOH4 dst -j REJECT --reject-with tcp-reset",
		"-A SNAKE_FWD -i br+ -m mac --mac-source aa:bb:cc:00:00:09 -p udp --dport 443 -j REJECT",
		"-A SNAKE_FWD -i br+ -o wgc1 -m connmark --mark 0x400000/0x3fc00000 -j ACCEPT",
	)
	// leak blocks must precede accepts
	if strings.Index(f4, "--dport 853") > strings.Index(f4, "-A SNAKE_FWD -i br+ -o wgc1") {
		t.Error("blocks after accepts")
	}
	m6, f6 := plan.Restore["6/mangle"], plan.Restore["6/filter"]
	mustContain(t, m6, "SNK_1_d6", "-d ::1/128,fc00::/7,fe80::/10,ff00::/8 -j RETURN")
	if strings.Contains(m6, "SNAKE_P3") {
		t.Error("ipv6 off policy present in v6 rules")
	}
	mustContain(t, f6, "-A SNAKE_FWD -m connmark --mark 0x800000/0x3fc00000 -j REJECT --reject-with icmp6-adm-prohibited", "icmp6-port-unreachable")
	if strings.Contains(m4, "NFQUEUE --queue-num 4200") {
		t.Error("DNS queue rule without DNSQueue option")
	}
	// Hijacked DNS is addressed to the router: accepted past the firmware's
	// INPUT rules on every client interface, as a redirected connection only.
	mustContain(t, f4,
		"-A SNAKE_IN -i br+ -p udp --dport 53 -m conntrack --ctstate DNAT -j ACCEPT",
		"-A SNAKE_IN -i tun2+ -p tcp --dport 53 -m conntrack --ctstate DNAT -j ACCEPT",
	)
	// 6 shared hooks + 2 per client interface (br+, wgs+, tun2+), per family.
	if len(plan.Hooks) != 24 {
		t.Errorf("hooks = %d", len(plan.Hooks))
	}
}

func TestBuildNoIPv6NAT(t *testing.T) {
	c, st := states(t)
	plan := Build(c.Settings, st, Options{IPv6: true, IPv6NAT: false})
	if _, ok := plan.Restore["6/nat"]; ok {
		t.Error("6/nat generated without ipv6 nat support")
	}
	for _, h := range plan.Hooks {
		if h.V6 && h.Table == "nat" {
			t.Error("v6 nat hook without support")
		}
	}
}

func TestSetNamesFit(t *testing.T) {
	if n := SetName(200, KindSession, true); len(n) > 31 {
		t.Fatal(n)
	}
}

func TestBuildDNSInspector(t *testing.T) {
	c, st := states(t)
	plan := Build(c.Settings, st, Options{DNSQueue: 4200})
	mustContain(t, plan.Restore["4/mangle"],
		"-A SNAKE_DNSO -o br+ -j NFQUEUE --queue-num 4200 --queue-bypass",
		"-A SNAKE_DNSO -o lo -j NFQUEUE --queue-num 4200 --queue-bypass")
	for _, proto := range []string{"udp", "tcp"} {
		found := false
		for _, h := range plan.Hooks {
			if h.Table == "mangle" && h.Chain == "OUTPUT" && strings.Join(h.Args, " ") == "-p "+proto+" --sport 53 -j SNAKE_DNSO" {
				found = true
			}
		}
		if !found {
			t.Errorf("%s OUTPUT hook missing", proto)
		}
	}
}

func TestBuildServerSetPerDevice(t *testing.T) {
	c, st := states(t)
	st[1].WebRTCMode = RTCQueue // device + destination policy
	m4 := Build(c.Settings, st, Options{}).Restore["4/mangle"]
	mustContain(t, m4,
		"-A SNAKE_P2 -m mac --mac-source aa:bb:cc:00:00:01 -p udp -m set --match-set SNK_2_t4 dst -g SNAKE_M2",
		"-A SNAKE -m mac --mac-source aa:bb:cc:00:00:01 -p udp -m conntrack --ctstate NEW -m set --match-set SNK_2_t4 dst -j SET --add-set SNK_2_s4 src --exist",
	)
	if strings.Contains(m4, "-A SNAKE_P2 -p udp -m set --match-set SNK_2_t4") {
		t.Error("device policy's server set applied LAN-wide")
	}
}

func TestBuildDrop(t *testing.T) {
	c, st := states(t)
	st[0].Drops = true // destination-only policy: the whole LAN
	st[1].Drops = true // device policy: its devices
	st[2].Drops = true // IPv6 off: drops still apply on IPv6
	plan := Build(c.Settings, st, Options{IPv6: true, IPv6NAT: true})
	f4, f6 := plan.Restore["4/filter"], plan.Restore["6/filter"]
	mustContain(t, f4,
		"-A SNAKE_FWD -i br+ -p tcp -m set --match-set SNK_1_x4 dst -j REJECT --reject-with tcp-reset",
		"-A SNAKE_FWD -i br+ -m set --match-set SNK_1_x4 dst -j REJECT --reject-with icmp-port-unreachable",
		"-A SNAKE_FWD -i br+ -p tcp -m set --match-set SNK_1_z4 dst -j REJECT --reject-with tcp-reset",
		"-A SNAKE_FWD -i br+ -m mac --mac-source aa:bb:cc:00:00:01 -m set --match-set SNK_2_x4 dst -j REJECT --reject-with icmp-port-unreachable",
	)
	mustContain(t, f6, "-A SNAKE_FWD -i br+ -m mac --mac-source aa:bb:cc:00:00:09 -m set --match-set SNK_3_z6 dst -j REJECT --reject-with icmp6-port-unreachable")
	if strings.Contains(f4, "-i br+ -m set --match-set SNK_2_x4") {
		t.Error("device policy drop applied LAN-wide")
	}
	if strings.Index(f4, "SNK_1_x4") > strings.Index(f4, "-j ACCEPT") {
		t.Error("drop rejects after accepts")
	}
}

func TestBuildDoTDoHOverrides(t *testing.T) {
	const dotLAN = "-A SNAKE_FWD -i br+ -p tcp --dport 853 -j REJECT"
	const dohLAN = "-A SNAKE_FWD -i br+ -p tcp --dport 443 -m set --match-set SNK_DOH4"
	build := func(dot, doh string) string {
		c, st := states(t)
		for i := range st {
			st[i].Policy.Leak.BlockDoT, st[i].Policy.Leak.BlockDoH = false, false
		}
		c.Settings.BlockDoT, c.Settings.BlockDoH = dot, doh
		return Build(c.Settings, st, Options{}).Restore["4/filter"]
	}
	// policy mode with every toggle off: nothing blocked
	f := build(config.BlockPolicy, config.BlockPolicy)
	if strings.Contains(f, "--dport 853") || strings.Contains(f, "SNK_DOH4") {
		t.Errorf("blocked with every policy toggle off:\n%s", f)
	}
	// always: whole LAN, independently
	f = build(config.BlockAlways, config.BlockPolicy)
	mustContain(t, f, dotLAN)
	if strings.Contains(f, "SNK_DOH4") {
		t.Error("DoH blocked when only DoT is forced")
	}
	f = build(config.BlockPolicy, config.BlockAlways)
	mustContain(t, f, dohLAN)
	if strings.Contains(f, "--dport 853") {
		t.Error("DoT blocked when only DoH is forced")
	}
	// never overrides policies that block
	c, st := states(t)
	c.Settings.BlockDoT, c.Settings.BlockDoH = config.BlockNever, config.BlockPolicy
	f = Build(c.Settings, st, Options{}).Restore["4/filter"]
	if strings.Contains(f, "--dport 853") {
		t.Error("never did not override policy DoT blocking")
	}
	mustContain(t, f, "SNK_DOH4")
}

func TestBuildTunnelConnectionRecovery(t *testing.T) {
	// A connection NATed out a tunnel keeps going into it when its
	// conntrack mark is lost; the rule must come before the WAN-affinity
	// RETURN.
	c, st := states(t)
	plan := Build(c.Settings, st, Options{IPv6: true, IPv6NAT: true, TunnelAddrs: map[string][]string{
		"wgc1": {"10.66.0.2", "fd00::2"}, "wgc2": {"10.77.0.2"},
	}})
	m4, m6 := plan.Restore["4/mangle"], plan.Restore["6/mangle"]
	rec := "-A SNAKE -m connmark --mark 0/0x3fc00000 -m conntrack --ctstate ESTABLISHED,RELATED --ctrepldst 10.66.0.2 -g SNAKE_M1"
	ret := "-A SNAKE -m conntrack ! --ctstate NEW -j RETURN"
	mustContain(t, m4, rec, "--ctrepldst 10.77.0.2 -g SNAKE_M2", ret)
	if strings.Index(m4, rec) > strings.Index(m4, ret) {
		t.Error("recovery rule after the WAN-affinity RETURN")
	}
	if strings.Contains(m4, "fd00::2") || strings.Contains(m6, "10.66.0.2") {
		t.Error("address of the other family used")
	}
	// IPv6 is routed into wgc1 for policy 1 only (V6Route); policy 2 blocks IPv6.
	mustContain(t, m6, "--ctrepldst fd00::2 -g SNAKE_M1")
	// Policy 3 has no active tunnel: nothing recovers into it.
	if regexp.MustCompile(`ctrepldst \S+ -g SNAKE_M3`).MatchString(m4) {
		t.Error("recovery rule for a policy without tunnel")
	}
}

func TestBuildWANIdentityBeforeMarks(t *testing.T) {
	c, st := states(t)
	plan := Build(c.Settings, st, Options{IPv6: true, WANAddrs: []string{"198.51.100.20", "0.0.0.0", "invalid", "2001:db8::20"}})
	for _, family := range []string{"4", "6"} {
		m := plan.Restore[family+"/mangle"]
		guard := strings.Index(m, "--ctrepldst")
		restore := strings.Index(m, "-A SNAKE -m connmark --mark")
		if guard < 0 || restore < 0 || guard > restore {
			t.Errorf("%s: WAN guard must precede foreign mark restoration", family)
		}
		mustContain(t, m, "-g SNAKE_WAN", "-A SNAKE_WAN -m mark --mark 0/0xc0000000 -j MARK --set-xmark 0/0xff0000", "-A SNAKE_WAN -j RETURN")
		if strings.Contains(m, "--ctrepldst 0.0.0.0") || strings.Contains(m, "invalid") {
			t.Error("invalid WAN address accepted")
		}
	}
	if strings.Contains(plan.Restore["4/mangle"], "2001:db8::20") || strings.Contains(plan.Restore["6/mangle"], "198.51.100.20") {
		t.Error("WAN guard used an address from the other family")
	}
}

func TestSNIRedirect(t *testing.T) {
	c, st := states(t)
	st[1].Policy.Leak.SniffSNI = true // Disney: devices + destinations
	st[2].Policy.Leak.SniffSNI = true // whole device: nothing to sniff
	st[1].Drops = true
	plan := Build(c.Settings, st, Options{IPv6: true, IPv6NAT: false, SNIPort: 5340})
	n4 := plan.Restore["4/nat"]
	mustContain(t, n4,
		"-A SNAKE_DNS -i br+ -m mac --mac-source aa:bb:cc:00:00:01 -p tcp --dport 443 -j SNAKE_SNI",
		"-A SNAKE_DNS -i br+ -m mac --mac-source aa:bb:cc:00:00:02 -p tcp --dport 443 -j SNAKE_SNI",
		"-A SNAKE_SNI -m connmark ! --mark 0/0x3fc00000 -j RETURN",
		"-A SNAKE_SNI -d 0.0.0.0/8,10.0.0.0/8",
		"-A SNAKE_SNI -m set --match-set SNK_DOH4 dst -j RETURN",
		"-A SNAKE_SNI -m set --match-set SNK_2_x4 dst -j RETURN",
		"-A SNAKE_SNI -m set --match-set SNK_2_z4 dst -j RETURN",
		"-A SNAKE_SNI -p tcp -j REDIRECT --to-ports 5340",
	)
	if strings.Contains(n4, "aa:bb:cc:00:00:09") {
		t.Error("whole-device policy redirected to the SNI proxy")
	}
	// The router's WAN address is left to the firmware's port forwards.
	wan := Build(c.Settings, st, Options{IPv6: true, IPv6NAT: true, SNIPort: 5340, WANAddrs: []string{"198.51.100.20", "0.0.0.0", "bad"}})
	mustContain(t, wan.Restore["4/nat"], "-A SNAKE_SNI -d 198.51.100.20 -j RETURN")
	if w4 := wan.Restore["4/nat"]; strings.Index(w4, "-j REDIRECT --to-ports 5340") < strings.Index(w4, "-d 198.51.100.20 -j RETURN") {
		t.Error("redirect before the WAN address RETURN")
	}
	if strings.Contains(wan.Restore["4/nat"], "-d 0.0.0.0 -j RETURN") || strings.Contains(wan.Restore["6/nat"], "198.51.100.20") {
		t.Error("unset or other-family WAN address in the SNI chain")
	}
	if strings.Index(n4, "-j REDIRECT --to-ports 5340") < strings.Index(n4, "SNK_2_z4") {
		t.Error("redirect before the RETURN rules")
	}
	mustContain(t, plan.Restore["4/filter"],
		"-A SNAKE_FWD -i br+ -m mac --mac-source aa:bb:cc:00:00:01 -p udp --dport 443 -m connmark --mark 0/0x3fc00000 -j REJECT --reject-with icmp-port-unreachable")
	// No IPv6 NAT: IPv6 cannot be redirected, and its QUIC is left alone.
	if strings.Contains(plan.Restore["6/filter"], "--dport 443 -m connmark") {
		t.Error("IPv6 QUIC rejected without an IPv6 redirect")
	}
	// Proxy not running: no redirect, no QUIC rejection.
	plan = Build(c.Settings, st, Options{IPv6: true, IPv6NAT: true, SNIPort: 0})
	for k, v := range plan.Restore {
		if strings.Contains(v, "SNAKE_SNI") || strings.Contains(v, "--dport 443 -m connmark") {
			t.Errorf("%s has SNI rules without the proxy:\n%s", k, v)
		}
	}
	// With IPv6 NAT both families are redirected.
	plan = Build(c.Settings, st, Options{IPv6: true, IPv6NAT: true, SNIPort: 5340})
	mustContain(t, plan.Restore["6/nat"], "-A SNAKE_SNI -m set --match-set SNK_DOH6 dst -j RETURN", "-A SNAKE_SNI -p tcp -j REDIRECT --to-ports 5340")
}

func TestQUICQueue(t *testing.T) {
	c, st := states(t)
	st[1].Policy.Leak.SniffSNI = true // Disney: devices + destinations
	st[0].Excluded = []string{"aa:bb:cc:00:00:99"}
	st[0].Policy.Leak.SniffSNI = true // Netflix: destinations, one device excluded
	plan := Build(c.Settings, st, Options{IPv6: true, IPv6NAT: false, SNIPort: 5340, Raw: true, Raw6: true, QUICQueue: 4455})
	r4, m4, f4 := plan.Restore["4/raw"], plan.Restore["4/mangle"], plan.Restore["4/filter"]
	mustContain(t, r4,
		":SNAKE_RAW - [0:0]",
		"-A SNAKE_RAW -i br+ -m mac --mac-source aa:bb:cc:00:00:01 -p udp --dport 443 -m set ! --match-set SNK_QF4 src,src,dst -j NFQUEUE --queue-num 4455 --queue-bypass",
		// The policy with an excluded device gets its own guarded chain.
		"-A SNAKE_X1_SNIQ -m mac --mac-source aa:bb:cc:00:00:99 -j RETURN",
		"-A SNAKE_X1_SNIQ -i br+ -p udp --dport 443 -m set ! --match-set SNK_QF4 src,src,dst -j NFQUEUE --queue-num 4455 --queue-bypass",
		"-A SNAKE_RAW -j SNAKE_X1_SNIQ",
	)
	// Answered flows are remembered first thing in SNAKE.
	first := regexp.MustCompile(`(?m)^-A SNAKE .*$`).FindString(m4)
	if first != "-A SNAKE -p udp --dport 443 -m conntrack --ctstate ESTABLISHED -m set ! --match-set SNK_QF4 src,src,dst -j SET --add-set SNK_QF4 src,src,dst" {
		t.Errorf("first SNAKE rule: %s", first)
	}
	// QUIC is read, not rejected.
	if strings.Contains(f4, "--dport 443 -m connmark") {
		t.Error("QUIC still rejected")
	}
	// IPv6 QUIC is read without IPv6 NAT too (nothing is redirected).
	mustContain(t, plan.Restore["6/raw"], "-m set ! --match-set SNK_QF6 src,src,dst -j NFQUEUE --queue-num 4455")
	hooks := 0
	for _, h := range plan.Hooks {
		if h.Table == "raw" && h.Chain == "PREROUTING" && strings.Join(h.Args, " ") == "-j SNAKE_RAW" {
			hooks++
		}
	}
	if hooks != 2 {
		t.Errorf("%d raw hooks", hooks)
	}

	// No raw table in IPv6: IPv6 QUIC is rejected as before (with NAT).
	plan = Build(c.Settings, st, Options{IPv6: true, IPv6NAT: true, SNIPort: 5340, Raw: true, QUICQueue: 4455})
	if _, ok := plan.Restore["6/raw"]; ok {
		t.Error("raw table rules without a raw table")
	}
	mustContain(t, plan.Restore["6/filter"], "-p udp --dport 443 -m connmark --mark 0/0x3fc00000 -j REJECT")
	if strings.Contains(plan.Restore["6/mangle"], "SNK_QF6") {
		t.Error("IPv6 flow set rule without the IPv6 queue")
	}
	// Queue not running: the raw chain stays, empty; QUIC is rejected.
	plan = Build(c.Settings, st, Options{IPv6: true, IPv6NAT: true, SNIPort: 5340, Raw: true, Raw6: true})
	if strings.Contains(plan.Restore["4/raw"], "NFQUEUE") || strings.Contains(plan.Restore["4/mangle"], "SNK_QF4") {
		t.Error("QUIC rules without the queue")
	}
	mustContain(t, plan.Restore["4/filter"], "-p udp --dport 443 -m connmark --mark 0/0x3fc00000 -j REJECT")
	// No sniffing policy: nothing is queued.
	_, st = states(t)
	plan = Build(c.Settings, st, Options{Raw: true, QUICQueue: 4455})
	if strings.Contains(plan.Restore["4/raw"], "NFQUEUE") {
		t.Error("QUIC queued without a sniffing policy")
	}
}

func TestVPNServerClients(t *testing.T) {
	c, st := states(t)
	if got := c.Settings.ClientInterfaces(); strings.Join(got, " ") != "br+ wgs+ tun2+" {
		t.Fatalf("client interfaces %v", got)
	}
	// Disney: a LAN group plus a WireGuard peer and an OpenVPN subnet.
	st[1].Clients = append(st[1].Clients, "10.6.0.2", "10.8.0.0/24", "fd00:6::2")
	st[1].Policy.Leak.SniffSNI = true
	plan := Build(c.Settings, st, Options{IPv6: true, IPv6NAT: true, LANAddr: "192.168.50.1", SNIPort: 5340})
	m4, n4, f4 := plan.Restore["4/mangle"], plan.Restore["4/nat"], plan.Restore["4/filter"]
	mustContain(t, m4,
		"-A SNAKE_P2 -s 10.6.0.2 -m set --match-set SNK_2_d4 dst -g SNAKE_M2",
		"-A SNAKE_P2 -s 10.8.0.0/24 -m set --match-set SNK_2_d4 dst -g SNAKE_M2",
		"-A SNAKE_P2 -m mac --mac-source aa:bb:cc:00:00:01 -m set --match-set SNK_2_d4 dst -g SNAKE_M2",
	)
	if strings.Contains(m4, "fd00:6::2") {
		t.Error("IPv6 device in IPv4 rules")
	}
	mustContain(t, plan.Restore["6/mangle"], "-A SNAKE_P2 -s fd00:6::2 -m set --match-set SNK_2_d6 dst -g SNAKE_M2")
	if strings.Contains(plan.Restore["6/mangle"], "10.6.0.2") {
		t.Error("IPv4 device in IPv6 rules")
	}
	// Destination policy (Netflix): every client interface is covered.
	for _, lan := range []string{"br+", "wgs+", "tun2+"} {
		mustContain(t, f4,
			"-A SNAKE_FWD -i "+lan+" -p tcp --dport 853 -j REJECT --reject-with tcp-reset",
			"-A SNAKE_FWD -i "+lan+" -o wgc1 -m connmark --mark 0x400000/0x3fc00000 -j ACCEPT",
			"-A SNAKE_FWD -i wgc1 -o "+lan+" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		)
		var found bool
		for _, h := range plan.Hooks {
			if !h.V6 && h.Table == "mangle" && h.Chain == "PREROUTING" && strings.Join(h.Args, " ") == "-i "+lan+" -j SNAKE" {
				found = true
			}
		}
		if !found {
			t.Errorf("no mangle hook for %s", lan)
		}
	}
	// DNS hijack: REDIRECT on bridges, DNAT to the LAN address on VPN servers.
	mustContain(t, n4,
		"-A SNAKE_DNS -i br+ -p udp --dport 53 -j REDIRECT --to-ports 53",
		"-A SNAKE_DNS -i wgs+ -p udp --dport 53 -j DNAT --to-destination 192.168.50.1:53",
		"-A SNAKE_DNS -i tun2+ -p tcp --dport 53 -j DNAT --to-destination 192.168.50.1:53",
	)
	if strings.Contains(plan.Restore["6/nat"], "-i wgs+ -p udp --dport 53") {
		t.Error("IPv6 DNS hijack on a VPN server interface")
	}
	// Device scoping on a routed interface uses addresses, never MACs.
	mustContain(t, n4,
		"-A SNAKE_DNS -i wgs+ -s 10.6.0.2 -p tcp --dport 443 -j SNAKE_SNI",
		"-A SNAKE_DNS -i br+ -m mac --mac-source aa:bb:cc:00:00:01 -p tcp --dport 443 -j SNAKE_SNI",
	)
	// The redirect applies only while the proxy's heartbeat set is filled,
	// and that check comes right before it.
	alive, redir := strings.Index(n4, "-A SNAKE_SNI -m set ! --match-set SNK_UP4 dst -j RETURN"), strings.Index(n4, "-A SNAKE_SNI -p tcp -j REDIRECT --to-ports 5340")
	if alive < 0 || redir < alive {
		t.Errorf("heartbeat check missing or after the redirect:\n%s", n4)
	}
	mustContain(t, plan.Restore["6/nat"], "-A SNAKE_SNI -m set ! --match-set SNK_UP6 dst -j RETURN")
	// Connections redirected to the proxy pass the firmware's INPUT rules
	// (an OpenVPN server set to "Internet only" lets nothing else in).
	mustContain(t, f4,
		"-A SNAKE_IN -i tun2+ -p tcp --dport 5340 -m conntrack --ctstate DNAT -j ACCEPT",
		"-A SNAKE_IN -i wgs+ -p tcp --dport 5340 -m conntrack --ctstate DNAT -j ACCEPT",
	)
	mustContain(t, plan.Restore["6/filter"], "-A SNAKE_IN -i tun2+ -p tcp --dport 5340 -m conntrack --ctstate DNAT -j ACCEPT")
	var inHook bool
	for _, h := range plan.Hooks {
		if !h.V6 && h.Table == "filter" && h.Chain == "INPUT" && strings.Join(h.Args, " ") == "-j SNAKE_IN" {
			inHook = true
		}
	}
	if !inHook {
		t.Error("no INPUT hook")
	}
	if strings.Contains(n4, "-i wgs+ -m mac") || strings.Contains(n4, "-i tun2+ -m mac") {
		t.Error("MAC match on a routed interface")
	}
	// The DNS inspector sees answers sent to VPN clients.
	plan = Build(c.Settings, st, Options{DNSQueue: 4200})
	mustContain(t, plan.Restore["4/mangle"], "-A SNAKE_DNSO -o wgs+ -j NFQUEUE --queue-num 4200", "-A SNAKE_DNSO -o tun2+ -j NFQUEUE")
	// Without a LAN address, VPN clients' DNS is not hijacked.
	plan = Build(c.Settings, st, Options{})
	if strings.Contains(plan.Restore["4/nat"], "DNAT") {
		t.Error("DNAT without a LAN address")
	}
}

func TestDeviceOnlyInOtherFamily(t *testing.T) {
	c, st := states(t)
	// A whole-device policy for an IPv4 VPN peer must not become a
	// whole-LAN policy in the IPv6 table.
	st[2].Clients = []string{"10.6.0.9"}
	st[2].IPv6Mode = V6Block
	plan := Build(c.Settings, st, Options{IPv6: true, IPv6NAT: true})
	mustContain(t, plan.Restore["4/mangle"], "-A SNAKE_P3 -s 10.6.0.9 -g SNAKE_M3")
	if regexp.MustCompile(`(?m)^-A SNAKE_P3 -g SNAKE_M3`).MatchString(plan.Restore["6/mangle"]) {
		t.Error("IPv4-only device policy matches every IPv6 client")
	}
	if strings.Contains(plan.Restore["6/filter"], "-p udp --dport 443 -j REJECT") {
		t.Error("QUIC block for an IPv4-only device leaked to every IPv6 client")
	}
}

// Excluded devices return from the policy's chains before anything
// matches: routing, WebRTC session refresh, drop: rules and its leak
// protection. Other policies' merged leak protection is untouched.
func TestExcludedDevices(t *testing.T) {
	c, st := states(t)
	st[0].Excluded = []string{"aa:bb:cc:00:00:99", "192.168.50.77", "fd00::77"}
	st[0].Drops = true
	st[0].Policy.Leak.SniffSNI = true
	plan := Build(c.Settings, st, Options{IPv6: true, IPv6NAT: true, SNIPort: 5340})
	m4, n4, f4, m6 := plan.Restore["4/mangle"], plan.Restore["4/nat"], plan.Restore["4/filter"], plan.Restore["6/mangle"]

	// Policy chain: excluded first, then the session refresh, then the
	// claimed-already check and the matches.
	p1 := regexp.MustCompile(`(?m)^-A SNAKE_P1 .*$`).FindAllString(m4, -1)
	if len(p1) < 4 || p1[0] != "-A SNAKE_P1 -m mac --mac-source aa:bb:cc:00:00:99 -j RETURN" || p1[1] != "-A SNAKE_P1 -s 192.168.50.77 -j RETURN" {
		t.Fatalf("policy chain does not start with the exclusions:\n%s", strings.Join(p1, "\n"))
	}
	mustContain(t, m4, "-A SNAKE_P1 -m conntrack --ctstate NEW -m set --match-set SNK_1_d4 dst -j SET --add-set SNK_1_s4 src --exist")
	if strings.Contains(m4, "-A SNAKE -m conntrack --ctstate NEW -m set --match-set SNK_1_d4 dst -j SET") {
		t.Error("session refresh still before the exclusions")
	}
	if strings.Contains(m4, "fd00::77") || !strings.Contains(m6, "-A SNAKE_P1 -s fd00::77 -j RETURN") {
		t.Error("exclusions in the wrong family")
	}
	// drop: rules and leak protection in guarded chains.
	mustContain(t, f4,
		"-A SNAKE_FWD -j SNAKE_X1_DROP",
		"-A SNAKE_X1_DROP -m mac --mac-source aa:bb:cc:00:00:99 -j RETURN",
		"-A SNAKE_X1_DROP -i br+ -p tcp -m set --match-set SNK_1_x4 dst -j REJECT --reject-with tcp-reset",
		"-A SNAKE_FWD -j SNAKE_X1_DOT",
		"-A SNAKE_X1_DOT -s 192.168.50.77 -j RETURN",
		"-A SNAKE_X1_DOT -i br+ -p tcp --dport 853 -j REJECT --reject-with tcp-reset",
		"-A SNAKE_FWD -j SNAKE_X1_SNIQ",
	)
	mustContain(t, n4,
		"-A SNAKE_DNS -j SNAKE_X1_DNS",
		"-A SNAKE_X1_DNS -m mac --mac-source aa:bb:cc:00:00:99 -j RETURN",
		"-A SNAKE_X1_DNS -i br+ -p udp --dport 53 -j REDIRECT --to-ports 53",
		"-A SNAKE_DNS -j SNAKE_X1_SNI",
		"-A SNAKE_X1_SNI -i br+ -p tcp --dport 443 -j SNAKE_SNI",
	)
	// The policy no longer joins the merged LAN-wide scope.
	if strings.Contains(f4, "-A SNAKE_FWD -i br+ -p tcp --dport 853") {
		t.Error("excluded policy still in the merged DoT scope")
	}
	// Router-wide "always block" covers excluded devices too.
	c.Settings.BlockDoT = config.BlockAlways
	f4 = Build(c.Settings, st, Options{}).Restore["4/filter"]
	if strings.Contains(f4, "SNAKE_X1_DOT") || !strings.Contains(f4, "-A SNAKE_FWD -i br+ -p tcp --dport 853") {
		t.Errorf("block_dot=always not router-wide:\n%s", f4)
	}
	// Removing the exclusions deletes the guard chains.
	st[0].Excluded = nil
	plan = Build(c.Settings, st, Options{Existing: map[string][]string{"4/filter": {"SNAKE_FWD", "SNAKE_X1_DROP"}}})
	mustContain(t, plan.Restore["4/filter"], "-X SNAKE_X1_DROP")
}

// Sessions: the policy chain jumps to its session chain (for its devices
// only, after excluded devices left), which holds one rule per device +
// address; the former WebRTC peer set is gone.
func TestSessionChain(t *testing.T) {
	c, st := states(t)
	st[0].Sessions = true // destination-only
	st[1].Sessions = true // devices + destinations
	st[1].Excluded = []string{"aa:bb:cc:00:00:02"}
	pairs := func(id int, v6 bool) [][2]string {
		if v6 {
			return [][2]string{{"-s fd00::23", "2001:db8::80"}}
		}
		return [][2]string{{"-s 192.168.50.23", "203.0.113.80"}, {"-s 192.168.50.40", "198.51.100.9"}, {"", "198.51.100.10"}, {"-m mac --mac-source aa:bb:cc:00:00:31", "198.51.100.11"}}
	}
	plan := Build(c.Settings, st, Options{IPv6: true, IPv6NAT: true, SessionPairs: pairs})
	m4, m6 := plan.Restore["4/mangle"], plan.Restore["6/mangle"]
	mustContain(t, m4,
		":SNAKE_Q1 - [0:0]",
		"-A SNAKE_Q1 -s 192.168.50.23 -d 203.0.113.80 -g SNAKE_M1",
		"-A SNAKE_Q1 -s 192.168.50.40 -d 198.51.100.9 -g SNAKE_M1",
		"-A SNAKE_Q1 -d 198.51.100.10 -g SNAKE_M1", // shared with every device
		"-A SNAKE_Q1 -m mac --mac-source aa:bb:cc:00:00:31 -d 198.51.100.11 -g SNAKE_M1",
		"-A SNAKE_P1 -j SNAKE_Q1",
		"-A SNAKE_P2 -m mac --mac-source aa:bb:cc:00:00:01 -j SNAKE_Q2",
	)
	mustContain(t, m6, "-A SNAKE_Q1 -s fd00::23 -d 2001:db8::80 -g SNAKE_M1")
	if strings.Contains(m4, "SNK_1_r4") {
		t.Error("peer set still referenced")
	}
	// Order in the policy chain: excluded devices return first, the
	// claimed-already check, then the session chain, then the matches.
	p2 := regexp.MustCompile(`(?m)^-A SNAKE_P2 .*$`).FindAllString(m4, -1)
	idx := func(sub string) int {
		for i, r := range p2 {
			if strings.Contains(r, sub) {
				return i
			}
		}
		return -1
	}
	if !(idx("aa:bb:cc:00:00:02 -j RETURN") < idx("-m mark ! --mark") && idx("-m mark ! --mark") < idx("-j SNAKE_Q2") && idx("-j SNAKE_Q2") < idx("-g SNAKE_M2")) {
		t.Errorf("policy chain order:\n%s", strings.Join(p2, "\n"))
	}
	// No sessions: no chain, and an old one is deleted.
	st[0].Sessions, st[1].Sessions = false, false
	plan = Build(c.Settings, st, Options{Existing: map[string][]string{"4/mangle": {"SNAKE", "SNAKE_Q1"}}})
	if m := plan.Restore["4/mangle"]; strings.Contains(m, "-j SNAKE_Q1") || !strings.Contains(m, "-X SNAKE_Q1") {
		t.Errorf("session chain left behind:\n%s", m)
	}
}

// Drop sessions: a filter chain per policy, reached for its devices after
// excluded ones, rejecting each device + address pair.
// Drop rules that pretend (type=pretend, or the policy's drop mode) have
// their own sets: TCP to them is redirected to the drop sink before it is
// forwarded, and what is forwarded anyway is discarded unanswered. Rules
// that refuse keep the drop sets, in the same policy too.
func TestBuildDropPretend(t *testing.T) {
	c, st := states(t)
	st[0].Drops, st[0].Holds = true, true // destination-only policy with both kinds of rule
	st[1].Holds = true                    // device policy: pretends only, drop sessions, an excluded device
	st[1].DropSessions, st[1].HoldSessions = true, true
	st[1].Excluded = []string{"192.168.50.77"}
	st[2].Drops = true // refuses only
	pairs := func(id int, v6 bool) []DropPair {
		if v6 || id != 2 {
			return nil
		}
		return []DropPair{{Src: "-s 192.168.50.23", Addr: "203.0.113.9", Pretend: true}, {Src: "-s 192.168.50.24", Addr: "203.0.113.10"}}
	}
	plan := Build(c.Settings, st, Options{IPv6: true, IPv6NAT: true, SinkPort: 5341, DropPairs: pairs})
	f4, n4, n6 := plan.Restore["4/filter"], plan.Restore["4/nat"], plan.Restore["6/nat"]
	mustContain(t, n4,
		":SNAKE_K1 - [0:0]",
		"-A SNAKE_DNS -i br+ -p tcp -j SNAKE_K1",
		"-A SNAKE_K1 -p tcp -m set --match-set SNK_1_h4 dst -j REDIRECT --to-ports 5341",
		"-A SNAKE_K1 -p tcp -m set --match-set SNK_1_k4 dst -j REDIRECT --to-ports 5341",
		"-A SNAKE_DNS -i br+ -m mac --mac-source aa:bb:cc:00:00:01 -p tcp -j SNAKE_K2",
		"-A SNAKE_K2 -s 192.168.50.77 -j RETURN",
		"-A SNAKE_K2 -j SNAKE_D2",
		"-A SNAKE_D2 -s 192.168.50.23 -d 203.0.113.9 -p tcp -j REDIRECT --to-ports 5341",
	)
	mustContain(t, n6, "-A SNAKE_K1 -p tcp -m set --match-set SNK_1_h6 dst -j REDIRECT --to-ports 5341")
	if strings.Index(n4, "-A SNAKE_K2 -s 192.168.50.77 -j RETURN") > strings.Index(n4, "-A SNAKE_K2 -p tcp -m set") {
		t.Error("excluded device returns after the redirect")
	}
	mustContain(t, f4,
		// Policy 1: its refusing rules refuse, its pretending ones are silent.
		"-A SNAKE_FWD -i br+ -p tcp -m set --match-set SNK_1_x4 dst -j REJECT --reject-with tcp-reset",
		"-A SNAKE_FWD -i br+ -m set --match-set SNK_1_z4 dst -j REJECT --reject-with icmp-port-unreachable",
		"-A SNAKE_FWD -i br+ -m set --match-set SNK_1_h4 dst -j DROP",
		"-A SNAKE_FWD -i br+ -m set --match-set SNK_1_k4 dst -j DROP",
		// Drop sessions: each as its rule says.
		"-A SNAKE_D2 -s 192.168.50.23 -d 203.0.113.9 -j DROP",
		"-A SNAKE_D2 -s 192.168.50.24 -d 203.0.113.10 -p tcp -j REJECT --reject-with tcp-reset",
		"-A SNAKE_IN -i br+ -p tcp --dport 5341 -m conntrack --ctstate DNAT -j ACCEPT",
		"-m set --match-set SNK_3_x4 dst -j REJECT --reject-with tcp-reset",
	)
	for _, bad := range []string{"SNK_1_h4 dst -j REJECT", "SNK_2_x4", "SNK_3_h4", "-d 203.0.113.9 -p tcp -j REJECT", "-d 203.0.113.10 -j DROP"} {
		if strings.Contains(f4, bad) {
			t.Errorf("unexpected filter rule: %s", bad)
		}
	}
	for _, bad := range []string{"SNAKE_K3", "SNK_1_x4 dst -j REDIRECT", "-d 203.0.113.10 -p tcp -j REDIRECT"} {
		if strings.Contains(n4, bad) {
			t.Errorf("unexpected nat rule: %s", bad)
		}
	}

	// No sink (one-shot apply, or it could not listen) and IPv6 without
	// NAT: nothing is redirected, the connections are discarded.
	plan = Build(c.Settings, st, Options{IPv6: true, SinkPort: 0, DropPairs: pairs})
	if n := plan.Restore["4/nat"]; strings.Contains(n, "SNAKE_K") || strings.Contains(n, "REDIRECT --to-ports 5341") {
		t.Errorf("redirect without a sink:\n%s", n)
	}
	mustContain(t, plan.Restore["4/filter"], "-A SNAKE_FWD -i br+ -m set --match-set SNK_1_h4 dst -j DROP")
	plan = Build(c.Settings, st, Options{IPv6: true, SinkPort: 5341, DropPairs: pairs})
	if strings.Contains(plan.Restore["6/nat"], "SNAKE_K") {
		t.Error("IPv6 redirect without IPv6 NAT")
	}
	mustContain(t, plan.Restore["6/filter"], "-m set --match-set SNK_1_h6 dst -j DROP")
}

func TestDropSessionChain(t *testing.T) {
	c, st := states(t)
	st[0].DropSessions = true
	st[0].Excluded = []string{"192.168.50.77"}
	pairs := func(id int, v6 bool) []DropPair {
		if v6 {
			return nil
		}
		return []DropPair{{Src: "-s 192.168.50.23", Addr: "203.0.113.9"}, {Addr: "203.0.113.10"}}
	}
	f4 := Build(c.Settings, st, Options{IPv6: true, IPv6NAT: true, DropPairs: pairs}).Restore["4/filter"]
	mustContain(t, f4,
		":SNAKE_D1 - [0:0]",
		"-A SNAKE_FWD -i br+ -j SNAKE_D1",
		"-A SNAKE_D1 -s 192.168.50.77 -j RETURN",
		"-A SNAKE_D1 -s 192.168.50.23 -d 203.0.113.9 -p tcp -j REJECT --reject-with tcp-reset",
		"-A SNAKE_D1 -s 192.168.50.23 -d 203.0.113.9 -j REJECT --reject-with icmp-port-unreachable",
		"-A SNAKE_D1 -d 203.0.113.10 -p tcp -j REJECT --reject-with tcp-reset",
	)
}

func TestInboundMSSClamp(t *testing.T) {
	c, st := states(t)
	plan := Build(c.Settings, st, Options{
		IPv6:       true,
		IPv6NAT:    true,
		TunnelMTUs: map[string]int{"wgc1": 1280, "tun12": 1420},
	})
	m4 := plan.Restore["4/mangle"]
	mustContain(t, m4,
		"-A SNAKE_MSS -o wgc1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
		"-A SNAKE_MSS -i wgc1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1240",
		"-A SNAKE_MSS -o wgc1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1240",
		"-A SNAKE_MSS -i tun12 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1380",
	)
	m6 := plan.Restore["6/mangle"]
	mustContain(t, m6,
		"-A SNAKE_MSS -i wgc1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1220",
		"-A SNAKE_MSS -i tun12 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1360",
	)
	// Tunnel with MTU too small for IPv6 (below 1280) still clamps IPv4 but skips IPv6;
	// tunnel with missing MTU emits no inbound rule.
	plan2 := Build(c.Settings, st, Options{
		IPv6:       true,
		IPv6NAT:    true,
		TunnelMTUs: map[string]int{"wgc1": 1000},
	})
	mustContain(t, plan2.Restore["4/mangle"],
		"-A SNAKE_MSS -i wgc1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 960",
	)
	if strings.Contains(plan.Restore["4/mangle"]+plan.Restore["6/mangle"], "-m tcpmss") {
		t.Error("the inbound clamp must not need the tcpmss match")
	}
	if strings.Contains(plan2.Restore["4/mangle"], "-A SNAKE_MSS -i tun12") {
		t.Error("unexpected inbound MSS rule for tunnel without MTU")
	}
	if strings.Contains(plan2.Restore["6/mangle"], "-A SNAKE_MSS -i wgc1") {
		t.Error("unexpected IPv6 inbound MSS rule for MTU below 1280")
	}
}

// A network redirected as a whole (the mitm experiment's network scope):
// only that interface's HTTPS and QUIC go to the proxy; with no sniffing
// policy nothing else is touched, and without the option no rule exists.
func TestSNIIfaces(t *testing.T) {
	c, st := states(t) // no policy sniffs
	plan := Build(c.Settings, st, Options{IPv6: true, IPv6NAT: true, Raw: true, Raw6: true, SNIPort: 5340, QUICQueue: 455, SNIIfaces: []string{"br52"}})
	n4 := plan.Restore["4/nat"]
	mustContain(t, n4,
		"-A SNAKE_DNS -i br52 -p tcp --dport 443 -j SNAKE_SNI",
		"-A SNAKE_SNI -m set ! --match-set SNK_UP4 dst -j RETURN",
		"-A SNAKE_SNI -p tcp -j REDIRECT --to-ports 5340",
	)
	mustContain(t, plan.Restore["6/nat"], "-A SNAKE_DNS -i br52 -p tcp --dport 443 -j SNAKE_SNI")
	rest := Build(c.Settings, st, Options{IPv6: true, SNIPort: 5340, SNIIfaces: []string{"br52"}, PlainRest: true, PlainSniffed: true}).Restore["4/nat"]
	if const80 := "-p tcp --dport 80 -j SNAKE_SNI"; strings.Contains(n4, const80) || !strings.Contains(rest, "-A SNAKE_DNS -i br52 "+const80) {
		t.Errorf("http:// pages: %s", rest)
	}
	mustContain(t, plan.Restore["4/filter"], "--dport 5340 -m conntrack --ctstate DNAT -j ACCEPT")
	mustContain(t, plan.Restore["4/raw"], "-A SNAKE_RAW -i br52 -p udp --dport 443 -m set ! --match-set")
	for key, text := range plan.Restore {
		for _, line := range strings.Split(text, "\n") {
			if strings.Contains(line, "SNAKE_SNI") && strings.HasPrefix(line, "-A SNAKE_DNS") && !strings.Contains(line, "-i br52 ") {
				t.Errorf("%s: another interface is sent to the proxy: %s", key, line)
			}
			if strings.Contains(line, "NFQUEUE --queue-num 455") && !strings.Contains(line, "-i br52 ") {
				t.Errorf("%s: another interface's QUIC is queued: %s", key, line)
			}
		}
	}
	// Without the QUIC queue, the network's unclaimed QUIC is rejected so
	// its devices fall back to TCP.
	noq := Build(c.Settings, st, Options{SNIPort: 5340, SNIIfaces: []string{"br52"}})
	mustContain(t, noq.Restore["4/filter"], "-A SNAKE_FWD -i br52 -p udp --dport 443 -m connmark --mark 0/0x3fc00000 -j REJECT")
	// Off: no proxy rules at all.
	off := Build(c.Settings, st, Options{IPv6: true, IPv6NAT: true, Raw: true, Raw6: true, SNIPort: 5340, QUICQueue: 455})
	if strings.Contains(off.Restore["4/nat"], "SNAKE_SNI") || strings.Contains(off.Restore["4/raw"], "NFQUEUE --queue-num 455") {
		t.Error("proxy rules without anything to redirect")
	}
}

// QUIC the mitm experiment wants over TCP is refused where the TCP
// connection would be redirected: same exceptions, in the same order, but
// for the DoH and drop sets, whose rules QUIC has already passed.
func TestQUICRefuse(t *testing.T) {
	c, st := states(t)
	st[0].Drops, st[0].Holds = true, true
	opt := Options{IPv6: true, IPv6NAT: true, Raw: true, Raw6: true, SNIPort: 5340, QUICQueue: 455, QUICRefuse: true, SNIIfaces: []string{"br52"},
		WANAddrs: []string{"198.51.100.7", "2001:db8::7"}, HelperAddr: "192.168.50.9", HelperPort: 5350, HelperIfaces: []string{"br52"}}
	plan := Build(c.Settings, st, opt)
	returns := func(text, chain string) (out []string) {
		for _, l := range strings.Split(text, "\n") {
			if rule, ok := strings.CutPrefix(l, "-A "+chain+" "); ok && strings.HasSuffix(l, "-j RETURN") && !strings.Contains(l, "SNK_UP") {
				out = append(out, rule)
			}
		}
		return out
	}
	for fam, ip := range map[string]string{"4": "198.51.100.7", "6": "2001:db8::7"} {
		filter := plan.Restore[fam+"/filter"]
		mustContain(t, filter,
			"-A SNAKE_FWD -p udp --dport 443 -m set --match-set SNK_QR"+fam+" src,src,dst -j SNAKE_QUIC",
			"-A SNAKE_QUIC -m connmark ! --mark 0/0x3fc00000 -j RETURN",
			"-A SNAKE_QUIC -d "+ip+" -j RETURN",
		)
		tcp, quic := returns(plan.Restore[fam+"/nat"], "SNAKE_SNI"), returns(filter, "SNAKE_QUIC")
		tcp = slices.DeleteFunc(tcp, func(r string) bool { return strings.Contains(r, "--match-set") })
		if !slices.Equal(tcp, quic) {
			t.Errorf("IPv%s exceptions differ:\nTCP  %q\nQUIC %q", fam, tcp, quic)
		}
		jump := strings.Index(filter, "-j SNAKE_QUIC\n")
		for _, set := range []string{"SNK_DOH", "SNK_1_x", "SNK_1_h"} {
			if i := strings.LastIndex(filter, set+fam+" "); i < 0 || i > jump {
				t.Errorf("IPv%s: the %s rules do not come first", fam, set)
			}
		}
		if last := strings.LastIndex(filter, "-A SNAKE_QUIC "); !strings.HasPrefix(filter[last:], "-A SNAKE_QUIC -j REJECT") {
			t.Errorf("IPv%s: the refusal is not last", fam)
		}
	}
	// IPv6 TCP is not redirected without NAT: its QUIC is not refused.
	opt.IPv6NAT = false
	if strings.Contains(Build(c.Settings, st, opt).Restore["6/filter"], "SNAKE_QUIC") {
		t.Error("IPv6 QUIC refused where TCP is not redirected")
	}
	opt.QUICRefuse = false
	if strings.Contains(Build(c.Settings, st, opt).Restore["4/filter"], "SNAKE_QUIC") {
		t.Error("QUIC refused without the experiment")
	}
}

func TestPortalRules(t *testing.T) {
	c, st := states(t)
	plan := Build(c.Settings, st, Options{IPv6: true, IPv6NAT: true, SNIPort: 5340, SNIIfaces: []string{"br52"}, PortalPort: 8446, PortalIfaces: []string{"br52"}})
	mustContain(t, plan.Restore["4/nat"],
		"-A SNAKE_DNS -i br52 -p tcp --dport 80 -j SNAKE_PORTAL",
		"-A SNAKE_PORTAL -m set --match-set SNK_PK4 src -j RETURN",
		"-A SNAKE_PORTAL -m set ! --match-set SNK_UP4 dst -j RETURN",
		"-A SNAKE_PORTAL -p tcp -j REDIRECT --to-ports 8446",
	)
	mustContain(t, plan.Restore["6/nat"], "-A SNAKE_PORTAL -m set --match-set SNK_PK6 src -j RETURN")
	mustContain(t, plan.Restore["4/filter"], "-A SNAKE_IN -i br52 -p tcp -m multiport --dports 8446,8447 -j ACCEPT")
	// The passed-devices rule and the local-destination rule come before
	// the redirect.
	n4 := plan.Restore["4/nat"]
	if strings.Index(n4, "SNK_PK4 src -j RETURN") > strings.Index(n4, "--to-ports 8446") ||
		strings.Index(n4, "-A SNAKE_PORTAL -d ") > strings.Index(n4, "--to-ports 8446") || !strings.Contains(n4, "-A SNAKE_PORTAL -d ") {
		t.Errorf("redirect is not last:\n%s", n4)
	}
	for _, line := range strings.Split(n4, "\n") {
		if strings.Contains(line, "-j SNAKE_PORTAL") && !strings.Contains(line, "-i br52 ") {
			t.Errorf("another interface is sent to the join page: %s", line)
		}
	}
	off := Build(c.Settings, st, Options{SNIPort: 5340, SNIIfaces: []string{"br52"}})
	if strings.Contains(off.Restore["4/nat"], "SNAKE_PORTAL") {
		t.Error("join page rules without a join page")
	}
}

// A network that requires the certificate: nothing is forwarded for a
// device that has not passed, in either family, and its HTTPS is not
// handed to the proxy; other networks are untouched, and everything
// depends on the heartbeat set (a dead daemon blocks nothing).
func TestStrictRules(t *testing.T) {
	c, st := states(t)
	opt := Options{IPv6: true, SNIPort: 5340, SNIIfaces: []string{"br52", "br53"}, PortalPort: 8446, PortalIfaces: []string{"br52", "br53"}, StrictIfaces: []string{"br53"}}
	plan := Build(c.Settings, st, opt)
	f4, f6, n4 := plan.Restore["4/filter"], plan.Restore["6/filter"], plan.Restore["4/nat"]
	mustContain(t, f4,
		"-A SNAKE_FWD -i br53 -j SNAKE_STRICT",
		"-A SNAKE_STRICT -m set --match-set SNK_PK4 src -j RETURN",
		"-A SNAKE_STRICT -m set ! --match-set SNK_UP4 dst -j RETURN",
		"-A SNAKE_STRICT -p udp --dport 53 -j RETURN",
		"-A SNAKE_STRICT -p tcp --dport 53 -j RETURN",
		"-A SNAKE_STRICT -p tcp -j REJECT --reject-with tcp-reset",
		"-A SNAKE_STRICT -j REJECT --reject-with icmp-port-unreachable",
	)
	// IPv6 is filtered although this router cannot redirect it.
	mustContain(t, f6,
		"-A SNAKE_FWD -i br53 -j SNAKE_STRICT",
		"-A SNAKE_STRICT -m set --match-set SNK_PK6 src -j RETURN",
		"-A SNAKE_STRICT -m set ! --match-set SNK_UP6 dst -j RETURN",
		"-A SNAKE_STRICT -j REJECT --reject-with icmp6-port-unreachable",
	)
	mustContain(t, n4, "-A SNAKE_SNI -i br53 -m set ! --match-set SNK_PK4 src -m set --match-set SNK_UP4 dst -j RETURN")
	// First in both chains, and in the order: passed, daemon alive, local, DNS, reject.
	var fwd, sni, strict []string
	for _, l := range strings.Split(f4, "\n") {
		if strings.HasPrefix(l, "-A SNAKE_FWD ") {
			fwd = append(fwd, l)
		}
		if strings.HasPrefix(l, "-A SNAKE_STRICT ") {
			strict = append(strict, l)
		}
	}
	for _, l := range strings.Split(n4, "\n") {
		if strings.HasPrefix(l, "-A SNAKE_SNI ") {
			sni = append(sni, l)
		}
	}
	if len(fwd) == 0 || fwd[0] != "-A SNAKE_FWD -i br53 -j SNAKE_STRICT" {
		t.Errorf("not first in the forward chain: %v", fwd)
	}
	if len(sni) == 0 || !strings.Contains(sni[0], "-i br53 -m set ! --match-set SNK_PK4") {
		t.Errorf("not first in the proxy chain: %v", sni)
	}
	if len(strict) != 7 || !strings.Contains(strict[0], "SNK_PK4") || !strings.Contains(strict[1], "SNK_UP4") || !strings.Contains(strict[2], " -d ") {
		t.Errorf("order: %v", strict)
	}
	for _, l := range append(strings.Split(f4, "\n"), strings.Split(f6, "\n")...) {
		if strings.Contains(l, "-j SNAKE_STRICT") && !strings.Contains(l, "-i br53 ") {
			t.Errorf("another network is held back: %s", l)
		}
	}
	// Not without the join page, and not for a network it is not shown on.
	for _, o := range []Options{
		{IPv6: true, SNIPort: 5340, SNIIfaces: []string{"br53"}, StrictIfaces: []string{"br53"}},
		{IPv6: true, SNIPort: 5340, SNIIfaces: []string{"br52"}, PortalPort: 8446, PortalIfaces: []string{"br52"}, StrictIfaces: []string{"br53"}},
		{IPv6: true, SNIPort: 5340, SNIIfaces: []string{"br53"}, PortalPort: 8446, PortalIfaces: []string{"br53"}},
	} {
		p := Build(c.Settings, st, o)
		if strings.Contains(p.Restore["4/filter"]+p.Restore["6/filter"]+p.Restore["4/nat"], "SNAKE_STRICT") || strings.Contains(p.Restore["4/nat"], "! --match-set SNK_PK4 src -m set") {
			t.Errorf("strict rules with %+v", o)
		}
	}
}

// Client tags: a tagged or registered connection goes to the policy before
// any policy's own matches, and the tag is cleared.
func TestBuildClientTag(t *testing.T) {
	c, st := states(t)
	st[0].Policy.ClientTag = 27 // every device
	st[1].Policy.ClientTag = 5  // the policy's devices only
	st[2].Policy.ClientTag = 7  // IPv6 off for this one
	plan := Build(c.Settings, st, Options{IPv6: true, IPv6NAT: true, ClientFlows: true})
	m4, m6 := plan.Restore["4/mangle"], plan.Restore["6/mangle"]
	mustContain(t, m4,
		":SNAKE_TAG - [0:0]",
		"-A SNAKE -j SNAKE_TAG",
		"-A SNAKE_TAG -m dscp --dscp 27 -g SNAKE_T1",
		"-A SNAKE_TAG -m set --match-set SNK_1_c4 src,src,dst -g SNAKE_T1",
		"-A SNAKE_T1 -j DSCP --set-dscp 0",
		"-A SNAKE -m dscp --dscp 27 -m conntrack ! --ctstate NEW -j DSCP --set-dscp 0",
		"-A SNAKE_T1 -g SNAKE_M1",
		"-A SNAKE_T3 -g SNAKE_M3",
	)
	for _, m := range clientMatches(st[1].Clients, false) {
		mustContain(t, m4, "-A SNAKE_TAG "+m+" -m dscp --dscp 5 -g SNAKE_T2")
	}
	if strings.Contains(m4, "-A SNAKE_TAG -m dscp --dscp 5") {
		t.Error("a tag of a policy with devices must only match those devices")
	}
	// After the rule that leaves established connections alone, before
	// the first policy chain.
	i, j, k := strings.Index(m4, "-A SNAKE -m conntrack ! --ctstate NEW -j RETURN"), strings.Index(m4, "-A SNAKE -j SNAKE_TAG"), strings.Index(m4, "-A SNAKE -j SNAKE_P1")
	if !(i >= 0 && i < j && j < k) {
		t.Errorf("tag chain at the wrong place: new-only %d, tag %d, first policy %d", i, j, k)
	}
	mustContain(t, m6, "-A SNAKE_TAG -m dscp --dscp 27 -g SNAKE_T1", "-A SNAKE_TAG -m set --match-set SNK_1_c6 src,src,dst -g SNAKE_T1")
	if strings.Contains(m6, "SNAKE_T3") {
		t.Error("no tag rule in IPv6 for a policy with IPv6 off")
	}
	// IPv6 left alone by a policy that has a tunnel (or a kill switch):
	// a tagged IPv6 connection is refused, so the program falls back to
	// IPv4 instead of leaving on WAN outside the tunnel.
	st[2].ActiveTunnel = "wgc3"
	f6 := Build(c.Settings, st, Options{IPv6: true, IPv6NAT: true, ClientFlows: true}).Restore["6/filter"]
	found := 0
	for _, line := range strings.Split(f6, "\n") {
		if strings.Contains(line, "-m dscp --dscp 7 ") && strings.Contains(line, "REJECT") {
			found++
			if !strings.Contains(line, "-i ") {
				t.Errorf("tagged IPv6 refusal must name the client interface: %s", line)
			}
		}
	}
	if found < 2 || !strings.Contains(f6, "--match-set SNK_3_c6 src,src,dst -p tcp -j REJECT --reject-with tcp-reset") {
		t.Errorf("tagged IPv6 of a policy with IPv6 off is not refused (%d rules):\n%s", found, f6)
	}
	if strings.Contains(f6, "--dscp 27") || strings.Contains(f6, "--dscp 5 ") {
		t.Error("policies that carry or block IPv6 need no tag refusal")
	}
	// No tunnel and no kill switch: IPv4 goes out directly too, so the
	// tag is only cleared.
	st[2].ActiveTunnel = ""
	st[2].Policy.KillSwitch = false
	p6 := Build(c.Settings, st, Options{IPv6: true, IPv6NAT: true, ClientFlows: true})
	mustContain(t, p6.Restore["6/mangle"], "-A SNAKE -m dscp --dscp 7 -j DSCP --set-dscp 0")
	if strings.Contains(p6.Restore["6/filter"], "--dscp 7") {
		t.Error("a policy that lets IPv4 out directly must not refuse tagged IPv6")
	}
	// No flow sets: only the packet tag.
	plan = Build(c.Settings, st, Options{})
	if m := plan.Restore["4/mangle"]; strings.Contains(m, "_c4") || !strings.Contains(m, "--dscp 27") {
		t.Errorf("without flow sets only the tag rules are expected:\n%s", m)
	}
	// No tags: nothing of this exists.
	_, st = states(t)
	if m := Build(c.Settings, st, Options{ClientFlows: true}).Restore["4/mangle"]; strings.Contains(m, "SNAKE_T") {
		t.Error("tag chains without a tagged policy")
	}
}

// Only the chosen home networks may open connections to the snakey
// server's devices: the other bridges (guest networks) are dropped in
// snake's own chain, after the chosen ones and after the answers to what
// the devices themselves opened. Clients of the router's VPN servers
// (routed interfaces) are let in as before.
func TestBuildSnakeyServerHomeNetworks(t *testing.T) {
	c, st := states(t)
	c.Settings.LANInterfaces = "br+ wgs+ tun2+ sks1"
	fwd := func(homes ...string) []string {
		plan := Build(c.Settings, st, Options{Snakey: &SnakeyServer{Iface: "sks1", Port: 4443, Net: "10.99.0.0/24", MTU: 1280, Homes: homes}})
		// The server's own rules: from where its devices are let through.
		_, own, ok := strings.Cut(plan.Restore["4/filter"], "-A SNAKE_FWD -i sks1 -s 10.99.0.0/24 -j ACCEPT\n")
		if !ok {
			t.Fatalf("no rule for the server's devices:\n%s", plan.Restore["4/filter"])
		}
		var out []string
		for _, l := range strings.Split(own, "\n") {
			if strings.HasPrefix(l, "-A SNAKE_FWD") && strings.Contains(l, "-o sks1") {
				out = append(out, strings.TrimPrefix(l, "-A SNAKE_FWD "))
			}
		}
		return out
	}
	for _, tc := range []struct {
		name  string
		homes []string
		want  []string
	}{
		{"main only", []string{"br0"}, []string{
			"-o sks1 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
			"-i br0 -o sks1 -j ACCEPT",
			"-i br+ -o sks1 -j DROP",
			"-i wgs+ -o sks1 -j ACCEPT",
			"-i tun2+ -o sks1 -j ACCEPT"}},
		{"main and one guest network", []string{"br0", "br52"}, []string{
			"-o sks1 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
			"-i br0 -o sks1 -j ACCEPT",
			"-i br52 -o sks1 -j ACCEPT",
			"-i br+ -o sks1 -j DROP",
			"-i wgs+ -o sks1 -j ACCEPT",
			"-i tun2+ -o sks1 -j ACCEPT"}},
		{"none", nil, []string{
			"-o sks1 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
			"-i br+ -o sks1 -j DROP",
			"-i wgs+ -o sks1 -j ACCEPT",
			"-i tun2+ -o sks1 -j ACCEPT"}},
	} {
		if got := fwd(tc.homes...); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s:\n%s\nwant\n%s", tc.name, strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
		}
	}
	// Bridges are stopped also when they are not client interfaces, and
	// so is another Ethernet-like client interface; each once.
	c.Settings.LANInterfaces = "br0 eth5 wgs+ sks1"
	if got, want := fwd("br0"), []string{
		"-o sks1 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"-i br0 -o sks1 -j ACCEPT",
		"-i br+ -o sks1 -j DROP",
		"-i br0 -o sks1 -j DROP",
		"-i eth5 -o sks1 -j DROP",
		"-i wgs+ -o sks1 -j ACCEPT"}; !reflect.DeepEqual(got, want) {
		t.Errorf("narrowed client interfaces:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	c.Settings.LANInterfaces = "br+ wgs+ tun2+ sks1"
	// IPv6 has none of it: the tunnel carries IPv4.
	plan := Build(c.Settings, st, Options{IPv6: true, Snakey: &SnakeyServer{Iface: "sks1", Port: 4443, Net: "10.99.0.0/24", MTU: 1280, Homes: []string{"br0"}}})
	if f := plan.Restore["6/filter"]; strings.Contains(f, "-o sks1 -j") {
		t.Errorf("IPv6 rules for connections to the server's devices:\n%s", f)
	}
}

// The inbound snakey server: its port is open in both families, its
// devices (IPv4) are let through, and they keep their own address towards
// the home network but not towards anything else.
func TestBuildSnakeyServer(t *testing.T) {
	c, st := states(t)
	base := Build(c.Settings, st, Options{IPv6: true, IPv6NAT: true})
	for k, v := range base.Restore {
		if strings.Contains(v, "sks1") || strings.Contains(v, "4443") {
			t.Fatalf("%s has snakey rules without a server:\n%s", k, v)
		}
	}
	plan := Build(c.Settings, st, Options{IPv6: true, IPv6NAT: true, Snakey: &SnakeyServer{Iface: "sks1", Port: 4443, WS: true, Net: "10.99.0.0/24", MTU: 1280, Homes: []string{"br0"}}})
	mustContain(t, plan.Restore["4/filter"],
		"-A SNAKE_IN -p udp --dport 4443 -j ACCEPT",
		"-A SNAKE_IN -p tcp --dport 4443 -j ACCEPT",
		"-A SNAKE_IN -i sks1 -s 10.99.0.0/24 -j ACCEPT",
		"-A SNAKE_FWD -i sks1 -s 10.99.0.0/24 -j ACCEPT",
		"-A SNAKE_FWD -o sks1 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"-A SNAKE_FWD -i br0 -o sks1 -j ACCEPT")
	mustContain(t, plan.Restore["4/nat"], "-A SNAKE_NAT -s 10.99.0.0/24 -o br+ -j RETURN", "-A SNAKE_NAT -s 10.99.0.0/24 -j MASQUERADE")
	mustContain(t, plan.Restore["4/mangle"], "-A SNAKE_MSS -o sks1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
		"-A SNAKE_MSS -i sks1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1240")
	mustContain(t, plan.Restore["6/filter"], "-A SNAKE_IN -p udp --dport 4443 -j ACCEPT")
	for _, k := range []string{"6/filter", "6/nat", "6/mangle"} {
		if strings.Contains(plan.Restore[k], "sks1") || strings.Contains(plan.Restore[k], "10.99.0.0") {
			t.Errorf("%s has IPv4 rules of the snakey server:\n%s", k, plan.Restore[k])
		}
	}
	// The return to the home network comes before the masquerade.
	nat := plan.Restore["4/nat"]
	if strings.Index(nat, "-o br+ -j RETURN") > strings.Index(nat, "-s 10.99.0.0/24 -j MASQUERADE") {
		t.Errorf("order:\n%s", nat)
	}
	// Mamba opens its own UDP port; with Viper off, Viper's UDP port
	// stays closed while Boa keeps the TCP one.
	mp := Build(c.Settings, st, Options{IPv6: true, IPv6NAT: true, Snakey: &SnakeyServer{Iface: "sks1", Port: 4443, NoViper: true, WS: true, MambaPort: 7443, CobraPort: 7443, Net: "10.99.0.0/24", MTU: 1280}})
	mustContain(t, mp.Restore["4/filter"], "-A SNAKE_IN -p udp --dport 7443 -j ACCEPT", "-A SNAKE_IN -p tcp --dport 4443 -j ACCEPT", "-A SNAKE_IN -p tcp --dport 7443 -j ACCEPT")
	mustContain(t, mp.Restore["6/filter"], "-A SNAKE_IN -p udp --dport 7443 -j ACCEPT", "-A SNAKE_IN -p tcp --dport 7443 -j ACCEPT")
	if strings.Contains(mp.Restore["4/filter"], "-p udp --dport 4443") {
		t.Errorf("Viper's port is open with Viper off:\n%s", mp.Restore["4/filter"])
	}
	// Without the fallback, TCP stays closed.
	plan = Build(c.Settings, st, Options{Snakey: &SnakeyServer{Iface: "sks1", Port: 4443, Net: "10.99.0.0/24", MTU: 1280}})
	if strings.Contains(plan.Restore["4/filter"], "-p tcp --dport 4443") {
		t.Error("TCP port open without the fallback")
	}
}

// A tunnel devices may pick has a policy of its own without a tag: only
// registered connections of the policy's devices reach it, never the
// devices' other traffic.
func TestBuildClientPick(t *testing.T) {
	c, st := states(t)
	pick := func(from PolicyState) PolicyState {
		p := from.Policy
		return PolicyState{Policy: config.Policy{ID: 40 + p.ID, Name: "pick", Enabled: true, KillSwitch: true, Tunnels: p.Tunnels, Devices: p.Devices,
			ChoiceOf: p.ID, Choice: p.Tunnels[0], Leak: config.Leak{IPv6: p.Leak.IPv6, WebRTC: config.WebRTCOff}},
			Clients: from.Clients, ActiveTunnel: p.Tunnels[0], IPv6Mode: from.IPv6Mode, WebRTCMode: RTCOff}
	}
	if len(st[1].Clients) == 0 || st[2].IPv6Mode != V6Off {
		t.Fatal("the test's policies changed")
	}
	st = append(st, pick(st[0]), pick(st[1]), pick(st[2]))
	plan := Build(c.Settings, st, Options{IPv6: true, IPv6NAT: true, ClientFlows: true})
	m4 := plan.Restore["4/mangle"]
	mustContain(t, m4, "-A SNAKE_TAG -m set --match-set SNK_41_c4 src,src,dst -g SNAKE_T41", "-A SNAKE_T42 -g SNAKE_M42")
	for _, m := range clientMatches(st[1].Clients, false) {
		mustContain(t, m4, "-A SNAKE_TAG "+m+" -m set --match-set SNK_42_c4 src,src,dst -g SNAKE_T42")
	}
	for _, l := range strings.Split(m4, "\n") {
		if strings.HasPrefix(l, "-A SNAKE_P42") && strings.Contains(l, "SNAKE_M42") {
			t.Errorf("the devices' own traffic goes to the pick: %s", l)
		}
	}
	for name, rules := range plan.Restore {
		if strings.Contains(rules, "--dscp 0x") || strings.Contains(rules, "-m dscp --dscp") {
			t.Errorf("%s: tag rules for a pick without a tag", name)
		}
	}
	f6 := plan.Restore["6/filter"]
	if !strings.Contains(f6, "--match-set SNK_43_c6 src,src,dst -p tcp -j REJECT") {
		t.Error("registered IPv6 of a pick with IPv6 off is not refused")
	}
}

func TestDNSBlockQueue(t *testing.T) {
	c, st := states(t)
	st[1].BlockDNS = true
	opt := Options{IPv6: true, SNIPort: 5340, Raw: true, Raw6: true, DNSBlockQueue: 4454}
	plan := Build(c.Settings, st, opt)
	mustContain(t, plan.Restore["4/raw"],
		"-A SNAKE_RAW -i br+ -m mac --mac-source aa:bb:cc:00:00:01 -p udp --dport 53 -j NFQUEUE --queue-num 4454 --queue-bypass",
		"-A SNAKE_RAW -i br+ -m mac --mac-source aa:bb:cc:00:00:01 -p tcp --dport 53 -j NFQUEUE --queue-num 4454 --queue-bypass")
	mustContain(t, plan.Restore["6/raw"], "--mac-source aa:bb:cc:00:00:01 -p udp --dport 53 -j NFQUEUE --queue-num 4454 --queue-bypass")

	// A policy with an excluded device: that device's lookups go on.
	st[0].BlockDNS, st[0].Excluded = true, []string{"aa:bb:cc:00:00:99"}
	mustContain(t, Build(c.Settings, st, opt).Restore["4/raw"],
		"-A SNAKE_X1_DNSB -m mac --mac-source aa:bb:cc:00:00:99 -j RETURN",
		"-A SNAKE_X1_DNSB -i br+ -p udp --dport 53 -j NFQUEUE --queue-num 4454 --queue-bypass",
		"-A SNAKE_RAW -j SNAKE_X1_DNSB")

	// A policy that leaves IPv6 alone: the name is still refused there.
	st[1].IPv6Mode = V6Off
	mustContain(t, Build(c.Settings, st, opt).Restore["6/raw"], "--mac-source aa:bb:cc:00:00:01 -p udp --dport 53 -j NFQUEUE --queue-num 4454 --queue-bypass")

	// No raw table in IPv6, no queue, or no policy that asks for it.
	opt.Raw6 = false
	if _, ok := Build(c.Settings, st, opt).Restore["6/raw"]; ok {
		t.Error("raw table rules without a raw table")
	}
	opt.DNSBlockQueue = 0
	if strings.Contains(Build(c.Settings, st, opt).Restore["4/raw"], "--dport 53") {
		t.Error("lookups queued without the queue")
	}
	opt.DNSBlockQueue = 4454
	_, st = states(t)
	if strings.Contains(Build(c.Settings, st, opt).Restore["4/raw"], "--dport 53") {
		t.Error("lookups queued without a policy that refuses them")
	}
}

func TestReverseDNSQueue(t *testing.T) {
	c, st := states(t)
	st[1].ReverseDNS = true
	st[1].IPv6Mode = V6Route
	opt := Options{IPv6: true, Raw: true, Raw6: true, ReverseDNSQueue: 4453, ReverseDNSUDP: true, WANAddrs: []string{"203.0.113.5"}}
	plan := Build(c.Settings, st, opt)
	r4 := plan.Restore["4/raw"]
	mustContain(t, r4,
		"-A SNAKE_RDNS -d 203.0.113.5 -j RETURN",
		"-A SNAKE_RDNS -p tcp -j NFQUEUE --queue-num 4453 --queue-bypass",
		"-A SNAKE_RDNS -p udp -m set ! --match-set SNK_RF4 src,src,dst -j NFQUEUE --queue-num 4453 --queue-bypass",
		"--mac-source aa:bb:cc:00:00:01 -p tcp --syn ! --dport 53 -j SNAKE_RDNS",
		"--mac-source aa:bb:cc:00:00:01 -p udp ! --dport 53 -j SNAKE_RDNS")
	if a, b := strings.Index(r4, "10.0.0.0/8"), strings.Index(r4, "--queue-num 4453"); a < 0 || a > b {
		t.Errorf("private addresses do not come first:\n%s", r4)
	}
	mustContain(t, plan.Restore["4/mangle"],
		"-A SNAKE -p udp -m conntrack --ctstate ESTABLISHED -m set ! --match-set SNK_RF4 src,src,dst -j SNAKE_RDNS",
		"-A SNAKE_RDNS -d 203.0.113.5 -j RETURN",
		"-A SNAKE_RDNS -p udp ! --dport 53 -j SET --add-set SNK_RF4 src,src,dst")
	mustContain(t, plan.Restore["6/raw"],
		"--match-set SNK_RF6 src,src,dst -j NFQUEUE --queue-num 4453 --queue-bypass")

	// A kernel without the flow sets: TCP only.
	opt.ReverseDNSUDP = false
	plan = Build(c.Settings, st, opt)
	if s := plan.Restore["4/raw"] + plan.Restore["4/mangle"]; strings.Contains(s, "SNK_RF4") || strings.Contains(s, "-p udp ! --dport 53") || !strings.Contains(s, "--syn ! --dport 53 -j SNAKE_RDNS") {
		t.Errorf("TCP only:\n%s", s)
	}

	// A policy that leaves IPv6 alone reads none of it.
	st[1].IPv6Mode = V6Off
	if s := Build(c.Settings, st, opt).Restore["6/raw"]; strings.Contains(s, "--syn") {
		t.Errorf("IPv6 queued for a policy with IPv6 off:\n%s", s)
	}

	// No queue, or no policy that asks for it.
	opt.ReverseDNSUDP, opt.ReverseDNSQueue = true, 0
	if s := Build(c.Settings, st, opt).Restore; strings.Contains(s["4/raw"]+s["4/mangle"], ChainReverse) {
		t.Error("connections queued without the queue")
	}
	opt.ReverseDNSQueue = 4453
	_, st = states(t)
	if strings.Contains(Build(c.Settings, st, opt).Restore["4/raw"], "-j "+ChainReverse) {
		t.Error("connections queued without a policy that has such rules")
	}
}

func TestPrivateNets(t *testing.T) {
	var got []string
	for _, n := range config.PrivateNets {
		got = append(got, n.String())
	}
	if want := append(append([]string{}, PrivateV4...), PrivateV6...); !slices.Equal(got, want) {
		t.Errorf("config has %q, the firewall %q", got, want)
	}
}

func TestLeadRules(t *testing.T) {
	leads := []Lead{
		{From: netip.MustParsePrefix("203.0.113.7/32"), To: netip.MustParseAddr("192.0.2.1")},
		{From: netip.MustParsePrefix("198.51.100.0/24")}, // to a name without an address
		{From: netip.MustParsePrefix("2001:db8::/32"), To: netip.MustParseAddr("2001:db8:1::1")},
	}
	if got, want := LeadRules(leads, false), []string{
		"-d 203.0.113.7/32 -j DNAT --to-destination 192.0.2.1", "-d 203.0.113.7/32 -j RETURN",
		"-d 198.51.100.0/24 -j RETURN"}; !slices.Equal(got, want) {
		t.Errorf("IPv4: %q", got)
	}
	if got := LeadRules(leads, true); !slices.Equal(got, []string{"-d 2001:db8::/32 -j DNAT --to-destination 2001:db8:1::1", "-d 2001:db8::/32 -j RETURN"}) {
		t.Errorf("IPv6: %q", got)
	}
	if got := LeadRejects([]Lead{{From: netip.MustParsePrefix("203.0.113.0/24"), To: netip.MustParseAddr("203.0.113.90")}}, false); len(got) != 3 || got[0] != "-d 203.0.113.90/32 -j RETURN" && got[0] != "-d 203.0.113.90 -j RETURN" {
		t.Errorf("to one of its own: %q", got)
	}
	// Every family refuses what does not go elsewhere, also without NAT.
	c := config.Default()
	st := []PolicyState{{Policy: config.Policy{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"wgc1"}, CIDRs: []string{"203.0.113.7/32"}}, ActiveTunnel: "wgc1", IPv6Mode: V6Route, Leads: leads}}
	p := Build(c.Settings, st, Options{IPv6: true, IPv6NAT: false})
	if !strings.Contains(p.Restore["6/filter"], "-A SNAKE_A1 -d 2001:db8::/32 -m conntrack ! --ctstate DNAT -j REJECT") || strings.Contains(p.Restore["6/nat"], "DNAT --to") {
		t.Error("IPv6 without NAT is let through")
	}
	if !strings.Contains(p.Restore["4/nat"], ":SNAKE_A1 ") {
		t.Error("no chain")
	}
}

// The decide experiment: new connections are queued after all other queues,
// and its marks count for new connections only.
func TestDecideQueue(t *testing.T) {
	c, st := states(t)
	st[1].WebRTCMode = RTCQueue
	st[1].Excluded = []string{"192.168.1.9"}
	st[1].Policy.ClientTag = 9
	opt := Options{IPv6: true, Raw: true, Raw6: true, ClientFlows: true, DecideQueue: 4452, DecideUDP: true, ReverseDNSQueue: 4453, WANAddrs: []string{"203.0.113.5"}}
	st[1].ReverseDNS = true
	plan := Build(c.Settings, st, opt)
	r4, m4 := plan.Restore["4/raw"], plan.Restore["4/mangle"]
	id := st[1].Policy.ID
	mustContain(t, r4,
		"-A SNAKE_RAW -i br+ -j SNAKE_CORE",
		"-A SNAKE_CORE -d 203.0.113.5 -j RETURN",
		"-A SNAKE_CORE -m dscp --dscp 9 -j RETURN",
		"-A SNAKE_CORE -m set --match-set "+SetName(id, KindFlow, false)+" src,src,dst -j RETURN",
		"-A SNAKE_CORE -p tcp --syn ! --dport 53 -j NFQUEUE --queue-num 4452 --queue-bypass",
		"-A SNAKE_CORE -p udp ! --dport 53 -m set ! --match-set SNK_CF4 src,src,dst -j NFQUEUE --queue-num 4452 --queue-bypass")
	order := func(s string, parts ...string) {
		t.Helper()
		last := -1
		for _, p := range parts {
			i := strings.Index(s, p)
			if i <= last {
				t.Errorf("%q is missing or too early in:\n%s", p, s)
			}
			last = i
		}
	}
	order(r4, "-A SNAKE_RAW -j SNAKE_X", "-A SNAKE_RAW -i br+ -j SNAKE_CORE")
	order(r4, "-A SNAKE_CORE -d 0.0.0.0/8,10.0.0.0/8", "-A SNAKE_CORE -m dscp", "-A SNAKE_CORE -p tcp")
	order(m4, "--ctstate ESTABLISHED -m set ! --match-set SNK_CF4 src,src,dst -j SNAKE_CORE",
		"-A SNAKE -m connmark --mark", "-g SNAKE_COLD", "-j SNAKE_CNEW", "-g SNAKE_SAVE", "-A SNAKE -j SNAKE_TAG")
	mustContain(t, m4,
		"-A SNAKE_COLD -m mark --mark "+hex(c.Settings.PolicyMark(id))+"/"+hex(c.Settings.RouteMask())+" -j MARK --set-xmark 0/"+hex(c.Settings.MarkMask),
		"-A SNAKE_CNEW -j "+GuardChain(id, "rtc"),
		"-A "+GuardChain(id, "rtc")+" -s 192.168.1.9 -j RETURN")
	mustContain(t, plan.Restore["6/raw"], "--match-set SNK_CF6 src,src,dst -j NFQUEUE --queue-num 4452 --queue-bypass")

	if s := r4 + m4 + plan.Restore["4/filter"]; strings.Contains(s, "SNK_AG") || strings.Contains(s, "SNAKE_AGAIN") {
		t.Error("without extensions, something looks for forgotten connections")
	}
	// What the kernel forgot, before a policy can take it but after an app's
	// choice.
	rules := st[1].Policy.Domains
	st[1].Policy.Domains = append(slices.Clone(rules), "extension:x")
	plan = Build(c.Settings, st, opt)
	mustContain(t, plan.Restore["4/raw"], "-A SNAKE_CORE -p udp ! --dport 53 -m set --match-set SNK_AG4 dst,dst,src -j NFQUEUE --queue-num 4452 --queue-bypass")
	order(plan.Restore["4/mangle"], "-A SNAKE -m conntrack ! --ctstate NEW -j RETURN", "-A SNAKE -j SNAKE_TAG",
		"-A SNAKE -p udp ! --dport 53 -m set --match-set SNK_CF4 src,src,dst -j SNAKE_AGAIN", "-A SNAKE -p tcp ! --syn -j SNAKE_AGAIN", "-A SNAKE -j "+PolicyChain(st[0].Policy.ID))
	order(plan.Restore["4/mangle"], "-j SET --add-set SNK_AG4 dst,dst,src --exist", "-p udp -j SET --del-set SNK_CF4 src,src,dst", "-p udp -j DROP")
	mustContain(t, plan.Restore["4/filter"], "-m set --match-set SNK_AG4 dst,dst,src -j SNAKE_AGAIN", "-A SNAKE_AGAIN -o br+ -j RETURN")
	opt.DecideUDP = false
	plan = Build(c.Settings, st, opt)
	if s := plan.Restore["4/raw"] + plan.Restore["4/mangle"] + plan.Restore["4/filter"]; strings.Contains(s, "SNK_AG") || !strings.Contains(s, "-m connmark --mark 0/"+hex(c.Settings.ConnMarkMask)+" -j SNAKE_AGAIN") {
		t.Errorf("TCP only, with an extension:\n%s", s)
	}
	st[1].Policy.Domains = rules

	plan = Build(c.Settings, st, opt)
	if s := plan.Restore["4/raw"] + plan.Restore["4/mangle"]; strings.Contains(s, "SNK_CF4") || !strings.Contains(s, "--queue-num 4452") {
		t.Errorf("TCP only:\n%s", s)
	}
	opt.DecideQueue = 0
	plan = Build(c.Settings, st, opt)
	for _, x := range []string{"4/raw", "4/mangle", "6/raw", "6/mangle"} {
		for _, ch := range []string{ChainCore, ChainCoreNew, ChainCoreOld, GuardChain(id, "rtc")} {
			if strings.Contains(plan.Restore[x], ch) {
				t.Errorf("%s has %s with the experiment off", x, ch)
			}
		}
	}
}

// HTTPS that a redirect: rule leads elsewhere and that is intercepted goes to
// the proxy although its policy claimed it, but not what another one claimed.
func TestLedToProxy(t *testing.T) {
	c := config.Default()
	c.Policies = []config.Policy{{ID: 3, Name: "p", Enabled: true, Tunnels: []string{"wgc1"}, Domains: []string{"redirect:a.example;to:b.example"}, Leak: config.Leak{IPv6: "block", WebRTC: "off"}}}
	c.Settings.LANInterfaces = "br0"
	st := []PolicyState{{Policy: c.Policies[0], ActiveTunnel: "wgc1", IPv6Mode: V6Route, Redirects: true, Led: true}}
	opt := Options{IPv6: true, IPv6NAT: true, SNIPort: 5340, PortalPort: 1, PortalIfaces: []string{"br5"}, StrictIfaces: []string{"br5"}, WANAddrs: []string{"198.51.100.20"}}
	conn := hex(c.Settings.ConnMark(3)) + "/" + hex(c.Settings.ConnMarkMask)
	plan := Build(c.Settings, st, opt)
	for _, f := range []string{"4", "6"} {
		s := plan.Restore[f+"/nat"] + plan.Restore[f+"/filter"]
		at := -1
		for _, want := range []string{
			"-A SNAKE_DNS -i br0 -p tcp --dport 443 -m connmark --mark " + conn + " -m set --match-set SNK_3_m" + f + " src,dst,dst -j SNAKE_LED\n",
			"-A SNAKE_DNS -i br0 -p tcp --dport 443 -m connmark --mark 0/" + hex(c.Settings.ConnMarkMask) + " -m set --match-set SNK_3_m" + f + " src,dst,dst -j SNAKE_LED\n",
			"-A SNAKE_LED -i br5 -m set ! --match-set SNK_PK" + f + " src",
			"-A SNAKE_LED -m set --match-set SNK_DOH" + f + " dst -j RETURN\n",
			"-A SNAKE_LED -m set ! --match-set SNK_UP" + f + " dst -j RETURN\n",
			"-A SNAKE_LED -p tcp -j REDIRECT --to-ports 5340\n",
			"-A SNAKE_DNS -i br5 -p tcp --dport 80 -j SNAKE_PORTAL\n",
			"-A SNAKE_DNS -i br0 -p tcp --dport 80 -m connmark --mark " + conn + " -m set --match-set SNK_3_m" + f + " src,dst,dst -j SNAKE_LED\n",
		} {
			i := strings.Index(s, want)
			if i <= at {
				t.Errorf("IPv%s: %q is missing or out of place", f, want)
			}
			at = i
		}
		for _, want := range []string{"-A SNAKE_IN -i br0 -p tcp --dport 5340 -m conntrack --ctstate DNAT -j ACCEPT\n", "-A SNAKE_FWD -i br0 -p udp --dport 443 -m set --match-set SNK_3_m" + f + " src,dst,dst -m set --match-set SNK_UP" + f + " dst -j REJECT"} {
			if !strings.Contains(s, want) {
				t.Errorf("IPv%s: no %q in\n%s", f, want, s)
			}
		}
		if strings.Contains(s, "SNAKE_SNI") {
			t.Errorf("IPv%s: other connections go to the proxy too", f)
		}
	}
	opt.SNIPort = 0
	if s := Build(c.Settings, st, opt).Restore["4/nat"]; strings.Contains(s, "SNAKE_LED") {
		t.Error("rules without the proxy")
	}
}

// HTTPS that a policy with sites to intercept has claimed goes to the proxy on
// the policy's own port, after everything that keeps other connections from it.
func TestTakenToProxy(t *testing.T) {
	c := config.Default()
	c.Policies = []config.Policy{{ID: 3, Name: "p", Enabled: true, Tunnels: []string{"wgc1"}, Devices: []string{"192.168.1.5"}, Leak: config.Leak{IPv6: "block", WebRTC: "off"}}}
	c.Settings.LANInterfaces = "br+ wgs+"
	port := c.Settings.InterceptPort(3)
	if port != 5553 {
		t.Errorf("port %d", port)
	}
	st := []PolicyState{{Policy: c.Policies[0], Clients: []string{"192.168.1.5"}, ActiveTunnel: "wgc1", IPv6Mode: V6Route, Drops: true, TakenPort: port},
		{Policy: config.Policy{ID: 4, Enabled: true}, Clients: []string{"192.168.1.6"}, Excluded: []string{"192.168.1.7"}, IPv6Mode: V6Off, DropSessions: true}}
	opt := Options{IPv6: true, IPv6NAT: true, SNIPort: 5340, PortalPort: 1, PortalIfaces: []string{"br5"}, StrictIfaces: []string{"br5"}, HelperAddr: "192.168.1.9", WANAddrs: []string{"198.51.100.20"},
		DropPairs: func(id int, v6 bool) []DropPair { return []DropPair{{Src: "-s 192.168.1.6", Addr: "203.0.113.1"}} }}
	conn := "-m connmark --mark " + hex(c.Settings.ConnMark(3)) + "/" + hex(c.Settings.ConnMarkMask)
	plan := Build(c.Settings, st, opt)
	for _, f := range []string{"4", "6"} {
		nat, filter := plan.Restore[f+"/nat"], plan.Restore[f+"/filter"]
		helper, kept := "", ""
		if f == "4" {
			kept = "-A SNAKE_I3 -i br+ -s 192.168.1.6 -j SNAKE_J4\n"
			helper = "-A SNAKE_I3 -s 192.168.1.9 -j RETURN\n"
		}
		at := -1
		for _, want := range []string{
			"-A SNAKE_DNS -i br+ -p tcp --dport 443 " + conn + " -j SNAKE_I3\n",
			"-A SNAKE_DNS -i wgs+ -p tcp --dport 443 " + conn + " -j SNAKE_I3\n",
			"-A SNAKE_I3 -i br5 -m set ! --match-set SNK_PK" + f + " src",
			helper,
			"-A SNAKE_I3 -m set --match-set SNK_DOH" + f + " dst -j RETURN\n",
			"-A SNAKE_I3 -m set --match-set SNK_3_x" + f + " dst -j RETURN\n",
			kept,
			"-A SNAKE_I3 -m set ! --match-set SNK_UP" + f + " dst -j RETURN\n",
			"-A SNAKE_I3 -p tcp -j REDIRECT --to-ports 5553\n",
			"-A SNAKE_DNS -i br5 -p tcp --dport 80 -j SNAKE_PORTAL\n",
			"-A SNAKE_DNS -i br+ -p tcp --dport 80 " + conn + " -j SNAKE_I3\n",
		} {
			i := strings.Index(nat, want)
			if want != "" && i <= at {
				t.Errorf("IPv%s: %q is missing or out of place in\n%s", f, want, nat)
			}
			at = max(at, i)
		}
		if f == "4" && !strings.Contains(nat, "-A SNAKE_J4 -s 192.168.1.7 -j RETURN\n-A SNAKE_J4 -s 192.168.1.6 -d 203.0.113.1 -j ACCEPT\n") {
			t.Errorf("no drop sessions in\n%s", nat)
		}
		not := ""
		if f == "4" {
			not = " ! -s 192.168.1.9"
		}
		quic := strings.Index(filter, "-A SNAKE_FWD -i br+ -p udp --dport 443 "+conn+not+" -m set --match-set SNK_UP"+f+" dst -j REJECT")
		if accept := strings.Index(filter, "-o wgc1 "+conn+" -j ACCEPT"); quic < 0 || accept < quic {
			t.Errorf("IPv%s: QUIC is not refused (%d, %d) in\n%s", f, quic, accept, filter)
		}
		if !strings.Contains(filter, "-A SNAKE_IN -i br+ -p tcp --dport 5553 -m conntrack --ctstate DNAT -j ACCEPT\n") {
			t.Errorf("IPv%s: the port is closed", f)
		}
	}
	// Some networks only; IPv6 that the tunnel does not carry is left to the
	// rules that refuse it.
	st[0].TakenIfaces, st[0].IPv6Mode = []string{"br5"}, V6Block
	plan = Build(c.Settings, st, opt)
	if s := plan.Restore["4/nat"] + plan.Restore["4/filter"]; strings.Contains(s, "-i br+ -p tcp --dport 443") || !strings.Contains(s, "-i br5 -p tcp --dport 443 "+conn+" -j SNAKE_I3") || strings.Contains(s, "-i br+ -p udp --dport 443") {
		t.Errorf("one network:\n%s", s)
	}
	if strings.Contains(plan.Restore["6/nat"], "SNAKE_I3") {
		t.Error("IPv6 that is blocked")
	}
}

// What was cut is refused before all else, in both directions, but a new TCP connection
// is not. Rules that leave open what is open are about what begins.
func TestBuildCut(t *testing.T) {
	c, st := states(t)
	st[0].Drops, st[0].KeepsOpen = true, true
	st[1].Drops, st[1].Holds, st[1].DropSessions = true, true, true
	pairs := func(id int, v6 bool) []DropPair { return []DropPair{{Src: "-s 192.168.50.23", Addr: "203.0.113.9"}} }
	plan := Build(c.Settings, st, Options{IPv6: true, Cuts: true, DropPairs: pairs})
	f4, f6 := plan.Restore["4/filter"], plan.Restore["6/filter"]
	first := "-A SNAKE_FWD -p tcp --syn -m set --match-set SNK_CUT4 src,src,dst -j SET --del-set SNK_CUT4 src,src,dst"
	mustContain(t, f4, first,
		"-A SNAKE_FWD -p udp -m set --match-set SNK_CUT4 src,src,dst -j REJECT --reject-with icmp-port-unreachable",
		"-A SNAKE_FWD -p tcp -m set --match-set SNK_CUT4 src,src,dst -j REJECT --reject-with tcp-reset",
		"-A SNAKE_FWD -p tcp -m set --match-set SNK_CUT4 dst,dst,src -j REJECT --reject-with tcp-reset",
		"-A SNAKE_FWD -i br+ -m conntrack --ctstate NEW -p tcp -m set --match-set SNK_1_x4 dst -j REJECT --reject-with tcp-reset",
		"-A SNAKE_FWD -i br+ -m mac --mac-source aa:bb:cc:00:00:01 -p tcp -m set --match-set SNK_2_x4 dst -j REJECT --reject-with tcp-reset",
		"-A SNAKE_D2 -s 192.168.50.23 -d 203.0.113.9 -p tcp -j REJECT --reject-with tcp-reset")
	mustContain(t, f6, "-A SNAKE_FWD -p udp -m set --match-set SNK_CUT6 src,src,dst -j REJECT --reject-with icmp6-port-unreachable")
	if strings.Index(f4, "-A SNAKE_FWD") != strings.Index(f4, first) {
		t.Error("something comes before it")
	}
	if got := DropSessionRules(nil, pairs(1, false), false, true)[0]; got != "-s 192.168.50.23 -m conntrack --ctstate NEW -d 203.0.113.9 -p tcp -j REJECT --reject-with tcp-reset" {
		t.Error(got)
	}
	if plan := Build(c.Settings, st, Options{IPv6: true}); strings.Contains(plan.Restore["4/filter"], "SNK_CUT") {
		t.Error("the sets are not there")
	}
}
