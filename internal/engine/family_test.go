package engine

import (
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-hiss/match"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/dnsinspect"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/sniproxy"
	"github.com/irisariuan/snake/internal/system"
)

const (
	famDev4, famDev6, famLocal = "192.168.50.23", "2001:db8::23", "fe80::23"
	famSite4, famSite6         = "203.0.113.80", "2001:db8:1::80"
)

// families is a device with both kinds of addresses, and another one.
func families(e *Engine) { neighborsAre(e, "") }

// neighborsAre adds to them: address, space, last digit of the MAC address; by commas.
func neighborsAre(e *Engine, more string) {
	var list []sniproxy.Neighbor
	for ip, mac := range map[string]string{famDev4: "aa:00:00:00:00:01", famDev6: "aa:00:00:00:00:01", famLocal: "aa:00:00:00:00:01", varOther: "aa:00:00:00:00:02", "2001:db8::24": "aa:00:00:00:00:02"} {
		list = append(list, sniproxy.Neighbor{IP: netip.MustParseAddr(ip), MAC: mac})
	}
	for n := range strings.SplitSeq(more, ",") {
		if ip, mac, ok := strings.Cut(n, " "); ok {
			list = append(list, sniproxy.Neighbor{IP: netip.MustParseAddr(ip), MAC: "aa:00:00:00:00:0" + mac})
		}
	}
	e.neighbors = func() ([]sniproxy.Neighbor, error) { return list, nil }
	e.devices = deviceTable{}
}

// answered does with an answer what the DNS inspector does: a device asked from client.
func answered(t *testing.T, e *Engine, client, name string, addrs ...string) {
	t.Helper()
	in := &dnsinspect.Inspector{IPSet: netfilter.IPSet{R: &system.Recorder{}}}
	in.SetRules(e.dnsRules(e.states(e.runtime(), e.Caps()), e.Caps()))
	ans := dnsinspect.Answer{Question: name}
	for _, a := range addrs {
		ans.IPs = append(ans.IPs, net.ParseIP(a))
	}
	// Led is the inspector's way in for answers that are no packets; the policy of the
	// redirect does not exist here.
	_ = in.Led(-1, "", name, net.ParseIP(client), ans)
}

// pairs lists the sessions, as device > address.
func pairs(e *Engine) string {
	var out []string
	for _, se := range e.Sessions(0) {
		out = append(out, se.Client+">"+se.Addr)
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

// A device may ask over IPv6 for a site's IPv4 addresses, or the other way round: the
// session is for the address it connects from.
func TestSessionFamilies(t *testing.T) { bothEngines(t, sessionFamilies) }

func sessionFamilies(t *testing.T, core bool) {
	const both = famDev4 + ">" + famSite4 + " " + famDev6 + ">" + famSite6
	for _, rule := range []string{"session:cdn.example", "drop[ttl=1m]:cdn.example", "if:a.example;then:drop:b.example;else:route:cdn.example"} {
		for _, from := range []string{famDev4, famDev6, famLocal} {
			for _, only := range [][]string{nil, {famDev4, famDev6}, {"AA:00:00:00:00:01"}} {
				e, _, _ := timeEngine(t, "", config.Policy{Name: "p", Enabled: true, Devices: only, Domains: []string{rule}})
				e.configureRemember(core)
				families(e)
				answered(t, e, from, "cdn.example", famSite4)
				answered(t, e, from, "cdn.example", famSite6)
				if got := pairs(e); got != both {
					t.Errorf("%s, asked from %s, for %v: %q", rule, from, only, got)
				}
			}
		}
	}
}

// A condition is about the device, whichever of its addresses is connected.
func TestConditionFamilies(t *testing.T) { bothEngines(t, conditionFamilies) }

func conditionFamilies(t *testing.T, core bool) {
	for _, live := range []string{famDev4 + " 198.51.100.10", famDev6 + " 2001:db8:2::10", varOther + " 198.51.100.10"} {
		for _, from := range []string{famDev4, famDev6, famLocal} {
			e, _, _ := timeEngine(t, "", config.Policy{Name: "p", Enabled: true, Domains: []string{"if:a.example;then:route:b.example;else:drop:b.example"}})
			e.configureRemember(core)
			families(e)
			answered(t, e, from, "a.example", "198.51.100.10", "2001:db8:2::10")
			src, dst, _ := strings.Cut(live, " ")
			if err := os.WriteFile(e.conntrackPath, []byte(conn(src, dst)), 0o644); err != nil {
				t.Fatal(err)
			}
			answered(t, e, from, "b.example", famSite4, famSite6)
			want := SessionRule
			if src == varOther {
				want = SessionDrop
			}
			all := e.Sessions(1)
			for _, se := range all {
				if se.Source != want {
					t.Errorf("%s, asked from %s: %+v", live, from, se)
				}
			}
			if len(all) != 2 {
				t.Errorf("%s, asked from %s: %s", live, from, pairs(e))
			}
		}
	}
}

// A lookup sets variables for the whole device.
func TestVarFamilies(t *testing.T) { bothEngines(t, varFamilies) }

func varFamilies(t *testing.T, core bool) {
	for _, from := range []string{famDev4, famDev6, famLocal} {
		e, _, _ := varEngine(t, core, "var work = false", "start.example -> set($work, true)", "chat.example and $work -> drop")
		families(e)
		answered(t, e, from, "chat.example", famSite4, famSite6)
		answered(t, e, varOther, "chat.example", famSite4)
		if got := pairs(e); got != "" {
			t.Errorf("from %s, before: %s", from, got)
		}
		answered(t, e, from, "start.example", "203.0.113.82")
		if got := pairs(e); got != famDev4+">"+famSite4+" "+famDev6+">"+famSite6 {
			t.Errorf("from %s: %s", from, got)
		}
	}
}

// A refused lookup ends the sessions of all addresses of the device.
func TestRefusedFamilies(t *testing.T) { bothEngines(t, refusedFamilies) }

func refusedFamilies(t *testing.T, core bool) {
	e, rec, _ := timeEngine(t, "", config.Policy{Name: "p", Enabled: true, Domains: []string{"route:chat.example"}})
	e.configureRemember(core)
	families(e)
	answered(t, e, famDev4, "chat.example", famSite4, famSite6)
	answered(t, e, varOther, "chat.example", famSite4)
	rec.Commands = nil
	if err := e.refusedLookup(1, famLocal, "drop[blockdns=1]:chat.example", "chat.example"); err != nil {
		t.Fatal(err)
	}
	if got := pairs(e); got != varOther+">"+famSite4 {
		t.Errorf("left: %s", got)
	}
	for v6, addr := range map[bool]string{false: famSite4, true: famSite6} {
		if want := netfilter.SetName(1, netfilter.KindDrop, v6) + " " + addr; !strings.Contains(rec.Joined(), want) {
			t.Errorf("no %q in\n%s", want, rec.Joined())
		}
	}
}

func TestDeviceAddrs(t *testing.T) {
	e := New(DefaultPaths(t.TempDir()), &system.Recorder{})
	e.neighbors = func() ([]sniproxy.Neighbor, error) {
		var out []sniproxy.Neighbor
		for _, n := range []string{"192.168.50.1 1", "2001:db8::1 1", "192.168.50.2 2", "192.168.50.3 2", "2001:db8::2 2", "fe80::4 4", "2001:db8::4 4", "2001:db8::5 5"} {
			ip, mac, _ := strings.Cut(n, " ")
			out = append(out, sniproxy.Neighbor{IP: netip.MustParseAddr(ip), MAC: "aa:00:00:00:00:0" + mac})
		}
		return out, nil
	}
	e.leases = func() []Client {
		return []Client{{MAC: "AA:00:00:00:00:04", IP: "192.168.50.4"}, {MAC: "AA:00:00:00:00:01", IP: "192.168.50.99"}, {MAC: "AA:00:00:00:00:05", IP: "192.168.50.2"}}
	}
	for from, want := range map[string]string{
		"192.168.50.1": "192.168.50.1 2001:db8::1",
		"2001:db8::1":  "2001:db8::1 192.168.50.1", // the lease is older than what is in the table
		"192.168.50.2": "192.168.50.2 2001:db8::2", // not the other device behind the repeater
		"fe80::4":      "fe80::4 192.168.50.4 2001:db8::4",
		"192.168.50.4": "192.168.50.4 fe80::4 2001:db8::4",
		"2001:db8::5":  "2001:db8::5", // another device has the address of its lease
		"10.6.0.2":     "10.6.0.2",    // a VPN client
	} {
		if got := strings.Join(e.addrStrings(from), " "); got != want {
			t.Errorf("%s: %s, want %s", from, got, want)
		}
	}
}

// Each policy takes the addresses that are its own.
func TestFamiliesOfPolicies(t *testing.T) {
	e, _, _ := timeEngine(t, "", config.Policy{Name: "p", Enabled: true, Devices: []string{famDev4}, Domains: []string{"route:cdn.example"}},
		config.Policy{Name: "q", Enabled: true, Domains: []string{"route:cdn.example"}})
	families(e)
	answered(t, e, famDev6, "cdn.example", famSite4)
	answered(t, e, famDev6, "cdn.example", famSite6)
	a, b := e.Sessions(1), e.Sessions(2)
	if len(a) != 1 || a[0].Client != famDev4 || len(b) != 1 || b[0].Client != famDev6 {
		t.Errorf("%+v %+v", a, b)
	}
}

// The policy is found by the MAC address also for an address that only a lease has.
func TestFamiliesByMAC(t *testing.T) {
	for _, rule := range []string{"session:cdn.example", "route:cdn.example"} {
		e, _, _ := timeEngine(t, "", config.Policy{Name: "p", Enabled: true, Devices: []string{"AA:00:00:00:00:02"}, Domains: []string{rule}},
			config.Policy{Name: "q", Enabled: true, Devices: []string{"AA:00:00:00:00:07"}, Domains: []string{rule}})
		neighborsAre(e, "2001:db8::7 7")
		e.leases = func() []Client { return []Client{{MAC: "AA:00:00:00:00:07", IP: "192.168.50.7"}} }
		answered(t, e, "2001:db8::7", "cdn.example", famSite4)
		if a, b := e.Sessions(1), e.Sessions(2); len(a) != 0 || len(b) != 1 || b[0].Client != "192.168.50.7" {
			t.Errorf("%s: %+v %+v", rule, a, b)
		}
	}
}

// A policy for one address of a device leaves the others to the next policy.
func TestPartOfDevice(t *testing.T) {
	for _, rule := range []string{"session:cdn.example", "route:cdn.example"} {
		e, _, _ := timeEngine(t, "", config.Policy{Name: "p", Enabled: true, Devices: []string{famDev6}, Domains: []string{rule}},
			config.Policy{Name: "q", Enabled: true, Domains: []string{rule}})
		neighborsAre(e, "2001:db8::99 1")
		answered(t, e, "2001:db8::99", "cdn.example", famSite6)
		a, b := e.Sessions(1), e.Sessions(2)
		if len(a) != 1 || a[0].Client != famDev6 || len(b) != 1 || b[0].Client != "2001:db8::99" {
			t.Errorf("%s: %+v %+v", rule, a, b)
		}
	}
}

// An old address does not take the place of one in use, and IPv4 has one always.
func TestManyAddrs(t *testing.T) {
	e := New(DefaultPaths(t.TempDir()), &system.Recorder{})
	var list []sniproxy.Neighbor
	for i := range 20 {
		list = append(list, sniproxy.Neighbor{IP: netip.AddrFrom16([16]byte{0x20, 1, 15: byte(i + 1)}), MAC: "aa:00:00:00:00:01", Unused: time.Duration(20-i) * time.Hour})
	}
	list = append(list, sniproxy.Neighbor{IP: netip.MustParseAddr(famDev4), MAC: "aa:00:00:00:00:01", Unused: 99 * time.Hour})
	e.neighbors = func() ([]sniproxy.Neighbor, error) { return list, nil }
	if got, want := strings.Join(e.addrStrings("2001::1"), " "), "2001::1 "+famDev4+" 2001::14 2001::13 2001::12 2001::11 2001::10 2001::f"; got != want {
		t.Errorf("%s, want %s", got, want)
	}
}

// The lookup of a device with several addresses writes the chains once, and what it sets
// counts for lookups from a link-local address too.
func TestVarOnceForAll(t *testing.T) {
	e, rec, _ := timeEngine(t, "", config.Policy{Name: "p", Enabled: true, Domains: []string{"@rules 2.1", "var work = false", "start.example -> set($work, true)", "chat.example and $work -> drop(dns: true)"}})
	neighborsAre(e, "2001:db8::31 1,2001:db8::32 1")
	answered(t, e, famDev4, "chat.example", famSite4, famSite6)
	rec.Commands = nil
	answered(t, e, famDev4, "start.example", "203.0.113.82")
	n := 0
	for _, c := range rec.Commands {
		if strings.HasPrefix(c, "iptables-restore") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("written %d times:\n%s", n, rec.Joined())
	}
	set := e.domainSet(e.runtime().Policies[0])
	for from, want := range map[string]bool{famDev4: true, famDev6: true, famLocal: true, varOther: false} {
		if _, ok := set.BlocksLookup("chat.example", func(r *match.Route) bool { return e.condHolds(1, r, from, "chat.example") }); ok != want {
			t.Errorf("a lookup from %s: refused %v", from, ok)
		}
	}
}

// An answer also waits for what another lookup, or the clock, has changed but not written.
func TestVarOwed(t *testing.T) {
	e, rec, _ := timeEngine(t, "", config.Policy{Name: "p", Enabled: true, Domains: []string{"@rules 2.1", "var work = false", "start.example -> set($work, true)", "chat.example and $work -> drop"}})
	answered(t, e, famDev4, "chat.example", famSite4)
	p := e.runtime().Policies[0]
	p.Vars.Setters.LookedUp(e.mitm.Sessions(), 1, famDev4, []string{"start.example"}, nothingKnown)
	e.followVars(1, famDev4)
	rec.Commands = nil
	e.writeOwed()
	if !e.sessionLoaded(1, famDev4, famSite4) || !strings.Contains(rec.Joined(), "iptables-restore") {
		t.Errorf("not written:\n%s", rec.Joined())
	}
	rec.Commands = nil
	if e.writeOwed(); rec.Joined() != "" {
		t.Errorf("written again:\n%s", rec.Joined())
	}
}

// Devices behind a repeater leave room for the IPv6 addresses.
func TestRepeaterAddrs(t *testing.T) {
	e := New(DefaultPaths(t.TempDir()), &system.Recorder{})
	list := []sniproxy.Neighbor{{IP: netip.MustParseAddr(famLocal), MAC: "aa:00:00:00:00:01"}, {IP: netip.MustParseAddr(famDev6), MAC: "aa:00:00:00:00:01"}}
	for i := range 20 {
		list = append(list, sniproxy.Neighbor{IP: netip.AddrFrom4([4]byte{192, 168, 50, byte(i + 1)}), MAC: "aa:00:00:00:00:01"})
	}
	e.neighbors = func() ([]sniproxy.Neighbor, error) { return list, nil }
	if got := e.addrStrings(famLocal); len(got) != 6 || !slices.Contains(got, famDev6) {
		t.Errorf("%q", got)
	}
}
