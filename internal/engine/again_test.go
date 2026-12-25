package engine

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/netfilter"
	"github.com/irisariuan/snake/internal/sniproxy"
)

func TestKernelPolicies(t *testing.T) {
	if !Available(config.FlagMITM) {
		t.Skip("a version without interception")
	}
	e, rec := lookupEngine(t)
	c := e.cfg
	if e.kernelPolicies(c, nil) != nil {
		t.Error("asked without interception")
	}
	c.Experiments = map[string]config.FlagScope{config.FlagMITM: {Router: true}}
	c.MITM.Domains = []string{"example.com"}
	whole := config.Policy{ID: 1, Name: "whole", Enabled: true, Devices: []string{"192.168.50.9"}}
	some := config.Policy{ID: 2, Name: "some", Enabled: true, Domains: []string{"a.example"}, CIDRs: []string{"203.0.113.0/24"}}
	nobody := config.Policy{ID: 4, Name: "nobody", Enabled: true, Devices: []string{"group:kids"}}
	off := config.Policy{ID: 3, Name: "off", CIDRs: []string{"203.0.113.0/24"}}
	pols := e.kernelPolicies(c, []netfilter.PolicyState{{Policy: whole, Clients: whole.Devices, IPv6Mode: netfilter.V6Off}, {Policy: some, Drops: true}, {Policy: nobody}, {Policy: off}})
	if len(pols) != 3 || pols[0].ID != 1 || len(pols[0].Nets) != 1 || pols[1].ID != 2 || pols[1].Mark != c.Settings.PolicyMark(2) {
		t.Fatalf("%+v", pols)
	}
	client, dst := netip.MustParseAddr("192.168.50.9"), netip.MustParseAddr("203.0.113.5")
	claims := func(i int, dst netip.Addr, takes, blocks bool) {
		t.Helper()
		if a, b, err := pols[i].Claims(client, dst); a != takes || b != blocks || err != nil {
			t.Errorf("%s to %s: takes %v, blocks %v, %v", pols[i].Name, dst, a, b, err)
		}
	}
	rec.Responses = map[string]string{"ipset test": "it is NOT in set X."}
	claims(0, dst, true, false)
	claims(2, dst, false, false) // a group without devices is not everybody
	if !pols[0].V6Off || pols[1].V6Off {
		t.Error("which leave IPv6 alone")
	}
	set := func(kind string, in bool) {
		if rec.Fail == nil {
			rec.Fail = map[string]bool{}
		}
		for _, k := range []string{netfilter.KindDomain, netfilter.KindNet, netfilter.KindDrop, netfilter.KindDropNet} {
			delete(rec.Fail, "ipset test "+netfilter.SetName(2, k, false))
			if k != kind || !in {
				rec.Fail["ipset test "+netfilter.SetName(2, k, false)] = true
			}
		}
	}
	set("", false)
	claims(1, dst, false, false)
	set(netfilter.KindNet, true)
	claims(1, dst, true, false)
	set(netfilter.KindDropNet, true)
	claims(1, dst, false, true)
	set("", false)
	rec.Responses = nil
	if _, _, err := pols[1].Claims(client, dst); err != errSetUnknown {
		t.Errorf("a set that cannot be read: %v", err)
	}
	rec.Responses = map[string]string{"ipset test": "it is NOT in set X."}
	e.sess.mu.Lock()
	e.sess.m = map[sessionKey]*Session{{2, client.String(), dst.String()}: {Policy: 2, Client: client.String(), Addr: dst.String(), Source: SessionRule, Expires: time.Now().Add(time.Hour)}}
	e.sess.mu.Unlock()
	claims(1, dst, true, false)
	e.sess.m[sessionKey{2, client.String(), dst.String()}].Source = SessionDrop
	claims(1, dst, false, true)

	// Servers for encrypted DNS are blocked in their own way.
	c.Settings.BlockDoH = config.BlockAlways
	rec.Fail["ipset test "+netfilter.DoHSet4] = true
	pols = e.kernelPolicies(c, nil)
	if _, _, err := pols[0].Claims(client, dst); err != nil {
		t.Error(err)
	}
	delete(rec.Fail, "ipset test "+netfilter.DoHSet4)
	if _, _, err := pols[0].Claims(client, dst); err != errDoHServer {
		t.Error(err)
	}
}

// For extensions: also without interception, and with what their own rules
// mean when nobody answers.
// Extensions reach sites only while policies are in force, also when there are
// none, and never something at home.
func TestErrands(t *testing.T) {
	e, _ := lookupEngine(t)
	e.DryRun, e.daemon = false, true
	c := e.cfg
	try := func(site string, want error) {
		t.Helper()
		c, err := e.errand(t.Context(), "", site)
		if err == nil {
			c.Close()
		}
		if want == nil && err != nil || want != nil && (err == nil || err.Error() != want.Error()) {
			t.Errorf("%s: %v, not %v", site, err, want)
		}
	}
	notRouted := errors.New("nothing is routed at the moment")
	configure := func() {
		if err := e.sni.Configure(sniproxy.Config{Kernel: e.kernelPolicies(c, nil)}); err != nil {
			t.Fatal(err)
		}
	}
	configure()
	try("a.example", notRouted) // no extension, so the policies are not listed
	c.Extensions = []config.Extension{{Name: "a", Code: "1"}}
	e.sni.DNSServer = homeDNS(t)
	configure()
	try("a.example", errAtHome)
	e.endErrands()
	try("a.example", notRouted)
	configure()
	try("a.example", errAtHome)
	e.stopSNI()
	try("a.example", notRouted)
}

// homeDNS answers every lookup with an address at home.
func homeDNS(t *testing.T) string {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(buf[:n]) != nil {
				continue
			}
			m.Response, m.Additionals = true, nil
			m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body: &dnsmessage.AResource{A: [4]byte{192, 168, 50, 7}}}}
			if out, err := m.Pack(); err == nil {
				_, _ = pc.WriteTo(out, from)
			}
		}
	}()
	return pc.LocalAddr().String()
}

func TestKernelPoliciesForExtensions(t *testing.T) {
	e, _ := lookupEngine(t)
	c := e.cfg
	c.Extensions = []config.Extension{{Name: "a", Code: "1"}}
	c.Experiments = map[string]config.FlagScope{config.FlagDecide: {Router: true}}
	p := config.Policy{ID: 1, Name: "asks", Enabled: true, KillSwitch: true, Domains: []string{"extension:a", "!left.example", "plain.example"}}
	hard := config.Policy{ID: 2, Name: "hard", Enabled: true, Domains: []string{"extension[onfail=block]:a"}}
	all := config.Policy{ID: 3, Name: "all", Enabled: true, Devices: []string{"192.168.50.9"}}
	pols := e.kernelPolicies(c, []netfilter.PolicyState{{Policy: p}, {Policy: hard}, {Policy: all, Clients: all.Devices}})
	if len(pols) != 3 || pols[0].Whole || !pols[2].Whole || pols[2].Script != nil || pols[0].Guard <= pols[1].Guard {
		t.Fatalf("%+v", pols)
	}
	dst := netip.MustParseAddr("203.0.113.5")
	for _, x := range []struct {
		pol             int
		site            string
		perhaps, blocks bool
	}{{0, "any.example", true, false}, {0, "left.example", false, false}, {1, "any.example", false, true}} {
		if a, b := pols[x.pol].Script(x.site, dst); a != x.perhaps || b != x.blocks {
			t.Errorf("%+v: %v %v", x, a, b)
		}
	}
	c.Experiments = nil
	if pols := e.kernelPolicies(c, []netfilter.PolicyState{{Policy: p}}); pols[0].Script != nil {
		t.Error("nobody asks extensions without the experiment")
	}
}
