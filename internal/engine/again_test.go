package engine

import (
	"net/netip"
	"testing"
	"time"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/netfilter"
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
	off := config.Policy{ID: 3, Name: "off", CIDRs: []string{"203.0.113.0/24"}}
	pols := e.kernelPolicies(c, []netfilter.PolicyState{{Policy: whole, Clients: whole.Devices, IPv6Mode: netfilter.V6Off}, {Policy: some, Drops: true}, {Policy: off}})
	if len(pols) != 2 || pols[0].ID != 1 || len(pols[0].Nets) != 1 || pols[1].ID != 2 || pols[1].Mark != c.Settings.PolicyMark(2) {
		t.Fatalf("%+v", pols)
	}
	client, dst := netip.MustParseAddr("192.168.50.9"), netip.MustParseAddr("203.0.113.5")
	claims := func(i int, dst netip.Addr, takes, blocks bool) {
		t.Helper()
		if a, b := pols[i].Claims(client, dst); a != takes || b != blocks {
			t.Errorf("%s to %s: takes %v, blocks %v", pols[i].Name, dst, a, b)
		}
	}
	claims(0, dst, true, false)
	claims(0, netip.MustParseAddr("2001:db8::1"), false, false) // it leaves IPv6 alone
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
	e.sess.mu.Lock()
	e.sess.m = map[sessionKey]*Session{{2, client.String(), dst.String()}: {Policy: 2, Client: client.String(), Addr: dst.String(), Source: SessionRule, Expires: time.Now().Add(time.Hour)}}
	e.sess.mu.Unlock()
	claims(1, dst, true, false)
	e.sess.m[sessionKey{2, client.String(), dst.String()}].Source = SessionDrop
	claims(1, dst, false, true)
}
