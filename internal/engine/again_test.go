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
