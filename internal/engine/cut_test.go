package engine

import (
	"net"
	"net/netip"
	"testing"

	"github.com/irisariuan/snake/internal/netfilter"
)

func TestSynPacket(t *testing.T) {
	for _, a := range [][2]string{{"203.0.113.9:443", "192.168.50.2:51000"}, {"[2001:db8::9]:443", "[2001:db8:1::2]:51000"}} {
		from, to := netip.MustParseAddrPort(a[0]), netip.MustParseAddrPort(a[1])
		b := synPacket(from, to, 1<<31)
		ip, tcp := b[:len(b)-20], b[len(b)-20:]
		if from.Addr().Is4() && fold(inetSum(0, ip)) != 0xffff {
			t.Error("the checksum of the IP header is wrong")
		}
		sum := inetSum(inetSum(0, from.Addr().AsSlice()), to.Addr().AsSlice())
		if fold(inetSum(sum+6+20, tcp)) != 0xffff {
			t.Error("the checksum of TCP is wrong")
		}
	}
}

func TestIsSource(t *testing.T) {
	a := netip.MustParseAddr("192.168.50.2")
	for spec, want := range map[string]bool{"": true, "-s 192.168.50.2": true, "-s 192.168.50.3": false, "-s 192.168.50.0/24": true,
		"-m mac --mac-source aa:bb:cc:00:00:01": true, "-m mac --mac-source aa:bb:cc:00:00:02": false} {
		if isSource(spec, a, "aa:bb:cc:00:00:01") != want {
			t.Error(spec)
		}
	}
	if isSource("-m mac --mac-source aa:bb:cc:00:00:01", a, "") {
		t.Error("not known whose it is")
	}
}

func TestCutPolicyIsFor(t *testing.T) {
	a := netip.MustParseAddr("192.168.50.2")
	c := newCutPolicy(netfilter.PolicyState{Clients: []string{"aa:bb:cc:00:00:01"}}, nil)
	if !c.isFor(a, "aa:bb:cc:00:00:01") || c.isFor(a, "") || c.isFor(a, "aa:bb:cc:00:00:02") {
		t.Error("by its hardware address")
	}
	c = newCutPolicy(netfilter.PolicyState{Excluded: []string{"192.168.50.2"}}, nil)
	if c.isFor(a, "aa:bb:cc:00:00:01") || !c.isFor(netip.MustParseAddr("192.168.50.3"), "") {
		t.Error("all but one")
	}
}

func TestLookups(t *testing.T) {
	var o openCuts
	phone, site := netip.MustParseAddr("192.168.50.2"), net.ParseIP("203.0.113.9")
	o.looked(phone, []string{"bank.test"}, []net.IP{site})
	o.looked(phone, []string{"bank.test"}, []net.IP{site})
	o.looked(netip.MustParseAddr("192.168.50.3"), []string{"bank.test"}, []net.IP{site, net.IPv4zero})
	if got := o.lookups(netip.MustParseAddr("203.0.113.9")); len(got) != 2 || got[0].By != phone || o.seen.n != 2 {
		t.Errorf("%+v", got)
	}
}
