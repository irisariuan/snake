package engine

import (
	"net/netip"
	"testing"

	"github.com/irisariuan/snake/internal/config"
)

// A session that another device caused counts for those it is shared with.
func TestSharedSession(t *testing.T) {
	e := &Engine{rt: &config.Config{Groups: []config.Group{{Name: "kids", MACs: []string{"AA:BB:CC:DD:EE:01", "192.168.1.9"}}}}}
	dst := netip.MustParseAddr("203.0.113.1")
	for share, want := range map[string][3]bool{ // the group's by MAC, the group's by address, another
		"global": {true, true, true}, "AA:BB:CC:DD:EE:01": {true, false, false}, "192.168.1.9": {false, true, false}, "kids": {true, true, false}, "": {},
	} {
		se := &Session{Policy: 1}
		if share != "" {
			se.Share = []string{share}
		}
		e.sess.m = map[sessionKey]*Session{{1, "192.168.1.50", dst.String()}: se}
		for i, d := range []struct{ ip, mac string }{{"192.168.1.8", "aa:bb:cc:dd:ee:01"}, {"192.168.1.9", "aa:bb:cc:dd:ee:02"}, {"192.168.1.10", "aa:bb:cc:dd:ee:03"}} {
			if got := e.sharedSession(1, netip.MustParseAddr(d.ip), d.mac, dst); got != want[i] {
				t.Errorf("share=%s, device %d: %v", share, i, got)
			}
		}
	}
}
