package netfilter

import (
	"fmt"
	"testing"
)

func TestSplitFamilies(t *testing.T) {
	v4, v6 := SplitFamilies([]string{"0.0.0.0/0", "::/0", "203.0.113.1", "203.0.113.0/24", "::ffff:203.0.113.7", "::ffff:203.0.113.0/120", "::ffff:0.0.0.0/96", "2001:db8::/32", "x"})
	if got, want := fmt.Sprint(v4), "[0.0.0.0/1 128.0.0.0/1 203.0.113.1 203.0.113.0/24 203.0.113.7 203.0.113.0/24 0.0.0.0/1 128.0.0.0/1]"; got != want {
		t.Errorf("IPv4: %s", got)
	}
	if got, want := fmt.Sprint(v6), "[::/1 8000::/1 2001:db8::/32]"; got != want {
		t.Errorf("IPv6: %s", got)
	}
}
