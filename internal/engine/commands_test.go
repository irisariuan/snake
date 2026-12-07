package engine

import (
	"fmt"
	"strings"
	"testing"
)

// Every command is a process, a few milliseconds each on a router. An
// apply used to start one per unused routing table and family (700 of its
// 800), and the status document one per set (36 for three policies, every
// ten seconds while the web UI is open).
func TestCommandBudget(t *testing.T) {
	e, rec := learnEngine(t)
	rec.Fail = nil
	e.caps = Caps{IPv6: true, IPv6NAT: true, NFQueue: true, Raw: true, Raw6: true, Conntrack: true}
	run := func(f func()) (n int, by map[string]int) {
		rec.Commands = nil
		f()
		by = map[string]int{}
		for _, c := range rec.Commands {
			by[strings.Fields(c)[0]]++
		}
		return len(rec.Commands), by
	}
	_ = e.Apply("first")
	// The router's sets as that apply left them: an apply that finds a
	// set with the size it expects does not load it again.
	sizes := map[string]int{}
	for _, c := range rec.Commands {
		for _, l := range strings.Split(c, "\n") {
			f := strings.Fields(l)
			switch {
			case len(f) >= 2 && f[0] == "create":
				sizes[strings.TrimSuffix(f[1], "_t")] += 0
			case len(f) >= 3 && f[0] == "add":
				sizes[strings.TrimSuffix(f[1], "_t")]++
			}
		}
	}
	var listing strings.Builder
	for name, n := range sizes {
		fmt.Fprintf(&listing, "Name: %s\nType: hash:net\nNumber of entries: %d\n\n", name, n)
	}
	rec.Responses = map[string]string{"ipset list -t": listing.String()}
	n, by := run(func() { _ = e.Apply("again") })
	t.Logf("apply: %d commands %v", n, by)
	if n > 100 || by["ip"] > 50 || by["ipset"] > 10 {
		t.Errorf("apply: %d commands, want at most 100 (ip at most 50, ipset at most 10): %v", n, by)
	}
	rec.Responses = nil
	if n, by := run(func() { e.Status() }); n > 6 || by["ipset"] > 1 {
		t.Errorf("status: %d commands, want at most 6 (ipset once): %v", n, by)
	}
}
