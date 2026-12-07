package engine

import (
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
	if n, by := run(func() { _ = e.Apply("again") }); n > 200 || by["ip"] > 50 {
		t.Errorf("apply: %d commands, want at most 200 (ip at most 50): %v", n, by)
	}
	if n, by := run(func() { e.Status() }); n > 6 || by["ipset"] > 1 {
		t.Errorf("status: %d commands, want at most 6 (ipset once): %v", n, by)
	}
}
