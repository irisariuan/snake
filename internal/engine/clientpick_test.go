package engine

import (
	"testing"
	"time"

	"github.com/irisariuan/snake/internal/config"
)

// A tunnel a device picked is used while it works, without a change for
// the policy; otherwise the pick follows the policy.
func TestClientPick(t *testing.T) {
	e := overrideEngine(t)
	c := e.Config()
	c.Policies[0].ClientTag = 3
	c.Policies[0].ClientTunnels = []config.ClientTunnel{{Tunnel: "wgc3"}}
	if err := e.SetConfig(c); err != nil {
		t.Fatal(err)
	}
	e.decide()
	pick := e.Config().Policies[0].ClientTunnels[0].ID
	active := func() string { e.mu.Lock(); defer e.mu.Unlock(); return e.active[pick] }
	want := func(what, policy, picked string) {
		t.Helper()
		wantActive(t, e, policy)
		if got := active(); got != picked {
			t.Fatalf("%s: pick uses %q, want %q", what, got, picked)
		}
	}
	want("start", "wgc1", "wgc3")
	setHealth(e, "wgc3", false, 0)
	e.decide()
	want("picked tunnel down", "wgc1", "wgc1")
	if err := e.SetOverride(1, "wgc2", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	want("policy moved by hand", "wgc2", "wgc2")
	setHealth(e, "wgc3", true, time.Hour)
	e.decide()
	want("picked tunnel back", "wgc2", "wgc3")
	for _, n := range []string{"wgc1", "wgc2", "wgc3"} {
		setHealth(e, n, false, 0)
	}
	e.decide()
	want("all down", "", "")

	// It is not a policy of its own for the web page.
	if st := e.Status(); len(st.Policies) != 1 {
		t.Errorf("status lists %d policies, want 1", len(st.Policies))
	}
	if n := len(e.LeakChecks()); n != 1 {
		t.Errorf("%d leak checks, want 1", n)
	}
	if n := len(e.CopyPolicies()); n != 1 {
		t.Errorf("%d policies to copy, want 1", n)
	}
	if err := e.SetOverride(pick, "wgc1", 0, true); err == nil {
		t.Error("a pick can be overridden")
	}
	// Offered to apps under its policy, where connections can be registered.
	for _, flows := range []bool{false, true} {
		e.mu.Lock()
		e.clientFlows = flows
		e.mu.Unlock()
		info := e.ClientInfo()
		if len(info.Policies) != 1 || len(info.Policies[0].Choices) != map[bool]int{false: 0, true: 1}[flows] {
			t.Fatalf("flows %v: offered %+v", flows, info.Policies)
		}
		if flows {
			if ch := info.Policies[0].Choices[0]; ch.ID != pick || ch.Tunnel != "wgc3" || ch.Name != "wgc3" {
				t.Errorf("choice %+v", ch)
			}
		}
	}
}
