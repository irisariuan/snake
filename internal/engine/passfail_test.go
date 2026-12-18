package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/snakey"
	"github.com/irisariuan/snake/internal/system"
)

// A refused pass request shows up in Events once per passFailEvery, so the
// person can see why an app goes through the router.
func TestPassFailureEvent(t *testing.T) {
	e := New(DefaultPaths(t.TempDir()), &system.Recorder{})
	req := snakey.PassRequest{Name: "mac", From: netip.MustParseAddr("192.168.50.20")}
	for range 3 {
		e.passFailed(7, req, errors.New("this policy has no healthy tunnel right now"))
	}
	got := passEvents(e)
	if len(got) != 1 {
		t.Fatalf("want 1 event for 3 equal failures, got %d: %q", len(got), got)
	}
	for _, want := range []string{`device "mac" (192.168.50.20)`, "policy 7", "no healthy tunnel", "goes through the router"} {
		if !strings.Contains(got[0], want) {
			t.Errorf("event %q lacks %q", got[0], want)
		}
	}
}

// A request for a policy that does not exist is refused without an event:
// any device on the LAN may ask, with any policy number.
func TestPassUnknownPolicyNotLogged(t *testing.T) {
	e := New(DefaultPaths(t.TempDir()), &system.Recorder{})
	req := snakey.PassRequest{Name: "mac", From: netip.MustParseAddr("192.168.50.20")}
	for id := range 500 {
		_, err := e.ClientPass(context.Background(), id, req)
		if !errors.Is(err, errNotOffered) {
			t.Fatalf("policy %d: err = %v, want not offered", id, err)
		}
	}
	if got := passEvents(e); len(got) != 0 {
		t.Fatalf("want no events, got %d: %q", len(got), got)
	}
	e.mu.Lock()
	n := len(e.passFails)
	e.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d failures remembered, want 0", n)
	}
}

// Refusals through ClientPass for a policy in the configuration are
// logged, once per reason: off, not offered, snake disabled.
func TestClientPassLogsKnownPolicies(t *testing.T) {
	e := New(DefaultPaths(t.TempDir()), &system.Recorder{})
	cfg := config.Default()
	cfg.Policies = []config.Policy{
		{ID: 1, Name: "Off", Enabled: false, ClientTag: 21},
		{ID: 2, Name: "Untagged", Enabled: true},
	}
	e.mu.Lock()
	e.rt = cfg
	e.mu.Unlock()
	req := snakey.PassRequest{Name: "mac"}
	for range 3 {
		for _, id := range []int{1, 2} {
			if _, err := e.ClientPass(context.Background(), id, req); err == nil || errors.Is(err, errNotOffered) {
				t.Fatalf("policy %d: err = %v, want a logged refusal", id, err)
			}
		}
	}
	e.disabled.Store(true)
	for range 3 {
		if _, err := e.ClientPass(context.Background(), 2, req); err == nil {
			t.Fatal("a pass was given while snake is disabled")
		}
	}
	got := passEvents(e)
	want := []string{"policy Off, so it goes through the router: this policy is off",
		"policy Untagged, so it goes through the router: this policy is not offered",
		"snake is disabled"}
	if len(got) != len(want) {
		t.Fatalf("want %d events, got %d: %q", len(want), len(got), got)
	}
	for i := range want {
		if !strings.Contains(got[i], want[i]) {
			t.Errorf("event %d = %q, want it to say %q", i, got[i], want[i])
		}
	}
}

// Distinct failures are remembered (and logged) up to passFailsMax at once.
func TestPassFailuresCapped(t *testing.T) {
	e := New(DefaultPaths(t.TempDir()), &system.Recorder{})
	req := snakey.PassRequest{Name: "mac"}
	for i := range passFailsMax * 3 {
		e.passFailed(1, req, fmt.Errorf("failure %d", i))
	}
	e.mu.Lock()
	n := len(e.passFails)
	e.mu.Unlock()
	if n != passFailsMax {
		t.Fatalf("%d failures remembered, want %d", n, passFailsMax)
	}
	if got := passEvents(e); len(got) != passFailsMax {
		t.Fatalf("%d events, want %d", len(got), passFailsMax)
	}
}

func passEvents(e *Engine) []string {
	var got []string
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, ev := range e.events {
		if strings.Contains(ev.Msg, "pass") {
			got = append(got, ev.Msg)
		}
	}
	return got
}

// Whether apps may go straight to a policy's server is logged when it
// changes, with the reason when they may not.
func TestDirectChangeEvent(t *testing.T) {
	e := New(DefaultPaths(t.TempDir()), &system.Recorder{})
	cfg := config.Default()
	cfg.Snakey = []config.Snakey{{ID: "skx1", Name: "far"}}
	p := config.Policy{ID: 2, Name: "Tokyo", ClientTag: 27}
	e.noteDirect(cfg, p, "", false)     // starting up: not logged
	e.noteDirect(cfg, p, "skx1", false) // snakey, not connected
	e.noteDirect(cfg, p, "skx1", false) // same: not logged again
	e.noteDirect(cfg, p, "skx1", true)
	e.noteDirect(cfg, p, "wgc1", false)
	var got []string
	e.mu.Lock()
	for _, ev := range e.events {
		got = append(got, ev.Msg)
	}
	e.mu.Unlock()
	want := []string{"skx1 is not connected", "may connect straight to the server of snakey tunnel skx1", "wgc1 is not a snakey tunnel"}
	if len(got) != len(want) {
		t.Fatalf("want %d events, got %q", len(want), got)
	}
	for i := range want {
		if !strings.Contains(got[i], want[i]) {
			t.Errorf("event %d = %q, want it to say %q", i, got[i], want[i])
		}
	}
}
