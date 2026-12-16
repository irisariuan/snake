package engine

import (
	"context"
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
		if _, err := e.ClientPass(context.Background(), 7, req); err == nil {
			t.Fatal("a pass for a policy that is not offered was given")
		}
	}
	var got []string
	e.mu.Lock()
	for _, ev := range e.events {
		if strings.Contains(ev.Msg, "pass") {
			got = append(got, ev.Msg)
		}
	}
	e.mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("want 1 event for 3 equal failures, got %d: %q", len(got), got)
	}
	for _, want := range []string{`device "mac" (192.168.50.20)`, "policy 7", "not offered to client apps", "goes through the router"} {
		if !strings.Contains(got[0], want) {
			t.Errorf("event %q lacks %q", got[0], want)
		}
	}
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
