package engine

import (
	"context"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/system"
)

// stuckRunner blocks the first command issued once armed, like a health
// check or apply held up by a tunnel that passes no traffic.
type stuckRunner struct {
	*system.Recorder
	armed   atomic.Bool
	stuck   chan struct{} // closed when a command is blocked
	release chan struct{}
}

func (r *stuckRunner) Run(name string, args ...string) (string, error) {
	return r.RunInput("", name, args...)
}

func (r *stuckRunner) RunInput(input, name string, args ...string) (string, error) {
	if r.armed.CompareAndSwap(true, false) {
		close(r.stuck)
		<-r.release
	}
	return r.Recorder.RunInput(input, name, args...)
}

// A stop must not wait for periodic work in flight: "snake stop" gives up
// after a while, and a restart then found the old daemon still alive.
func TestRunStopsWhileWorkIsInFlight(t *testing.T) {
	dir := t.TempDir()
	c := config.Default()
	c.Policies = []config.Policy{{Name: "p", Enabled: true, Tunnels: []string{"wgc1"}, KillSwitch: true,
		Domains: []string{"example.com"}, Leak: config.Leak{IPv6: "off", WebRTC: "off"}}}
	c.Settings.PreResolve = false
	c.Normalize()
	if err := config.Save(filepath.Join(dir, "config.json"), c); err != nil {
		t.Fatal(err)
	}
	r := &stuckRunner{Recorder: &system.Recorder{}, stuck: make(chan struct{}), release: make(chan struct{})}
	defer close(r.release)
	e := New(DefaultPaths(dir), r)
	if err := e.Load(); err != nil {
		t.Fatal(err)
	}
	old := shutdownGrace
	shutdownGrace = 50 * time.Millisecond
	defer func() { shutdownGrace = old }()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()

	// Let the start-up work finish, then hold the next health check.
	time.Sleep(time.Second)
	r.armed.Store(true)
	e.kick <- struct{}{}
	select {
	case <-r.stuck:
	case <-time.After(10 * time.Second):
		t.Fatal("the health check ran no command to hold")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run waited for the work in flight")
	}
}
