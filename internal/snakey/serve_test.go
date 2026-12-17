package snakey

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// fakeSession records the packets written to it. Nothing arrives from
// its peer.
type fakeSession struct {
	params tunnel.Params
	sent   chan []byte
	closed chan struct{}
	once   sync.Once
}

func newFakeSession(p tunnel.Params) *fakeSession {
	return &fakeSession{params: p, sent: make(chan []byte, 16), closed: make(chan struct{})}
}

func (s *fakeSession) ReadPacket([]byte) (int, error) {
	<-s.closed
	return 0, io.EOF
}

func (s *fakeSession) WritePacket(b []byte) ([]byte, error) {
	s.sent <- append([]byte(nil), b...)
	return nil, nil
}
func (s *fakeSession) Params() tunnel.Params { return s.params }
func (s *fakeSession) Transport() string     { return "mamba" }
func (s *fakeSession) Peer() string          { return "server.test:443" }
func (s *fakeSession) Underlay() netip.Addr  { return netip.Addr{} }
func (s *fakeSession) Close() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

// onMessage is a log handler that calls fn when msg is logged, in the
// goroutine that logs it.
type onMessage struct {
	msg string
	fn  func()
}

func (h onMessage) Enabled(context.Context, slog.Level) bool { return true }
func (h onMessage) Handle(_ context.Context, r slog.Record) error {
	if r.Message == h.msg {
		h.fn()
	}
	return nil
}
func (h onMessage) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h onMessage) WithGroup(string) slog.Handler      { return h }

// queued waits until the holder has queued n packets (see pipeDev), and
// reports whether it did. It may be called from any goroutine.
func queued(d *pipeDev, n int32) bool {
	for deadline := time.Now().Add(5 * time.Second); d.reads.Load() < n+1; {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(time.Millisecond)
	}
	return true
}

// A packet sent once a tunnel is announced as up must be carried. The
// session's view used to be taken after the announcement, and taking it
// discards what is queued: a connection opened in answer to "the tunnel is
// up" lost its first packet.
func TestServeCarriesPacketsSentAfterUp(t *testing.T) {
	d := &pipeDev{in: make(chan []byte, 8)}
	defer close(d.in)
	h := hold(d)

	// A packet from the time without a session: still discarded.
	stale := []byte{0x45, 1}
	fresh := []byte{0x45, 2}
	d.in <- stale
	if !queued(d, 1) {
		t.Fatal("the holder did not take the first packet")
	}

	c := &client{name: "skx1", redial: make(chan struct{}, 1)}
	announced := make(chan bool, 1)
	log := slog.New(onMessage{msg: "snakey tunnel up", fn: func() {
		announced <- c.status().Up
		d.in <- fresh
		if !queued(d, 2) { // not the test's goroutine: no Fatal here
			t.Error("the holder did not take the packet sent after the announcement")
		}
	}})
	changed := make(chan bool, 1)
	m := &Manager{OnChange: func(_ string, up bool) { changed <- up }}
	s := newFakeSession(tunnel.Params{
		MTU:       1280,
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")},
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- m.serve(ctx, c, h, s, log) }()

	select {
	case up := <-announced:
		if !up {
			t.Fatal("the tunnel was announced before its status said up")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the tunnel was never announced as up")
	}
	select {
	case p := <-s.sent:
		if string(p) != string(fresh) {
			t.Fatalf("the session got %v, want %v (the packet from before the session must be discarded)", p, fresh)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the packet sent after the tunnel was announced as up never reached the session")
	}
	select {
	case up := <-changed:
		if !up {
			t.Fatal("OnChange said down")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("OnChange was not called")
	}
	if st := c.status(); !st.Up || st.Transport != "mamba" || len(st.Addresses) != 1 {
		t.Fatalf("status while up: %+v", st)
	}

	// Asking the tunnel to connect again ends the session without an error.
	c.redial <- struct{}{}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve after a reconnect request: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not end after a reconnect request")
	}
	select {
	case <-s.closed:
	default:
		t.Fatal("the session was left open")
	}
	select {
	case p := <-s.sent:
		t.Fatalf("the session also got %v", p)
	default:
	}
}
