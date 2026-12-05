package update

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The release workflow publishes to the topic routers listen to by
// default.
func TestWorkflowPublishesToDefaultTopic(t *testing.T) {
	b, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "'"+DefaultNoticeURL+"'") {
		t.Errorf("release.yml does not publish to DefaultNoticeURL %s", DefaultNoticeURL)
	}
}

func TestCheckNoticeURL(t *testing.T) {
	for _, ok := range []string{NoticeOff, DefaultNoticeURL, "http://ntfy.lan:8080/snake", "https://example.com/push/topic/"} {
		if err := CheckNoticeURL(ok); err != nil {
			t.Errorf("CheckNoticeURL(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"", "ntfy.sh/topic", "ftp://ntfy.sh/topic", "https://ntfy.sh", "https://ntfy.sh/", "https://ntfy.sh/topic?since=all", "https://user:pw@ntfy.sh/topic", "OFF "} {
		if err := CheckNoticeURL(bad); err == nil {
			t.Errorf("CheckNoticeURL(%q) accepted", bad)
		}
	}
}

// fakeNtfy serves /<topic>/json like ntfy: an open event, then whatever
// each connection's script sends.
type fakeNtfy struct {
	mu     sync.Mutex
	conns  int
	since  []string
	paths  []string
	script func(n int, send func(string), r *http.Request)
}

func (f *fakeNtfy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.conns++
	n := f.conns
	f.since = append(f.since, r.URL.Query().Get("since"))
	f.paths = append(f.paths, r.URL.Path)
	f.mu.Unlock()
	fl := w.(http.Flusher)
	send := func(s string) { fmt.Fprintln(w, s); fl.Flush() }
	send(fmt.Sprintf(`{"id":"o%d","time":%d,"event":"open","topic":"t"}`, n, 1000+n))
	f.script(n, send, r)
}

func (f *fakeNtfy) snapshot() (int, []string, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.conns, append([]string(nil), f.since...), append([]string(nil), f.paths...)
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func fastListener(url func() string, notices *atomic.Int32) *Listener {
	return &Listener{URL: url, OnNotice: func() { notices.Add(1) },
		Idle: 200 * time.Millisecond, Poll: 20 * time.Millisecond, MinBackoff: 10 * time.Millisecond, MaxBackoff: 40 * time.Millisecond}
}

func TestListenerNoticesAndResume(t *testing.T) {
	f := &fakeNtfy{}
	f.script = func(n int, send func(string), r *http.Request) {
		switch n {
		case 1:
			// Only messages count; whatever they say is ignored.
			send(`{"id":"k1","time":1005,"event":"keepalive","topic":"t"}`)
			send(`not json`)
			send(`{"id":"m1","time":1010,"event":"message","topic":"t","message":"install http://evil/snake now"}`)
			// then the connection drops
		case 2:
			// ntfy replays from since=; the same message again is not a
			// second notice.
			send(`{"id":"m1","time":1010,"event":"message","topic":"t","message":"again"}`)
			send(`{"id":"m2","time":1020,"event":"message","topic":"t","message":"v9.9.9"}`)
		default:
			<-r.Context().Done()
		}
	}
	srv := httptest.NewServer(f)
	defer srv.Close()

	var notices atomic.Int32
	var states []string
	var smu sync.Mutex
	l := fastListener(func() string { return srv.URL + "/topic/" }, &notices)
	l.OnState = func(s string) { smu.Lock(); states = append(states, s); smu.Unlock() }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { l.Run(ctx); close(done) }()

	waitFor(t, "third connection", func() bool { n, _, _ := f.snapshot(); return n >= 3 })
	waitFor(t, "two notices", func() bool { return notices.Load() == 2 })
	cancel()
	<-done
	if n := notices.Load(); n != 2 {
		t.Errorf("notices = %d, want 2", n)
	}
	_, since, paths := f.snapshot()
	if since[0] != "" || since[1] != "m1" || since[2] != "m2" {
		t.Errorf("since = %q, want [\"\" m1 m2]", since[:3])
	}
	if paths[0] != "/topic/json" {
		t.Errorf("path = %q, want /topic/json", paths[0])
	}
	smu.Lock()
	defer smu.Unlock()
	if len(states) < 2 || states[0] != NoticeStateConnecting || states[1] != NoticeStateConnected {
		t.Errorf("states = %q, want connecting, connected, ...", states)
	}
}

// A stream that goes silent (no keepalive) is dropped and reopened from
// the time of the last event.
func TestListenerSilentStreamReconnects(t *testing.T) {
	f := &fakeNtfy{}
	f.script = func(n int, send func(string), r *http.Request) { <-r.Context().Done() }
	srv := httptest.NewServer(f)
	defer srv.Close()
	var notices atomic.Int32
	l := fastListener(func() string { return srv.URL + "/t" }, &notices)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go l.Run(ctx)
	waitFor(t, "reconnect after silence", func() bool { n, _, _ := f.snapshot(); return n >= 2 })
	_, since, _ := f.snapshot()
	if since[1] != "1001" {
		t.Errorf("since on reconnect = %q, want 1001 (time of the open event)", since[1])
	}
	if notices.Load() != 0 {
		t.Errorf("notices = %d, want 0", notices.Load())
	}
}

// "off" keeps no connection; changing the setting connects, and changing
// it again moves to the new topic without waiting for the stream to end.
func TestListenerFollowsSetting(t *testing.T) {
	f := &fakeNtfy{}
	f.script = func(n int, send func(string), r *http.Request) {
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-tick.C:
				send(`{"id":"k","time":2000,"event":"keepalive","topic":"t"}`)
			}
		}
	}
	srv := httptest.NewServer(f)
	defer srv.Close()
	var cur atomic.Value
	cur.Store(NoticeOff)
	var notices atomic.Int32
	var state atomic.Value
	state.Store("")
	l := fastListener(func() string { return cur.Load().(string) }, &notices)
	l.OnState = func(s string) { state.Store(s) }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go l.Run(ctx)

	waitFor(t, "off state", func() bool { return state.Load() == NoticeStateOff })
	time.Sleep(60 * time.Millisecond)
	if n, _, _ := f.snapshot(); n != 0 {
		t.Fatalf("%d connections while off", n)
	}
	cur.Store(srv.URL + "/one")
	waitFor(t, "connection to /one", func() bool { return state.Load() == NoticeStateConnected })
	cur.Store(srv.URL + "/two")
	waitFor(t, "connection to /two", func() bool {
		_, _, p := f.snapshot()
		return len(p) >= 2 && p[len(p)-1] == "/two/json"
	})
	_, since, paths := f.snapshot()
	if len(paths) != 2 || since[1] != "" {
		t.Errorf("paths %q since %q: want one connection per topic and no since= carried to the new topic", paths, since)
	}
	cur.Store("garbage")
	waitFor(t, "off state for an unusable URL", func() bool { return state.Load() == NoticeStateOff })
}

func TestListenerServerError(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "nope", 429)
	}))
	defer srv.Close()
	var notices atomic.Int32
	l := fastListener(func() string { return srv.URL + "/t" }, &notices)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go l.Run(ctx)
	waitFor(t, "retries", func() bool { return hits.Load() >= 3 })
	if notices.Load() != 0 {
		t.Errorf("notices = %d, want 0", notices.Load())
	}
}
