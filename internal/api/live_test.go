package api

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/engine"
	"github.com/irisariuan/snake/internal/inspect"
	"github.com/irisariuan/snake/internal/system"
)

// The live viewer's stream: the kept requests, then each change, until the
// page closes.
func TestLiveStream(t *testing.T) {
	if !engine.Available(config.FlagMITM) {
		t.Skip("a version without interception")
	}
	e := engine.New(engine.DefaultPaths(t.TempDir()), &system.Recorder{})
	tok := strings.Repeat("t", 48)
	srv := httptest.NewServer((&Server{E: e, Token: tok}).routes(true))
	defer srv.Close()
	e.Hub().Remote(inspect.Event{ID: 1, Client: "192.168.50.9", Path: "/before"})

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+"/api/mitm/live", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if ct := res.Header.Get("Content-Type"); res.StatusCode != 200 || ct != "text/event-stream" {
		t.Fatalf("%s, %q", res.Status, ct)
	}
	lines := bufio.NewScanner(res.Body)
	next := func() (ev inspect.Event) {
		t.Helper()
		for lines.Scan() {
			if b, ok := strings.CutPrefix(lines.Text(), "data: "); ok {
				if err := json.Unmarshal([]byte(b), &ev); err != nil {
					t.Fatal(err)
				}
				return ev
			}
		}
		t.Fatalf("the stream ended: %v", lines.Err())
		return
	}
	first := next()
	if first.Path != "/before" || first.Client != "192.168.50.9" || first.Done || !e.Hub().Watching() {
		t.Errorf("%+v", first)
	}
	e.Hub().Remote(inspect.Event{ID: 1, Path: "/before", Done: true})
	if ev := next(); ev.ID != first.ID || !ev.Done {
		t.Errorf("%+v", ev)
	}
	cancel()
	for end := time.Now().Add(5 * time.Second); e.Hub().Viewers() != 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the viewer stays after the page closed")
		}
	}
}
