package asn

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type failTransport struct{ calls int }

func (f *failTransport) RoundTrip(*http.Request) (*http.Response, error) {
	f.calls++
	return nil, errors.New("no network in this test")
}

// Cached never asks the network: Apply reads prefixes with it while it
// holds the apply lock.
func TestCachedNeverFetches(t *testing.T) {
	tr := &failTransport{}
	c := &Cache{Dir: t.TempDir(), MaxAge: time.Hour, Client: &http.Client{Transport: tr}}
	if p := c.Cached(64500); p != nil {
		t.Fatalf("no cache file: got %v", p)
	}
	old := `{"fetched":"2001-01-01T00:00:00Z","prefixes":["192.0.2.0/24","2001:db8::/32"]}`
	if err := os.WriteFile(filepath.Join(c.Dir, "AS64500.json"), []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	if p := c.Cached(64500); len(p) != 2 || p[0] != "192.0.2.0/24" {
		t.Fatalf("stale cache not returned: %v", p)
	}
	if tr.calls != 0 {
		t.Fatalf("Cached made %d network requests", tr.calls)
	}
}
