package api

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http/httptest"
	"testing"

	"github.com/irisariuan/snake/internal/webui"
)

// The standalone page is sent compressed to a browser that accepts gzip,
// and as it is to one that does not.
func TestStandalonePageGzip(t *testing.T) {
	h := (&Server{}).Handler()
	for _, tc := range []struct {
		accept string
		gz     bool
	}{{"gzip, deflate, br", true}, {"br;q=1.0, GZIP;q=0.5", true}, {"", false}, {"identity", false}, {"gzip;q=0, identity", false}} {
		req := httptest.NewRequest("GET", "/", nil)
		if tc.accept != "" {
			req.Header.Set("Accept-Encoding", tc.accept)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != 200 || rr.Header().Get("Vary") != "Accept-Encoding" {
			t.Fatalf("%q: status %d, Vary %q", tc.accept, rr.Code, rr.Header().Get("Vary"))
		}
		body := rr.Body.Bytes()
		if got := rr.Header().Get("Content-Encoding") == "gzip"; got != tc.gz {
			t.Fatalf("%q: gzip %v, want %v", tc.accept, got, tc.gz)
		}
		if tc.gz {
			zr, err := gzip.NewReader(bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			if body, err = io.ReadAll(zr); err != nil {
				t.Fatal(err)
			}
		}
		if !bytes.Equal(body, webui.Standalone()) {
			t.Errorf("%q: page differs from the built one (%d bytes, want %d)", tc.accept, len(body), len(webui.Standalone()))
		}
	}
}
