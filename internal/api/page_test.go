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

// The page's texts need no token (a script tag cannot send one) and
// follow the browser's language; everything else still needs it.
func TestLangScript(t *testing.T) {
	s := &Server{Token: "secret"}
	h := s.auth(s.routes(true))
	get := func(path, lang string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("Accept-Language", lang)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}
	for lang, want := range map[string]string{"zh-TW,zh;q=0.9": "zh-Hant", "ja": "ja", "en-GB": "", "fr": ""} {
		rr := get("/lang.js", lang)
		plain, _ := webui.Lang(want)
		if rr.Code != 200 || !bytes.Equal(rr.Body.Bytes(), plain) || (want != "") != (len(plain) > 0) {
			t.Errorf("%s: status %d, %d bytes, want the %d of %q", lang, rr.Code, rr.Body.Len(), len(plain), want)
		}
		if ct := rr.Header().Get("Content-Type"); ct != "text/javascript; charset=utf-8" {
			t.Errorf("%s: Content-Type %q", lang, ct)
		}
	}
	for _, path := range []string{"/lang.js/x", "/api/status"} {
		if rr := get(path, "ja"); rr.Code != 401 {
			t.Errorf("%s without a token: status %d", path, rr.Code)
		}
	}
}
