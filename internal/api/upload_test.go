package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/irisariuan/snake/internal/engine"
	"github.com/irisariuan/snake/internal/system"
	"github.com/irisariuan/snake/internal/update"
)

// Uploading a program to the router needs the token, on every route.
func TestUploadNeedsToken(t *testing.T) {
	dir := t.TempDir()
	s := &Server{E: engine.New(engine.DefaultPaths(dir), &system.Recorder{}), Token: "secret", U: &update.Updater{Bin: filepath.Join(dir, "snake"), Current: "v1.0.0"}}
	h := s.routes(true)
	for _, c := range []string{"POST /api/update/upload", "POST /api/update/upload/sums", "POST /api/update/upload/install?sha256=x&unconfirmed=1", "DELETE /api/update/upload"} {
		method, path, _ := strings.Cut(c, " ")
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(method, path, strings.NewReader("x")))
		if rr.Code != 401 {
			t.Errorf("%s without a token: %d", c, rr.Code)
		}
	}
}

// A refused file is answered after all of it was read, or a browser that is
// still sending sees a broken connection.
func TestUploadRefusalReachesSender(t *testing.T) {
	dir := t.TempDir()
	s := &Server{E: engine.New(engine.DefaultPaths(dir), &system.Recorder{}), U: &update.Updater{Bin: filepath.Join(dir, "snake"), Current: "v1.0.0"}}
	srv := httptest.NewServer(s.routes(false))
	defer srv.Close()
	res, err := http.Post(srv.URL+"/api/update/upload", "application/octet-stream", strings.NewReader(strings.Repeat("no program ", 2<<20)))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 400 {
		t.Fatal(res.Status)
	}
	if _, err := os.Stat(filepath.Join(dir, "snake.new")); err == nil {
		t.Fatal("written to the disk")
	}
}
