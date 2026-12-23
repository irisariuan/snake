package api

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A connection with no request on it is closed after idleTimeout; one that
// is being answered is not.
func TestIdleConnectionsClosed(t *testing.T) {
	old := idleTimeout
	idleTimeout = 300 * time.Millisecond
	defer func() { idleTimeout = old }()

	release := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/quick", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	mux.HandleFunc("/slow", func(w http.ResponseWriter, _ *http.Request) {
		<-release // longer than the idle timeout
		_, _ = io.WriteString(w, "late")
	})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := httpServer("", mux)
	if srv.ReadHeaderTimeout <= 0 || srv.IdleTimeout != idleTimeout {
		t.Fatalf("limits: header %v, idle %v", srv.ReadHeaderTimeout, srv.IdleTimeout)
	}
	go func() { _ = srv.Serve(l) }()
	defer srv.Close()

	get := func(c net.Conn, r *bufio.Reader, path string) string {
		t.Helper()
		if _, err := io.WriteString(c, "GET "+path+" HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(r, nil)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}

	// Answered, then left open: the server closes it.
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := bufio.NewReader(c)
	if got := get(c, r, "/quick"); got != "ok" {
		t.Fatalf("answer %q", got)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := r.ReadByte(); err != io.EOF {
		t.Fatalf("an idle connection was not closed by the server: %v", err)
	}

	// A request that takes longer than the idle timeout is still answered.
	c2, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	time.AfterFunc(3*idleTimeout, func() { close(release) })
	_ = c2.SetReadDeadline(time.Now().Add(5 * time.Second))
	if got := get(c2, bufio.NewReader(c2), "/slow"); got != "late" {
		t.Fatalf("slow answer %q", got)
	}
}

func TestPublishToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "custom_settings.txt")
	if err := os.WriteFile(path, []byte("other_addon 1\nsnake_token old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := PublishToken(path, "new"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "other_addon 1\nsnake_token new\n" {
		t.Errorf("%q", b)
	}
	// Nothing changed: the flash is left alone.
	before, _ := os.Stat(path)
	if err := PublishToken(path, "new"); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.Stat(path); !os.SameFile(before, after) {
		t.Error("the file was written again")
	}
	// What cannot be read is not replaced.
	dir := t.TempDir()
	if err := PublishToken(dir, "new"); err == nil {
		t.Error("no error for settings that cannot be read")
	}
}
