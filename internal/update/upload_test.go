package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A release file for these tests is this test program with a version at
// its end: run with "version" it answers with that, as snake does.
func init() {
	if len(os.Args) != 2 || os.Args[1] != "version" {
		return
	}
	self, _ := os.Executable()
	b, _ := os.ReadFile(self)
	v, err := markedVersion(b)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	if bytes.HasSuffix(b, []byte("LIES")) {
		v = "v9.9.9"
	}
	fmt.Println("snake", v)
	os.Exit(0)
}

func mark(v string) []byte { return []byte("snake-release:" + v + ":end") }

func releaseFile(t *testing.T, v string) []byte {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	return append(b, mark(v)...)
}

func sumsOf(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:]) + "  " + Asset() + "\n"
}

// uploader is an updater running v1.1.0 whose GitHub answers with sums, or
// with the status when that is not 200.
func uploader(t *testing.T, status *int, sums *string) *Updater {
	t.Helper()
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/o/r/releases/download/v") || !strings.HasSuffix(r.URL.Path, "/"+SumsAsset) {
			t.Errorf("asked for %s", r.URL.Path)
		}
		w.WriteHeader(*status)
		_, _ = io.WriteString(w, *sums)
	}))
	t.Cleanup(gh.Close)
	bin := filepath.Join(t.TempDir(), "snake")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho snake v1.1.0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return &Updater{Bin: bin, Current: "v1.1.0", Repo: func() string { return "o/r" }, WebBase: gh.URL}
}

func send(u *Updater, b []byte) (Uploaded, error) {
	return u.Upload(context.Background(), bytes.NewReader(b), int64(len(b)))
}

func installed(t *testing.T, u *Updater, want string) {
	t.Helper()
	if v, err := BinaryVersion(u.Bin); err != nil || v != want {
		t.Fatalf("installed: %q %v, want %s", v, err, want)
	}
}

func TestUploadConfirmedByGitHub(t *testing.T) {
	bin := releaseFile(t, "v1.2.0")
	status, sums := 200, sumsOf(bin)
	u := uploader(t, &status, &sums)
	in, err := send(u, bin)
	if err != nil {
		t.Fatal(err)
	}
	if !in.Confirmed || in.Version != "v1.2.0" || in.Older || in.Pins || in.Experimental {
		t.Fatalf("%+v", in)
	}
	if _, err := u.InstallUploaded(strings.Repeat("0", 64), true); err == nil {
		t.Fatal("installed a file other than the one shown")
	}
	installed(t, u, "v1.1.0")
	done, err := u.InstallUploaded(in.SHA256, false)
	if err != nil || done.Version != "v1.2.0" || !done.Confirmed {
		t.Fatal(done, err)
	}
	installed(t, u, "v1.2.0")
	if p := u.Progress(); p == nil || !p.Upload || p.Step != StepRestarting {
		t.Fatalf("progress %+v", p)
	}
	if u.PreviousVersion() != "v1.1.0" {
		t.Fatal("no rollback copy")
	}
	if _, err := u.InstallUploaded(in.SHA256, false); err == nil {
		t.Fatal("the file is still held")
	}
}

func TestUploadOlderPins(t *testing.T) {
	bin := releaseFile(t, "v1.0.0")
	status, sums := 200, sumsOf(bin)
	in, err := send(uploader(t, &status, &sums), bin)
	if err != nil || !in.Older || !in.Pins {
		t.Fatalf("%+v %v", in, err)
	}
}

// Files that are refused before anything of them runs, and are not kept.
func TestUploadRefused(t *testing.T) {
	good := releaseFile(t, "v1.2.0")
	changed := bytes.Clone(good)
	changed[len(changed)/2] ^= 1
	other := bytes.Clone(good)
	other[18], other[19] = 8, 0 // MIPS
	for name, c := range map[string]struct {
		file   []byte
		status int
		want   string
	}{
		"changed":       {changed, 200, "damaged or was changed"},
		"never public":  {good, 404, "has not published"},
		"script":        {append([]byte("#!/bin/sh\n# a script that is long enough\n"), mark("v1.2.0")...), 200, "not a Snake release file"},
		"short":         {[]byte("hi"), 200, "not a Snake release file"},
		"empty":         {nil, 200, "empty"},
		"other CPU":     {other, 200, "another processor"},
		"no version":    {good[:len(good)-1], 200, "does not say"},
		"two versions":  {append(bytes.Clone(good), mark("v1.3.0")...), 200, "two versions"},
		"running":       {append(bytes.Clone(good[:len(good)-len(mark("v1.2.0"))]), mark("v1.1.0")...), 200, "is running already"},
		"path as a tag": {append(bytes.Clone(good[:len(good)-len(mark("v1.2.0"))]), mark("v1.2.0/../x")...), 200, "does not say"},
	} {
		t.Run(name, func(t *testing.T) {
			sums := sumsOf(good)
			u := uploader(t, &c.status, &sums)
			if _, err := send(u, c.file); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want %q", err, c.want)
			}
			if u.up.bin != nil {
				t.Fatal("a refused file is kept")
			}
			installed(t, u, "v1.1.0")
		})
	}
	status, sums := 200, sumsOf(good)
	u := uploader(t, &status, &sums)
	if _, err := u.Upload(context.Background(), bytes.NewReader(good[:1000]), int64(len(good))); err == nil || !strings.Contains(err.Error(), "cut off") {
		t.Fatalf("cut off: %v", err)
	}
	if _, err := u.Upload(context.Background(), bytes.NewReader(good), MaxUpload+1); err == nil {
		t.Fatal("too large a file taken")
	}
	// None of them blocks the next one.
	if _, err := send(u, good); err != nil {
		t.Fatal(err)
	}
}

func TestUploadWithoutGitHub(t *testing.T) {
	bin := releaseFile(t, "v1.2.0")
	status, sums := 403, ""
	u := uploader(t, &status, &sums)
	in, err := send(u, bin)
	if err != nil || in.Confirmed || in.Reason != "GitHub returned 403 Forbidden" {
		t.Fatalf("%+v %v", in, err)
	}
	if _, err := u.InstallUploaded(in.SHA256, true); err == nil {
		t.Fatal("installed without any checksum")
	}
	// A file that is no SHA256SUMS changes nothing.
	if _, err := u.AddSums(context.Background(), "hello"); err == nil || !strings.Contains(err.Error(), "no checksum") {
		t.Fatal(err)
	}
	in, err = u.AddSums(context.Background(), sumsOf(bin))
	if err != nil || !in.Whole || in.Confirmed {
		t.Fatalf("%+v %v", in, err)
	}
	if _, err := u.InstallUploaded(in.SHA256, false); err == nil {
		t.Fatal("installed an unconfirmed file without the user's word")
	}
	installed(t, u, "v1.1.0")
	if _, err := u.InstallUploaded(in.SHA256, true); err != nil {
		t.Fatal(err)
	}
	installed(t, u, "v1.2.0")

	// The checksums of another file: refused and forgotten.
	if in, err = send(u, bin); err != nil {
		t.Fatal(err)
	}
	if _, err := u.AddSums(context.Background(), sumsOf([]byte("x"))); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatal(err)
	}
	if _, err := u.InstallUploaded(in.SHA256, true); err == nil {
		t.Fatal("a refused file is kept")
	}

	// GitHub answers again when the checksums come, and knows another file.
	if _, err = send(u, bin); err != nil {
		t.Fatal(err)
	}
	status, sums = 200, sumsOf([]byte("x"))
	if _, err := u.AddSums(context.Background(), sumsOf(bin)); err == nil || !strings.Contains(err.Error(), "damaged or was changed") {
		t.Fatal(err)
	}
}

// A file that runs as another version than it says is taken out again.
func TestUploadRunsAsOther(t *testing.T) {
	bin := append(releaseFile(t, "v1.2.0"), "LIES"...)
	status, sums := 200, sumsOf(bin)
	u := uploader(t, &status, &sums)
	in, err := send(u, bin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := u.InstallUploaded(in.SHA256, false); err == nil || !strings.Contains(err.Error(), "runs as v9.9.9") {
		t.Fatal(err)
	}
	installed(t, u, "v1.1.0")
	if _, err := os.Stat(u.Bin + ".new"); err == nil {
		t.Fatal(".new left behind")
	}
	if u.Progress() != nil {
		t.Fatal("progress left behind")
	}
	if u.up.bin != nil {
		t.Fatal("the file is still held")
	}
}

// The browser went away while GitHub was asked: the file is not kept.
func TestUploadAbandoned(t *testing.T) {
	bin := releaseFile(t, "v1.2.0-my-fork.1")
	status, sums := 200, sumsOf(bin)
	u := uploader(t, &status, &sums)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := u.Upload(ctx, bytes.NewReader(bin), int64(len(bin))); err == nil || u.up.bin != nil {
		t.Fatalf("kept: %v", err)
	}
	if in, err := send(u, bin); err != nil || in.Version != "v1.2.0-my-fork.1" {
		t.Fatalf("%+v %v", in, err)
	}
}

func TestUploadOneAtATime(t *testing.T) {
	bin := releaseFile(t, "v1.2.0")
	status, sums := 200, sumsOf(bin)
	u := uploader(t, &status, &sums)
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		_, err := u.Upload(context.Background(), pr, int64(len(bin)))
		done <- err
	}()
	_, _ = pw.Write(bin[:100]) // the first one is under way
	if _, err := send(u, bin); err != ErrUploadRunning {
		t.Fatal(err)
	}
	pw.Close()
	if err := <-done; err == nil {
		t.Fatal("a cut upload was taken")
	}
	if _, err := send(u, bin); err != nil {
		t.Fatal(err)
	}
}
