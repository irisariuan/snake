package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNewer(t *testing.T) {
	cases := []struct {
		latest, current string
		want            bool
	}{
		{"v1.2.0", "v1.1.9", true},
		{"v1.10.0", "v1.9.3", true},
		{"v2.0.0", "v1.99.99", true},
		{"v1.2.0", "v1.2.0", false},
		{"v1.2.0", "v1.3.0", false},
		{"v1.2.0", "v1.2.0-3-gabc1234", false}, // built after the tag
		{"v1.2.1", "v1.2.0-3-gabc1234-dirty", true},
		{"v1.2.0", "v1.2.0-rc1", true},
		{"v1.2.0", "dev", false},
		{"v1.2.0", "abc1234", false},
		{"nonsense", "v1.0.0", false},
	}
	for _, c := range cases {
		if got := Newer(c.latest, c.current); got != c.want {
			t.Errorf("Newer(%q, %q) = %v, want %v", c.latest, c.current, got, c.want)
		}
	}
}

func fakeBin(t *testing.T, path, version string) []byte {
	t.Helper()
	b := []byte("#!/bin/sh\necho snake " + version + "\n")
	if err := os.WriteFile(path, b, 0o755); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestInstallAndRollback(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "snake")
	fakeBin(t, bin, "v1.0.0")
	newBin := []byte("#!/bin/sh\necho snake v1.1.0\n")
	sum := sha256.Sum256(newBin)
	corrupt := false

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/o/r/releases/latest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "v1.1.0", "body": "notes", "html_url": "https://example/rel",
				"assets": []map[string]string{
					{"name": Asset(), "browser_download_url": srv.URL + "/dl/bin"},
					{"name": SumsAsset, "browser_download_url": srv.URL + "/dl/sums"},
				},
			})
		case "/dl/bin":
			if corrupt {
				_, _ = w.Write([]byte("garbage"))
				return
			}
			_, _ = w.Write(newBin)
		case "/dl/sums":
			_, _ = w.Write([]byte(hex.EncodeToString(sum[:]) + "  " + Asset() + "\nffff  other\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u := &Updater{Bin: bin, Current: "v1.0.0", Repo: func() string { return "o/r" }, APIBase: srv.URL}
	in, err := u.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !in.Available || in.Latest != "v1.1.0" || !in.Comparable || in.Previous != "" {
		t.Fatalf("check: %+v", in)
	}

	// Left by an update that was cut short.
	for _, s := range []string{".new.tmp", ".tmp"} {
		if err := os.WriteFile(bin+s, []byte("part"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	corrupt = true
	if _, err := u.Install(context.Background()); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("corrupt download should fail the checksum: %v", err)
	}
	if v, _ := BinaryVersion(bin); v != "v1.0.0" {
		t.Fatalf("failed install touched the binary: %s", v)
	}
	corrupt = false

	v, err := u.Install(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if v != "v1.1.0" {
		t.Fatalf("installed %q", v)
	}
	if got, _ := BinaryVersion(bin); got != "v1.1.0" {
		t.Fatalf("binary is %q", got)
	}
	if left, _ := filepath.Glob(bin + "*tmp"); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	if u.PreviousVersion() != "v1.0.0" {
		t.Fatalf("previous = %q", u.PreviousVersion())
	}

	v, err = u.Rollback()
	if err != nil {
		t.Fatal(err)
	}
	if v != "v1.0.0" {
		t.Fatalf("rolled back to %q", v)
	}
	if got, _ := BinaryVersion(bin); got != "v1.0.0" {
		t.Fatalf("binary after rollback is %q", got)
	}
	// Rolling back again undoes the rollback.
	if u.PreviousVersion() != "v1.1.0" {
		t.Fatalf("previous after rollback = %q", u.PreviousVersion())
	}
}

func TestRollbackWithoutPrevious(t *testing.T) {
	dir := t.TempDir()
	u := &Updater{Bin: filepath.Join(dir, "snake")}
	fakeBin(t, u.Bin, "v1.0.0")
	if _, err := u.Rollback(); err == nil {
		t.Fatal("expected an error")
	}
}

// fakeGitHub serves releases v0.8.0 (no binary), v0.9.0, v1.0.0, v1.1.0
// and a draft; each binary prints its version.
func fakeGitHub(t *testing.T) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	rel := func(tag string, withBin bool) map[string]any {
		assets := []map[string]string{{"name": SumsAsset, "browser_download_url": srv.URL + "/dl/" + tag + "/sums"}}
		if withBin {
			assets = append(assets, map[string]string{"name": Asset(), "browser_download_url": srv.URL + "/dl/" + tag + "/bin"})
		}
		return map[string]any{"tag_name": tag, "body": "notes " + tag, "published_at": "2026-01-02T03:04:05Z", "assets": assets}
	}
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case p == "/repos/o/r/releases":
			draft := rel("v2.0.0", true)
			draft["draft"] = true
			_ = json.NewEncoder(w).Encode([]any{rel("v0.9.0", true), draft, rel("v1.1.0", true), rel("v0.8.0", false), rel("v1.0.0", true)})
		case strings.HasPrefix(p, "/repos/o/r/releases/tags/"):
			tag := strings.TrimPrefix(p, "/repos/o/r/releases/tags/")
			if tag != "v0.9.0" && tag != "v1.1.0" && tag != "v1.0.0" {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(rel(tag, true))
		case strings.HasPrefix(p, "/dl/"):
			parts := strings.Split(p, "/") // "", dl, tag, kind
			bin := []byte("#!/bin/sh\necho snake " + parts[2] + "\n")
			if parts[3] == "bin" {
				_, _ = w.Write(bin)
				return
			}
			sum := sha256.Sum256(bin)
			_, _ = w.Write([]byte(hex.EncodeToString(sum[:]) + "  " + Asset() + "\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestReleasesAndInstallVersion(t *testing.T) {
	srv := fakeGitHub(t)
	dir := t.TempDir()
	bin := filepath.Join(dir, "snake")
	fakeBin(t, bin, "v1.1.0")
	fakeBin(t, bin+".prev", "v1.0.0")
	u := &Updater{Bin: bin, Current: "v1.1.0", Repo: func() string { return "o/r" }, APIBase: srv.URL}

	rels, err := u.Releases(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rels {
		s := r.Version
		if r.Running {
			s += " running"
		}
		if r.Previous {
			s += " previous"
		}
		if r.Older {
			s += " older"
		}
		if !r.Installable {
			s += " no-binary"
		}
		got = append(got, s)
	}
	want := "v1.1.0 running|v1.0.0 previous older|v0.9.0 older|v0.8.0 older no-binary"
	if strings.Join(got, "|") != want {
		t.Fatalf("releases\n got %s\nwant %s", strings.Join(got, "|"), want)
	}

	// Two versions back: the running one becomes the rollback copy.
	v, err := u.InstallVersion(context.Background(), "0.9.0")
	if err != nil || v != "v0.9.0" {
		t.Fatalf("installed %q, %v", v, err)
	}
	if got, _ := BinaryVersion(bin); got != "v0.9.0" {
		t.Fatalf("binary is %q", got)
	}
	if u.PreviousVersion() != "v1.1.0" {
		t.Fatalf("previous = %q", u.PreviousVersion())
	}
	for _, bad := range []string{"v3.0.0", "../../etc", "latest"} {
		if _, err := u.InstallVersion(context.Background(), bad); err == nil {
			t.Errorf("installed %q", bad)
		}
	}
	if got, _ := BinaryVersion(bin); got != "v0.9.0" {
		t.Fatalf("failed installs touched the binary: %q", got)
	}
}

func TestExperimentalVersions(t *testing.T) {
	cases := []struct {
		latest, current string
		want            bool
	}{
		{"v1.3.25-exp.2", "v1.3.25-exp.1", true},
		{"v1.3.25-exp.10", "v1.3.25-exp.9", true},
		{"v1.3.25-exp.1", "v1.3.25-exp.1", false},
		{"v1.3.25-exp.1", "v1.3.25-exp.2", false},
		{"v1.3.26-exp.1", "v1.3.25-exp.7", true},
		{"v1.3.25-exp.3", "v1.3.24", true},  // newer than the stable release it was branched after
		{"v1.3.24", "v1.3.25-exp.3", false}, // the latest stable release is older than the experimental build
		{"v1.3.25", "v1.3.25-exp.3", true},
		{"v1.3.25-exp.3", "v1.3.25", false},
		// The experiment line has a major version of its own.
		{"v2.0.0-exp.2", "v2.0.0-exp.1", true},
		{"v2.0.0-exp.1", "v1.3.30", true},
		{"v1.3.30", "v2.0.0-exp.1", false}, // no later 1.x release replaces an experimental 2.0 build
		{"v2.0.0", "v2.0.0-exp.9", true},
	}
	for _, c := range cases {
		if got := Newer(c.latest, c.current); got != c.want {
			t.Errorf("Newer(%q, %q) = %v, want %v", c.latest, c.current, got, c.want)
		}
	}
	for v, want := range map[string]string{"v1.3.25-exp.1": ChannelExperimental, "v1.3.25-exp.1-2-gabc1234": ChannelExperimental,
		"v1.3.25": ChannelStable, "v1.3.25-rc1": ChannelStable, "v1.3.25-3-gabc1234": ChannelStable, "dev": ChannelStable} {
		if got := Channel(v); got != want {
			t.Errorf("Channel(%q) = %q, want %q", v, got, want)
		}
	}
}

// channelServer serves GitHub's two answers: "latest" is the newest
// release that is not a pre-release (GitHub's rule), the list has all.
func channelServer(t *testing.T, hits *[]string) *httptest.Server {
	t.Helper()
	rel := func(tag string, pre bool) map[string]any {
		return map[string]any{"tag_name": tag, "prerelease": pre, "assets": []map[string]any{
			{"name": Asset(), "browser_download_url": "http://x/bin"}, {"name": SumsAsset, "browser_download_url": "http://x/sums"}}}
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*hits = append(*hits, r.URL.Path)
		switch r.URL.Path {
		case "/repos/o/r/releases/latest":
			_ = json.NewEncoder(w).Encode(rel("v1.3.24", false))
		case "/repos/o/r/releases":
			_ = json.NewEncoder(w).Encode([]map[string]any{rel("v1.3.25-exp.2", true), rel("v1.3.25-rc1", true), rel("v1.3.25-exp.1", true), rel("v1.3.24", false), rel("v1.3.23", false)})
		default:
			http.NotFound(w, r)
		}
	}))
}

// A stable version is never offered an experimental build, and does not
// even look at the list of releases.
func TestStableChannelIgnoresExperimentalBuilds(t *testing.T) {
	var hits []string
	srv := channelServer(t, &hits)
	defer srv.Close()
	for _, cur := range []string{"v1.3.23", "v1.3.24"} {
		hits = nil
		u := &Updater{Current: cur, Repo: func() string { return "o/r" }, APIBase: srv.URL}
		in, err := u.Check(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if in.Channel != ChannelStable || in.Latest != "v1.3.24" || in.Available != (cur == "v1.3.23") || in.Stable != "" {
			t.Fatalf("%s: %+v", cur, in)
		}
		if len(hits) != 1 || hits[0] != "/repos/o/r/releases/latest" {
			t.Fatalf("%s asked %v", cur, hits)
		}
	}
}

// An experimental build follows newer experimental builds, and is not
// moved to a stable release by itself.
func TestExperimentalChannelFollowsExperimentalBuilds(t *testing.T) {
	var hits []string
	srv := channelServer(t, &hits)
	defer srv.Close()
	u := &Updater{Current: "v1.3.25-exp.1", Repo: func() string { return "o/r" }, APIBase: srv.URL}
	in, err := u.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if in.Channel != ChannelExperimental || in.Latest != "v1.3.25-exp.2" || !in.Available || in.Stable != "v1.3.24" {
		t.Fatalf("%+v", in)
	}
	u = &Updater{Current: "v1.3.25-exp.2", Repo: func() string { return "o/r" }, APIBase: srv.URL}
	if in, err = u.Check(context.Background()); err != nil || in.Available || in.Latest != "v1.3.25-exp.2" {
		t.Fatalf("%+v %v", in, err)
	}
	// Leaving the channel for the latest stable release keeps automatic
	// updates on; going back further turns them off, as for any downgrade.
	if u.Pins("v1.3.24") || !u.Pins("v1.3.23") || !u.Pins("v1.3.25-exp.1") {
		t.Fatalf("Pins: latest stable %v, older stable %v, older experimental %v", u.Pins("v1.3.24"), u.Pins("v1.3.23"), u.Pins("v1.3.25-exp.1"))
	}
	st := &Updater{Current: "v1.3.24", Repo: func() string { return "o/r" }, APIBase: srv.URL}
	if st.Pins("v1.3.25-exp.2") || !st.Pins("v1.3.23") {
		t.Fatal("Pins on the stable channel")
	}
	rels, err := u.Releases(context.Background())
	if err != nil || len(rels) != 5 || !rels[0].Experimental || rels[0].Version != "v1.3.25-exp.2" || rels[1].Experimental != (rels[1].Version != "v1.3.25-rc1") {
		t.Fatalf("releases %+v %v", rels, err)
	}
}

// The newest experimental build is found although GitHub lists it after
// the first hundred releases (its list is not in version order).
func TestReleaseListIsReadPastTheFirstPage(t *testing.T) {
	var tags []string
	for i := 1; i <= 230; i++ {
		tags = append(tags, fmt.Sprintf("v1.0.%d", i))
	}
	tags = append(tags, "v2.0.0-exp.10") // last entry of the third page
	var queries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/o/r/releases/latest":
			_ = json.NewEncoder(w).Encode(map[string]any{"tag_name": "v1.0.230"})
		case "/repos/o/r/releases":
			queries = append(queries, r.URL.RawQuery)
			per, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
			page, _ := strconv.Atoi(r.URL.Query().Get("page"))
			if per != 100 || page < 1 {
				t.Errorf("query %q", r.URL.RawQuery)
			}
			out := []map[string]any{}
			for i := (page - 1) * per; i < page*per && i < len(tags); i++ {
				out = append(out, map[string]any{"tag_name": tags[i], "prerelease": Experimental(tags[i])})
			}
			_ = json.NewEncoder(w).Encode(out)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	u := &Updater{Current: "v2.0.0-exp.9", Repo: func() string { return "o/r" }, APIBase: srv.URL}
	in, err := u.Check(context.Background())
	if err != nil || in.Latest != "v2.0.0-exp.10" || !in.Available {
		t.Fatalf("%+v %v", in, err)
	}
	if got := strings.Join(queries, " "); got != "per_page=100&page=1 per_page=100&page=2 per_page=100&page=3" {
		t.Fatalf("requests: %s", got)
	}
	rels, err := u.Releases(context.Background())
	if err != nil || len(rels) != 231 || rels[0].Version != "v2.0.0-exp.10" {
		t.Fatalf("%d releases, first %+v, %v", len(rels), rels[0], err)
	}
}

// When the release the experimental builds were heading for is out, a
// router on an experimental build moves on to it and is on the stable
// channel from then on.
func TestExperimentalChannelMovesToItsRelease(t *testing.T) {
	latest := "v1.3.22"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rel := func(tag string) map[string]any {
			return map[string]any{"tag_name": tag, "prerelease": Experimental(tag)}
		}
		switch r.URL.Path {
		case "/repos/o/r/releases/latest":
			_ = json.NewEncoder(w).Encode(rel(latest))
		case "/repos/o/r/releases":
			if r.URL.Query().Get("page") > "1" {
				_ = json.NewEncoder(w).Encode([]any{})
				return
			}
			_ = json.NewEncoder(w).Encode([]map[string]any{rel("v2.0.0-exp.9"), rel("v2.0.0-exp.16"), rel("v2.0.0-exp.15"), rel(latest), rel("v1.3.21")})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	check := func(cur string) Info {
		t.Helper()
		u := &Updater{Current: cur, Repo: func() string { return "o/r" }, APIBase: srv.URL}
		in, err := u.Check(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return in
	}
	// Before the release: experimental builds only, the older stable release is not installed.
	if in := check("v2.0.0-exp.15"); in.Latest != "v2.0.0-exp.16" || !in.Available || in.Stable != "v1.3.22" {
		t.Fatalf("before the release: %+v", in)
	}
	if in := check("v2.0.0-exp.16"); in.Latest != "v2.0.0-exp.16" || in.Available {
		t.Fatalf("on the newest build before the release: %+v", in)
	}
	// The release is out.
	latest = "v2.0.0"
	for _, cur := range []string{"v2.0.0-exp.15", "v2.0.0-exp.16"} {
		if in := check(cur); in.Latest != "v2.0.0" || !in.Available || in.Channel != ChannelExperimental {
			t.Fatalf("%s after the release: %+v", cur, in)
		}
	}
	if in := check("v2.0.0"); in.Latest != "v2.0.0" || in.Available || in.Channel != ChannelStable {
		t.Fatalf("on the release: %+v", in)
	}
	// A later patch release does not pull back a router on a newer experimental line.
	latest = "v2.0.1"
	if in := check("v2.1.0-exp.1"); in.Latest == "v2.0.1" {
		t.Fatalf("an experimental build of the next version went back to %s", in.Latest)
	}
}

// An install reports where it is: the step, the version and the bytes of
// the download, readable while it runs.
func TestInstallProgress(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "snake")
	fakeBin(t, bin, "v1.0.0")
	newBin := []byte("#!/bin/sh\necho snake v1.1.0\n#" + strings.Repeat("x", 64<<10) + "\n")
	sum := sha256.Sum256(newBin)
	half := make(chan struct{}) // closed when half the binary is sent
	goOn := make(chan struct{}) // closed to send the rest
	corrupt := false

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/o/r/releases/latest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "v1.1.0",
				"assets": []map[string]string{
					{"name": Asset(), "browser_download_url": srv.URL + "/dl/bin"},
					{"name": SumsAsset, "browser_download_url": srv.URL + "/dl/sums"},
				},
			})
		case "/dl/bin":
			if corrupt {
				_, _ = w.Write([]byte("garbage"))
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(newBin)))
			_, _ = w.Write(newBin[:len(newBin)/2])
			w.(http.Flusher).Flush()
			close(half)
			<-goOn
			_, _ = w.Write(newBin[len(newBin)/2:])
		case "/dl/sums":
			_, _ = w.Write([]byte(hex.EncodeToString(sum[:]) + "  " + Asset() + "\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u := &Updater{Bin: bin, Current: "v1.0.0", Repo: func() string { return "o/r" }, APIBase: srv.URL}
	if u.Progress() != nil || u.Info().Progress != nil {
		t.Fatal("progress before any install")
	}
	type result struct {
		v   string
		err error
	}
	done := make(chan result, 1)
	go func() {
		v, err := u.Install(context.Background())
		done <- result{v, err}
	}()
	<-half
	// The bytes sent so far arrive shortly after the server flushed them.
	var p *Progress
	for i := 0; i < 200; i++ {
		if p = u.Progress(); p != nil && p.Step == StepDownloading && p.Done >= int64(len(newBin)/2) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if p == nil || p.Step != StepDownloading || p.Version != "v1.1.0" || p.Total != int64(len(newBin)) || p.Done != int64(len(newBin)/2) || p.Rollback {
		t.Fatalf("half-way progress: %+v", p)
	}
	if in := u.Info(); !in.Busy || in.Progress == nil || in.Progress.Step != StepDownloading {
		t.Fatalf("info while downloading: %+v", in)
	}
	if _, err := u.Rollback(); err == nil {
		t.Fatal("a second install must be refused while one runs")
	}
	if p := u.Progress(); p == nil || p.Step != StepDownloading {
		t.Fatalf("the refused install changed the progress: %+v", p)
	}
	close(goOn)
	if r := <-done; r.err != nil || r.v != "v1.1.0" {
		t.Fatalf("install: %+v", r)
	}
	// In place: the progress stays for the page until the daemon restarts.
	if p := u.Progress(); p == nil || p.Step != StepRestarting || p.Version != "v1.1.0" || p.Done != p.Total {
		t.Fatalf("after install: %+v", p)
	}
	if u.Info().Busy {
		t.Fatal("still busy after the install")
	}
	// The restart could not be started: nothing is running any more.
	u.ClearProgress()
	if u.Progress() != nil {
		t.Fatal("progress not cleared")
	}

	// A failed install leaves no progress behind.
	corrupt = true
	if _, err := u.Install(context.Background()); err == nil {
		t.Fatal("corrupt download installed")
	}
	if p := u.Progress(); p != nil {
		t.Fatalf("progress after a failed install: %+v", p)
	}

	// A rollback has no download.
	if v, err := u.Rollback(); err != nil || v != "v1.0.0" {
		t.Fatalf("rollback: %v %v", v, err)
	}
	if p := u.Progress(); p == nil || p.Step != StepRestarting || !p.Rollback || p.Version != "v1.0.0" || p.Total != 0 {
		t.Fatalf("after rollback: %+v", p)
	}
}

// limitedGitHub refuses every API question the way GitHub does when a
// network has used up its questions, and serves tags and files. v9.0.0-exp.1
// and v9.0.0 have a tag but no release (their build still runs).
func limitedGitHub(t *testing.T, api *int, header map[string]string, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		tag, file, isFile := strings.Cut(strings.TrimPrefix(p, "/o/r/releases/download/"), "/")
		switch {
		case strings.HasPrefix(p, "/repos/"):
			*api++
			for k, v := range header {
				w.Header().Set(k, v)
			}
			w.WriteHeader(403)
			_, _ = w.Write([]byte(body))
		case p == "/o/r.git/info/refs" && r.URL.Query().Get("service") == "git-upload-pack":
			for _, ref := range []string{"heads/v3.0.0", "tags/v2.0.0-exp.9", "tags/v2.0.0-exp.10", "tags/v2.0.0-exp.10^{}", "tags/v9.0.0-exp.1", "tags/v9.0.0", "tags/v1.3.0", "tags/v1.3.1", "tags/v1.4.0-rc1", "tags/other"} {
				_, _ = fmt.Fprintf(w, "0045%040d refs/%s\n", 1, ref)
			}
		case p == "/o/r/releases/latest": // v1.3.1 was withdrawn
			http.Redirect(w, r, "/o/r/releases/tag/v1.3.0", http.StatusFound)
		case isFile && strings.HasPrefix(p, "/o/r/releases/download/") && !strings.HasPrefix(tag, "v9"):
			bin := []byte("#!/bin/sh\necho snake " + tag + "\n")
			if file == Asset() {
				_, _ = w.Write(bin)
				return
			}
			sum := sha256.Sum256(bin)
			_, _ = w.Write([]byte(hex.EncodeToString(sum[:]) + "  " + Asset() + "\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Updates go on while GitHub's API refuses this network, and the API is
// not asked again meanwhile.
func TestUpdatesWithoutTheAPI(t *testing.T) {
	ctx := context.Background()
	api := 0
	srv := limitedGitHub(t, &api, map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": strconv.FormatInt(time.Now().Add(20*time.Minute).Unix(), 10)}, "")
	newU := func(cur string) *Updater {
		api = 0
		bin := filepath.Join(t.TempDir(), "snake")
		fakeBin(t, bin, cur)
		return &Updater{Bin: bin, Current: cur, Repo: func() string { return "o/r" }, APIBase: srv.URL, WebBase: srv.URL}
	}
	u := newU("v2.0.0-exp.9")
	in, err := u.Check(ctx)
	if err != nil || in.Latest != "v2.0.0-exp.10" || !in.Available || in.Stable != "v1.3.0" || in.Error != "" {
		t.Fatalf("check: %+v %v", in, err)
	}
	rels, err := u.Releases(ctx)
	if err != nil || len(rels) != 5 || rels[0].Version != "v2.0.0-exp.10" || !rels[0].Experimental || !rels[0].Installable {
		t.Fatalf("releases: %+v %v", rels, err)
	}
	if b, _ := json.Marshal(rels[0]); strings.Contains(string(b), "published") {
		t.Errorf("a date that is not known is sent: %s", b)
	}
	if _, err := u.InstallVersion(ctx, "v9.0.0-exp.1"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("installed a tag without a release: %v", err)
	}
	if v, err := u.InstallVersion(ctx, "v2.0.0-exp.10"); err != nil || v != "v2.0.0-exp.10" {
		t.Fatalf("install version: %q %v", v, err)
	}
	if v, err := u.Install(ctx); err != nil || v != "v2.0.0-exp.10" {
		t.Fatalf("install: %q %v", v, err)
	}
	if api != 1 {
		t.Errorf("the API was asked %d times", api)
	}
	if in, err := newU("v1.2.0").Check(ctx); err != nil || in.Latest != "v1.3.0" || !in.Available {
		t.Fatalf("stable: %+v %v", in, err)
	}

	// The tags cannot be read either: the reason is the limit.
	u = newU("v1.2.0")
	u.WebBase = srv.URL + "/none"
	if _, err := u.Check(ctx); err == nil || !strings.Contains(err.Error(), "Try again in 20 min.") {
		t.Errorf("error: %v", err)
	}
}

// A refusal that is not about a limit is got around too, and a kept
// release without its files does not stop an install.
func TestUpdatesWhenTheAPIIsBlocked(t *testing.T) {
	api := 0
	srv := limitedGitHub(t, &api, nil, "blocked")
	bin := filepath.Join(t.TempDir(), "snake")
	fakeBin(t, bin, "v2.0.0-exp.9")
	u := &Updater{Bin: bin, Current: "v2.0.0-exp.9", Repo: func() string { return "o/r" }, APIBase: srv.URL, WebBase: srv.URL}
	u.rels, u.relsRepo = []release{{TagName: "v2.0.0-exp.10", Prerelease: true}}, "o/r"
	if v, err := u.Install(context.Background()); err != nil || v != "v2.0.0-exp.10" {
		t.Fatalf("install: %q %v", v, err)
	}
	u = &Updater{Current: "v1.2.0", Repo: func() string { return "o/r" }, APIBase: srv.URL, WebBase: srv.URL + "/none"}
	for range 2 { // the second time without asking the API again
		if _, err := u.Check(context.Background()); err == nil || !strings.Contains(err.Error(), "GitHub returned 403 Forbidden") {
			t.Errorf("error: %v", err)
		}
	}
}

func TestLimitWait(t *testing.T) {
	// The router's clock does not matter, only GitHub's.
	date := time.Date(2020, 1, 1, 12, 0, 0, 0, time.UTC)
	reset := strconv.FormatInt(date.Add(10*time.Minute).Unix(), 10)
	for _, c := range []struct {
		status int
		header map[string]string
		body   string
		want   time.Duration
	}{
		{403, map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": reset}, "", 10 * time.Minute},
		{429, map[string]string{"Retry-After": "120"}, "", 2 * time.Minute},
		{403, map[string]string{"Retry-After": "999999999999"}, "", time.Hour},
		{403, map[string]string{"X-RateLimit-Remaining": "7", "X-RateLimit-Reset": reset}, "You have exceeded a secondary rate limit", time.Minute},
		{429, nil, "", time.Minute},
		{403, map[string]string{"X-RateLimit-Remaining": "7", "X-RateLimit-Reset": reset}, "blocked", time.Minute},
		{500, map[string]string{"Retry-After": "120"}, "", 0},
	} {
		r := &http.Response{StatusCode: c.status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(c.body))}
		r.Header.Set("Date", date.Format(http.TimeFormat))
		for k, v := range c.header {
			r.Header.Set(k, v)
		}
		if got, limit := limitWait(r); got != c.want || limit != (c.want > 0 && c.body != "blocked") {
			t.Errorf("%+v: %v %v", c, got, limit)
		}
	}
}

// Many builds without a release are no reason to leave the experimental
// channel.
func TestManyUnpublishedBuildsKeepTheChannel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/o/r.git/info/refs":
			_, _ = w.Write([]byte("x refs/tags/v2.1.0\nx refs/tags/v2.1.0-exp.30\n"))
			for i := 1; i <= 7; i++ {
				_, _ = fmt.Fprintf(w, "x refs/tags/v2.2.0-exp.%d\n", i)
			}
		case "/o/r/releases/latest":
			http.Redirect(w, r, "/o/r/releases/tag/v2.1.0", http.StatusFound)
		default:
			if strings.HasPrefix(r.URL.Path, "/repos/") {
				w.WriteHeader(429)
				return
			}
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	u := &Updater{Current: "v2.1.0-exp.30", Repo: func() string { return "o/r" }, APIBase: srv.URL, WebBase: srv.URL}
	if in, err := u.Check(context.Background()); !isLimit(err) || in.Available {
		t.Fatalf("%+v %v", in, err)
	}
}

// On the experimental channel one list answers the check and the page.
func TestOneListServesTheWholeUpdate(t *testing.T) {
	var hits []string
	srv := channelServer(t, &hits)
	defer srv.Close()
	u := &Updater{Current: "v1.3.25-exp.1", Repo: func() string { return "o/r" }, APIBase: srv.URL}
	if _, err := u.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := u.Releases(context.Background()); err != nil {
		t.Fatal(err)
	}
	if strings.Join(hits, " ") != "/repos/o/r/releases/latest /repos/o/r/releases" {
		t.Errorf("asked %v", hits)
	}
}
