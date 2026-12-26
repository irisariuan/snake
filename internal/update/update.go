// Package update checks GitHub releases for a newer snake, installs it and
// rolls back to the previous binary.
//
// Release layout (built by .github/workflows/release.yml): a tag vX.Y.Z with
// assets snake-arm64, snake-armv7 and SHA256SUMS.
package update

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake/internal/site"
	"github.com/irisariuan/snake/internal/system"
)

// DefaultRepo is where releases are published.
const DefaultRepo = "irisariuan/snake"

// SumsAsset is the checksum file published with every release.
const SumsAsset = "SHA256SUMS"

// Info is the result of an update check.
type Info struct {
	Current    string    `json:"current"`
	Latest     string    `json:"latest,omitempty"`
	Available  bool      `json:"available"`  // Latest is newer than Current
	Comparable bool      `json:"comparable"` // Current is a release version (not a dev build)
	Notes      string    `json:"notes,omitempty"`
	URL        string    `json:"url,omitempty"`
	Published  time.Time `json:"published,omitzero"`
	Asset      string    `json:"asset"`
	CheckedAt  time.Time `json:"checked_at,omitempty"`
	Error      string    `json:"error,omitempty"`
	Previous   string    `json:"previous,omitempty"` // version a rollback would restore
	Busy       bool      `json:"busy"`
	// Progress is the update, version change or rollback that is running,
	// or that has put a binary in place and waits for the restart. Nil
	// when nothing runs.
	Progress *Progress `json:"progress,omitempty"`
	// Notices is the state of the release notice subscription (off,
	// connecting, connected); empty when nothing listens (the CLI).
	Notices string `json:"notices,omitempty"`
	// Channel is "experimental" when the running version is a build from
	// the experiment branch (vX.Y.Z-exp.N), otherwise "stable". On the
	// experimental channel Latest is the newest experimental build, and
	// Stable is the latest stable release. It is installed by itself only
	// when it is newer than every experimental build (the release they
	// were heading for); before that the user leaves the channel by
	// picking a stable release.
	Channel string `json:"channel"`
	Stable  string `json:"stable,omitempty"`
}

// Channels.
const (
	ChannelStable       = "stable"
	ChannelExperimental = "experimental"
)

// Channel returns the release channel a version belongs to.
func Channel(v string) string {
	if pv, ok := parseVersion(v); ok && pv.exp > 0 {
		return ChannelExperimental
	}
	return ChannelStable
}

// Pins reports whether installing a version on purpose should turn
// automatic updates off: it is older than the running one, so the next
// check would replace it again. Leaving the experimental channel for the
// latest stable release is not such a case (stable versions are numbered
// below the experimental builds made after them, and nothing newer than
// the latest stable release would be installed over it).
func (u *Updater) Pins(installed string) bool {
	if !Newer(u.Current, installed) {
		return false
	}
	if Channel(u.Current) == ChannelExperimental && Channel(installed) == ChannelStable {
		u.imu.Lock()
		stable := u.info.Stable
		u.imu.Unlock()
		if stable != "" && !Newer(stable, installed) {
			return false
		}
	}
	return true
}

// Experimental reports whether a release tag is an experimental build.
func Experimental(tag string) bool { return Channel(tag) == ChannelExperimental }

type release struct {
	TagName     string    `json:"tag_name"`
	Body        string    `json:"body"`
	HTMLURL     string    `json:"html_url"`
	PublishedAt time.Time `json:"published_at"`
	Draft       bool      `json:"draft"`
	Prerelease  bool      `json:"prerelease"`
	Assets      []asset   `json:"assets"`
}

type asset struct {
	Name string `json:"name"`
	URL  string `json:"browser_download_url"`
}

// Steps of an install, in order. A rollback only has StepInstalling and
// StepRestarting.
const (
	StepChecking    = "checking"    // asking GitHub for the release
	StepDownloading = "downloading" // Done of Total bytes of the binary
	StepVerifying   = "verifying"   // checksum, and a run of the new binary
	StepInstalling  = "installing"  // swapping the binaries
	StepRestarting  = "restarting"  // in place; the daemon restarts
)

// Progress is where a running install is.
type Progress struct {
	Step    string `json:"step"`
	Version string `json:"version,omitempty"` // version being installed, once known
	Done    int64  `json:"done"`              // bytes of the binary received
	Total   int64  `json:"total,omitempty"`   // its size; 0 while unknown
	// Rollback: the previous binary is being put back, nothing is
	// downloaded.
	Rollback bool `json:"rollback,omitempty"`
	// Upload: the binary was uploaded, nothing is downloaded.
	Upload  bool      `json:"upload,omitempty"`
	Started time.Time `json:"started"`
}

// Updater manages the installed binary at Bin; Bin+".prev" is the rollback
// copy.
type Updater struct {
	Bin string // installed binary, e.g. /jffs/addons/snake/snake
	// OnDrive: Bin is on a USB drive (package site).
	OnDrive bool
	Current string        // running version
	Repo    func() string // owner/name, read at check time (config can change)
	APIBase string        // default https://api.github.com
	WebBase string        // default https://github.com
	Client  *http.Client

	mu   sync.Mutex // serialises install/rollback
	imu  sync.Mutex
	info Info
	rel  *release
	busy bool
	prog *Progress

	up uploads // the uploaded binary that waits (upload.go)

	// The last list of releases GitHub's API gave, for the repository
	// relsRepo.
	rels     []release
	relsRepo string
	relsAt   time.Time
	// limited: GitHub's API refuses this network until then; refused is
	// limitError.status of that answer.
	limited time.Time
	refused string
}

// SetNotices records the state of the release notice subscription for
// Info.
func (u *Updater) SetNotices(state string) {
	u.imu.Lock()
	u.info.Notices = state
	u.imu.Unlock()
}

// Asset is the release asset name for this build's CPU.
func Asset() string {
	if runtime.GOARCH == "arm" {
		return "snake-armv7"
	}
	return "snake-" + runtime.GOARCH
}

func (u *Updater) prev() string { return u.Bin + ".prev" }

func (u *Updater) repo() string {
	if u.Repo != nil {
		if r := strings.Trim(strings.TrimSpace(u.Repo()), "/"); r != "" {
			return r
		}
	}
	return DefaultRepo
}

func (u *Updater) client() *http.Client {
	if u.Client != nil {
		return u.Client
	}
	return &http.Client{Timeout: 2 * time.Minute}
}

// Info returns the last check result with the current rollback state.
func (u *Updater) Info() Info {
	u.imu.Lock()
	in := u.info
	in.Busy = u.busy
	if u.prog != nil {
		p := *u.prog
		in.Progress = &p
	}
	u.imu.Unlock()
	in.Current = u.Current
	in.Asset = Asset()
	_, in.Comparable = parseVersion(u.Current)
	in.Channel = Channel(u.Current)
	in.Previous = u.PreviousVersion()
	return in
}

// Check asks GitHub for the latest release of the running version's
// channel. A stable version is only ever offered stable releases
// (GitHub's "latest" is never a pre-release). An experimental build is
// offered newer experimental builds, and a stable release only once that
// is newer than every experimental build.
func (u *Updater) Check(ctx context.Context) (Info, error) {
	rel, stable, err := u.find(ctx)
	u.imu.Lock()
	u.info.CheckedAt = time.Now()
	u.info.Stable = stable
	switch {
	case err != nil:
		u.info.Error = err.Error()
	case rel == nil:
		// Experimental channel with no experimental release published.
		u.rel = nil
		u.info.Error = ""
		u.info.Latest, u.info.Notes, u.info.URL = "", "", ""
		u.info.Available = false
	default:
		u.rel = rel
		u.info.Error = ""
		u.info.Latest = rel.TagName
		u.info.Notes = rel.Body
		u.info.URL = rel.HTMLURL
		u.info.Published = rel.PublishedAt
		u.info.Available = Newer(rel.TagName, u.Current)
	}
	u.imu.Unlock()
	return u.Info(), err
}

// find returns the release the running version should move to (nil: no
// experimental build is published) and, on the experimental channel, the
// latest stable release.
func (u *Updater) find(ctx context.Context) (rel *release, stable string, err error) {
	rel, err = u.latest(ctx)
	if err != nil || Channel(u.Current) != ChannelExperimental {
		return rel, "", err
	}
	stable = rel.TagName
	exp, err := u.latestExperimental(ctx)
	if err != nil {
		return nil, stable, err
	}
	// The release the experimental builds were heading for is out (v2.0.0
	// after v2.0.0-exp.N): it is newer than all of them, and the router
	// moves on to it, back to the stable channel.
	if Newer(stable, u.Current) && (exp == nil || Newer(stable, exp.TagName)) {
		return rel, stable, nil
	}
	return exp, stable, nil
}

// latestExperimental returns the newest experimental build published
// (nil: none).
func (u *Updater) latestExperimental(ctx context.Context) (*release, error) {
	rels, err := u.list(ctx)
	if isLimit(err) {
		if exp, terr := u.newestExpTag(ctx); terr == nil {
			return exp, nil
		}
	}
	if err != nil {
		return nil, fmt.Errorf("check for updates: %w", err)
	}
	var best *release
	for i := range rels {
		r := &rels[i]
		if r.Draft || !r.Prerelease || !Experimental(r.TagName) {
			continue
		}
		if best == nil || Newer(r.TagName, best.TagName) {
			best = r
		}
	}
	return best, nil
}

// GitHub returns at most releasePage releases per request, and not in
// version order (v2.0.0-exp.10 was listed between exp.2 and exp.1), so the
// newest build can be on any page: list reads them all. maxReleasePages
// bounds the requests a check can make.
const (
	releasePage     = 100
	maxReleasePages = 20
)

// listFresh is how long a list is used again instead of asking anew:
// without an account GitHub answers 60 questions an hour for a whole
// network, and lets answers be kept for a minute.
const listFresh = time.Minute

// kept returns the last list of a repository's releases and its age.
func (u *Updater) kept(repo string) ([]release, time.Duration) {
	u.imu.Lock()
	defer u.imu.Unlock()
	if u.rels == nil || u.relsRepo != repo {
		return nil, 0
	}
	return u.rels, time.Since(u.relsAt)
}

// list returns every published release and draft of the repository.
func (u *Updater) list(ctx context.Context) ([]release, error) {
	repo := u.repo()
	if rels, age := u.kept(repo); rels != nil && age < listFresh {
		return rels, nil
	}
	var all []release
	for page := 1; page <= maxReleasePages; page++ {
		var rels []release
		if err := u.get(ctx, repo, fmt.Sprintf("/releases?per_page=%d&page=%d", releasePage, page), &rels, "repository "+repo+" not found"); err != nil {
			return nil, err
		}
		all = append(all, rels...)
		if len(rels) < releasePage {
			break
		}
	}
	u.imu.Lock()
	u.rels, u.relsRepo, u.relsAt = all, repo, time.Now()
	u.imu.Unlock()
	return all, nil
}

func (u *Updater) latest(ctx context.Context) (*release, error) {
	var rel release
	repo := u.repo()
	err := u.get(ctx, repo, "/releases/latest", &rel, "no releases published in "+repo)
	if isLimit(err) {
		if tag, werr := u.latestTag(ctx); werr == nil {
			return u.byTag(tag), nil
		}
	}
	if err != nil {
		return nil, fmt.Errorf("check for updates: %w", err)
	}
	if rel.TagName == "" {
		return nil, errors.New("check for updates: release has no tag")
	}
	return &rel, nil
}

// get fetches a GitHub API document of a repository. The error is
// a limitError when GitHub refuses this network for now; it is not asked
// again before that is over.
func (u *Updater) get(ctx context.Context, repo, path string, v any, notFound string) error {
	u.imu.Lock()
	kept := limitError{wait: time.Until(u.limited), status: u.refused}
	u.imu.Unlock()
	if kept.wait > 0 {
		return kept
	}
	base := u.APIBase
	if base == "" {
		base = "https://api.github.com"
	}
	req, err := http.NewRequestWithContext(ctx, "GET", base+"/repos/"+repo+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "snake-updater")
	resp, err := u.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return errors.New(notFound)
	}
	if wait, limit := limitWait(resp); wait > 0 {
		err := limitError{wait: wait}
		if !limit {
			err.status = resp.Status
		}
		u.imu.Lock()
		u.limited, u.refused = time.Now().Add(wait), err.status
		u.imu.Unlock()
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub returned %s", resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(v)
}

// limitError: GitHub's API answers no more questions from this network for
// a while. The network's other devices count too. status is set when it
// refused without speaking of a limit (a filter on the way, for example).
type limitError struct {
	wait   time.Duration
	status string
}

func (e limitError) Error() string {
	if e.status != "" {
		return "GitHub returned " + e.status
	}
	return fmt.Sprintf("GitHub answers no more questions from this network for now. Try again in %d min.", int((e.wait+time.Minute-1)/time.Minute))
}

func isLimit(err error) bool {
	var l limitError
	return errors.As(err, &l)
}

// limitWait returns how long GitHub's API must not be asked after this
// answer (0: it did not refuse), and whether that is about a limit. See "Exceeding the rate limit",
// https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api
func limitWait(resp *http.Response) (wait time.Duration, limit bool) {
	if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusTooManyRequests {
		return 0, false
	}
	limit = true
	if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil {
		wait = time.Duration(min(max(s, 0), 3600)) * time.Second
	} else if at, err := strconv.ParseInt(resp.Header.Get("X-RateLimit-Reset"), 10, 64); err == nil && resp.Header.Get("X-RateLimit-Remaining") == "0" {
		// Measured with GitHub's clock: the router's can be wrong.
		now, err := http.ParseTime(resp.Header.Get("Date"))
		if err != nil {
			now = time.Now()
		}
		wait = time.Unix(at, 0).Sub(now)
	} else if resp.StatusCode == http.StatusForbidden {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		limit = strings.Contains(strings.ToLower(string(b)), "rate limit")
	}
	return min(max(wait, time.Minute), time.Hour), limit
}

// While the API refuses, releases are found without it: the web page of
// the latest release, the tags as git reads them, and the fixed addresses
// of a release's files. Notes and dates are not known this way.

func (u *Updater) web() string {
	base := u.WebBase
	if base == "" {
		base = "https://github.com"
	}
	return base + "/" + u.repo()
}

var tagRE = regexp.MustCompile(`refs/tags/(v[0-9A-Za-z.-]+)`)

// tags returns the version tags of the repository, newest first. A tag can
// be there without a release: its build still runs, or failed.
func (u *Updater) tags(ctx context.Context) ([]string, error) {
	b, err := u.download(ctx, u.web()+".git/info/refs?service=git-upload-pack", 8<<20, nil)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range tagRE.FindAllSubmatch(b, -1) {
		tag := string(m[1])
		if _, ok := parseVersion(tag); ok && !seen[tag] {
			seen[tag] = true
			out = append(out, tag)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return Newer(out[i], out[j]) })
	return out, nil
}

// latestTag returns the tag of the release GitHub marks as the latest:
// its web page forwards there.
func (u *Updater) latestTag(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, "HEAD", u.web()+"/releases/latest", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "snake-updater")
	c := *u.client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	_, tag, _ := strings.Cut(resp.Header.Get("Location"), "/releases/tag/")
	if _, ok := parseVersion(tag); !ok {
		return "", fmt.Errorf("GitHub returned %s", resp.Status)
	}
	return tag, nil
}

// maxTries bounds how many tags without a release are asked about.
const maxTries = 5

// newestExpTag returns the newest experimental build whose files are
// published (nil: none).
func (u *Updater) newestExpTag(ctx context.Context) (*release, error) {
	tags, err := u.tags(ctx)
	if err != nil {
		return nil, err
	}
	tried := 0
	for _, tag := range tags {
		if !Experimental(tag) {
			continue
		}
		if sameVersion(tag, u.Current) {
			return u.byTag(tag), nil
		}
		if tried++; tried > maxTries {
			return nil, errors.New("too many tags without a release")
		}
		ok, err := u.published(ctx, tag)
		if err != nil {
			return nil, err
		}
		if ok {
			return u.byTag(tag), nil
		}
	}
	return nil, nil
}

// releasesByTag lists the releases by their tags. The newest tags of each
// channel are left out while they have no files: a build that still runs.
// Older tags are not asked about; installing one without files is refused.
func (u *Updater) releasesByTag(ctx context.Context) ([]release, error) {
	tags, err := u.tags(ctx)
	if err != nil {
		return nil, err
	}
	kept, _ := u.kept(u.repo())
	known := map[string]release{}
	for _, r := range kept {
		known[r.TagName] = r
	}
	web := u.web()
	tried, found := map[bool]int{}, map[bool]bool{}
	var out []release
	for _, tag := range tags {
		r, ok := known[tag]
		exp := Experimental(tag)
		if !ok {
			r = fixedRelease(web, tag)
			if !found[exp] && tried[exp] < maxTries {
				tried[exp]++
				if there, err := u.published(ctx, tag); err != nil {
					return nil, err
				} else if !there {
					continue
				}
			}
		}
		found[exp] = true
		out = append(out, r)
	}
	return out, nil
}

// published reports whether the release of a tag has its files.
func (u *Updater) published(ctx context.Context, tag string) (bool, error) {
	_, sums := u.byTag(tag).assets()
	req, err := http.NewRequestWithContext(ctx, "GET", sums, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("User-Agent", "snake-updater")
	resp, err := u.client().Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusNotFound:
		return false, nil
	}
	return false, fmt.Errorf("GitHub returned %s", resp.Status)
}

// byTag is the release of a tag: as the API last described it, or with
// the fixed addresses of its files.
func (u *Updater) byTag(tag string) *release {
	kept, _ := u.kept(u.repo())
	for i := range kept {
		// Without its files it may have been read while they were replaced.
		if bin, sums := kept[i].assets(); kept[i].TagName == tag && bin != "" && sums != "" {
			return &kept[i]
		}
	}
	r := fixedRelease(u.web(), tag)
	return &r
}

func fixedRelease(web, tag string) release {
	v, _ := parseVersion(tag)
	r := release{TagName: tag, HTMLURL: web + "/releases/tag/" + url.PathEscape(tag), Prerelease: v.pre}
	for _, name := range []string{Asset(), SumsAsset} {
		r.Assets = append(r.Assets, asset{Name: name, URL: web + "/releases/download/" + url.PathEscape(tag) + "/" + name})
	}
	return r
}

// Release is a published version that can be installed.
type Release struct {
	Version    string    `json:"version"`
	Published  time.Time `json:"published,omitzero"`
	Prerelease bool      `json:"prerelease,omitempty"`
	// Experimental: a build from the experiment branch (vX.Y.Z-exp.N).
	Experimental bool   `json:"experimental,omitempty"`
	Notes        string `json:"notes,omitempty"`
	URL          string `json:"url,omitempty"`
	// Installable: the release has a binary for this router's CPU and a
	// checksum file (very old or broken releases may not).
	Installable bool `json:"installable"`
	Running     bool `json:"running,omitempty"`  // the version running now
	Previous    bool `json:"previous,omitempty"` // the rollback copy
	Older       bool `json:"older,omitempty"`    // older than the running version
}

// Releases lists the published releases, newest first (drafts excluded).
func (u *Updater) Releases(ctx context.Context) ([]Release, error) {
	rels, err := u.list(ctx)
	if isLimit(err) {
		if byTag, terr := u.releasesByTag(ctx); terr == nil {
			rels, err = byTag, nil
		}
	}
	if err != nil {
		return nil, fmt.Errorf("list releases: %w", err)
	}
	prev := u.PreviousVersion()
	var out []Release
	for _, r := range rels {
		if r.Draft || r.TagName == "" {
			continue
		}
		bin, sums := r.assets()
		out = append(out, Release{Version: r.TagName, Published: r.PublishedAt, Prerelease: r.Prerelease, Experimental: Experimental(r.TagName), Notes: r.Body, URL: r.HTMLURL,
			Installable: bin != "" && sums != "", Running: sameVersion(r.TagName, u.Current), Previous: prev != "" && sameVersion(r.TagName, prev),
			Older: Newer(u.Current, r.TagName)})
	}
	sort.SliceStable(out, func(i, j int) bool { return Newer(out[i].Version, out[j].Version) })
	return out, nil
}

func sameVersion(a, b string) bool { return strings.TrimPrefix(a, "v") == strings.TrimPrefix(b, "v") }

// assets returns the download URLs of this CPU's binary and the checksums.
func (r *release) assets() (bin, sums string) {
	for _, a := range r.Assets {
		switch a.Name {
		case Asset():
			bin = a.URL
		case SumsAsset:
			sums = a.URL
		}
	}
	return bin, sums
}

// begin marks an install as running and starts its progress; false when
// one runs already.
func (u *Updater) begin(step string, rollback bool) bool {
	u.imu.Lock()
	defer u.imu.Unlock()
	if u.busy {
		return false
	}
	u.busy = true
	u.prog = &Progress{Step: step, Rollback: rollback, Started: time.Now()}
	return true
}

// end closes an install. A failed one leaves no progress behind (the
// caller has the error); a finished one stays at StepRestarting until the
// daemon restarts, or until ClearProgress when the restart could not be
// started.
func (u *Updater) end(err error) {
	u.imu.Lock()
	defer u.imu.Unlock()
	u.busy = false
	if err != nil {
		u.prog = nil
	} else if u.prog != nil {
		u.prog.Step = StepRestarting
	}
}

// Progress is the running install (nil: none). Unlike Info it reads no
// file and starts no process, so a page can ask often.
func (u *Updater) Progress() *Progress {
	u.imu.Lock()
	defer u.imu.Unlock()
	if u.prog == nil {
		return nil
	}
	p := *u.prog
	return &p
}

// ClearProgress forgets a finished install whose restart did not happen.
func (u *Updater) ClearProgress() {
	u.imu.Lock()
	defer u.imu.Unlock()
	if !u.busy {
		u.prog = nil
	}
}

// step moves the running install on; an empty version keeps the one set.
func (u *Updater) step(step, version string) {
	u.imu.Lock()
	defer u.imu.Unlock()
	if u.prog == nil {
		return
	}
	u.prog.Step = step
	if version != "" {
		u.prog.Version = version
	}
}

// received records the download's state.
func (u *Updater) received(done, total int64) {
	u.imu.Lock()
	defer u.imu.Unlock()
	if u.prog == nil {
		return
	}
	u.prog.Done, u.prog.Total = done, total
}

// Install downloads the latest release, verifies its checksum and that it
// runs, keeps the current binary as the rollback copy and puts the new one
// in place. The caller restarts the daemon. Returns the installed version.
func (u *Updater) Install(ctx context.Context) (v string, err error) {
	if !u.begin(StepChecking, false) {
		return "", errors.New("an update is already in progress")
	}
	defer func() { u.end(err) }()
	u.mu.Lock()
	defer u.mu.Unlock()

	if _, err := u.Check(ctx); err != nil {
		return "", err
	}
	u.imu.Lock()
	rel := u.rel
	u.imu.Unlock()
	if rel == nil {
		return "", errors.New("no experimental build is published; pick a release under \"Install another version\"")
	}
	return u.installRelease(ctx, rel)
}

// InstallVersion installs a chosen release, older or newer than the
// running one, like Install: verified, and the current binary is kept as
// the rollback copy.
func (u *Updater) InstallVersion(ctx context.Context, version string) (v string, err error) {
	if _, ok := parseVersion(version); !ok {
		return "", fmt.Errorf("%q is not a release version (vX.Y.Z)", version)
	}
	if !u.begin(StepChecking, false) {
		return "", errors.New("an update is already in progress")
	}
	defer func() { u.end(err) }()
	u.mu.Lock()
	defer u.mu.Unlock()
	var rel release
	tag := version
	if !strings.HasPrefix(tag, "v") {
		tag = "v" + tag
	}
	u.step(StepChecking, tag)
	repo := u.repo()
	notFound := "release " + tag + " not found in " + repo
	if err := u.get(ctx, repo, "/releases/tags/"+url.PathEscape(tag), &rel, notFound); isLimit(err) {
		ok, err := u.published(ctx, tag)
		if err != nil {
			return "", err
		}
		if !ok {
			return "", errors.New(notFound)
		}
		rel = *u.byTag(tag)
	} else if err != nil {
		return "", err
	}
	if rel.Draft {
		return "", fmt.Errorf("release %s is a draft", tag)
	}
	return u.installRelease(ctx, &rel)
}

func (u *Updater) installRelease(ctx context.Context, rel *release) (string, error) {
	binURL, sumsURL := rel.assets()
	if binURL == "" {
		return "", fmt.Errorf("release %s has no %s asset", rel.TagName, Asset())
	}
	if sumsURL == "" {
		return "", fmt.Errorf("release %s has no %s asset", rel.TagName, SumsAsset)
	}
	u.step(StepChecking, rel.TagName)
	sums, err := u.download(ctx, sumsURL, 1<<20, nil)
	if err != nil {
		return "", err
	}
	want := checksumFor(string(sums), Asset())
	if want == "" {
		return "", fmt.Errorf("%s has no checksum for %s", SumsAsset, Asset())
	}
	u.step(StepDownloading, "")
	bin, err := u.download(ctx, binURL, 100<<20, u.received)
	if err != nil {
		return "", err
	}
	u.step(StepVerifying, "")
	got := sha256.Sum256(bin)
	if hex.EncodeToString(got[:]) != want {
		return "", fmt.Errorf("checksum mismatch for %s: download corrupted", Asset())
	}

	return u.place(bin, "")
}

// place writes a verified binary beside the installed one, checks that it
// runs (and, unless want is empty, that it is that version) and swaps it
// in. u.mu is held.
func (u *Updater) place(bin []byte, want string) (string, error) {
	tmp := u.Bin + ".new"
	RemoveLeftovers(u.Bin)
	if err := system.WriteFile(tmp, bin, 0o755); err != nil {
		return "", err
	}
	v, err := BinaryVersion(tmp)
	if err != nil {
		os.Remove(tmp)
		return "", fmt.Errorf("the new binary does not run on this router: %w", err)
	}
	if want != "" && v != want {
		os.Remove(tmp)
		return "", fmt.Errorf("the file says it is %s, but runs as %s", want, v)
	}
	if !u.fits(tmp) {
		os.Remove(tmp)
		return "", fmt.Errorf("Snake %s cannot run from a USB drive: move Snake back to the router's own storage first", v)
	}
	u.step(StepInstalling, v)
	if err := u.swapIn(tmp); err != nil {
		os.Remove(tmp)
		return "", err
	}
	return v, nil
}

// fits: on a drive, only a version that finds its settings there may run.
func (u *Updater) fits(path string) bool { return !u.OnDrive || site.CanRun(path) }

// RemoveLeftovers removes what an update or install that was cut short left
// beside the binary: the flash may not hold another copy.
func RemoveLeftovers(bin string) {
	for _, s := range []string{".new", ".new.tmp", ".tmp"} {
		_ = os.Remove(bin + s)
	}
}

// swapIn makes path the installed binary and keeps the old one as .prev.
func (u *Updater) swapIn(path string) error {
	if _, err := os.Stat(u.Bin); err == nil {
		_ = os.Remove(u.prev())
		if err := os.Rename(u.Bin, u.prev()); err != nil {
			return fmt.Errorf("keep previous binary: %w", err)
		}
	}
	site.Stamp(path)
	if err := os.Rename(path, u.Bin); err != nil {
		// Put the old binary back.
		_ = os.Rename(u.prev(), u.Bin)
		return err
	}
	return nil
}

// CanRollback reports whether a previous binary is kept.
func (u *Updater) CanRollback() bool {
	_, err := os.Stat(u.prev())
	return err == nil
}

// PreviousVersion is the version of the rollback copy ("" if none).
func (u *Updater) PreviousVersion() string {
	if !u.CanRollback() {
		return ""
	}
	v, err := BinaryVersion(u.prev())
	if err != nil {
		return "unknown"
	}
	return v
}

// Rollback swaps the installed binary with the previous one (so a second
// rollback undoes the first). The caller restarts the daemon. Returns the
// version now installed.
func (u *Updater) Rollback() (v string, err error) {
	if !u.begin(StepInstalling, true) {
		return "", errors.New("an update is already in progress")
	}
	defer func() { u.end(err) }()
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.CanRollback() {
		return "", errors.New("no previous version to roll back to")
	}
	v, _ = BinaryVersion(u.prev())
	if !u.fits(u.prev()) {
		return "", fmt.Errorf("Snake %s cannot run from a USB drive: move Snake back to the router's own storage first", v)
	}
	u.step(StepInstalling, v)
	tmp := u.Bin + ".rollback"
	if err := os.Rename(u.prev(), tmp); err != nil {
		return "", err
	}
	if err := u.swapIn(tmp); err != nil {
		_ = os.Rename(tmp, u.prev())
		return "", err
	}
	return v, nil
}

// download fetches url, at most max bytes. progress, when set, is told how
// many bytes have arrived and how many the server announced (0 when it did
// not say).
func (u *Updater) download(ctx context.Context, url string, max int64, progress func(done, total int64)) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "snake-updater")
	resp, err := u.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("download: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download %s: %s", url, resp.Status)
	}
	var body io.Reader = io.LimitReader(resp.Body, max+1)
	if progress != nil {
		total := resp.ContentLength
		if total < 0 {
			total = 0
		}
		progress(0, total)
		body = &countReader{r: body, total: total, tell: progress}
	}
	b, err := io.ReadAll(body)
	if err != nil {
		return nil, fmt.Errorf("download: %w", err)
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("download %s: too large", url)
	}
	return b, nil
}

// countReader reports the bytes read through it.
type countReader struct {
	r     io.Reader
	done  int64
	total int64
	tell  func(done, total int64)
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.done += int64(n)
		c.tell(c.done, c.total)
	}
	return n, err
}

// checksumFor finds name in sha256sum output ("<hex>  <name>").
func checksumFor(sums, name string) string {
	sc := bufio.NewScanner(strings.NewReader(sums))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name {
			return strings.ToLower(f[0])
		}
	}
	return ""
}

// BinaryVersion runs "<path> version" and returns the version it prints.
func BinaryVersion(path string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "version").Output()
	if err != nil {
		return "", err
	}
	f := strings.Fields(string(out))
	if len(f) < 2 || f[0] != "snake" {
		return "", fmt.Errorf("unexpected version output %q", strings.TrimSpace(string(out)))
	}
	return f[1], nil
}

// vX.Y.Z, optionally followed by git describe's -N-gHASH and/or -dirty.
var (
	verRE      = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)(-.*)?$`)
	describeRE = regexp.MustCompile(`^-\d+-g[0-9a-f]+`)
)

type version struct {
	n     [3]int
	ahead bool // git describe suffix: built from commits after the tag
	pre   bool // pre-release (-rc1, -beta, -exp.N...)
	exp   int  // N of an experimental build (-exp.N), 0 otherwise
}

var expRE = regexp.MustCompile(`^-exp\.(\d+)`)

func parseVersion(s string) (version, bool) {
	m := verRE.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return version{}, false
	}
	var v version
	for i := 0; i < 3; i++ {
		v.n[i], _ = strconv.Atoi(m[i+1])
	}
	if suf := m[4]; suf != "" {
		if describeRE.MatchString(suf) {
			v.ahead = true
		} else if suf != "-dirty" {
			v.pre = true
			if em := expRE.FindStringSubmatch(suf); em != nil {
				v.exp, _ = strconv.Atoi(em[1])
			}
		}
	}
	return v, true
}

// Newer reports whether latest is a newer release than current. Dev builds
// (current not a version) are never offered automatic updates.
func Newer(latest, current string) bool {
	l, ok1 := parseVersion(latest)
	c, ok2 := parseVersion(current)
	if !ok1 || !ok2 {
		return false
	}
	for i := 0; i < 3; i++ {
		if l.n[i] != c.n[i] {
			return l.n[i] > c.n[i]
		}
	}
	// Same X.Y.Z: a later experimental build beats an earlier one; a
	// final release beats its pre-release; a build ahead of the tag is
	// already newer.
	if l.exp > 0 && c.exp > 0 {
		return l.exp > c.exp
	}
	return c.pre && !l.pre && !c.ahead
}
