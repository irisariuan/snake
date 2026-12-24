package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"runtime"
	"sync"
	"time"
)

// An uploaded release file, for a router that cannot get it from GitHub
// itself. The file is not run before its checksum was compared:
//
//  1. Upload reads it into memory and checks what the file itself says: a
//     program for this router's CPU, and a snake release (ReleaseMark).
//  2. Its checksum is compared with the one published on GitHub for that
//     version. These are the files of a release, not the API, so they can
//     be reached when the API refuses the router. A different checksum, or
//     a version that was never published, refuses the file.
//  3. Only when GitHub cannot be asked, the release's SHA256SUMS file has
//     to be given as well (AddSums). That proves that the file is whole,
//     not where it comes from, so installing it needs the user's word
//     (InstallUploaded's unconfirmed).

const (
	// MaxUpload is the largest file accepted.
	MaxUpload = 100 << 20
	// MaxSums is the largest SHA256SUMS file accepted.
	MaxSums = 1 << 20
	// uploadKept is how long an uploaded file waits for its install. It
	// is in memory, which a router has little of.
	uploadKept = 10 * time.Minute
	// askGitHub limits the wait for GitHub's checksums.
	askGitHub = 20 * time.Second
)

// Uploaded describes the uploaded file that waits.
type Uploaded struct {
	Version string `json:"version"`
	Size    int64  `json:"size"`
	SHA256  string `json:"sha256"`
	Older   bool   `json:"older,omitempty"` // older than the running version
	// Experimental: a build from the experiment branch.
	Experimental bool `json:"experimental,omitempty"`
	// Pins: installing it turns automatic updates off (Updater.Pins).
	Pins bool `json:"pins,omitempty"`
	// Confirmed: GitHub publishes this checksum for this version.
	Confirmed bool `json:"confirmed"`
	// Reason is why GitHub could not be asked.
	Reason string `json:"reason,omitempty"`
	// Whole: the checksum is the one in the SHA256SUMS file given.
	Whole bool `json:"whole"`
}

type uploads struct {
	mu     sync.Mutex
	taking bool // a file is being received or compared
	bin    []byte
	info   Uploaded
	drop   *time.Timer
}

// ErrUploadRunning: one upload at a time, each holds a file in memory.
var ErrUploadRunning = errors.New("another file is being uploaded")

var errNoUpload = errors.New("no uploaded file is waiting: upload it again")

// take reserves the upload for one caller. fresh forgets the file that
// waits; otherwise there must be one.
func (u *Updater) take(fresh bool) error {
	u.up.mu.Lock()
	defer u.up.mu.Unlock()
	if u.up.taking {
		return ErrUploadRunning
	}
	if fresh {
		u.up.forget()
	} else if u.up.bin == nil {
		return errNoUpload
	}
	u.up.taking = true
	return nil
}

func (u *Updater) give() {
	u.up.mu.Lock()
	u.up.taking = false
	u.up.mu.Unlock()
}

// forget drops the file that waits; p.mu is held.
func (p *uploads) forget() {
	p.bin, p.info = nil, Uploaded{}
	if p.drop != nil {
		p.drop.Stop()
		p.drop = nil
	}
}

// keep holds a file until it is installed, replaced or too old.
func (u *Updater) keep(bin []byte, in Uploaded) {
	u.up.mu.Lock()
	defer u.up.mu.Unlock()
	u.up.forget()
	u.up.bin, u.up.info = bin, in
	var t *time.Timer
	t = time.AfterFunc(uploadKept, func() {
		u.up.mu.Lock()
		defer u.up.mu.Unlock()
		if u.up.drop == t { // not a later file's
			u.up.forget()
		}
	})
	u.up.drop = t
}

// DropUpload forgets the uploaded file.
func (u *Updater) DropUpload() {
	u.up.mu.Lock()
	defer u.up.mu.Unlock()
	u.up.forget()
}

// Upload takes a release file of size bytes from r, checks it and keeps it
// for InstallUploaded.
func (u *Updater) Upload(ctx context.Context, r io.Reader, size int64) (Uploaded, error) {
	if size <= 0 {
		return Uploaded{}, errors.New("the file is empty")
	}
	if size > MaxUpload {
		return Uploaded{}, fmt.Errorf("this is not a Snake release file (choose %s)", Asset())
	}
	if err := u.take(true); err != nil {
		return Uploaded{}, err
	}
	defer u.give()
	// The start says whether it is a program for this CPU, before the
	// memory for the rest is taken.
	head := make([]byte, min(size, elfHead))
	if _, err := io.ReadFull(r, head); err != nil {
		return Uploaded{}, fmt.Errorf("the upload was cut off: %w", err)
	}
	if err := checkELF(head); err != nil {
		return Uploaded{}, err
	}
	bin := make([]byte, size)
	n := copy(bin, head)
	if _, err := io.ReadFull(r, bin[n:]); err != nil {
		return Uploaded{}, fmt.Errorf("the upload was cut off: %w", err)
	}
	v, err := markedVersion(bin)
	if err != nil {
		return Uploaded{}, err
	}
	if sameVersion(v, u.Current) {
		// Installing it would replace the rollback copy with the same version.
		return Uploaded{}, fmt.Errorf("Snake %s is running already", v)
	}
	sum := sha256.Sum256(bin)
	in := Uploaded{Version: v, Size: size, SHA256: hex.EncodeToString(sum[:]), Older: Newer(u.Current, v),
		Experimental: Experimental(v), Pins: u.Pins(v)}
	if err := u.confirm(ctx, &in); err != nil {
		return Uploaded{}, err
	}
	if err := ctx.Err(); err != nil {
		return Uploaded{}, err // the browser is gone: nobody installs it
	}
	u.keep(bin, in)
	return in, nil
}

// AddSums compares the file that waits with a SHA256SUMS file, for when
// GitHub could not be asked. A file that differs is forgotten.
func (u *Updater) AddSums(ctx context.Context, sums string) (Uploaded, error) {
	if err := u.take(false); err != nil {
		return Uploaded{}, err
	}
	defer u.give()
	u.up.mu.Lock()
	bin, in := u.up.bin, u.up.info
	u.up.mu.Unlock()
	if bin == nil {
		return Uploaded{}, errNoUpload
	}
	want := checksumFor(sums, Asset())
	if want == "" {
		return Uploaded{}, fmt.Errorf("this is not the %s file of a release: it has no checksum for %s", SumsAsset, Asset())
	}
	if want != in.SHA256 {
		u.DropUpload()
		return Uploaded{}, fmt.Errorf("the file does not match %s: it is damaged, changed, or from another version", SumsAsset)
	}
	in.Whole = true
	if !in.Confirmed { // GitHub may answer by now
		if err := u.confirm(ctx, &in); err != nil {
			u.DropUpload()
			return Uploaded{}, err
		}
	}
	u.keep(bin, in)
	return in, nil
}

// InstallUploaded installs the file that waits, like Install: it must run,
// and the current binary is kept as the rollback copy. After a try the
// file is forgotten. sum is the checksum
// of the file the user saw. unconfirmed is their word for a file GitHub
// could not confirm.
func (u *Updater) InstallUploaded(sum string, unconfirmed bool) (in Uploaded, err error) {
	if err := u.take(false); err != nil {
		return Uploaded{}, err
	}
	defer u.give()
	u.up.mu.Lock()
	bin := u.up.bin
	in = u.up.info
	u.up.mu.Unlock()
	if bin == nil || in.SHA256 != sum {
		return Uploaded{}, errNoUpload
	}
	if !in.Confirmed && !in.Whole {
		return Uploaded{}, fmt.Errorf("the file was not compared with a checksum: add the release's %s file", SumsAsset)
	}
	if !in.Confirmed && !unconfirmed {
		return Uploaded{}, errors.New("GitHub has not confirmed this file")
	}
	if !u.begin(StepVerifying, false) {
		return Uploaded{}, errors.New("an update is already in progress")
	}
	defer func() { u.end(err) }()
	defer u.DropUpload()
	u.imu.Lock()
	u.prog.Upload, u.prog.Version = true, in.Version
	u.imu.Unlock()
	u.mu.Lock()
	defer u.mu.Unlock()
	if _, err := u.place(bin, in.Version); err != nil {
		return Uploaded{}, err
	}
	return in, nil
}

// confirm compares the file's checksum with the one GitHub publishes for
// its version. An error means that the file is refused; when GitHub could
// not be asked, in.Reason says why.
func (u *Updater) confirm(ctx context.Context, in *Uploaded) error {
	in.Confirmed, in.Reason = false, ""
	ctx, cancel := context.WithTimeout(ctx, askGitHub)
	defer cancel()
	base := u.WebBase
	if base == "" {
		base = "https://github.com"
	}
	req, err := http.NewRequestWithContext(ctx, "GET", base+"/"+u.repo()+"/releases/download/"+url.PathEscape(in.Version)+"/"+SumsAsset, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "snake-updater")
	resp, err := u.client().Do(req)
	if err != nil {
		in.Reason = err.Error()
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%s has not published a version %s: the file is not from there", u.repo(), in.Version)
	}
	if resp.StatusCode != http.StatusOK {
		in.Reason = "GitHub returned " + resp.Status
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxSums))
	if err != nil {
		in.Reason = err.Error()
		return nil
	}
	if checksumFor(string(b), Asset()) != in.SHA256 {
		return fmt.Errorf("the file is not the %s that %s published as %s: it is damaged or was changed", Asset(), u.repo(), in.Version)
	}
	in.Confirmed = true
	return nil
}

// elfHead is how much of the file checkELF reads.
const elfHead = 20

// machines are the ELF machine numbers of the CPUs snake is built for.
var machines = map[string]uint16{"arm64": 183, "arm": 40, "amd64": 62}

// checkELF refuses what is not a Linux program for this CPU.
func checkELF(head []byte) error {
	if len(head) < elfHead || !bytes.HasPrefix(head, []byte("\x7fELF")) {
		return fmt.Errorf("this is not a Snake release file (choose %s)", Asset())
	}
	// Byte 5 is 1 for little endian, which all of them are.
	if m := machines[runtime.GOARCH]; head[5] != 1 || binary.LittleEndian.Uint16(head[18:]) != m {
		return fmt.Errorf("this file is for another processor: this router needs %s", Asset())
	}
	return nil
}

// markRE finds engine.ReleaseMark in a binary.
var markRE = regexp.MustCompile(`^snake-release:(v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?):end`)

// markedVersion reads the version from the file, without running it.
func markedVersion(bin []byte) (string, error) {
	const prefix = "snake-release:"
	v := ""
	for rest := bin; ; {
		i := bytes.Index(rest, []byte(prefix))
		if i < 0 {
			break
		}
		rest = rest[i:]
		if m := markRE.FindSubmatch(rest[:min(len(rest), 128)]); m != nil {
			if v != "" && v != string(m[1]) {
				return "", errors.New("the file names two versions")
			}
			v = string(m[1])
		}
		rest = rest[len(prefix):]
	}
	if v == "" {
		return "", errors.New("the file does not say which Snake release it is: releases made before uploads existed cannot be uploaded")
	}
	return v, nil
}
