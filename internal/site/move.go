package site

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/irisariuan/snake/internal/system"
)

// stays are the files of the folder in flash that are not carried over:
// what the launcher needs there, what is written anew, and leftovers.
var stays = map[string]bool{
	"drive": true, "guard": true, "disabled": true, "id": true,
	"dnsmasq.conf": true, "snake.asp": true, "before-move": true,
}

func carried(rel string) bool {
	top, _, _ := strings.Cut(rel, string(filepath.Separator))
	return !stays[top] && !strings.HasSuffix(rel, ".tmp") && !strings.HasPrefix(top, "snake.new") && top != "snake.rollback"
}

// CanRun reports whether the binary at path can run from a drive.
func CanRun(path string) bool {
	b, err := os.ReadFile(path)
	return err == nil && bytes.Contains(b, []byte(DriveMark))
}

// spare is what stays free on a disk that snake is moved to: an update
// needs room for two more programs.
func spare(program int64) int64 { return 2*program + 4<<20 }

// Target checks that snake can be moved to the drive mounted at path
// ("" = the router's flash), before anything is stopped.
func Target(path string) error {
	at, err := Find()
	if err != nil {
		return err
	}
	if path == at.Drive {
		if path == "" {
			return errors.New("Snake is in the router's own storage already")
		}
		return errors.New("Snake is on this drive already")
	}
	need, err := weigh(at.Base)
	if err != nil {
		return err
	}
	if path == "" {
		if need, err = weigh(at.Base, "snake.prev"); err != nil { // ToFlash leaves it behind
			return err
		}
		// The program's copy in flash and one to update it with.
		if free, _ := space(Flash); free < need+4<<20 {
			return fmt.Errorf("the router's own storage has %d MB free, and Snake needs %d MB", free>>20, need>>20+4)
		}
		return nil
	}
	if at.OnDrive {
		return errors.New("move Snake back to the router's own storage first, then to the other drive")
	}
	for _, d := range Drives() {
		if d.Path != path {
			continue
		}
		if d.Problem != "" {
			return errors.New(d.Problem)
		}
		var program int64
		if fi, err := os.Stat(at.Program); err == nil {
			program = fi.Size()
		}
		if want := need + spare(program); d.Free < want {
			return fmt.Errorf("this drive has %d MB free, and Snake needs %d MB", d.Free>>20, want>>20)
		}
		return nil
	}
	return errors.New("there is no such USB drive")
}

func weigh(base string, skip ...string) (int64, error) {
	var n int64
	err := filepath.WalkDir(base, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if rel, _ := filepath.Rel(base, p); rel == "." || !carried(rel) || contains(skip, rel) || !d.Type().IsRegular() {
			return nil
		}
		fi, err := d.Info()
		if err == nil {
			n += fi.Size()
		}
		return err
	})
	return n, err
}

// ToDrive copies snake from flash to the drive mounted at path. Nothing in
// flash changes: Switch does that. The daemon is stopped, so that no file
// changes meanwhile.
func ToDrive(path string) error {
	dst := filepath.Join(path, Folder)
	// A folder from an earlier time is kept aside, not overwritten: it may
	// hold the only copy of another router's settings.
	if _, err := os.Lstat(dst); err == nil {
		if err := os.Rename(dst, filepath.Join(path, ".__snake-old-"+time.Now().Format("20060102-150405")+".txt")); err != nil {
			return err
		}
	}
	tmp := filepath.Join(path, ".__snake-new.txt")
	if err := os.RemoveAll(tmp); err != nil {
		return err
	}
	if err := os.Mkdir(tmp, 0o700); err != nil {
		return err
	}
	err := copyTree(Flash, tmp)
	if err == nil {
		err = system.WriteFile(filepath.Join(tmp, "id"), []byte(newID()+"\n"), 0o600)
	}
	if err == nil {
		// A rollback copy that cannot run from a drive would be of no use.
		if prev := filepath.Join(tmp, "snake.prev"); !CanRun(prev) {
			_ = os.Remove(prev)
		}
		err = os.Rename(tmp, dst)
	}
	if err != nil {
		_ = os.RemoveAll(tmp)
		return err
	}
	return syncDir(path)
}

// Switch makes the copy on the drive the one that counts. The program in
// flash is kept as before-move until Settle.
func Switch(path string) error {
	id, err := os.ReadFile(filepath.Join(path, Folder, "id"))
	if err != nil {
		return err
	}
	// The pointer first: the program in flash follows it as well, so a
	// power cut between the steps leaves one that works (Heal does the rest).
	bin := filepath.Join(Flash, "snake")
	_ = os.Remove(filepath.Join(Flash, "before-move"))
	if err := os.Link(bin, filepath.Join(Flash, "before-move")); err != nil {
		return err
	}
	err = writePointer(pointer{strings.TrimSpace(string(id)), filepath.Base(path)})
	if err == nil {
		err = system.WriteFile(bin, Launcher(), 0o755)
	}
	if err != nil {
		return errors.Join(err, Undo())
	}
	return syncDir(Flash)
}

// Undo goes back to flash after a Switch that did not work out.
func Undo() error {
	err := os.Rename(filepath.Join(Flash, "before-move"), filepath.Join(Flash, "snake"))
	if err == nil {
		if err = os.Remove(PointerPath()); errors.Is(err, fs.ErrNotExist) {
			err = nil
		}
	}
	_ = os.RemoveAll(GuardDir())
	return errors.Join(err, syncDir(Flash))
}

// Settle removes from flash what lives on the drive now.
func Settle() error {
	list, err := os.ReadDir(Flash)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range list {
		switch e.Name() {
		case "snake", "drive", "guard", "disabled":
			continue
		}
		errs = append(errs, os.RemoveAll(filepath.Join(Flash, e.Name())))
	}
	return errors.Join(errs...)
}

// ToFlash copies snake from its drive to flash and makes that copy the one
// that counts. The drive's folder stays (see Forget).
func ToFlash(at Site) error {
	if !at.OnDrive || at.Drive == "" {
		return ErrMissing
	}
	next := filepath.Join(Flash, "snake.new")
	clean := func() { _ = os.Remove(next) }
	err := copyTree(at.Base, Flash, "snake", "snake.prev") // two programs may not fit
	if err == nil {
		err = copyFile(at.Program, next, 0o755)
	}
	if err != nil {
		clean()
		return err
	}
	// The program first. Were the power cut after it, it would still find
	// the drive through the pointer; the launcher without a pointer would
	// find nothing.
	if err := os.Rename(next, filepath.Join(Flash, "snake")); err != nil {
		clean()
		return err
	}
	if err := syncDir(Flash); err != nil {
		return err
	}
	if err := os.Remove(PointerPath()); err != nil {
		return err
	}
	_ = os.RemoveAll(GuardDir())
	return syncDir(Flash)
}

// Forget removes snake's folder from the drive.
func Forget(at Site) error {
	if at.Drive == "" || filepath.Base(at.Base) != Folder {
		return nil
	}
	return os.RemoveAll(at.Base)
}

// Heal puts the launcher back in flash when snake lives on a drive and the
// program is there instead: a move that was cut short.
func Heal(at Site) error {
	if !at.OnDrive {
		return nil
	}
	_, err := system.WriteIfChanged(at.Launch, Launcher(), 0o755)
	if err == nil {
		err = os.Chmod(at.Launch, 0o755)
	}
	return err
}

func copyTree(src, dst string, skip ...string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil || rel == "." {
			return err
		}
		if !carried(rel) || contains(skip, rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		to := filepath.Join(dst, rel)
		switch {
		case d.IsDir():
			if err := os.Mkdir(to, fi.Mode().Perm()); err != nil && !errors.Is(err, fs.ErrExist) {
				return err
			}
			return nil
		case d.Type().IsRegular():
			return copyFile(p, to, fi.Mode().Perm())
		}
		return nil // nothing else is snake's
	})
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// copyFile copies a file, writes it to the disk and reads it again: a worn
// USB drive can take data without an error and give back something else.
func copyFile(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	fi, err := in.Stat()
	if err != nil {
		return err
	}
	tmp := dst + ".tmp"
	_ = os.Remove(tmp)
	out, err := os.OpenFile(tmp, os.O_RDWR|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	defer os.Remove(tmp) // gone after the rename
	want := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, want), in)
	if err == nil {
		err = out.Chmod(perm)
	}
	if err == nil {
		err = out.Sync()
	}
	if err == nil {
		err = reread(out, want.Sum(nil))
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		// Whole seconds: the launcher compares the time with its copy's.
		t := fi.ModTime().Truncate(time.Second)
		err = os.Chtimes(tmp, t, t)
	}
	if err == nil {
		err = os.Rename(tmp, dst)
	}
	if err != nil {
		return fmt.Errorf("copy %s: %w", filepath.Base(src), err)
	}
	return nil
}

func reread(f *os.File, want []byte) error {
	forget(f) // or it is read from memory, not from the disk
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	got := sha256.New()
	if _, err := io.Copy(got, f); err != nil {
		return err
	}
	if !bytes.Equal(got.Sum(nil), want) {
		return errors.New("what was written reads back differently: the drive may be damaged")
	}
	return nil
}

func syncDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.Sync(); err != nil && !errors.Is(err, syscall.EINVAL) {
		return err
	}
	return nil
}

// Abandon makes flash the place again although the drive is missing. program
// is the binary that takes the launcher's place.
func Abandon(program string) error {
	if err := os.Rename(program, filepath.Join(Flash, "snake")); err != nil {
		return err
	}
	if err := os.Remove(PointerPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	_ = os.Remove(DNSMasq)
	return os.RemoveAll(GuardDir())
}

// ForgetGuarded tells the launcher that the rules in the kernel are not the
// guard's any more.
func ForgetGuarded() { _ = os.Remove(filepath.Join(RunDir, "guarded")) }

// Move is how the last move went. It is kept in memory, for the page.
type Move struct {
	To      string `json:"to"` // mount point, "" = flash
	Running bool   `json:"running,omitempty"`
	Error   string `json:"error,omitempty"`
}

// MoveFile is where the last move is noted; a variable for the tests.
var MoveFile = "/var/run/snake-move.json"

func NoteMove(m Move) {
	b, _ := json.Marshal(m)
	_ = system.WriteFile(MoveFile, b, 0o600)
}

// LastMove is the last move noted. One that ended without a word was cut
// short.
func LastMove() Move {
	var m Move
	b, err := os.ReadFile(MoveFile)
	if err != nil || json.Unmarshal(b, &m) != nil {
		return Move{}
	}
	if fi, err := os.Stat(MoveFile); m.Running && err == nil && time.Since(fi.ModTime()) > 10*time.Second && !Moving() {
		m.Running, m.Error = false, "the move was cut short"
	}
	return m
}

// MoveLock is held for as long as a move takes. Nothing starts the daemon
// meanwhile: neither the watchdog nor a mount.
var MoveLock = "/var/lock/snake-move.lock"

// Moving reports whether a move is running.
func Moving() bool {
	f, err := os.Open(MoveLock)
	if err != nil {
		return false
	}
	defer f.Close()
	return errors.Is(syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB), syscall.EWOULDBLOCK)
}
