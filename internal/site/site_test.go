package site

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// router lays out flash, memory and one drive ("SSD") in a test folder.
func router(t *testing.T) (drive string) {
	t.Helper()
	dir := t.TempDir()
	for p, v := range map[*string]string{&Flash: "flash", &RunDir: "run", &DNSMasq: "snake-dnsmasq.conf", &Mounts: "mounts", &Root: "mnt",
		&MoveFile: "move.json", &MoveLock: "move.lock"} {
		old := *p
		*p = filepath.Join(dir, v)
		t.Cleanup(func() { *p = old })
	}
	drive = filepath.Join(Root, "SSD")
	for _, d := range []string{filepath.Join(Flash, "asn"), drive} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mount(t, drive, "ext4", "rw,nodev")
	put(t, filepath.Join(Flash, "snake"), "#!/bin/sh\necho program $0 $*\n# "+DriveMark, 0o755)
	put(t, filepath.Join(Flash, "config.json"), "{}", 0o600)
	put(t, filepath.Join(Flash, "token"), "secret", 0o600)
	put(t, filepath.Join(Flash, "asn", "AS1.json"), "[]", 0o644)
	put(t, filepath.Join(Flash, "snake.new.tmp"), "junk", 0o644)
	return drive
}

func mount(t *testing.T, path, fs, opts string) {
	t.Helper()
	put(t, Mounts, "proc /proc proc rw 0 0\n/dev/sda1 "+strings.ReplaceAll(path, " ", `\040`)+" "+fs+" "+opts+" 0 0\n", 0o644)
}

func put(t *testing.T, path, s string, perm os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(s), perm); err != nil {
		t.Fatal(err)
	}
}

func names(t *testing.T, dir string) string {
	t.Helper()
	list, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range list {
		out = append(out, e.Name())
	}
	return strings.Join(out, " ")
}

func do(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestMoveThereAndBack(t *testing.T) {
	drive := router(t)
	put(t, filepath.Join(Flash, "snake.prev"), "a version from before drives", 0o755)
	do(t, ToDrive(drive))
	if at, err := Find(); err != nil || at.OnDrive {
		t.Fatalf("copied, but not switched: %+v %v", at, err)
	}
	do(t, Switch(drive))
	do(t, Settle())
	at, err := Find()
	if err != nil || !at.OnDrive || at.Drive != drive {
		t.Fatalf("%+v %v", at, err)
	}
	if got := names(t, Flash); got != "drive snake" {
		t.Errorf("left in flash: %s", got)
	}
	if got := names(t, at.Base); got != "asn config.json id snake token" {
		t.Errorf("on the drive: %s", got)
	}
	if fi, err := os.Stat(at.Base); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("folder: %v %v", fi.Mode(), err)
	}
	if fi, _ := os.Stat(filepath.Join(at.Base, "token")); fi.Mode().Perm() != 0o600 {
		t.Errorf("token: %v", fi.Mode())
	}
	if CanRun(at.Launch) || !CanRun(at.Program) {
		t.Error("the launcher and the program are mixed up")
	}

	// Under another name it is the same drive.
	other := filepath.Join(Root, "SSD(1) x")
	do(t, os.Rename(drive, other))
	mount(t, other, "ext4", "rw")
	if at, err = Find(); err != nil || at.Drive != other {
		t.Fatalf("%+v %v", at, err)
	}
	do(t, os.MkdirAll(GuardDir(), 0o700))
	do(t, ToFlash(at))
	do(t, Forget(at))
	if at, err := Find(); err != nil || at.OnDrive {
		t.Fatalf("%+v %v", at, err)
	}
	if got := names(t, Flash); got != "asn config.json snake token" {
		t.Errorf("in flash: %s", got)
	}
	if !CanRun(filepath.Join(Flash, "snake")) {
		t.Error("the program is not back")
	}
	if got := names(t, other); got != "" {
		t.Errorf("left on the drive: %s", got)
	}
}

func TestUndo(t *testing.T) {
	drive := router(t)
	before, _ := os.ReadFile(filepath.Join(Flash, "snake"))
	do(t, ToDrive(drive))
	do(t, Switch(drive))
	do(t, Undo())
	after, _ := os.ReadFile(filepath.Join(Flash, "snake"))
	if at, err := Find(); err != nil || at.OnDrive || string(after) != string(before) {
		t.Errorf("%+v %v", at, err)
	}
	if _, err := os.Stat(filepath.Join(Flash, "config.json")); err != nil {
		t.Error(err)
	}
}

// What is on the drive from an earlier time is kept.
func TestOldFolderStays(t *testing.T) {
	drive := router(t)
	do(t, os.Mkdir(filepath.Join(drive, Folder), 0o700))
	put(t, filepath.Join(drive, Folder, "config.json"), "old", 0o600)
	do(t, ToDrive(drive))
	m, _ := filepath.Glob(filepath.Join(drive, ".__snake-old-*.txt", "config.json"))
	if len(m) != 1 {
		t.Errorf("%s", names(t, drive))
	}
}

func TestMissingDrive(t *testing.T) {
	drive := router(t)
	do(t, ToDrive(drive))
	do(t, Switch(drive))
	base := filepath.Join(drive, Folder)
	do(t, NoteBase(base))
	if Lost(base) || Lost(Flash) {
		t.Error("nothing is lost yet")
	}
	do(t, os.RemoveAll(drive))
	put(t, Mounts, "", 0o644)
	at, err := Find()
	if !errors.Is(err, ErrMissing) || !at.OnDrive || at.Drive != "" || at.Base != base {
		t.Fatalf("%+v %v", at, err)
	}
	if !Lost(base) {
		t.Error("not lost")
	}
	if err := MkdirAll(filepath.Join(base, "asn"), 0o755); !errors.Is(err, ErrMissing) {
		t.Errorf("a folder for a missing drive: %v", err)
	}
	if err := Target(""); !errors.Is(err, ErrMissing) {
		t.Errorf("move back without the drive: %v", err)
	}
	put(t, filepath.Join(Flash, "snake.new"), "x", 0o755)
	do(t, Abandon(filepath.Join(Flash, "snake.new")))
	if at, err := Find(); err != nil || at.OnDrive {
		t.Errorf("%+v %v", at, err)
	}
}

func TestWhichDrives(t *testing.T) {
	drive := router(t)
	do(t, Target(drive))
	if Target("") == nil || Target("/tmp") == nil || Target(filepath.Join(drive, "..", "SSD2")) == nil {
		t.Error("a wrong target was taken")
	}
	mount(t, drive, "ext4", "ro")
	if err := Target(drive); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Error(err)
	}
	for _, fs := range []string{"vfat", "tntfs", "ufsd", "hfsplus"} {
		mount(t, drive, fs, "rw")
		if err := Target(drive); err == nil || !strings.Contains(err.Error(), "ext4") {
			t.Errorf("%s: %v", fs, err)
		}
	}
}

func TestLastMove(t *testing.T) {
	router(t)
	NoteMove(Move{To: "/x", Running: true})
	if !LastMove().Running {
		t.Error("has just begun")
	}
	old := time.Now().Add(-time.Minute)
	do(t, os.Chtimes(MoveFile, old, old))
	if m := LastMove(); m.Running || m.Error == "" {
		t.Errorf("%+v", m)
	}
}

// TestLauncher runs the program on the drive, from memory, and again only
// copies it when it changed. (Without the drive: engine TestIntegrationGuard.)
func TestLauncher(t *testing.T) {
	drive := router(t)
	do(t, ToDrive(drive))
	do(t, Switch(drive))
	sh := []string{"sh"}
	if b, err := exec.LookPath("busybox"); err == nil {
		sh = []string{b, "ash"}
	} else if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no shell")
	}
	run := func() string {
		t.Helper()
		cmd := exec.Command(sh[0], append(append(sh[1:len(sh):len(sh)], filepath.Join(Flash, "snake")), "hook", "x y")...)
		cmd.Env = append(os.Environ(), "SNAKE_FLASH="+Flash, "SNAKE_RUN="+RunDir, "SNAKE_MOUNTS="+Mounts, "SNAKE_DRIVES="+Root, "SNAKE_PIDFILE="+filepath.Join(RunDir, "pid"))
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return string(out)
	}
	if got := run(); got != "program "+RunPath()+" hook x y\n" {
		t.Fatalf("%q", got)
	}
	first, _ := os.Stat(RunPath())
	run()
	if again, _ := os.Stat(RunPath()); !os.SameFile(first, again) {
		t.Error("copied again without need")
	}
	prog := filepath.Join(drive, Folder, "snake")
	put(t, prog, "#!/bin/sh\necho new\n", 0o755)
	do(t, os.Chtimes(prog, time.Now(), time.Now().Add(5*time.Second)))
	Stamp(prog)
	if got := run(); got != "new\n" {
		t.Errorf("after an update: %q", got)
	}
}
