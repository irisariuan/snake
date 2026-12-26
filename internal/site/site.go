// Package site knows where snake lives: in the router's own flash, or on a
// USB drive. On a drive are the program, the settings, the keys and the
// rollback copy. What stays in flash is only what must work without the
// drive:
//
//	/jffs/addons/snake/snake     launcher.sh: runs the program on the drive,
//	                             and the kill switch while the drive is missing
//	/jffs/addons/snake/drive     which drive it is (see pointer)
//	/jffs/addons/snake/guard/    the kill switch's rules (engine/guard.go)
//	/jffs/addons/snake/disabled  the emergency switch
//
// The firmware starts its services, and so snake's hooks, before it mounts
// USB drives (Asuswrt-Merlin rc/init.c: start_services, then start_usb), so
// the drive is never there yet when the router boots.
//
// The program runs from a copy in memory (Site.Run): a drive that is pulled
// out does not end the daemon, and one that is to be unmounted is not busy.
package site

import (
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/irisariuan/snake/internal/system"
)

// Locations; variables for the tests.
var (
	Flash  = "/jffs/addons/snake"
	RunDir = "/var/run/snake.d" // in memory, for root only
	// DNSMasq is snake's part of the DNS settings while it lives on a
	// drive. In memory, because dnsmasq does not start when it is missing.
	DNSMasq = "/var/run/snake-dnsmasq.conf"
	Mounts  = "/proc/mounts"
	Root    = "/tmp/mnt" // where the firmware mounts USB drives (POOL_MOUNT_ROOT)
)

// Folder is snake's folder on a drive. The name is one that the firmware
// hides from network shares ("veto files = /.__*.txt*/..." in
// libdisk/write_smb_conf.c): with guest login on, everyone in the home
// network reaches the whole drive as the router's administrator, and this
// folder holds keys and the program that runs as root.
const Folder = ".__snake.txt"

// DriveMark is in every binary that can run from a drive. An older version
// would look for its settings in flash, find none and start without any
// policy: without the kill switches.
const DriveMark = "snake-runs-from:drive-1:end"

//go:embed launcher.sh
var launcher string

// Launcher is the script that takes the program's place in flash.
func Launcher() []byte { return []byte(launcher) }

// ErrMissing: snake lives on a drive that is not there.
var ErrMissing = errors.New("the USB drive that Snake is on is not connected")

// Site is where snake's files are.
type Site struct {
	// Base holds the settings and everything else that is kept.
	Base string
	// Program is the installed binary, which updates replace.
	Program string
	// Launch starts snake: the binary, or the launcher.
	Launch string
	// Drive is the mount point of the drive, "" in flash.
	Drive string
	// OnDrive: snake lives on a drive, also while that is missing.
	OnDrive bool
}

// In is the place in flash.
func In() Site {
	bin := filepath.Join(Flash, "snake")
	return Site{Base: Flash, Program: bin, Launch: bin}
}

// On is the place on the drive mounted at mount.
func On(mount string) Site {
	base := filepath.Join(mount, Folder)
	return Site{Base: base, Program: filepath.Join(base, "snake"), Launch: filepath.Join(Flash, "snake"), Drive: mount, OnDrive: true}
}

// Files that stay in flash.
func PointerPath() string  { return filepath.Join(Flash, "drive") }
func GuardDir() string     { return filepath.Join(Flash, "guard") }
func DisabledPath() string { return filepath.Join(Flash, "disabled") }

// Files in memory while snake lives on a drive.
func RunPath() string      { return filepath.Join(RunDir, "snake") }
func lastBasePath() string { return filepath.Join(RunDir, "base") }

// pointer is the content of PointerPath: the id in the drive's folder, and
// the drive's name for messages. The id finds the drive under whatever name
// it is mounted ("SSD" becomes "SSD(1)" when another one has the name).
type pointer struct{ id, name string }

func readPointer() (pointer, bool) {
	b, err := os.ReadFile(PointerPath())
	if err != nil {
		return pointer{}, false
	}
	id, name, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
	return pointer{strings.TrimSpace(id), strings.TrimSpace(name)}, id != ""
}

// Find says where snake lives now. When its drive is missing the error is
// ErrMissing, and Base is where it was last, which does not exist.
func Find() (Site, error) {
	p, ok := readPointer()
	if !ok {
		return In(), nil
	}
	for _, d := range mounted() {
		if id, err := os.ReadFile(filepath.Join(d.Path, Folder, "id")); err == nil && strings.TrimSpace(string(id)) == p.id {
			return On(d.Path), nil
		}
	}
	s := On(filepath.Join(Root, "missing"))
	if b, err := os.ReadFile(lastBasePath()); err == nil && strings.HasPrefix(string(b), Root+"/") {
		s = On(filepath.Dir(strings.TrimSpace(string(b))))
	}
	s.Drive = ""
	return s, ErrMissing
}

// Name is the name of the drive snake lives on, "" in flash.
func Name() string {
	p, _ := readPointer()
	return p.name
}

// LastBase is the folder the running daemon uses.
func LastBase() string {
	b, _ := os.ReadFile(lastBasePath())
	return strings.TrimSpace(string(b))
}

// NoteBase records the folder the daemon uses.
func NoteBase(base string) error {
	if err := os.MkdirAll(RunDir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(lastBasePath(), []byte(base+"\n"), 0o600)
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func writePointer(p pointer) error {
	return system.WriteFile(PointerPath(), []byte(p.id+"\n"+p.name+"\n"), 0o600)
}

// Drive is a mounted USB drive.
type Drive struct {
	Path string `json:"path"` // mount point
	Name string `json:"name"`
	FS   string `json:"fs"`
	Free int64  `json:"free"` // bytes
	Size int64  `json:"size"`
	// Problem is why snake cannot live there, "" when it can.
	Problem string `json:"problem,omitempty"`
	// Current: snake lives there.
	Current bool `json:"current,omitempty"`

	readOnly bool
}

// mounted lists the USB drives, without asking them anything.
func mounted() []Drive {
	b, err := os.ReadFile(Mounts)
	if err != nil {
		return nil
	}
	var out []Drive
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) < 4 || !strings.HasPrefix(f[0], "/dev/") {
			continue
		}
		p := unescape(f[1])
		if filepath.Dir(p) != Root {
			continue
		}
		d := Drive{Path: p, Name: filepath.Base(p), FS: f[2]}
		for _, o := range strings.Split(f[3], ",") {
			d.readOnly = d.readOnly || o == "ro"
		}
		out = append(out, d)
	}
	return out
}

// unescape undoes the octal escapes of /proc/mounts ("\040" is a space).
func unescape(s string) string {
	return strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(s)
}

// Drives lists the USB drives and says which can hold snake.
func Drives() []Drive {
	at, _ := Find()
	out := mounted()
	for i := range out {
		d := &out[i]
		d.Free, d.Size = space(d.Path)
		d.Current = at.Drive == d.Path
		d.Problem = d.problem()
	}
	return out
}

func (d Drive) problem() string {
	switch {
	case !strings.HasPrefix(d.FS, "ext"):
		// FAT and NTFS are mounted with umask=0000: everyone could read
		// the keys and change the program.
		return fmt.Sprintf("this drive is formatted as %s, which cannot protect Snake's keys: it needs ext4, ext3 or ext2", d.FS)
	case d.readOnly:
		return "this drive is read-only"
	case strings.ContainsAny(d.Path, "\n\t\\"):
		return "this drive's name has characters that Snake cannot use"
	}
	return ""
}

// Lost reports whether base is snake's folder on a drive that is gone.
func Lost(base string) bool {
	if filepath.Base(base) != Folder {
		return false
	}
	_, err := os.Stat(filepath.Join(base, "id"))
	return err != nil
}

// MkdirAll is os.MkdirAll, but makes nothing for a drive that is gone: the
// folder would be in memory, take what is saved and lose it, and the drive
// would be mounted under another name because of it.
func MkdirAll(dir string, perm os.FileMode) error {
	for d := dir; d != filepath.Dir(d); d = filepath.Dir(d) {
		if Lost(d) {
			return ErrMissing
		}
	}
	return os.MkdirAll(dir, perm)
}

// Stamp gives a program on the drive a time in whole seconds, which its copy
// in memory can have too: the launcher tells by it whether they are the same.
func Stamp(path string) {
	if fi, err := os.Stat(path); err == nil {
		t := fi.ModTime().Truncate(time.Second)
		_ = os.Chtimes(path, t, t)
	}
}
