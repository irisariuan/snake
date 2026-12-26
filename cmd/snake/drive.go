package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/irisariuan/snake/internal/engine"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/site"
	"github.com/irisariuan/snake/internal/system"
)

// Moving snake between the router's flash and a USB drive.

// handOver gives the command to the launcher when snake lives on a drive
// that is not there, and this is the program in flash: a move was cut short
// before the launcher took its place. Only the launcher applies the kill
// switch without the drive.
func handOver() {
	self, err := os.Executable()
	if err != nil || atErr == nil || self != at.Launch {
		return
	}
	if err := site.Heal(at); err != nil {
		fmt.Fprintln(os.Stderr, "snake:", err)
		return
	}
	_ = syscall.Exec(at.Launch, os.Args, os.Environ())
}

func driveCmd(args []string) error {
	var words []string
	for _, a := range args {
		if !strings.HasPrefix(a, "--") {
			words = append(words, a)
		}
	}
	switch {
	case len(words) == 0 || words[0] == "list" && len(words) == 1:
		return driveList()
	case words[0] == "move" && len(words) == 2:
		return driveMove(words[1], hasFlag(args, "--yes"), hasFlag(args, "--background"))
	}
	return fmt.Errorf("usage: snake drive [list] | snake drive move <name>|internal [--yes]")
}

func driveList() error {
	switch {
	case !at.OnDrive:
		fmt.Println("Snake is in the router's own storage")
	case atErr != nil:
		fmt.Printf("Snake is on the USB drive %s, which is not connected\n", site.Name())
	default:
		fmt.Println("Snake is on the USB drive", at.Drive)
	}
	ds := site.Drives()
	if len(ds) == 0 {
		fmt.Println("no USB drive is connected")
	}
	for _, d := range ds {
		note := "move here with: snake drive move '" + d.Name + "'"
		if d.Problem != "" {
			note = d.Problem
		}
		if d.Current {
			note = "Snake is here"
		}
		fmt.Printf("  %s (%s, %d of %d MB free): %s\n", d.Name, d.FS, d.Free>>20, d.Size>>20, note)
	}
	return nil
}

func driveMove(where string, yes, background bool) error {
	target := ""
	if where != "internal" {
		target = where
		if !strings.HasPrefix(where, "/") {
			target = filepath.Join(site.Root, where)
		}
	}
	if err := site.Target(target); err != nil {
		return err
	}
	q := "Move Snake back to the router's own storage? Its copy on the USB drive is deleted."
	if target != "" {
		q = fmt.Sprintf("Move Snake to %s? Settings and keys will be only there: if the drive breaks, they are lost. Whoever has the drive can read them.", target)
	}
	if !yes && !confirm(q+" Snake restarts.") {
		return nil
	}
	f, err := os.OpenFile(site.MoveLock, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("Snake is being moved already")
	}
	signal.Ignore(syscall.SIGHUP) // the SSH session may end
	if background {
		logx.Init("snake", true, false)
		time.Sleep(time.Second) // let the answer reach the browser
	}
	site.NoteMove(site.Move{To: target, Running: true})
	if target == "" {
		err = moveToFlash()
	} else {
		err = moveToDrive(target)
	}
	m := site.Move{To: target}
	if err != nil {
		m.Error = err.Error()
		logx.Errorf("move: %v", err)
	} else {
		logx.Infof("move: snake is in %s now", at.Base)
		fmt.Println("done: snake is in", at.Base)
	}
	site.NoteMove(m)
	return err
}

// goTo makes s the place the rest of this process works with.
func goTo(s site.Site) { at, atErr = s, nil }

// moveToDrive: the rules stay in the kernel while the daemon is stopped, so
// the policies and kill switches hold throughout.
func moveToDrive(path string) error {
	was := pidAlive()
	old := at
	back := func(err error) error {
		goTo(old)
		_ = writeHooks()
		if was {
			if e := launch(); e != nil {
				err = fmt.Errorf("%w; and Snake did not start again: %v", err, e)
			}
		}
		return err
	}
	if err := stop(false); err != nil {
		return err
	}
	if err := site.ToDrive(path); err != nil {
		return back(err)
	}
	neu := site.On(path)
	goTo(neu)
	if err := writeGuard(); err != nil {
		_ = site.Forget(neu)
		_ = os.RemoveAll(site.GuardDir())
		return back(err)
	}
	if err := site.Switch(path); err != nil {
		_ = site.Forget(neu)
		return back(err)
	}
	err := writeHooks()
	if err == nil {
		err = launch()
	}
	if err == nil && !daemonHealthy(60*time.Second) {
		err = errors.New("Snake did not start from the USB drive, so it stays where it was")
	}
	if err != nil {
		_ = stop(false)
		if e := site.Undo(); e != nil {
			// The launcher and the drive still work together.
			goTo(neu)
			_ = launch()
			return fmt.Errorf("%w; going back failed: %v", err, e)
		}
		_ = site.Forget(neu)
		return back(err)
	}
	remountWebUI()
	if err := site.Settle(); err != nil {
		logx.Warnf("move: %v", err)
	}
	return nil
}

func moveToFlash() error {
	old := at
	if err := stop(false); err != nil {
		return err
	}
	if err := site.ToFlash(old); err != nil {
		if s, e := site.Find(); e == nil {
			goTo(s) // where the pointer says
		}
		if at.OnDrive {
			_ = site.Heal(at)
			_ = site.Settle()
		}
		_ = launch()
		return err
	}
	goTo(site.In())
	err := writeHooks()
	if err == nil {
		err = launch()
	}
	if err == nil && !daemonHealthy(60*time.Second) {
		err = errors.New("Snake did not start from the router's own storage, so it stays on the USB drive")
	}
	if err != nil {
		_ = stop(false)
		goTo(old)
		if e := writeGuard(); e != nil {
			logx.Warnf("move: kill switch for a missing USB drive: %v", e)
		}
		if e := site.Switch(old.Drive); e != nil {
			goTo(site.In())
			_ = launch()
			return fmt.Errorf("%w; going back failed: %v", err, e)
		}
		_ = writeHooks()
		_ = site.Settle()
		_ = launch()
		return err
	}
	remountWebUI()
	if err := site.Forget(old); err != nil {
		logx.Warnf("move: the copy on the USB drive could not be deleted: %v", err)
	}
	_ = os.Remove(site.DNSMasq)
	_ = os.Remove(site.RunPath())
	return nil
}

// writeGuard writes the kill switch that works without the drive, from the
// settings on it: before anything depends on it.
func writeGuard() error {
	e := engine.New(paths(), system.Exec{})
	if err := e.Load(); err != nil {
		return err
	}
	e.DetectCaps()
	return e.WriteGuard()
}

// moveInBackground starts a move that outlives the daemon, for the page.
func moveInBackground(path string) error {
	if err := site.Target(path); err != nil {
		return err
	}
	if site.Moving() {
		return errors.New("Snake is being moved already")
	}
	where := path
	if where == "" {
		where = "internal"
	}
	devnull, _ := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	cmd := exec.Command(binPath(), "drive", "move", where, "--yes", "--background")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = devnull, devnull, devnull
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	site.NoteMove(site.Move{To: path, Running: true})
	if err := cmd.Start(); err != nil {
		site.NoteMove(site.Move{To: path, Error: err.Error()})
		return err
	}
	go func() { // a move that ends before the daemon is stopped
		if err := cmd.Wait(); err != nil {
			if m := site.LastMove(); m.Running {
				site.NoteMove(site.Move{To: path, Error: "the move did not start: " + err.Error()})
			}
		}
	}()
	return nil
}

// settleOnDrive finishes a move that was cut short after the drive counted:
// the settings and keys are still in flash as well.
func settleOnDrive(ctx context.Context) {
	if err := site.Heal(at); err != nil {
		logx.Warnf("launcher: %v", err)
	}
	if err := writeHooks(); err != nil {
		logx.Warnf("hooks: %v", err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Minute):
		if !site.Moving() && !site.Lost(at.Base) {
			if err := site.Settle(); err != nil {
				logx.Warnf("remove what moved to the USB drive: %v", err)
			}
		}
	}
}

// abandonDrive goes back to flash without the drive: its settings are lost.
func abandonDrive() error {
	fmt.Println("warning: the settings on the USB drive are not used any more. Until you set Snake up again there are no policies and no kill switches.")
	self, err := os.Executable()
	if err != nil {
		return err
	}
	b, err := os.ReadFile(self)
	if err != nil {
		return err
	}
	// The program first: there may be no room for it, and until it is in
	// place the launcher must know what to block.
	next := at.Launch + ".new"
	if err := system.WriteFile(next, b, 0o755); err != nil {
		_ = os.Remove(next)
		return err
	}
	_ = stop(true)
	if err := site.Abandon(next); err != nil {
		return err
	}
	goTo(site.In())
	return nil
}
