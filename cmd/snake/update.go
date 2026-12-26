package main

import (
	"bufio"
	"context"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/engine"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/site"
	"github.com/irisariuan/snake/internal/update"
)

// newUpdater manages the installed binary. repo is read on every check.
func newUpdater(repo func() string) *update.Updater {
	return &update.Updater{Bin: at.Program, OnDrive: at.OnDrive, Current: engine.Version, Repo: repo}
}

func repoFromConfig() string {
	if c, err := config.Load(paths().Config); err == nil {
		return c.Settings.UpdateRepo
	}
	return ""
}

// installedSelf reports whether this process runs the installed binary
// (not a copy in /tmp or a dev build).
func installedSelf() bool {
	self, err := os.Executable()
	if err != nil {
		return false
	}
	self, _ = filepath.EvalSymlinks(self)
	return self == at.Program || at.OnDrive && self == site.RunPath()
}

// restartVerified restarts the daemon from a detached helper process (which
// survives the daemon stopping) and rolls back if the new binary does not
// come up. The helper is the previous binary when there is one: it is the
// one known to work.
func restartVerified() error {
	helper := at.Program + ".prev"
	if _, err := os.Stat(helper); err != nil {
		helper = binPath()
	}
	devnull, _ := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	cmd := exec.Command(helper, "hook", "restart-verify")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = devnull, devnull, devnull
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// daemonHealthy waits for the daemon to answer on its socket, then checks it
// is still running a little later (a crash loop fails the second check).
func daemonHealthy(wait time.Duration) bool {
	deadline := time.Now().Add(wait)
	for {
		if pidAlive() {
			if _, err := call("GET", "/api/status", nil); err == nil {
				break
			}
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(time.Second)
	}
	time.Sleep(15 * time.Second)
	if !pidAlive() {
		return false
	}
	_, err := call("GET", "/api/status", nil)
	return err == nil
}

// hookRestartVerify runs detached after an update or rollback.
func hookRestartVerify() error {
	logx.Init("snake", true, false)
	time.Sleep(2 * time.Second) // let the API response reach the browser
	_ = stop(false)
	time.Sleep(time.Second)
	err := start()
	// The Addons page first: a browser that watched the update reloads as
	// soon as the new daemon answers, and must get the new interface. If
	// this version does not stay up, the page is written again below.
	if err == nil {
		remountWebUI()
	}
	if err == nil && daemonHealthy(60*time.Second) {
		v, _ := update.BinaryVersion(at.Program)
		logx.Infof("update: daemon %s is running", v)
		return nil
	}
	u := newUpdater(repoFromConfig)
	bad, _ := update.BinaryVersion(at.Program)
	if !u.CanRollback() {
		logx.Errorf("update: daemon %s did not start and there is no previous version", bad)
		return fmt.Errorf("daemon did not start")
	}
	v, err := u.Rollback()
	if err != nil {
		logx.Errorf("update: daemon %s did not start; rollback failed: %v", bad, err)
		return err
	}
	logx.Errorf("update: daemon %s did not start, rolled back to %s", bad, v)
	_ = stop(false)
	time.Sleep(time.Second)
	err = start()
	remountWebUI()
	return err
}

// remountWebUI rewrites the router's Addons page with the installed
// binary's web UI. The page holds the UI inline, so without this it kept
// the previous version's UI until the next reboot. This helper may be the
// previous binary, so it runs the installed one.
func remountWebUI() {
	if out, err := exec.Command(binPath(), "webui-mount").CombinedOutput(); err != nil {
		logx.Warnf("update: re-mount web UI page: %v: %s", err, strings.TrimSpace(string(out)))
	}
}

// A release notice is only a hint from a public topic, so it is rate
// limited: checks it starts are at least noticeGap apart, and each waits a
// random noticeJitter first so routers do not all ask GitHub in the same
// second. If the release is not visible yet, one more check follows after
// noticeRetry.
const (
	noticeGap    = 10 * time.Minute
	noticeJitter = 30 * time.Second
	noticeRetry  = 2 * time.Minute
)

// autoUpdate checks for releases a few minutes after start, then twice a
// day, and at once when the release workflow announces one on the notice
// topic (Settings.UpdateNotices); with auto_update on it installs them and
// restarts. The twice-daily check does not depend on the notices.
func autoUpdate(ctx context.Context, e *engine.Engine, u *update.Updater) {
	notice := make(chan struct{}, 1)
	l := &update.Listener{
		URL:      func() string { return e.Settings().UpdateNotices },
		OnNotice: func() { poke(notice) },
		OnState:  u.SetNotices,
	}
	go l.Run(ctx)

	t := time.NewTimer(3 * time.Minute)
	defer t.Stop()
	var (
		lastNotice time.Time
		retry      <-chan time.Time
	)
	for {
		noticed := false
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			t.Reset(12 * time.Hour)
		case <-retry:
			retry = nil
		case <-notice:
			wait := time.Duration(rand.Int63n(int64(noticeJitter)))
			if d := noticeGap - time.Since(lastNotice); d > wait {
				wait = d
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			drain(notice) // notices that arrived while waiting are covered
			lastNotice, noticed = time.Now(), true
			logx.Infof("update: release notice received, checking")
		}
		available, done := updateOnce(ctx, e, u)
		if done {
			return
		}
		if noticed && !available {
			retry = time.After(noticeRetry)
		}
	}
}

func poke(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

func drain(c chan struct{}) {
	select {
	case <-c:
	default:
	}
}

// updateOnce runs one update check and, with auto_update on, installs the
// release it finds. done: the new version is installed and the daemon is
// restarting.
func updateOnce(ctx context.Context, e *engine.Engine, u *update.Updater) (available, done bool) {
	cctx, cancel := context.WithTimeout(ctx, time.Minute)
	in, err := u.Check(cctx)
	cancel()
	if err != nil {
		logx.Warnf("update check: %v", err)
		return false, false
	}
	if !in.Available {
		return false, false
	}
	if !e.Settings().AutoUpdate || !installedSelf() {
		logx.Infof("update available: %s (running %s)", in.Latest, in.Current)
		return true, false
	}
	ictx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	v, err := u.Install(ictx)
	cancel()
	if err != nil {
		logx.Errorf("auto-update to %s: %v", in.Latest, err)
		return true, false
	}
	logx.Infof("auto-update: installed %s (was %s), restarting", v, in.Current)
	if err := restartVerified(); err != nil {
		logx.Errorf("auto-update: restart: %v", err)
		u.ClearProgress()
	}
	return true, true
}

// ---------- CLI ----------

func updateCmd(args []string) error {
	u := newUpdater(repoFromConfig)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if hasFlag(args, "--list") {
		return listReleases(ctx, u)
	}
	if want := flagValue(args, "--version"); want != "" {
		return installVersion(ctx, u, want, hasFlag(args, "--yes"))
	}
	in, err := u.Check(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("running %s, latest release %s (%s)\n", in.Current, in.Latest, in.URL)
	if !in.Comparable {
		fmt.Println("this is a development build: it cannot be compared with releases")
	}
	if hasFlag(args, "--check") {
		if in.Available {
			fmt.Println("update available: snake update")
		} else {
			fmt.Println("no update available")
		}
		return nil
	}
	if !in.Available && !hasFlag(args, "--force") {
		fmt.Println("already up to date (--force reinstalls the latest release)")
		return nil
	}
	if !hasFlag(args, "--yes") && !confirm(fmt.Sprintf("Install %s?", in.Latest)) {
		return nil
	}
	v, err := u.Install(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("installed %s; previous version kept for: snake rollback\n", v)
	return restartAfterSwap()
}

func listReleases(ctx context.Context, u *update.Updater) error {
	rels, err := u.Releases(ctx)
	if err != nil {
		return err
	}
	for _, r := range rels {
		var notes []string
		if r.Running {
			notes = append(notes, "running")
		}
		if r.Previous {
			notes = append(notes, "kept for rollback")
		}
		if r.Experimental {
			notes = append(notes, "experimental")
		} else if r.Prerelease {
			notes = append(notes, "pre-release")
		}
		if !r.Installable {
			notes = append(notes, "no "+update.Asset()+" binary")
		}
		date := "-" // not known while GitHub's API refuses
		if !r.Published.IsZero() {
			date = r.Published.Format("2006-01-02")
		}
		fmt.Printf("%-12s %-10s  %s\n", r.Version, date, strings.Join(notes, ", "))
	}
	fmt.Println("install one with: snake update --version <version>")
	return nil
}

func installVersion(ctx context.Context, u *update.Updater, want string, yes bool) error {
	q := fmt.Sprintf("Install %s (running %s)?", want, u.Current)
	older := update.Newer(u.Current, want)
	if older {
		q = fmt.Sprintf("Install %s, older than the running %s? Settings it does not know are ignored, and if it cannot start with this configuration snake rolls back.", want, u.Current)
	}
	if !yes && !confirm(q) {
		return nil
	}
	if update.Channel(u.Current) == update.ChannelExperimental {
		_, _ = u.Check(ctx) // learns the latest stable release, for Pins below
	}
	v, err := u.InstallVersion(ctx, want)
	if err != nil {
		return err
	}
	fmt.Printf("installed %s; previous version kept for: snake rollback\n", v)
	if u.Pins(v) {
		pinVersion()
	}
	return restartAfterSwap()
}

// pinVersion turns automatic updates off after going back to an older
// version: the next check would install the latest release again.
func pinVersion() {
	c, err := config.Load(paths().Config)
	if err != nil || !c.Settings.AutoUpdate {
		return
	}
	c.Settings.AutoUpdate = false
	if err := config.Save(paths().Config, c); err == nil {
		fmt.Println("automatic updates turned off (turn them back on in Settings → Updates)")
	}
}

func rollbackCmd(args []string) error {
	u := newUpdater(repoFromConfig)
	prev := u.PreviousVersion()
	if prev == "" {
		return fmt.Errorf("no previous version to roll back to")
	}
	if !hasFlag(args, "--yes") && !confirm(fmt.Sprintf("Roll back to %s?", prev)) {
		return nil
	}
	v, err := u.Rollback()
	if err != nil {
		return err
	}
	fmt.Printf("rolled back to %s (run snake rollback again to undo)\n", v)
	if update.Newer(u.Current, v) {
		pinVersion()
	}
	return restartAfterSwap()
}

func restartAfterSwap() error {
	if !pidAlive() {
		fmt.Println("daemon not running; start it with: snake start")
		return nil
	}
	if err := restartVerified(); err != nil {
		return err
	}
	fmt.Println("daemon restarting (rolls back automatically if it does not come up)")
	return nil
}

func confirm(q string) bool {
	fmt.Print(q + " [y/N] ")
	l, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	l = strings.ToLower(strings.TrimSpace(l))
	return l == "y" || l == "yes"
}
