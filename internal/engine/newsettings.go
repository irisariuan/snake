package engine

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/settings"
	"github.com/irisariuan/snake/internal/system"
)

// The router's settings are to move to the format of the Snake Apps (package
// settings). Until then the daemon keeps a second file in that format beside
// config.json, which shows whether every router's settings can be said in it.
// It is read only while the experiment FlagSettings is on, and only when it holds
// the same settings as config.json: an older version, the commands of
// snake that change settings and people change that one alone, and then it
// counts.

// maxSettings is the largest file that is kept. Above it the settings are only
// converted and compared: the space on the router's flash is for config.json
// and updates.
const maxSettings = 256 << 10

// settingsDelay is how long after a change the file is written: when the new
// rules are in place. Both take memory with long lists.
var settingsDelay = 10 * time.Second

// settingsPath is the file in the apps' format beside the configuration.
func settingsPath(config string) string { return filepath.Join(filepath.Dir(config), "settings.json") }

// settingsChanged has the daemon write the other file again.
func (e *Engine) settingsChanged() {
	select {
	case e.sharedKick <- struct{}{}:
	default: // about to be written
	}
}

// keepSettings writes the other file at each change, beside the daemon's other
// work: long rule lists take a while.
func (e *Engine) keepSettings(ctx context.Context) {
	told := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-e.sharedKick:
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(settingsDelay):
		}
		cannot, err := e.writeSettings()
		if err != nil {
			logx.Warnf("write the settings in the format of the Snake Apps: %v", err)
		}
		problem := ""
		if cannot != nil {
			problem = cannot.Error()
		}
		if problem != "" && problem != told {
			e.event("", "config", "these settings cannot be written in the format of the Snake Apps yet (nothing else is affected): %s", problem)
		}
		told = problem
	}
}

var errConversion = errors.New("a fault in the conversion")

// encodeSettings is settings.Encode. A fault in it must not stop the daemon:
// everything else works without the other file.
func encodeSettings(c *config.Config) (b []byte, err error) {
	defer func() {
		if recover() != nil { // what it says could hold settings
			b, err = nil, errConversion
		}
	}()
	return settings.Encode(c)
}

// writeSettings writes the other file. It removes the file when the settings
// cannot be said in it (cannot says why) or it is too large, so that none with
// older settings stays behind.
func (e *Engine) writeSettings() (cannot, err error) {
	if e.DryRun {
		return nil, nil
	}
	e.mu.Lock()
	c := e.cfg // read-only: a change replaces it
	e.mu.Unlock()
	path := settingsPath(e.P.Config)
	b, cannot := encodeSettings(c)
	if cannot == nil && len(b) <= maxSettings {
		if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, b) {
			return nil, nil
		}
		if err = system.WriteFile(path, b, 0o600); err == nil { // it holds the tunnels' keys
			return nil, nil
		}
	}
	if rerr := os.Remove(path); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
		err = errors.Join(err, rerr)
	}
	return cannot, err
}

// readSettings returns the settings of the other file in place of c, those of
// config.json, where the person wants that and both files hold the same. What is not saved
// (MigratedMarkMask) is only in c.
func (e *Engine) readSettings(c *config.Config) *config.Config {
	if !c.Experiment(config.FlagSettings, Experimental()).Router {
		return c
	}
	b, err := os.ReadFile(settingsPath(e.P.Config))
	if err == nil {
		var s *config.Config
		if s, err = decodeSettings(b, c); err == nil {
			e.event("", "config", "settings read from the file in the format of the Snake Apps")
			return s
		}
	}
	logx.Warnf("read the settings in the format of the Snake Apps: %v", err)
	e.event("", "config", "settings read from the router's own file: the one in the format of the Snake Apps is missing or not the same")
	return c
}

// decodeSettings is settings.DecodeSame, with the care of encodeSettings.
func decodeSettings(b []byte, c *config.Config) (s *config.Config, err error) {
	defer func() {
		if recover() != nil {
			s, err = nil, errConversion
		}
	}()
	return settings.DecodeSame(b, c)
}
