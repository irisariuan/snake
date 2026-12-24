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
// config.json, which stays the one in use. Nothing reads the second file: it
// shows whether every router's settings can be said in the other format. An
// older version leaves it alone, and the next start of this one writes it
// again.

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

// encodeSettings is settings.Encode. A fault in it must not stop the daemon:
// everything else works without the other file.
func encodeSettings(c *config.Config) (b []byte, err error) {
	defer func() {
		if recover() != nil { // what it says could hold settings
			b, err = nil, errors.New("a fault in the conversion")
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
