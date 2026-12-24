package engine

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/irisariuan/snake/internal/settings"
	"github.com/irisariuan/snake/internal/system"
)

// The router's settings are to move to the format of the Snake Apps (package
// settings). Until then the daemon keeps a second file in that format beside
// config.json, which stays the one in use. Nothing reads the second file: it
// shows whether every router's settings can be said in the other format. An
// older version leaves it alone, and the next start of this one writes it
// again.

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
		problem := ""
		if err := e.writeSettings(); err != nil {
			problem = err.Error()
		}
		if problem != "" && problem != told {
			e.event("", "config", "these settings cannot be written in the format of the Snake Apps yet (nothing else is affected): %s", problem)
		}
		told = problem
	}
}

// writeSettings writes the other file, or removes it when the settings cannot
// be said in it: it is never one that does not fit config.json.
func (e *Engine) writeSettings() error {
	if e.DryRun {
		return nil
	}
	e.mu.Lock()
	c := e.cfg // read-only: a change replaces it
	e.mu.Unlock()
	path := settingsPath(e.P.Config)
	b, err := settings.Encode(c)
	if err == nil {
		if old, rerr := os.ReadFile(path); rerr == nil && bytes.Equal(old, b) {
			return nil
		}
		err = system.WriteFile(path, b, 0o600) // it holds the tunnels' keys
	}
	if err != nil {
		if rerr := os.Remove(path); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
			err = errors.Join(err, rerr)
		}
	}
	return err
}
