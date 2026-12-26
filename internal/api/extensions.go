package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/irisariuan/snake-core/shared/content"
	"github.com/irisariuan/snake-core/shared/extension"
	"github.com/irisariuan/snake-core/shared/extension/keep"
	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake-core/shared/sitelist"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/engine"
	"github.com/irisariuan/snake/internal/inspect"
)

// maxExtension is the longest request with the code of one extension, which
// grows in JSON.
const maxExtension = 2 << 20

// extensionRoutes are the calls of the Extensions page. Their code is a part
// of the configuration; which code may run is decided here, on this router's
// page only (package keep, whose calls these are but for the first two).
func (s *Server) extensionRoutes(mux *http.ServeMux) {
	mux.HandleFunc("PUT /api/extensions/{name}", s.putExtension)
	mux.HandleFunc("DELETE /api/extensions/{name}", s.deleteExtension)
	keep.Routes(mux, "/api/extensions", nil, keep.API{
		With: func(f func(*keep.Keeper)) { f(s.E.Extensions()) },
		Record: func(json.RawMessage) (c extension.Connection, _ error) {
			return c, errors.New("the router keeps no list of connections")
		},
		Event: func(id uint64) (inspect.Event, bool) { return s.E.Hub().Event(id) },
	})
}

func sameExtension(a, b string) bool { return match.ExtensionKey(a) == match.ExtensionKey(b) }

// putExtension saves an extension in place of the one with the name in the path
// (?new=1: a new one). Before is the code that the page had read.
func (s *Server) putExtension(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name, Code string
		Before     *string
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxExtension)).Decode(&req); err != nil {
		writeErr(w, 400, err)
		return
	}
	old, isNew := r.PathValue("name"), r.URL.Query().Get("new") == "1"
	s.changeExtensions(w, r, func(c *config.Config) error {
		at := -1
		if !isNew {
			at = slices.IndexFunc(c.Extensions, func(x config.Extension) bool { return sameExtension(x.Name, old) })
			switch {
			case at < 0:
				return errors.New("there is no such extension")
			case req.Before != nil && *req.Before != c.Extensions[at].Code:
				return errors.New("the extension was changed meanwhile: copy your code, then open it again")
			}
			if !sameExtension(old, req.Name) {
				if by := usersOf(c, old); by != "" {
					return fmt.Errorf("%s uses this extension by its name, so the name has to stay", by)
				}
			}
		}
		x := config.Extension{Name: req.Name, Code: req.Code}
		if at < 0 {
			c.Extensions = append(c.Extensions, x)
		} else {
			c.Extensions[at] = x
		}
		return nil // the rest is for Validate
	})
}

func (s *Server) deleteExtension(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	s.changeExtensions(w, r, func(c *config.Config) error {
		c.Extensions = slices.DeleteFunc(c.Extensions, func(x config.Extension) bool { return sameExtension(x.Name, name) })
		return nil
	})
}

func (s *Server) changeExtensions(w http.ResponseWriter, r *http.Request, change func(*config.Config) error) {
	var before string
	c, err := s.E.UpdateConfig(func(c *config.Config) error {
		before = engine.PoliciesRevision(c)
		return change(c)
	})
	if err != nil {
		changeErr(w, r, err, c, map[string]any{"before": before})
		return
	}
	writeChanged(w, r, c, map[string]any{"before": before})
}

// usersOf names a policy, or the list, whose rules ask the extension ("": none
// does).
func usersOf(c *config.Config, name string) string {
	runs := func(lines []string) bool {
		return slices.ContainsFunc(lines, func(line string) bool {
			l, err := sitelist.Read(line)
			return err == nil && l.Action != nil && l.Action.Rules[0].Action == content.Extension && sameExtension(l.Action.Rules[0].Run.Name, name)
		})
	}
	for _, p := range c.Policies {
		if runs(p.MITM) || slices.ContainsFunc(match.Extensions(p.Domains), func(n string) bool { return sameExtension(n, name) }) {
			return fmt.Sprintf("the policy %q", p.Name)
		}
	}
	if runs(c.MITM.SiteRules) {
		return "the list of intercepted sites"
	}
	return ""
}
