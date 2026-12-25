package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/parsed"
	"github.com/irisariuan/snake-core/shared/sitelist"
	"github.com/irisariuan/snake-core/shared/tryrule"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/inspect"
)

// tryBody is how much of a body rules are tried on: a router has little memory.
const tryBody = 256 << 10

// tryRoutes make rules from requests that the live viewer kept, try rules on
// them and say what rules changed. Nothing is sent, saved or counted.
func (s *Server) tryRoutes(mux *http.ServeMux) {
	read := func(w http.ResponseWriter, r *http.Request, into any) bool {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, againMax)).Decode(into); err != nil {
			writeErr(w, 400, err)
			return false
		}
		return true
	}
	// policy: the one whose list of sites counted for the request (0: the
	// list for no policy; not there: not known).
	mux.HandleFunc("POST /api/mitm/rule", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			ID   uint64        `json:"id"`
			Make sitelist.Make `json:"make"`
		}
		if !read(w, r, &q) {
			return
		}
		m, err := tryrule.Make(s.E.Hub(), q.ID, q.Make)
		if err != nil {
			badRequest(w, err)
			return
		}
		out := struct {
			tryrule.Made
			Policy *int `json:"policy,omitempty"`
		}{Made: m}
		if id, ok := s.E.TookRequest(q.ID); ok {
			out.Policy = &id
		}
		writeJSON(w, out)
	})
	// The line of a fake answer that a person wrote.
	mux.HandleFunc("POST /api/mitm/fake", func(w http.ResponseWriter, r *http.Request) {
		var f sitelist.Fake
		if !read(w, r, &f) {
			return
		}
		line, err := f.Line()
		if err != nil {
			writeJSON(w, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, map[string]string{"line": line})
	})
	var one sync.Mutex // each takes the memory of several bodies
	mux.HandleFunc("POST /api/mitm/try", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			ID      uint64               `json:"id"`
			Lines   []string             `json:"lines"`
			Content []config.ContentRule `json:"content"`
		}
		if !read(w, r, &q) {
			return
		}
		if len(q.Lines) > sitelist.Max || len(q.Content) > config.MaxContentRules {
			writeErr(w, 400, errors.New("these are too many rules"))
			return
		}
		o := tryrule.Options{Lines: q.Lines, Count: len(q.Content), Most: tryBody}
		if set := inspect.Compile(0, "", q.Content); set != nil {
			o.Content = set.Rules
		}
		one.Lock()
		res, err := func() (tryrule.Result, error) {
			defer one.Unlock()
			return tryrule.Try(s.E.Hub(), q.ID, o)
		}()
		if err != nil {
			badRequest(w, err)
			return
		}
		writeJSON(w, res)
	})
	mux.HandleFunc("GET /api/mitm/live/{id}/changes", func(w http.ResponseWriter, r *http.Request) {
		h := s.E.Hub()
		h.Flush(time.Second)
		ev, ok := h.Event(pathID(r))
		if !ok {
			badRequest(w, inspect.ErrGone)
			return
		}
		writeJSON(w, map[string]any{"changes": append([]parsed.Change{}, parsed.Changes(ev)...)})
	})
}
