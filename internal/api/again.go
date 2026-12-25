package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/irisariuan/snake-core/shared/export"

	"github.com/irisariuan/snake/internal/engine"
	"github.com/irisariuan/snake/internal/inspect"
)

// againMax bounds a request that a person wrote: its body can be 256 KB,
// which JSON can make six times as long.
const againMax = 2 << 20

// holds is what the page is told of the pause: never null, as an empty list
// means that nothing is paused.
type holds struct {
	Sites []string `json:"hold"`
	What  string   `json:"hold_what"`
}

func holdingNow(h *inspect.Hub) holds {
	sites, what := h.Holding()
	return holds{append([]string{}, sites...), what}
}

func badRequest(w http.ResponseWriter, err error) {
	code := 400
	if errors.Is(err, inspect.ErrGone) {
		code = 404
	}
	// The switch has another name on this page.
	writeErr(w, code, errors.New(strings.Replace(err.Error(), "Live Traffic", `"Show content"`, 1)))
}

func pathID(r *http.Request) uint64 {
	n, _ := strconv.ParseUint(r.PathValue("id"), 10, 64)
	return n
}

// againRoutes are what a viewer can do with requests: pause them, change
// them, send them again and take them along. Nothing of it is saved.
func (s *Server) againRoutes(mux *http.ServeMux) {
	read := func(w http.ResponseWriter, r *http.Request, into any) bool {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, againMax)).Decode(into); err != nil {
			writeErr(w, 400, err)
			return false
		}
		return true
	}
	bad, id := badRequest, pathID
	// Requests to these sites wait until the person lets them go, their
	// answers or both ("what"). The stream tells what is paused.
	mux.HandleFunc("PUT /api/mitm/live/hold", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Sites []string `json:"sites"`
			What  string   `json:"what"`
		}
		if !read(w, r, &in) {
			return
		}
		if err := s.E.Hub().Hold(in.Sites, in.What); err != nil {
			bad(w, err)
			return
		}
		writeJSON(w, holdingNow(s.E.Hub()))
	})
	mux.HandleFunc("POST /api/mitm/live/{id}/go", func(w http.ResponseWriter, r *http.Request) {
		var a inspect.Answer
		if !read(w, r, &a) {
			return
		}
		if err := s.E.Hub().LetGo(id(r), a); err != nil {
			bad(w, err)
			return
		}
		writeJSON(w, map[string]string{"result": "sent"})
	})
	mux.HandleFunc("GET /api/mitm/live/{id}/answer", func(w http.ResponseWriter, r *http.Request) {
		a, err := s.E.Hub().Reply(id(r))
		if err != nil {
			bad(w, err)
			return
		}
		writeJSON(w, a)
	})
	mux.HandleFunc("POST /api/mitm/live/{id}/answer", func(w http.ResponseWriter, r *http.Request) {
		var a inspect.ReplyAnswer
		if !read(w, r, &a) {
			return
		}
		if err := s.E.Hub().LetReplyGo(id(r), a); err != nil {
			bad(w, err)
			return
		}
		writeJSON(w, map[string]string{"result": "sent"})
	})
	mux.HandleFunc("GET /api/mitm/live/{id}/request", func(w http.ResponseWriter, r *http.Request) {
		d, err := s.E.Hub().Draft(id(r))
		if err != nil {
			bad(w, err)
			return
		}
		writeJSON(w, d)
	})
	mux.HandleFunc("POST /api/mitm/send", func(w http.ResponseWriter, r *http.Request) {
		var d inspect.Draft
		if !read(w, r, &d) {
			return
		}
		n, err := s.E.SendAgain(d)
		if err != nil {
			bad(w, err)
			return
		}
		writeJSON(w, map[string]uint64{"id": n})
	})
	mux.HandleFunc("GET /api/mitm/live/{id}/curl", func(w http.ResponseWriter, r *http.Request) {
		d, err := s.E.Hub().Draft(id(r))
		if err != nil {
			bad(w, err)
			return
		}
		cmd := r.URL.Query().Get("shell") == "cmd"
		writeJSON(w, map[string]any{"text": export.Curl(d, cmd), "loses": d.BodyState != "" || export.CurlLoses(d, cmd)})
	})
	// id: one request (without: all that are kept). logins: with cookies and
	// what else names a login.
	mux.HandleFunc("GET /api/mitm/har", func(w http.ResponseWriter, r *http.Request) {
		var ids []uint64
		if v := r.URL.Query().Get("id"); v != "" {
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				writeErr(w, 400, errors.New("id must be the number of a request"))
				return
			}
			ids = []uint64{n}
		}
		h := s.E.Hub()
		if ids = h.Has(ids); len(ids) == 0 {
			bad(w, inspect.ErrGone)
			return
		}
		// One at a time: together they take a lot of memory.
		evs := func(yield func(*inspect.Event) bool) {
			for _, id := range ids {
				if e, ok := h.Event(id); ok && !yield(&e) {
					return
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = export.HAR(w, evs, engine.Version, r.URL.Query().Get("logins") != "") // the page went away
	})
}
