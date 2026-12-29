package api

import (
	"net/http"

	"github.com/irisariuan/snake/internal/engine"
	"github.com/irisariuan/snake/internal/snakey"
)

// The devices that manage the router (engine/manage.go) and those that sync
// through it (engine/synchome.go), for the page. The lists are in
// GET /api/experiments ("manage", "sync"), as the switches are there.
func (s *Server) manageRoutes(mux *http.ServeMux) {
	out := func(w http.ResponseWriter, st snakey.PairStatus, err error, code int) {
		if err != nil {
			writeErr(w, code, err)
			return
		}
		writeJSON(w, st)
	}
	done := func(w http.ResponseWriter, err error) {
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	}
	for _, what := range []string{engine.ForManage, engine.ForSync} {
		path := "/api/" + what
		mux.HandleFunc("POST "+path+"/pair", func(w http.ResponseWriter, r *http.Request) {
			st, err := s.E.DevicePair(what)
			out(w, st, err, 400)
		})
		mux.HandleFunc("GET "+path+"/pair/{id}", func(w http.ResponseWriter, r *http.Request) {
			st, err := s.E.DevicePairStatus(what, r.PathValue("id"))
			out(w, st, err, 404)
		})
		mux.HandleFunc("POST "+path+"/pair/{id}/answer", func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Match bool `json:"match"`
			}
			if !decode(w, r, &req) {
				return
			}
			st, err := s.E.DevicePairAnswer(what, r.PathValue("id"), req.Match)
			out(w, st, err, 400)
		})
		mux.HandleFunc("POST "+path+"/pair/{id}/cancel", func(w http.ResponseWriter, r *http.Request) {
			st, err := s.E.DevicePairCancel(what, r.PathValue("id"))
			out(w, st, err, 404)
		})
		mux.HandleFunc("DELETE "+path+"/devices/{name}", func(w http.ResponseWriter, r *http.Request) {
			done(w, s.E.DeviceRemove(what, r.PathValue("name")))
		})
	}
	mux.HandleFunc("POST /api/sync/restore", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Tag string `json:"tag"`
		}
		if decode(w, r, &req) {
			done(w, s.E.SyncRestore(req.Tag))
		}
	})
	mux.HandleFunc("POST /api/sync/clear", func(w http.ResponseWriter, r *http.Request) {
		done(w, s.E.SyncClear())
	})
}
