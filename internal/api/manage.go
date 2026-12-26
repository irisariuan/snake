package api

import (
	"net/http"

	"github.com/irisariuan/snake/internal/snakey"
)

// The devices that manage the router (engine/manage.go), for the page. The
// list is in GET /api/experiments ("manage"), as the switch is one.
func (s *Server) manageRoutes(mux *http.ServeMux) {
	out := func(w http.ResponseWriter, st snakey.PairStatus, err error, code int) {
		if err != nil {
			writeErr(w, code, err)
			return
		}
		writeJSON(w, st)
	}
	mux.HandleFunc("POST /api/manage/pair", func(w http.ResponseWriter, r *http.Request) {
		st, err := s.E.ManagePair()
		out(w, st, err, 400)
	})
	mux.HandleFunc("GET /api/manage/pair/{id}", func(w http.ResponseWriter, r *http.Request) {
		st, err := s.E.ManagePairStatus(r.PathValue("id"))
		out(w, st, err, 404)
	})
	mux.HandleFunc("POST /api/manage/pair/{id}/answer", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Match bool `json:"match"`
		}
		if !decode(w, r, &req) {
			return
		}
		st, err := s.E.ManagePairAnswer(r.PathValue("id"), req.Match)
		out(w, st, err, 400)
	})
	mux.HandleFunc("POST /api/manage/pair/{id}/cancel", func(w http.ResponseWriter, r *http.Request) {
		st, err := s.E.ManagePairCancel(r.PathValue("id"))
		out(w, st, err, 404)
	})
	mux.HandleFunc("DELETE /api/manage/devices/{name}", func(w http.ResponseWriter, r *http.Request) {
		if err := s.E.ManageRemove(r.PathValue("name")); err != nil {
			writeErr(w, 400, err)
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	})
}
