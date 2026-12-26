package api

import (
	"net/http"
	"time"

	"github.com/irisariuan/snake-core/shared/snakeypair"
	"github.com/irisariuan/snake/internal/snakey"
)

// Pairing by icons (engine/snakey_pair.go). The router's own
// server waits for a device (pair/wait), or the router joins another
// server as a device for a new outbound tunnel (pair/join).
func (s *Server) pairRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/snakey/pair/wait", func(w http.ResponseWriter, r *http.Request) {
		st, err := s.E.SnakeyPairWait()
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		writeJSON(w, st)
	})
	mux.HandleFunc("GET /api/snakey/pair/wait/{id}", func(w http.ResponseWriter, r *http.Request) {
		st, err := s.E.SnakeyPairWaitStatus(r.PathValue("id"))
		if err != nil {
			writeErr(w, 404, err)
			return
		}
		writeJSON(w, st)
	})
	mux.HandleFunc("POST /api/snakey/pair/wait/{id}/answer", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Match bool `json:"match"`
		}
		if !decode(w, r, &req) {
			return
		}
		st, err := s.E.SnakeyPairWaitAnswer(r.PathValue("id"), req.Match)
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		writeJSON(w, st)
	})
	mux.HandleFunc("POST /api/snakey/pair/wait/{id}/cancel", func(w http.ResponseWriter, r *http.Request) {
		// The state may still say waiting: a device that is being added
		// right now is added.
		st, err := s.E.SnakeyPairWaitCancel(r.PathValue("id"))
		if err != nil {
			writeErr(w, 404, err)
			return
		}
		writeJSON(w, st)
	})
	// All 64 icons, to choose from when joining a server.
	mux.HandleFunc("GET /api/snakey/pair/icons", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, snakey.AllIcons())
	})
	mux.HandleFunc("GET /api/snakey/pair/nearby", func(w http.ResponseWriter, r *http.Request) {
		found := s.E.SnakeyPairNearby(r.Context())
		type server struct {
			Name string `json:"name"`
			Addr string `json:"addr"`
		}
		out := []server{}
		for _, f := range found {
			out = append(out, server{Name: f.Name, Addr: f.Addr.String()})
		}
		writeJSON(w, out)
	})
	mux.HandleFunc("POST /api/snakey/pair/join", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Where string `json:"where"`
			Name  string `json:"name"`
		}
		if !decode(w, r, &req) {
			return
		}
		st, err := s.E.SnakeyPairJoin(r.Context(), req.Where, req.Name)
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		writeJSON(w, st)
	})
	// Answer takes the icons entered, or match after comparing them (an
	// older server); neither stops the pairing. It waits for the server to
	// add this router (up to a few minutes), then returns the new tunnel's
	// configuration.
	mux.HandleFunc("POST /api/snakey/pair/join/{id}/answer", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Entered []snakeypair.ColorIcon `json:"entered"`
			Match   bool                   `json:"match"`
		}
		if !decode(w, r, &req) {
			return
		}
		rc := http.NewResponseController(w)
		rc.SetWriteDeadline(time.Now().Add(6 * time.Minute))
		st, conf, err := s.E.SnakeyPairJoinAnswer(r.PathValue("id"), snakey.Verdict{Entered: req.Entered, Match: req.Match})
		if err != nil && st.ID == "" {
			writeErr(w, 400, err)
			return
		}
		// A pairing that ended without a configuration (a no on either
		// side, the server went away) is an outcome, not a failed call.
		res := map[string]any{"status": st, "conf": conf}
		if err != nil {
			res["error"] = err.Error()
		}
		writeJSON(w, res)
	})
}
