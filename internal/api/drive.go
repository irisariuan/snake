package api

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/irisariuan/snake/internal/site"
)

// storage says where snake is and where it can go.
type storage struct {
	// OnDrive, and the name of that drive. Missing: it is not connected.
	OnDrive bool         `json:"on_drive"`
	Name    string       `json:"name,omitempty"`
	Missing bool         `json:"missing,omitempty"`
	Drives  []site.Drive `json:"drives"`
	Move    site.Move    `json:"move"`
}

func (s *Server) driveRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/drives", func(w http.ResponseWriter, _ *http.Request) {
		at, err := site.Find()
		st := storage{OnDrive: at.OnDrive, Name: site.Name(), Missing: err != nil, Drives: site.Drives(), Move: site.LastMove()}
		if st.Drives == nil {
			st.Drives = []site.Drive{}
		}
		writeJSON(w, st)
	})
	// {"path": "/tmp/mnt/SSD"}, or "" for the router's own storage. The
	// answer comes before the move; GET says how it went.
	mux.HandleFunc("POST /api/drives", func(w http.ResponseWriter, r *http.Request) {
		if s.Move == nil {
			writeErr(w, 501, errors.New("Snake cannot be moved here"))
			return
		}
		var in struct {
			Path *string `json:"path"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil || in.Path == nil {
			writeErr(w, 400, errors.New("path is required"))
			return
		}
		if err := s.Move(*in.Path); err != nil {
			writeErr(w, 400, err)
			return
		}
		writeJSON(w, map[string]string{"result": "moving"})
	})
}
