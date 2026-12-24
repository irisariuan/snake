package api

import (
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/update"
)

// uploadTime limits how long a file may take to arrive.
const uploadTime = 10 * time.Minute

// uploadRoutes install a release file sent from the browser (see
// internal/update/upload.go for the checks).
func (s *Server) uploadRoutes(mux *http.ServeMux) {
	handle := func(pattern string, h http.HandlerFunc) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if s.U == nil {
				writeErr(w, 501, errors.New("updates are not available"))
				return
			}
			h(w, r)
		})
	}
	// The file itself is the body.
	handle("POST /api/update/upload", func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(uploadTime))
		in, err := s.U.Upload(r.Context(), r.Body, r.ContentLength)
		if err != nil {
			// Take the rest in: a browser that is still sending shows a
			// broken connection, not this answer.
			_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, update.MaxUpload))
			uploadErr(w, err)
			return
		}
		writeJSON(w, in)
	})
	// The release's SHA256SUMS file, when GitHub could not be asked.
	handle("POST /api/update/upload/sums", func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, update.MaxSums))
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		in, err := s.U.AddSums(r.Context(), string(b))
		if err != nil {
			uploadErr(w, err)
			return
		}
		writeJSON(w, in)
	})
	handle("DELETE /api/update/upload", func(w http.ResponseWriter, r *http.Request) {
		s.U.DropUpload()
		writeJSON(w, map[string]string{"result": "dropped"})
	})
	handle("POST /api/update/upload/install", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		from := s.U.Current
		in, err := s.U.InstallUploaded(q.Get("sha256"), q.Get("unconfirmed") == "1")
		if err != nil {
			uploadErr(w, err)
			return
		}
		how := "confirmed by GitHub"
		if !in.Confirmed {
			how = "not confirmed by GitHub"
		}
		logx.Infof("update: installed %s from an uploaded file, %s (was %s), restarting", in.Version, how, from)
		s.pinVersion(in.Version)
		s.restart(w, "updated", in.Version)
	})
}

func uploadErr(w http.ResponseWriter, err error) {
	code := 400
	if errors.Is(err, update.ErrUploadRunning) {
		code = 409
	}
	writeErr(w, code, err)
}
