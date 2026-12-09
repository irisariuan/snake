package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/irisariuan/snake/internal/engine"
)

// publicPath reports whether a request needs no token: downloads of the
// mitm experiment's authority certificate. A device that is to trust the
// certificate must be able to fetch it from its own browser, which has no
// token; the certificate is public by nature (every intercepted
// connection shows it). The private key is never served by any route.
func publicPath(r *http.Request) bool {
	return r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/mitm/ca.")
}

func (s *Server) experimentRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/experiments", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, s.E.Experiments()) })
	// The authority's certificate, in the forms devices import:
	//   /mitm/ca.crt           PEM  (Android, Linux, Windows, Firefox)
	//   /mitm/ca.cer           DER  (Android, Windows, some TVs)
	//   /mitm/ca.mobileconfig  Apple configuration profile (iOS, iPadOS, macOS)
	mux.HandleFunc("GET /mitm/{file}", func(w http.ResponseWriter, r *http.Request) {
		m := s.E.MITM()
		m.LoadExisting()
		ca := m.CA()
		if ca == nil {
			writeErr(w, 404, errors.New("no certificate authority yet: turn the mitm experiment on first"))
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		switch r.PathValue("file") {
		case "ca.crt", "ca.pem":
			w.Header().Set("Content-Type", "application/x-x509-ca-cert")
			w.Header().Set("Content-Disposition", `attachment; filename="snake-ca.crt"`)
			_, _ = w.Write(ca.PEM())
		case "ca.cer", "ca.der":
			w.Header().Set("Content-Type", "application/x-x509-ca-cert")
			w.Header().Set("Content-Disposition", `attachment; filename="snake-ca.cer"`)
			_, _ = w.Write(ca.DER)
		case "ca.mobileconfig":
			w.Header().Set("Content-Type", "application/x-apple-aspen-config")
			w.Header().Set("Content-Disposition", `attachment; filename="snake-ca.mobileconfig"`)
			_, _ = w.Write(ca.MobileConfig())
		default:
			http.NotFound(w, r)
		}
	})
	// A new authority: every device has to install the new certificate.
	mux.HandleFunc("POST /api/mitm/regenerate", func(w http.ResponseWriter, r *http.Request) {
		if !engine.Experimental() {
			writeErr(w, 400, errors.New("this is not an experimental build"))
			return
		}
		ca, err := s.E.MITM().Regenerate()
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, ca.Info())
	})
	// The join page forgets its devices: all of them get the window again.
	mux.HandleFunc("POST /api/mitm/portal/forget", func(w http.ResponseWriter, r *http.Request) {
		s.E.Portal().Forget()
		writeJSON(w, map[string]string{"result": "forgotten"})
	})
	// Try intercepting again for devices that refused the certificate.
	mux.HandleFunc("POST /api/mitm/bypass/clear", func(w http.ResponseWriter, r *http.Request) {
		s.E.MITM().ClearBypass()
		writeJSON(w, map[string]string{"result": "cleared"})
	})
}
