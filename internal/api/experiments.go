package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/irisariuan/snake-core/shared/parsed"
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/engine"
	"github.com/irisariuan/snake/internal/helper"
	"github.com/irisariuan/snake/internal/inspect"
)

// publicPath reports whether a request needs no token: downloads of the
// mitm experiment's authority certificate. A device that is to trust the
// certificate must be able to fetch it from its own browser, which has no
// token; the certificate is public by nature (every intercepted
// connection shows it). The private key is never served by any route.
func publicPath(r *http.Request) bool {
	if r.Method == http.MethodPost && (r.URL.Path == helper.PathBundle || r.URL.Path == helper.PathReport) {
		return true // the helper's requests: sealed with the pairing token instead
	}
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
		if !engine.Available(config.FlagMITM) {
			writeErr(w, 400, errors.New("this version does not have TLS interception"))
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
	// The live viewer: the kept events, then new ones as they happen, as
	// server-sent events. Traffic of sites without content rules is only
	// parsed while a viewer is connected.
	mux.HandleFunc("GET /api/mitm/live", func(w http.ResponseWriter, r *http.Request) {
		if !engine.Available(config.FlagMITM) {
			writeErr(w, 400, errors.New("this version does not have TLS interception"))
			return
		}
		fl, ok := w.(http.Flusher)
		if !ok {
			writeErr(w, 500, errors.New("streaming is not supported"))
			return
		}
		viewer := s.E.Hub().Subscribe()
		defer viewer.Close()
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Accel-Buffering", "no")
		send := func(ev inspect.Event) bool {
			b, err := json.Marshal(readable(ev))
			if err != nil {
				return true
			}
			_, err = fmt.Fprintf(w, "data: %s\n\n", b)
			return err == nil
		}
		var hold holds
		sendNew := func() bool {
			for _, ev := range viewer.Events() {
				if !send(ev) {
					return false
				}
			}
			// The sites that are paused; that ends by itself too.
			if now := holdingNow(s.E.Hub()); !slices.Equal(now.Sites, hold.Sites) || now.What != hold.What {
				hold = now
				b, _ := json.Marshal(now)
				if _, err := fmt.Fprintf(w, "data: %s\n\n", b); err != nil {
					return false
				}
			}
			fl.Flush()
			return true
		}
		tick := time.NewTicker(20 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-viewer.Wake(): // at once for the kept ones
				if !sendNew() {
					return
				}
			case <-tick.C:
				if _, err := io.WriteString(w, ": keep-alive\n\n"); err != nil {
					return
				}
				fl.Flush()
			}
		}
	})
	// Whether the viewer is given headers and bodies (kept in memory
	// only; off drops what was kept).
	mux.HandleFunc("POST /api/mitm/live/content", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			On bool `json:"on"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&in); err != nil {
			writeErr(w, 400, err)
			return
		}
		s.E.Hub().SetContent(in.On)
		writeJSON(w, inspect.Stats(s.E.Hub()))
	})
	mux.HandleFunc("POST /api/mitm/live/clear", func(w http.ResponseWriter, r *http.Request) {
		s.E.Hub().Clear()
		writeJSON(w, map[string]string{"result": "cleared"})
	})
	s.againRoutes(mux)
	// The helper (package helper). Its two requests carry no API token:
	// they are sealed with the pairing token, and so are the answers (the
	// first holds the authority's private key).
	mux.HandleFunc("POST "+helper.PathBundle, helper.Serve(s.E.HelperKey, helper.PathBundle, func(h helper.Health, _ *http.Request) (any, error) {
		return s.E.HelperBundle(h)
	}))
	mux.HandleFunc("POST "+helper.PathReport, helper.Serve(s.E.HelperKey, helper.PathReport, func(rep helper.Report, _ *http.Request) (any, error) {
		s.E.HelperReport(rep)
		return struct{}{}, nil
	}))
	// Measure the helper, the link to it and this router.
	mux.HandleFunc("POST /api/mitm/helper/test", func(w http.ResponseWriter, r *http.Request) {
		if !engine.Available(config.FlagMITM) {
			writeErr(w, 400, errors.New("this version does not have TLS interception"))
			return
		}
		in, err := s.E.HelperTest(r.Context())
		out := map[string]any{"helper": in}
		if err != nil {
			out["error"] = err.Error()
		}
		writeJSON(w, out)
	})
	// Try intercepting again for devices that refused the certificate.
	mux.HandleFunc("POST /api/mitm/bypass/clear", func(w http.ResponseWriter, r *http.Request) {
		s.E.MITM().ClearBypass()
		writeJSON(w, map[string]string{"result": "cleared"})
	})
}

// readable is an event for the page, which shows texts only: what is Protobuf
// is laid out as one.
func readable(ev inspect.Event) inspect.Event {
	text := func(headers []string, data []byte, cut bool) string {
		var s strings.Builder
		for _, block := range parsed.Protobuf(headers, data, cut).Blocks {
			for _, r := range block {
				s.WriteString(r.Text)
			}
		}
		return s.String()
	}
	if len(ev.ReqData) > 0 {
		ev.ReqBody = text(ev.ReqHeaders, ev.ReqData, ev.ReqCut)
	}
	if len(ev.RespData) > 0 {
		ev.RespBody = text(ev.RespHeaders, ev.RespData, ev.RespCut)
	}
	return ev.WithoutData()
}
