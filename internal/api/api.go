// Package api serves snake's JSON API and the standalone web UI.
package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	shared "github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/engine"
	"github.com/irisariuan/snake/internal/importdvr"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/settings"
	"github.com/irisariuan/snake/internal/system"
	"github.com/irisariuan/snake/internal/update"
	"github.com/irisariuan/snake/internal/webui"
)

// Server is the API server.
type Server struct {
	E     *engine.Engine
	Token string
	// U installs updates and rolls back; nil disables the update endpoints.
	U *update.Updater
	// Restart restarts the daemon after U changed the binary. It must
	// return before the daemon stops so the response reaches the client.
	Restart func() error
	// Move moves snake to the USB drive mounted at path ("" = the router's
	// own storage) and returns before the daemon stops (drive.go).
	Move func(path string) error
	// ClientKey signs the answers to client apps (see client.go). If it
	// is nil, it is loaded from ClientKeyPath when an app asks (see
	// clientKey); handlers read it through clientKey only.
	ClientKey     ed25519.PrivateKey
	ClientKeyPath string
	needs         sync.Mutex // mitmNeeds, one at a time
	keyMu         sync.Mutex
	keyTried      time.Time
	keyLoading    bool
	keyErr        string
	// copying is the window for a device to copy the policies
	// (copywindow.go).
	copying copyWindow
	// FollowersPath is where the devices that may follow the policies are
	// kept (follow.go; "": in memory only).
	FollowersPath string
	followers     followers
}

// LoadToken reads or creates the API token.
func LoadToken(path string, rotate bool) (string, error) {
	if !rotate {
		if b, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(b))) >= 32 {
			return strings.TrimSpace(string(b)), nil
		}
	}
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(buf)
	if err := os.WriteFile(path, []byte(tok+"\n"), 0o600); err != nil {
		return "", err
	}
	return tok, nil
}

// PublishToken writes the token into Merlin's custom_settings.txt so the
// Addons page (served behind the router login) can read it.
func PublishToken(customSettings, token string) error {
	b, err := os.ReadFile(customSettings)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err // the other add-ons' settings are in it
	}
	var lines []string
	for _, l := range strings.Split(string(b), "\n") {
		if l == "" || strings.HasPrefix(l, "snake_token ") {
			continue
		}
		lines = append(lines, l)
	}
	lines = append(lines, "snake_token "+token)
	_, err = system.WriteIfChanged(customSettings, []byte(strings.Join(lines, "\n")+"\n"), 0o644)
	return err
}

// Handler is the unauthenticated handler served on the unix socket.
func (s *Server) Handler() http.Handler { return s.routes(false) }

func (s *Server) routes(authed bool) http.Handler {
	mux := http.NewServeMux()
	s.clientRoutes(mux)
	s.driveRoutes(mux)
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, s.E.Status()) })
	getConfig := func(w http.ResponseWriter, r *http.Request) {
		v, err := shown(r, s.E.Config())
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, v)
	}
	mux.HandleFunc("GET /api/config", getConfig)
	mux.HandleFunc("PUT /api/config", s.putConfig)
	mux.HandleFunc("GET /api/settings", getConfig)
	mux.HandleFunc("PUT /api/settings", s.putConfig)
	mux.HandleFunc("GET /api/presets/doh", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, config.DefaultDoHPresets()) })
	mux.HandleFunc("POST /api/apply", func(w http.ResponseWriter, r *http.Request) {
		if err := s.E.Apply("manual"); err != nil {
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, map[string]string{"result": "applied"})
	})
	mux.HandleFunc("POST /api/reload", func(w http.ResponseWriter, r *http.Request) {
		if err := s.E.Reload(); err != nil {
			writeErr(w, 400, err)
			return
		}
		s.E.Kick()
		if err := s.E.Apply("reload"); err != nil {
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, map[string]string{"result": "reloaded"})
	})
	// Emergency switch: remove every rule snake installed / put them back.
	mux.HandleFunc("POST /api/disable", func(w http.ResponseWriter, r *http.Request) {
		reason := r.URL.Query().Get("reason")
		if reason == "" {
			reason = "web UI"
		}
		if err := s.E.Disable(reason); err != nil {
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, map[string]any{"result": "disabled", "disabled": true})
	})
	mux.HandleFunc("POST /api/enable", func(w http.ResponseWriter, r *http.Request) {
		reason := r.URL.Query().Get("reason")
		if reason == "" {
			reason = "web UI"
		}
		if err := s.E.Enable(reason); err != nil {
			// Enabled, but the apply had errors: report them like /api/apply.
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, map[string]any{"result": "enabled", "disabled": false})
	})
	s.updateRoutes(mux)
	mux.HandleFunc("POST /api/recheck", func(w http.ResponseWriter, r *http.Request) {
		s.E.Kick()
		writeJSON(w, map[string]string{"result": "scheduled"})
	})
	// Choose the tunnels again now (policy: one policy's id; every policy
	// without it), and choose one by hand.
	mux.HandleFunc("POST /api/reconsider", func(w http.ResponseWriter, r *http.Request) {
		id := 0
		if v := r.URL.Query().Get("policy"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				writeErr(w, 400, errors.New("policy: a policy's id"))
				return
			}
			id = n
		}
		if err := s.E.Reconsider(id); err != nil {
			writeErr(w, 400, err)
			return
		}
		writeJSON(w, map[string]string{"result": "scheduled"})
	})
	mux.HandleFunc("PUT /api/policies/{id}/tunnel", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.Atoi(r.PathValue("id"))
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		var req struct {
			Tunnel string `json:"tunnel"`
			// Seconds a temporary choice lasts; 0: until the next
			// regular health check.
			Seconds   int  `json:"seconds"`
			Permanent bool `json:"permanent"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
			writeErr(w, 400, err)
			return
		}
		if req.Seconds < 0 || req.Seconds > int(engine.MaxOverride/time.Second) {
			writeErr(w, 400, errors.New("seconds: 0 to 2592000 (30 days)"))
			return
		}
		if err := s.E.SetOverride(id, req.Tunnel, time.Duration(req.Seconds)*time.Second, req.Permanent); err != nil {
			writeErr(w, 400, err)
			return
		}
		writeJSON(w, map[string]string{"result": "chosen"})
	})
	mux.HandleFunc("DELETE /api/policies/{id}/tunnel", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.Atoi(r.PathValue("id"))
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		if err := s.E.ClearOverride(id); err != nil {
			writeErr(w, 400, err)
			return
		}
		writeJSON(w, map[string]string{"result": "automatic"})
	})
	mux.HandleFunc("POST /api/recheck-speed", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"result": "scheduled", "tunnels": s.E.RecheckSpeed()})
	})
	mux.HandleFunc("GET /api/test", func(w http.ResponseWriter, r *http.Request) {
		// target: a domain or an IP address (domain: older pages).
		// port: also try a TCP connection to each address from the router.
		q := r.URL.Query()
		d := strings.TrimSpace(q.Get("target"))
		if d == "" {
			d = strings.TrimSpace(q.Get("domain"))
		}
		if d == "" {
			writeErr(w, 400, errors.New("domain or IP address required"))
			return
		}
		port := 0
		if v := q.Get("port"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 65535 {
				writeErr(w, 400, errors.New("port must be 1-65535"))
				return
			}
			port = n
		}
		writeJSON(w, s.E.TestTarget(d, port))
	})
	mux.HandleFunc("GET /api/dnslookup", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		writeJSON(w, s.E.DNSLookup(q.Get("name"), q.Get("type"), q.Get("via"), q.Get("server")))
	})
	mux.HandleFunc("GET /api/dnslookup/vias", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, s.E.LookupVias())
	})
	mux.HandleFunc("GET /api/set", func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if limit <= 0 || limit > 5000 {
			limit = 500
		}
		m, err := s.E.SetMembers(r.URL.Query().Get("name"), limit)
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		writeJSON(w, map[string]any{"members": m})
	})
	mux.HandleFunc("POST /api/policies/{id}/flush", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.Atoi(r.PathValue("id"))
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		s.E.FlushLearned(id)
		writeJSON(w, map[string]string{"result": "flushed"})
	})
	mux.HandleFunc("GET /api/clients", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, append(engine.Clients(), s.E.VPNClients()...))
	})
	mux.HandleFunc("GET /api/leaks", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, s.E.LeakChecks()) })
	mux.HandleFunc("GET /api/logs", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, logx.Recent()) })
	s.ruleRoutes(mux)
	mux.HandleFunc("GET /api/plan", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, s.E.Plan()) })
	mux.HandleFunc("POST /api/import-dvr", s.importDVR)
	// Firmware VPN clients: GET previews, POST takes them over (ids: a
	// comma-separated list; all that can be taken over when empty).
	mux.HandleFunc("GET /api/takeover", func(w http.ResponseWriter, r *http.Request) {
		res, err := s.E.TakeOverPreview()
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, res)
	})
	mux.HandleFunc("POST /api/takeover", func(w http.ResponseWriter, r *http.Request) {
		var ids []string
		for _, id := range strings.Split(r.URL.Query().Get("ids"), ",") {
			if id = strings.TrimSpace(id); id != "" {
				ids = append(ids, id)
			}
		}
		res, err := s.E.TakeOverClients(ids)
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		writeJSON(w, res)
	})
	// Reconnect snake's own running tunnels (ids: a comma-separated list;
	// all of them when empty).
	mux.HandleFunc("POST /api/tunnels/restart", func(w http.ResponseWriter, r *http.Request) {
		var ids []string
		for _, id := range strings.Split(r.URL.Query().Get("ids"), ",") {
			if id = strings.TrimSpace(id); id != "" {
				ids = append(ids, id)
			}
		}
		done, err := s.E.RestartTunnels(ids)
		if done == nil {
			done = []string{}
		}
		if err != nil && len(done) == 0 {
			writeErr(w, 400, err)
			return
		}
		res := map[string]any{"result": "restarted", "tunnels": done}
		if err != nil {
			res["error"] = err.Error()
		}
		writeJSON(w, res)
	})
	// The invite line of the inbound snakey server: what a device needs
	// to find it. It holds the knock key, so it is as private as the rest
	// of this API.
	mux.HandleFunc("GET /api/snakey/invite", func(w http.ResponseWriter, r *http.Request) {
		invite, host, err := s.E.SnakeyInvite()
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		writeJSON(w, map[string]string{"invite": invite, "host": host})
	})
	s.pairRoutes(mux)
	s.manageRoutes(mux)
	s.learnRoutes(mux)
	s.experimentRoutes(mux)
	s.extensionRoutes(mux)
	mux.HandleFunc("POST /api/colours", codeColours)
	// The page's texts in the browser's language. No token: a <script>
	// cannot send one, and the texts are the same on every router.
	mux.HandleFunc("GET /lang.js", func(w http.ResponseWriter, r *http.Request) {
		lang := webui.PickLang(r.Header.Get("Accept-Language"))
		plain, gz := webui.Lang(lang)
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Vary", "Accept-Encoding, Accept-Language, Origin")
		if acceptsGzip(r) {
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(gz)
			return
		}
		_, _ = w.Write(plain)
	})
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Vary", "Accept-Encoding")
		if acceptsGzip(r) {
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(webui.StandaloneGzip())
			return
		}
		_, _ = w.Write(webui.Standalone())
	})
	if !authed {
		return mux
	}
	return s.auth(mux)
}

func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		if o := r.Header.Get("Origin"); o != "" && sameHost(o, r.Host) {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			w.Header().Set("Access-Control-Allow-Methods", "GET, PUT, POST, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Max-Age", "600")
			w.Header().Set("Vary", "Origin")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(204)
			return
		}
		if r.URL.Path == "/" || r.URL.Path == "/lang.js" || publicPath(r) || strings.HasPrefix(r.URL.Path, "/api/client/") {
			next.ServeHTTP(w, r)
			return
		}
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(tok), []byte(s.Token)) != 1 {
			writeErr(w, 401, errors.New("unauthorized"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func sameHost(origin, host string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	h := host
	if hh, _, err := net.SplitHostPort(host); err == nil {
		h = hh
	}
	return strings.EqualFold(u.Hostname(), h)
}

// savedConfig is the configuration as the page reads and sends it. Revision
// names the policies it was made from ("" from older pages). The answers
// that change a rule list also give the one before, so that a page with
// unsaved changes knows whether anything but the list is new.
type savedConfig struct {
	*config.Config
	Revision string `json:"revision,omitempty"`
}

func withRevision(c *config.Config) savedConfig {
	return savedConfig{c, engine.PoliciesRevision(c)}
}

// savedSettings is savedConfig in the format of the Snake Apps.
type savedSettings struct {
	*shared.Config
	Revision string `json:"revision,omitempty"`
}

// inAppsFormat: the page wants the configuration of the answer in the format of
// the Snake Apps (package settings), and sends it so. That has a path of its
// own, which older versions refuse: read as /api/config, it would be a
// configuration whose policies name no devices.
func inAppsFormat(r *http.Request) bool {
	return r.URL.Path == "/api/settings" || r.URL.Query().Get("format") == "apps"
}

// shown is c as the page asked for it.
func shown(r *http.Request, c *config.Config) (any, error) {
	if !inAppsFormat(r) {
		return withRevision(c), nil
	}
	s, err := settings.Show(c)
	if err != nil {
		return nil, err
	}
	return savedSettings{s, engine.PoliciesRevision(c)}, nil
}

// writeChanged answers a change of the configuration to c. When c cannot be
// shown, which no valid one is known to do, the change is still saved and the
// page asks to be loaded again.
func writeChanged(w http.ResponseWriter, r *http.Request, c *config.Config, more map[string]any) {
	v := map[string]any{}
	if s, err := shown(r, c); err == nil {
		v["config"] = s
	}
	maps.Copy(v, more)
	writeJSON(w, v)
}

// changeErr answers a change of the configuration that failed. One that was
// saved and could not be applied has the current configuration too, and
// more: the page goes on from there.
func changeErr(w http.ResponseWriter, r *http.Request, err error, now *config.Config, more map[string]any) {
	var apply *engine.ApplyError
	if !errors.As(err, &apply) {
		writeErr(w, 400, err)
		return
	}
	v := map[string]any{"error": err.Error()}
	if s, err := shown(r, now); err == nil {
		v["config"] = s
	}
	maps.Copy(v, more)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(400)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) putConfig(w http.ResponseWriter, r *http.Request) {
	c, err := readConfig(w, r)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	// Saved configurations are converted on load; new rules must use the
	// new form.
	if err := legacyRoutes(c.Config); err != nil {
		writeErr(w, 400, err)
		return
	}
	if c.Extensions == nil { // an older page does not know them
		c.Extensions = s.E.Config().Extensions
	}
	if c.MITMLists == nil { // nor these
		c.MITMLists = s.E.Config().MITMLists
	}
	if err := c.MITM.CheckQuoted(); err != nil {
		writeErr(w, 400, err)
		return
	}
	now, err := s.E.SetConfigFrom(c.Config, c.Revision)
	if errors.Is(err, engine.ErrPoliciesChanged) {
		writeErr(w, 409, err)
		return
	}
	if err != nil {
		changeErr(w, r, err, now, nil)
		return
	}
	v, err := shown(r, now)
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	writeJSON(w, v)
}

// readConfig is the configuration that the page sent.
func readConfig(w http.ResponseWriter, r *http.Request) (savedConfig, error) {
	c := savedConfig{Config: &config.Config{}}
	body := http.MaxBytesReader(w, r.Body, 4<<20)
	if !inAppsFormat(r) {
		return c, json.NewDecoder(body).Decode(&c)
	}
	b, err := io.ReadAll(body)
	if err != nil {
		return c, err
	}
	var rev struct {
		Revision string `json:"revision"`
	}
	if err := json.Unmarshal(b, &rev); err != nil {
		return c, err
	}
	c.Revision = rev.Revision
	if c.Config, err = settings.Take(b, "revision"); err != nil {
		return c, err
	}
	c.MITM.PerPolicy = true // a page that knows this format knows lists per policy
	return c, nil
}

func (s *Server) importDVR(w http.ResponseWriter, r *http.Request) {
	dir := r.URL.Query().Get("dir")
	if dir == "" {
		dir = importdvr.DefaultDir
	}
	res, err := importdvr.Read(dir)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	if r.URL.Query().Get("apply") != "1" {
		writeJSON(w, res)
		return
	}
	// Read and written under one lock: a save in between is not undone.
	if _, err := s.E.UpdateConfig(func(c *config.Config) error {
		importdvr.Merge(c, res.Policies)
		return nil
	}); err != nil {
		writeErr(w, 400, err)
		return
	}
	writeJSON(w, res)
}

// acceptsGzip reports whether the client takes a gzip response.
func acceptsGzip(r *http.Request) bool {
	for _, e := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		name, q, _ := strings.Cut(strings.TrimSpace(e), ";")
		if strings.EqualFold(strings.TrimSpace(name), "gzip") {
			q = strings.TrimSpace(q)
			return q != "q=0" && q != "q=0.0" && q != "q=0.00" && q != "q=0.000"
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}

// idleTimeout is how long a connection may stay open with no request on
// it. Without one, every connection a device opened and forgot (a browser
// tab, an app that lost its network) kept a goroutine and a file
// descriptor until the daemon restarted. Requests that are being answered
// (the event stream, a pairing that waits) are not idle.
var idleTimeout = 2 * time.Minute

// httpServer is an API server with its time limits.
func httpServer(addr string, h http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: idleTimeout}
}

// Serve runs the unix socket (CLI, no auth; root-only) and the LAN listeners.
func (s *Server) Serve(ctx context.Context, socket, lanIP string, port int) error {
	_ = os.Remove(socket)
	ul, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	_ = os.Chmod(socket, 0o600)
	servers := []*http.Server{httpServer("", s.routes(false))}
	go func() { _ = servers[0].Serve(ul) }()

	if lanIP == "" {
		lanIP = "127.0.0.1"
	}
	addr := net.JoinHostPort(lanIP, strconv.Itoa(port))
	hs := httpServer(addr, s.routes(true))
	hs.ConnContext = connDSCP
	servers = append(servers, hs)
	go func() {
		l, err := listen(addr)
		if err == nil {
			err = hs.Serve(l)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logx.Errorf("api http %s: %v", addr, err)
		}
	}()
	logx.Infof("api listening on http://%s", addr)

	// HTTPS with the router's own certificate, for WebUIs served over HTTPS
	// (browsers block mixed content).
	cert, key := "/etc/cert.pem", "/etc/key.pem"
	if _, err := os.Stat(cert); err == nil {
		taddr := net.JoinHostPort(lanIP, strconv.Itoa(port+1))
		ts := httpServer(taddr, s.routes(true))
		ts.ConnContext = connDSCP
		ts.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		servers = append(servers, ts)
		go func() {
			l, err := listen(taddr)
			if err == nil {
				err = ts.ServeTLS(l, cert, key)
			}
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				logx.Errorf("api https %s: %v", taddr, err)
			}
		}()
		logx.Infof("api listening on https://%s", taddr)
	}
	<-ctx.Done()
	sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for _, srv := range servers {
		_ = srv.Shutdown(sctx)
	}
	_ = os.Remove(socket)
	return nil
}

// legacyRoutes rejects rules in the old route:EXPR;if:COND form, naming
// the new one.
func legacyRoutes(c *config.Config) error {
	check := func(where string, rules []string) error {
		if config.IsHiss(rules) {
			return nil
		}
		for _, r := range match.Lines(rules) {
			if conv, ok := match.ConvertLegacy(r); ok {
				return fmt.Errorf("%s: rule %q: the route:...;if:... form was replaced; write it as: %s", where, r, strings.ReplaceAll(conv, "\n", " "))
			}
		}
		return nil
	}
	for _, p := range c.Policies {
		if err := check("policy "+p.Name, p.Domains); err != nil {
			return err
		}
	}
	for _, l := range c.RuleLists {
		if err := check("list "+l.Name, l.Domains); err != nil {
			return err
		}
	}
	return nil
}
