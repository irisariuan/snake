package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/snakey"
	"github.com/irisariuan/snake/internal/system"
)

// Endpoints for the snake app on a device (connected mode). hello and
// flows need no token: "pairing" is a request to the router and nothing
// else. What they give is small on purpose: the names of the policies
// that carry a client tag, and a way for a device to say which of its own
// connections belong to one of them. No tunnel settings or keys, no
// change to the configuration, nothing about other devices.
//
//	GET  /api/client/hello?nonce=<hex>    who the router is, what it offers
//	POST /api/client/flows                register connections of the caller
//	GET  /api/client/policies?nonce=<hex> the policies' rules, to copy
//	POST /api/client/pass                 a pass to a policy's snakey server
//	POST /api/client/heartbeat            keep passes alive
//	POST /api/client/pass/cancel          end a pass
//	POST /api/client/follow               the policies, for a device the owner allowed (follow.go)
//
// policies gives more: every policy's rules (sites, ASNs, address ranges)
// and options, never devices or tunnel keys (engine.CopyPolicy). So it
// answers only while the router's owner has opened copying from the web
// UI (POST /api/copy-window, which needs the token) for a few minutes, and
// only to a request addressed to the router by IP address: a web page that
// rebinds its own name to the router (DNS rebinding) sends its name as
// Host and is refused.
//
// hello is signed with the router's client key, so an app that has seen
// the router once can tell its home network from one that merely looks
// like it (and keep its own tunnels up there).

// helloPrefix separates these signatures from any other use of the key.
const helloPrefix = "snake-client-hello-v1\n"

// LoadClientKey reads or creates the key hello answers are signed with.
// A new key is made only when there is no key to keep: the file is not
// there, or what it holds is not a key. A file that cannot be read stays
// as it is and the error is returned, because apps trust the key they saw
// first and a new one would end that for all of them.
func LoadClientKey(path string) (ed25519.PrivateKey, error) {
	b, err := readKeyFile(path)
	if err == nil {
		if seed, err := hex.DecodeString(strings.TrimSpace(string(b))); err == nil && len(seed) == ed25519.SeedSize {
			return ed25519.NewKeyFromSeed(seed), nil
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	if err := system.WriteFile(path, []byte(hex.EncodeToString(seed)+"\n"), 0o600); err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// readKeyFile is os.ReadFile; tests replace it to fail.
var readKeyFile = os.ReadFile

// keyRetry is how long the key is left alone after it could not be loaded.
var keyRetry = 30 * time.Second

// clientKey returns the key the answers to client apps are signed with,
// or nil. A key that could not be loaded when the daemon started (its
// file could not be read or written then) is tried again here, at most
// every keyRetry: until then apps get "no client key", and without the
// retry they got it until the daemon restarted. The file is read outside
// the lock, so storage that hangs holds up one request, not all of them.
func (s *Server) clientKey() ed25519.PrivateKey {
	s.keyMu.Lock()
	key := s.ClientKey
	try := key == nil && s.ClientKeyPath != "" && !s.keyLoading && time.Since(s.keyTried) >= keyRetry
	if try {
		s.keyLoading = true
	}
	s.keyMu.Unlock()
	if !try {
		return key
	}
	key, err := LoadClientKey(s.ClientKeyPath)
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	s.keyLoading, s.keyTried = false, time.Now()
	if err != nil {
		// Once per kind of failure, not once per try.
		if msg := err.Error(); msg != s.keyErr {
			s.keyErr = msg
			logx.Warnf("client key: %v", err)
		}
		return nil
	}
	s.ClientKey, s.keyErr = key, ""
	logx.Infof("client key loaded")
	return key
}

// Hello is the answer to /api/client/hello. Info is JSON text (an
// engine.ClientInfo) kept as text so the signature covers its exact
// bytes: Sig signs helloPrefix + nonce + "\n" + SeenDSCP + "\n" + Info.
type Hello struct {
	Info string `json:"info"`
	// SeenDSCP is the DSCP value the first packet of this request's
	// connection arrived with, -1 when the router cannot tell. An app
	// that opens the connection with a policy's tag learns from it
	// whether tags survive the way to the router.
	SeenDSCP int    `json:"seen_dscp"`
	Key      string `json:"key"` // router's public key, base64
	Sig      string `json:"sig"` // base64
}

// policiesPrefix separates policies signatures from hello ones.
const policiesPrefix = "snake-client-policies-v1\n"

// Policies is the answer to /api/client/policies: Policies is JSON text
// (a list of engine.CopyPolicy) and Sig signs policiesPrefix + nonce +
// "\n" + Policies with the same key as hello.
type Policies struct {
	Policies string `json:"policies"`
	Key      string `json:"key"`
	Sig      string `json:"sig"`
}

func policiesMessage(nonce, policies string) []byte {
	return []byte(policiesPrefix + nonce + "\n" + policies)
}

// passPrefix separates pass signatures from the others.
const passPrefix = "snake-client-pass-v1\n"

// SignedPass is the answer to /api/client/pass: Pass is the JSON text of
// snakey.PassAnswer, and Sig signs passPrefix + nonce + "\n" + Pass with
// the router's key, so an app on a network it does not trust cannot be
// handed a token for someone else's server.
type SignedPass struct {
	Pass string `json:"pass"`
	Key  string `json:"key"`
	Sig  string `json:"sig"`
}

func passMessage(nonce, pass string) []byte {
	return []byte(passPrefix + nonce + "\n" + pass)
}

// pathPrefix separates path signatures from the others.
const pathPrefix = "snake-client-path-v1\n"

// SignedPath is the answer to /api/client/path: Path is the JSON text of an
// engine.ClientPath, and Sig signs pathPrefix + nonce + "\n" + Path.
type SignedPath struct {
	Path string `json:"path"`
	Key  string `json:"key"`
	Sig  string `json:"sig"`
}

func pathMessage(nonce, path string) []byte {
	return []byte(pathPrefix + nonce + "\n" + path)
}

func helloMessage(nonce string, seen int, info string) []byte {
	return []byte(helloPrefix + nonce + "\n" + strconv.Itoa(seen) + "\n" + info)
}

type dscpKey struct{}

// connDSCP remembers, for the requests of a connection, the DSCP value its
// first packet carried (http.Server.ConnContext).
func connDSCP(ctx context.Context, c net.Conn) context.Context {
	if t, ok := c.(*tls.Conn); ok {
		c = t.NetConn()
	}
	return context.WithValue(ctx, dscpKey{}, synDSCP(c))
}

// headerDSCP reads the DSCP value from the start of an IP header. Bytes
// cut off the end count as zero (the header was read as a C string).
func headerDSCP(b []byte) int {
	at := func(i int) int {
		if i < len(b) {
			return int(b[i])
		}
		return 0
	}
	switch at(0) >> 4 {
	case 4:
		return at(1) >> 2
	case 6:
		return ((at(0)&0x0f)<<4 | at(1)>>4) >> 2
	}
	return -1
}

// VerifyHello checks a Hello against the nonce that was sent and returns
// the router's public key.
func VerifyHello(h Hello, nonce string) (ed25519.PublicKey, error) {
	key, err := base64.StdEncoding.DecodeString(h.Key)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("bad key")
	}
	sig, err := base64.StdEncoding.DecodeString(h.Sig)
	if err != nil || !ed25519.Verify(key, helloMessage(nonce, h.SeenDSCP, h.Info), sig) {
		return nil, errors.New("bad signature")
	}
	return key, nil
}

func (s *Server) clientRoutes(mux *http.ServeMux) {
	s.followRoutes(mux)
	mux.HandleFunc("GET /api/client/hello", func(w http.ResponseWriter, r *http.Request) {
		nonce := r.URL.Query().Get("nonce")
		if b, err := hex.DecodeString(nonce); err != nil || len(b) < 16 || len(b) > 64 {
			writeErr(w, 400, errors.New("nonce: 16 to 64 random bytes in hex"))
			return
		}
		key := s.clientKey()
		if key == nil {
			writeErr(w, 503, errors.New("no client key"))
			return
		}
		info, _ := json.Marshal(s.E.ClientInfo())
		seen, ok := r.Context().Value(dscpKey{}).(int)
		if !ok {
			seen = -1
		}
		writeJSON(w, Hello{
			Info:     string(info),
			SeenDSCP: seen,
			Key:      base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
			Sig:      base64.StdEncoding.EncodeToString(ed25519.Sign(key, helloMessage(nonce, seen, string(info)))),
		})
	})
	mux.HandleFunc("GET /api/client/policies", func(w http.ResponseWriter, r *http.Request) {
		if !hostIsIP(r.Host) {
			writeErr(w, 403, errors.New("ask the router by its IP address"))
			return
		}
		if !s.copyOpen(time.Now()) {
			writeErr(w, 403, errors.New(copyClosed))
			return
		}
		nonce := r.URL.Query().Get("nonce")
		if b, err := hex.DecodeString(nonce); err != nil || len(b) < 16 || len(b) > 64 {
			writeErr(w, 400, errors.New("nonce: 16 to 64 random bytes in hex"))
			return
		}
		key := s.clientKey()
		if key == nil {
			writeErr(w, 503, errors.New("no client key"))
			return
		}
		body, _ := json.Marshal(s.E.CopyPolicies())
		writeJSON(w, Policies{
			Policies: string(body),
			Key:      base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
			Sig:      base64.StdEncoding.EncodeToString(ed25519.Sign(key, policiesMessage(nonce, string(body)))),
		})
	})
	// The copy window (token needed, like every path outside
	// /api/client/): GET tells whether copying is open and until when;
	// POST {"minutes": 1-60} opens it, {"minutes": 0} closes it.
	mux.HandleFunc("GET /api/copy-window", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, s.copyWindow(time.Now()))
	})
	mux.HandleFunc("POST /api/copy-window", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Minutes int `json:"minutes"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
			writeErr(w, 400, err)
			return
		}
		if req.Minutes < 0 || req.Minutes > 60 {
			writeErr(w, 400, errors.New("minutes: 0 (close) to 60"))
			return
		}
		now := time.Now()
		if req.Minutes == 0 {
			s.copyUntil.Store(0)
		} else {
			s.copyUntil.Store(now.Add(time.Duration(req.Minutes) * time.Minute).UnixNano())
		}
		writeJSON(w, s.copyWindow(now))
	})
	// Passes (engine.ClientPass): an app whose policy goes out through a
	// snakey tunnel may connect to that tunnel's server itself. It sends
	// only its public keys; the token it gets works with its own private
	// keys alone, for one session, and only while it keeps sending
	// heartbeats. Any device that may use the policy may ask (the
	// person's choice), so these are open like flows, behind the same
	// header a web page cannot send.
	mux.HandleFunc("POST /api/client/pass", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Snake-Client") == "" {
			writeErr(w, 403, errors.New("X-Snake-Client header missing"))
			return
		}
		var req struct {
			Policy   int    `json:"policy"`
			Name     string `json:"name"`
			Pin      string `json:"pin"`
			MambaKey string `json:"mamba_key"`
			Hops     int    `json:"hops"`
			Nonce    string `json:"nonce"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
			writeErr(w, 400, err)
			return
		}
		if b, err := hex.DecodeString(req.Nonce); err != nil || len(b) < 16 || len(b) > 64 {
			writeErr(w, 400, errors.New("nonce: 16 to 64 random bytes in hex"))
			return
		}
		key := s.clientKey()
		if key == nil {
			// Before a pass is asked for: one that cannot be signed
			// would stay at the tunnel's server, never used.
			writeErr(w, 503, errors.New("no client key"))
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		from, _ := netip.ParseAddrPort(r.RemoteAddr)
		ans, err := s.E.ClientPass(ctx, req.Policy, snakey.PassRequest{Name: req.Name, Pin: req.Pin, MambaKey: req.MambaKey, Hops: req.Hops, From: from.Addr().Unmap()})
		if err != nil {
			writeErr(w, 409, err)
			return
		}
		body, _ := json.Marshal(ans)
		writeJSON(w, SignedPass{
			Pass: string(body),
			Key:  base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
			Sig:  base64.StdEncoding.EncodeToString(ed25519.Sign(key, passMessage(req.Nonce, string(body)))),
		})
	})
	// The way behind a policy (engine.ClientPath), for the app to show. The
	// same rules as for passes: whoever may use the policy may ask.
	mux.HandleFunc("POST /api/client/path", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Snake-Client") == "" {
			writeErr(w, 403, errors.New("X-Snake-Client header missing"))
			return
		}
		var req struct {
			Policy int    `json:"policy"`
			Nonce  string `json:"nonce"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
			writeErr(w, 400, err)
			return
		}
		if b, err := hex.DecodeString(req.Nonce); err != nil || len(b) < 16 || len(b) > 64 {
			writeErr(w, 400, errors.New("nonce: 16 to 64 random bytes in hex"))
			return
		}
		key := s.clientKey()
		if key == nil {
			writeErr(w, 503, errors.New("no client key"))
			return
		}
		ans, err := s.E.ClientPath(r.Context(), req.Policy)
		if err != nil {
			writeErr(w, 409, err)
			return
		}
		body, _ := json.Marshal(ans)
		writeJSON(w, SignedPath{
			Path: string(body),
			Key:  base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
			Sig:  base64.StdEncoding.EncodeToString(ed25519.Sign(key, pathMessage(req.Nonce, string(body)))),
		})
	})
	mux.HandleFunc("POST /api/client/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Snake-Client") == "" {
			writeErr(w, 403, errors.New("X-Snake-Client header missing"))
			return
		}
		var req struct {
			IDs []string `json:"ids"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			writeErr(w, 400, err)
			return
		}
		if len(req.IDs) > 64 {
			writeErr(w, 400, errors.New("at most 64 ids"))
			return
		}
		writeJSON(w, map[string][]string{"alive": s.E.ClientHeartbeat(req.IDs)})
	})
	mux.HandleFunc("POST /api/client/pass/cancel", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Snake-Client") == "" {
			writeErr(w, 403, errors.New("X-Snake-Client header missing"))
			return
		}
		var req struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
			writeErr(w, 400, err)
			return
		}
		s.E.ClientCancelPass(req.ID)
		w.WriteHeader(204)
	})
	mux.HandleFunc("POST /api/client/flows", func(w http.ResponseWriter, r *http.Request) {
		// A header a web page cannot send to another site without that
		// site's consent: pages open in a browser on the LAN cannot
		// register connections for the browser's device.
		if r.Header.Get("X-Snake-Client") == "" {
			writeErr(w, 403, errors.New("X-Snake-Client header missing"))
			return
		}
		ap, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil {
			writeErr(w, 403, errors.New("only for devices on the network"))
			return
		}
		var req struct {
			Flows []struct {
				Policy int    `json:"policy"`
				Proto  string `json:"proto"`
				Port   int    `json:"port"` // the device's source port
				Dst    string `json:"dst"`
			} `json:"flows"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
			writeErr(w, 400, err)
			return
		}
		if len(req.Flows) == 0 || len(req.Flows) > 64 {
			writeErr(w, 400, errors.New("1 to 64 flows per request"))
			return
		}
		for _, f := range req.Flows {
			dst, err := netip.ParseAddr(f.Dst)
			if err != nil {
				writeErr(w, 400, err)
				return
			}
			if err := s.E.ClientFlow(f.Policy, f.Proto, ap.Addr(), f.Port, dst); err != nil {
				writeErr(w, 400, err)
				return
			}
		}
		writeJSON(w, map[string]bool{"ok": true})
	})
}

// copyClosed is what a device is told while copying is closed; the app
// shows it to the person as it is.
const copyClosed = "copying is closed on the router: on the router's snake page, open Policies, press \"Let a device copy\" and try again within 10 minutes"

// CopyWindow is the answer to /api/copy-window.
type CopyWindow struct {
	Open  bool   `json:"open"`
	Until string `json:"until,omitempty"` // RFC 3339, while open
}

func (s *Server) copyOpen(now time.Time) bool {
	return now.UnixNano() < s.copyUntil.Load()
}

func (s *Server) copyWindow(now time.Time) CopyWindow {
	if !s.copyOpen(now) {
		return CopyWindow{}
	}
	return CopyWindow{Open: true, Until: time.Unix(0, s.copyUntil.Load()).UTC().Format(time.RFC3339)}
}

// hostIsIP tells whether a Host header names an IP address (with or
// without a port), not a name: the snake app always asks by address, and
// a name is what a DNS rebinding page would send.
func hostIsIP(host string) bool {
	h := host
	if hh, _, err := net.SplitHostPort(host); err == nil {
		h = hh
	}
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	if i := strings.IndexByte(h, '%'); i >= 0 {
		h = h[:i] // zone of a link-local IPv6 address
	}
	_, err := netip.ParseAddr(h)
	return err == nil
}
