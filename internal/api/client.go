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
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// Endpoints for the snake app on a device (connected mode). They need no
// token: "pairing" is a request to the router and nothing else. What they
// give is small on purpose: the names of the policies that carry a client
// tag, and a way for a device to say which of its own connections belong
// to one of them. No tunnel settings or keys, no change to the
// configuration, nothing about other devices.
//
//	GET  /api/client/hello?nonce=<hex>   who the router is, what it offers
//	POST /api/client/flows               register connections of the caller
//	GET  /api/client/policies?nonce=<hex> the policies' rules, to copy
//
// policies lets the app copy the router's policies into its own: rules
// and options only (engine.CopyPolicy), never devices or tunnel keys.
// hello is signed with the router's client key, so an app that has seen
// the router once can tell its home network from one that merely looks
// like it (and keep its own tunnels up there).

// helloPrefix separates these signatures from any other use of the key.
const helloPrefix = "snake-client-hello-v1\n"

// LoadClientKey reads or creates the key hello answers are signed with.
func LoadClientKey(path string) (ed25519.PrivateKey, error) {
	if b, err := os.ReadFile(path); err == nil {
		if seed, err := hex.DecodeString(strings.TrimSpace(string(b))); err == nil && len(seed) == ed25519.SeedSize {
			return ed25519.NewKeyFromSeed(seed), nil
		}
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(hex.EncodeToString(seed)+"\n"), 0o600); err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(seed), nil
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
	mux.HandleFunc("GET /api/client/hello", func(w http.ResponseWriter, r *http.Request) {
		nonce := r.URL.Query().Get("nonce")
		if b, err := hex.DecodeString(nonce); err != nil || len(b) < 16 || len(b) > 64 {
			writeErr(w, 400, errors.New("nonce: 16 to 64 random bytes in hex"))
			return
		}
		if s.ClientKey == nil {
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
			Key:      base64.StdEncoding.EncodeToString(s.ClientKey.Public().(ed25519.PublicKey)),
			Sig:      base64.StdEncoding.EncodeToString(ed25519.Sign(s.ClientKey, helloMessage(nonce, seen, string(info)))),
		})
	})
	mux.HandleFunc("GET /api/client/policies", func(w http.ResponseWriter, r *http.Request) {
		nonce := r.URL.Query().Get("nonce")
		if b, err := hex.DecodeString(nonce); err != nil || len(b) < 16 || len(b) > 64 {
			writeErr(w, 400, errors.New("nonce: 16 to 64 random bytes in hex"))
			return
		}
		if s.ClientKey == nil {
			writeErr(w, 503, errors.New("no client key"))
			return
		}
		body, _ := json.Marshal(s.E.CopyPolicies())
		writeJSON(w, Policies{
			Policies: string(body),
			Key:      base64.StdEncoding.EncodeToString(s.ClientKey.Public().(ed25519.PublicKey)),
			Sig:      base64.StdEncoding.EncodeToString(ed25519.Sign(s.ClientKey, policiesMessage(nonce, string(body)))),
		})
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
