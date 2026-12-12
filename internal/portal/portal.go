// Package portal is the join page of the mitm experiment: on the networks
// the experiment covers, a device that has not installed the router's
// authority certificate gets the operating system's "sign in to network"
// window, with the certificate and the steps for that system.
//
// How the window is triggered. After joining a network, systems fetch a
// fixed plain-HTTP address and open a sign-in window when the answer is
// not the expected one:
//
//   - Android: http://connectivitycheck.gstatic.com/generate_204, HTTP 204
//     (AOSP packages/modules/NetworkStack res/values/config.xml,
//     default_captive_portal_http_url);
//   - Windows: http://www.msftconnecttest.com/connecttest.txt, the text
//     "Microsoft Connect Test" (Microsoft, NCSI frequently asked
//     questions);
//   - Apple: http://captive.apple.com/hotspot-detect.html, a page saying
//     "Success" (not documented by Apple; from secondary sources).
//
// Wikipedia's "Captive portal" article lists these and the others in use
// (older Apple and Windows addresses, clients3.google.com/generate_204,
// NetworkManager's nmcheck.gnome.org and networkcheck.kde.org, Firefox's
// detectportal.firefox.com/canonical.html): every one is plain HTTP on
// port 80.
//
// The firewall redirects TCP port 80 of devices that are not in the
// "passed" set to this server, which answers every such request with a
// redirect to the join page. No probe address is listed here: any
// redirect is "not the expected answer". HTTPS is never redirected, so a
// device that ignores the window keeps working.
//
// The standard way to announce a portal (DHCP option 114, RFC 8910, with
// the RFC 8908 API) is not used: the API has to be served over TLS with a
// certificate the device already trusts, which a router has not.
//
// A device has passed when
//   - its browser completed an HTTPS request to this server, whose
//     certificate is signed by the authority (the join page tries that
//     by itself), or the mitm proxy saw it use an intercepted connection:
//     it is enrolled, for good; or
//   - the user chose "Not now": for SkipFor.
//
// Devices are remembered by MAC address (by IP address when the MAC is
// unknown). The firewall's set holds IP addresses; it is filled when a
// passed device's request arrives here, which is then sent back to the
// address it asked for.
package portal

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/mitm"
)

// SkipFor is how long "Not now" silences the window for a device.
const SkipFor = 24 * time.Hour

// maxDevices bounds the remembered devices (a network's clients can
// invent addresses).
const maxDevices = 4096

const fileName = "portal.json"

type device struct {
	Enrolled  bool      `json:"enrolled,omitempty"`
	SkipUntil time.Time `json:"skip_until,omitzero"`
	Seen      time.Time `json:"seen"`
}

// Stats is the join page's state for the UI.
type Stats struct {
	Running  bool   `json:"running"`
	Port     int    `json:"port,omitempty"`
	Enrolled int    `json:"enrolled"` // devices that trust the authority
	Skipped  int    `json:"skipped"`  // devices that chose "Not now" and are still silenced
	Shown    uint64 `json:"shown"`    // requests answered with the join page's address
	Error    string `json:"error,omitempty"`
}

// Server serves the join page.
type Server struct {
	Dir string // where the device list is kept
	// CA returns the authority (nil: none yet).
	CA func() *mitm.CA
	// MAC returns a client's MAC address, "" if unknown.
	MAC func(netip.Addr) string
	// Pass lets a client address through the firewall (no more
	// redirects) for ttl; 0 = until the set is emptied.
	Pass func(ip netip.Addr, ttl time.Duration) error
	// Reset empties the firewall's set.
	Reset func() error
	// Strict reports whether a client is on a network that requires the
	// certificate: "Not now" does nothing for it.
	Strict func(netip.Addr) bool

	Now func() time.Time

	mu      sync.Mutex
	loaded  bool
	devices map[string]device
	servers []*http.Server
	port    int
	lastErr string

	shown atomic.Uint64
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) key(ip netip.Addr) string {
	ip = ip.Unmap()
	if s.MAC != nil {
		if m := s.MAC(ip); m != "" {
			return strings.ToLower(m)
		}
	}
	return "ip:" + ip.String()
}

// load reads the device list once. s.mu is held.
func (s *Server) load() {
	if s.loaded {
		return
	}
	s.loaded = true
	s.devices = map[string]device{}
	if s.Dir == "" {
		return
	}
	b, err := os.ReadFile(filepath.Join(s.Dir, fileName))
	if err != nil {
		return
	}
	_ = json.Unmarshal(b, &s.devices)
	if s.devices == nil {
		s.devices = map[string]device{}
	}
}

// save writes the device list. s.mu is held.
func (s *Server) save() {
	if s.Dir == "" {
		return
	}
	b, err := json.Marshal(s.devices)
	if err != nil {
		return
	}
	path := filepath.Join(s.Dir, fileName)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		s.lastErr = err.Error()
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		s.lastErr = err.Error()
	}
}

// set changes one device's entry and saves. Dropping the oldest entries
// keeps the list bounded.
func (s *Server) set(key string, f func(*device)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	d := s.devices[key]
	before := d
	f(&d)
	d.Seen = s.now()
	if d.Enrolled == before.Enrolled && d.SkipUntil.Equal(before.SkipUntil) && !before.Seen.IsZero() {
		return // nothing to write (Seen is not worth a flash write)
	}
	if len(s.devices) >= maxDevices {
		var oldest string
		for k, v := range s.devices {
			if oldest == "" || v.Seen.Before(s.devices[oldest].Seen) {
				oldest = k
			}
		}
		delete(s.devices, oldest)
	}
	s.devices[key] = d
	s.save()
}

// passed reports whether a device needs no window, and for how long the
// firewall may let it through (0 = for good).
func (s *Server) passed(key string, strict bool) (ok bool, ttl time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	d, found := s.devices[key]
	if !found {
		return false, 0
	}
	if d.Enrolled {
		return true, 0
	}
	if strict {
		return false, 0 // only the certificate passes
	}
	if left := d.SkipUntil.Sub(s.now()); left > 0 {
		return true, left
	}
	return false, 0
}

func (s *Server) pass(ip netip.Addr, ttl time.Duration) error {
	if s.Pass == nil {
		return nil
	}
	return s.Pass(ip.Unmap(), ttl)
}

// Trusted records that a device accepted the authority's certificate.
func (s *Server) Trusted(ip netip.Addr) {
	if !ip.IsValid() {
		return
	}
	s.set(s.key(ip), func(d *device) { d.Enrolled = true })
	if err := s.pass(ip, 0); err != nil {
		logx.Debugf("portal: pass %s: %v", ip, err)
	}
}

func (s *Server) strict(ip netip.Addr) bool {
	return s.Strict != nil && s.Strict(ip.Unmap())
}

// EnrolledMAC reports whether the device with a MAC address trusts the
// authority.
func (s *Server) EnrolledMAC(mac string) bool {
	if mac == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	return s.devices[strings.ToLower(mac)].Enrolled
}

// Skip records "Not now" for a device. It does nothing on a network that
// requires the certificate.
func (s *Server) Skip(ip netip.Addr) {
	if s.strict(ip) {
		return
	}
	until := s.now().Add(SkipFor)
	s.set(s.key(ip), func(d *device) { d.SkipUntil = until })
	if err := s.pass(ip, SkipFor); err != nil {
		logx.Debugf("portal: pass %s: %v", ip, err)
	}
}

// Forget drops every remembered device: all of them get the window again.
func (s *Server) Forget() {
	s.mu.Lock()
	s.loaded = true
	s.devices = map[string]device{}
	s.save()
	s.mu.Unlock()
	if s.Reset != nil {
		_ = s.Reset()
	}
}

// Stats returns the page's state.
func (s *Server) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	st := Stats{Running: len(s.servers) > 0, Port: s.port, Shown: s.shown.Load(), Error: s.lastErr}
	now := s.now()
	for _, d := range s.devices {
		switch {
		case d.Enrolled:
			st.Enrolled++
		case d.SkipUntil.After(now):
			st.Skipped++
		}
	}
	return st
}

// Running reports whether the page is being served.
func (s *Server) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.servers) > 0
}

// Start serves the join page on port (HTTP) and port+1 (HTTPS, the trust
// check). Starting on the port it already uses does nothing.
func (s *Server) Start(port int) error {
	s.mu.Lock()
	if len(s.servers) > 0 && s.port == port {
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()
	s.Stop()

	hl, err := net.Listen("tcp", net.JoinHostPort("", strconv.Itoa(port)))
	if err != nil {
		s.setErr(err)
		return err
	}
	tl, err := net.Listen("tcp", net.JoinHostPort("", strconv.Itoa(port+1)))
	if err != nil {
		_ = hl.Close()
		s.setErr(err)
		return err
	}
	hs := &http.Server{Handler: http.HandlerFunc(s.serveHTTP), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 20 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	ts := &http.Server{Handler: http.HandlerFunc(s.serveCheck), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 20 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: s.certificate},
		ErrorLog:  nil}
	go func() { _ = hs.Serve(hl) }()
	go func() { _ = ts.ServeTLS(tl, "", "") }()
	s.mu.Lock()
	s.servers = []*http.Server{hs, ts}
	s.port = port
	s.lastErr = ""
	s.mu.Unlock()
	logx.Infof("join page listening on port %d (trust check on %d)", port, port+1)
	return nil
}

func (s *Server) setErr(err error) {
	s.mu.Lock()
	s.lastErr = err.Error()
	s.mu.Unlock()
}

// Stop stops serving.
func (s *Server) Stop() {
	s.mu.Lock()
	servers := s.servers
	s.servers = nil
	s.port = 0
	s.mu.Unlock()
	if len(servers) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, srv := range servers {
		if err := srv.Shutdown(ctx); err != nil {
			_ = srv.Close()
		}
	}
}

// certificate issues the trust check's certificate for the address the
// device connected to (the network's gateway address).
func (s *Server) certificate(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
	ca := s.ca()
	if ca == nil {
		return nil, errors.New("no certificate authority")
	}
	host, _, err := net.SplitHostPort(h.Conn.LocalAddr().String())
	if err != nil {
		return nil, err
	}
	if ap, err := netip.ParseAddr(host); err == nil {
		host = ap.Unmap().WithZone("").String()
	}
	return ca.Leaf(host)
}

func (s *Server) ca() *mitm.CA {
	if s.CA == nil {
		return nil
	}
	return s.CA()
}

// localHost returns the address the request arrived at (after the
// firewall's redirect: the router's address on the device's network).
func localHost(r *http.Request) string {
	a, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if a == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return ""
	}
	if ap, err := netip.ParseAddr(host); err == nil {
		host = ap.Unmap().WithZone("").String()
	}
	return host
}

func clientAddr(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap().WithZone("")
}

// origin returns "host:port" of the join page as this device reaches it.
func (s *Server) origin(r *http.Request, port int) string {
	return net.JoinHostPort(localHost(r), strconv.Itoa(port))
}

func (s *Server) ports() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.port
}

// serveHTTP answers the HTTP port: the join page when asked for by its
// own address, a redirect to it for everything the firewall sent here.
func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	port := s.ports()
	own := s.origin(r, port)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if localHost(r) == "" || port == 0 {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	if !strings.EqualFold(r.Host, own) {
		s.redirected(w, r, own)
		return
	}
	client := clientAddr(r)
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/":
		s.page(w, r, port)
	case r.Method == http.MethodGet && r.URL.Path == "/state":
		ok, ttl := s.passed(s.key(client), s.strict(client))
		writeJSON(w, map[string]any{"enrolled": ok && ttl == 0, "skipped": ok && ttl > 0, "required": s.strict(client)})
	case r.Method == http.MethodPost && r.URL.Path == "/skip":
		// A page of another site cannot post here for the user: the
		// request must come from the join page itself.
		if o := r.Header.Get("Origin"); o != "" && !strings.EqualFold(o, "http://"+own) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if s.strict(client) {
			http.Error(w, "this network requires the certificate", http.StatusForbidden)
			return
		}
		s.Skip(client)
		writeJSON(w, map[string]any{"skipped": true})
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/ca."):
		s.file(w, r)
	default:
		http.NotFound(w, r)
	}
}

// redirected answers a request the firewall sent here. A device that has
// passed is let through and asked to repeat the request, which then
// reaches the site; any other gets the join page's address.
func (s *Server) redirected(w http.ResponseWriter, r *http.Request, own string) {
	client := clientAddr(r)
	if ok, ttl := s.passed(s.key(client), s.strict(client)); ok && s.Pass != nil && r.Host != "" {
		if err := s.pass(client, ttl); err == nil {
			w.Header().Set("Location", "http://"+r.Host+r.URL.RequestURI())
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
	}
	s.shown.Add(1)
	w.Header().Set("Location", "http://"+own+"/")
	w.WriteHeader(http.StatusFound)
}

func (s *Server) file(w http.ResponseWriter, r *http.Request) {
	ca := s.ca()
	if ca == nil {
		http.Error(w, "no certificate authority yet", http.StatusNotFound)
		return
	}
	switch r.URL.Path {
	case "/ca.crt", "/ca.pem":
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		w.Header().Set("Content-Disposition", `attachment; filename="snake-ca.crt"`)
		_, _ = w.Write(ca.PEM())
	case "/ca.cer", "/ca.der":
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		w.Header().Set("Content-Disposition", `attachment; filename="snake-ca.cer"`)
		_, _ = w.Write(ca.DER)
	case "/ca.mobileconfig":
		w.Header().Set("Content-Type", "application/x-apple-aspen-config")
		w.Header().Set("Content-Disposition", `attachment; filename="snake-ca.mobileconfig"`)
		_, _ = w.Write(ca.MobileConfig())
	default:
		http.NotFound(w, r)
	}
}

// serveCheck answers the HTTPS port. A request arriving here means the
// device's browser accepted a certificate signed by the authority.
func (s *Server) serveCheck(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	// The join page (another origin: plain HTTP, another port) reads the
	// answer. It carries nothing private.
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.URL.Path != "/enrolled" {
		http.NotFound(w, r)
		return
	}
	s.Trusted(clientAddr(r))
	writeJSON(w, map[string]any{"enrolled": true})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
