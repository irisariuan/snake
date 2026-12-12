// Package health monitors VPN client tunnels.
package health

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/system"
)

// Status is the observed health of one tunnel.
type Status struct {
	Tunnel  string `json:"tunnel"`
	Iface   string `json:"iface"`
	Exists  bool   `json:"exists"`
	Up      bool   `json:"up"`
	HasIPv6 bool   `json:"has_ipv6"`
	// IPv6Broken: the interface has an IPv6 address, but nothing answers
	// over IPv6 through the tunnel (an address or ::/0 in the config of a
	// provider that carries IPv4 only). Its IPv6 is then not used.
	IPv6Broken  bool      `json:"ipv6_broken,omitempty"`
	IPv6Fails   int       `json:"ipv6_fails,omitempty"`
	IPv6Error   string    `json:"ipv6_error,omitempty"`
	Handshake   time.Time `json:"handshake,omitempty"` // WireGuard only
	ClientState string    `json:"client_state,omitempty"`
	LinkOK      bool      `json:"link_ok"`
	ProbeOK     bool      `json:"probe_ok"`
	ProbeFails  int       `json:"probe_fails"`
	ProbeRTT    string    `json:"probe_rtt,omitempty"`
	// RTTMs is the smoothed probe round trip in milliseconds (0 = no
	// sample yet), Loss the smoothed share of failed probes (0-1).
	RTTMs float64 `json:"rtt_ms,omitempty"`
	Loss  float64 `json:"loss"`
	// ThroughputMbps is the last measured download speed through the
	// tunnel (0 = not measured), for policies selecting by speed.
	ThroughputMbps float64   `json:"throughput_mbps,omitempty"`
	SpeedChecked   time.Time `json:"speed_checked,omitempty"`
	SpeedError     string    `json:"speed_error,omitempty"`
	// SpeedTesting is set while a speed test of the tunnel runs or is
	// queued behind another tunnel's.
	SpeedTesting  bool      `json:"speed_testing,omitempty"`
	ExitIP        string    `json:"exit_ip,omitempty"`
	Country       string    `json:"country,omitempty"`
	GeoChecked    time.Time `json:"geo_checked,omitempty"`
	GeoError      string    `json:"geo_error,omitempty"`
	Healthy       bool      `json:"healthy"`
	HealthySince  time.Time `json:"healthy_since,omitempty"`
	Reason        string    `json:"reason,omitempty"`
	LastChecked   time.Time `json:"last_checked"`
	everProbed    bool
	geoWasHealthy bool
	ipv6Worked    bool // an IPv6 probe has succeeded since the tunnel came up
	ipv6Checked   time.Time
}

// ipv6Retry is how often IPv6 found dead on a tunnel is probed again. The
// probe of a dead path runs into its timeout, so repeating it at every
// check would hold each check up for that long.
const ipv6Retry = time.Minute

// ipv6ProbeDue reports whether to probe the tunnel's IPv6 at this check.
func (s *Status) ipv6ProbeDue(now time.Time) bool {
	return !s.IPv6Broken || now.Sub(s.ipv6Checked) >= ipv6Retry
}

// observe6 records the outcome of an IPv6 probe through the tunnel.
func (s *Status) observe6(err error, failures int) {
	if err != nil {
		s.IPv6Fails++
		s.IPv6Error = err.Error()
	} else {
		s.IPv6Fails, s.IPv6Error, s.ipv6Worked = 0, "", true
	}
	s.IPv6Broken = s.IPv6Fails > 0 && (!s.ipv6Worked || s.IPv6Fails >= failures)
}

// IPv6Usable reports whether IPv6 can be routed through the tunnel: it has
// an IPv6 address and its IPv6 has not been found dead.
func (s Status) IPv6Usable() bool { return s.HasIPv6 && !s.IPv6Broken }

// Monitor tracks tunnel health.
type Monitor struct {
	R system.Runner
	// Snakey reports whether an outbound snakey tunnel (skx) is
	// connected, and if not, why. Its interface stays up while it
	// reconnects, so the interface alone does not tell.
	Snakey func(tunnel string) (up bool, reason string)

	mu     sync.Mutex
	status map[string]*Status
	speed  map[string]*speedState

	// speedTest measures throughput (SpeedTest; replaced in tests).
	speedTest func(mark uint32, url string) (float64, error)
	// speedMu runs one speed test at a time, so tunnels do not compete
	// for the WAN's bandwidth.
	speedMu sync.Mutex
}

// speedState is a tunnel's last throughput measurement.
type speedState struct {
	mbps    float64
	checked time.Time
	err     string
	running bool
	// force makes the next check test the tunnel whatever its age
	// (RecheckSpeed).
	force bool
}

// NewMonitor creates a monitor.
func NewMonitor(r system.Runner) *Monitor {
	return &Monitor{R: r, status: map[string]*Status{}, speed: map[string]*speedState{}, speedTest: SpeedTest}
}

// Snapshot returns a copy of all statuses.
func (m *Monitor) Snapshot() map[string]Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]Status, len(m.status))
	for k, v := range m.status {
		out[k] = *v
	}
	return out
}

// Get returns the status of a tunnel.
func (m *Monitor) Get(t string) (Status, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.status[t]
	if !ok {
		return Status{}, false
	}
	return *s, true
}

// Link inspects interface state without network probes (fast; used at boot
// and from hooks before the daemon has probe history).
func (m *Monitor) Link(s config.Settings, tunnel string) Status {
	st := Status{Tunnel: tunnel, Iface: config.TunnelInterface(tunnel), LastChecked: time.Now()}
	ifc, err := net.InterfaceByName(st.Iface)
	if err != nil {
		st.Reason = "interface missing"
		return st
	}
	st.Exists = true
	st.Up = ifc.Flags&net.FlagUp != 0
	if addrs, err := ifc.Addrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() == nil && ipn.IP.IsGlobalUnicast() {
				st.HasIPv6 = true
			}
		}
	}
	if !st.Up {
		st.Reason = "interface down"
		return st
	}
	if config.IsWireGuard(tunnel) {
		st.Handshake = m.wgHandshake(st.Iface)
		age := time.Since(st.Handshake)
		if st.Handshake.IsZero() || age > time.Duration(s.HandshakeMaxAge)*time.Second {
			st.Reason = ReasonStaleHandshake
			return st
		}
	} else if strings.HasPrefix(tunnel, "ovpnc") {
		unit := strings.TrimPrefix(tunnel, "ovpnc")
		st.ClientState = system.NVRAM{R: m.R}.Get("vpn_client" + unit + "_state")
		if st.ClientState != "" && st.ClientState != "2" {
			st.Reason = "OpenVPN client state " + st.ClientState
			return st
		}
	} else if config.SnakeySlot(tunnel) > 0 && m.Snakey != nil {
		if up, reason := m.Snakey(tunnel); !up {
			st.Reason = reason
			return st
		}
	}
	st.LinkOK = true
	return st
}

// ReasonStaleHandshake is Link's reason for a WireGuard tunnel whose
// latest handshake is older than HandshakeMaxAge.
const ReasonStaleHandshake = "stale WireGuard handshake"

// handshakeGrace is how far past HandshakeMaxAge a handshake may be and
// still be checked again with traffic before the tunnel counts as down.
const handshakeGrace = 60 * time.Second

// recheckHandshake is for a WireGuard tunnel whose handshake just passed
// HandshakeMaxAge. That happens on a working, idle tunnel too: when the
// server started the last handshake, WireGuard only handshakes again once
// the keys expire (180 s) and a packet is sent, and keepalives go out
// every 25 s. Failing over then would cut every connection. A probe sends
// traffic, which makes WireGuard handshake again if the server answers:
// the tunnel is up if it passes and the handshake is then fresh. It
// reports whether it did so, with the probe's round trip for Check to
// count.
func (m *Monitor) recheckHandshake(s config.Settings, st *Status) (time.Duration, bool) {
	maxAge := time.Duration(s.HandshakeMaxAge) * time.Second
	if st.Reason != ReasonStaleHandshake || st.Handshake.IsZero() || time.Since(st.Handshake) > maxAge+handshakeGrace {
		return 0, false
	}
	rtt, err := probe(s.ProbeMark(st.Tunnel), s.ProbeTargets, 5*time.Second)
	if err != nil {
		return 0, false
	}
	hs := m.wgHandshake(st.Iface)
	if hs.IsZero() || time.Since(hs) > maxAge {
		return 0, false
	}
	st.Handshake, st.Reason, st.LinkOK = hs, "", true
	return rtt, true
}

func (m *Monitor) wgHandshake(iface string) time.Time {
	out, err := m.R.Run("wg", "show", iface, "latest-handshakes")
	if err != nil {
		return time.Time{}
	}
	var latest int64
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) == 2 {
			if v, err := strconv.ParseInt(f[1], 10, 64); err == nil && v > latest {
				latest = v
			}
		}
	}
	if latest == 0 {
		return time.Time{}
	}
	return time.Unix(latest, 0)
}

// probe is Probe (replaced in tests).
var probe = Probe

// Probe performs a TCP connect to each target through the tunnel; any
// success counts as a pass.
func Probe(mark uint32, targets []string, timeout time.Duration) (time.Duration, error) {
	return probeNet("tcp4", mark, targets, timeout)
}

// ProbeTargets6 are asked over IPv6 to see whether a tunnel with an IPv6
// address really carries IPv6 (the public resolvers of the IPv4 defaults).
var ProbeTargets6 = []string{"[2606:4700:4700::1111]:443", "[2001:4860:4860::8888]:443", "[2620:fe::fe]:443"}

// probe6 checks IPv6 through the tunnel (replaced in tests).
var probe6 = func(mark uint32, targets []string, timeout time.Duration) error {
	return tlsProbe(markedDialer(mark, timeout), "tcp6", targets, timeout)
}

// tlsProbe connects to a target and completes a TLS handshake with it. A
// TCP connection alone is three small packets; the handshake sends a
// ClientHello of the size browsers send (with a post-quantum key share it
// spans two packets) and receives the server's certificates, so a path
// that only passes small packets, or stalls after the connection opened,
// fails like it does for a browser. The certificate is not checked: only
// the transport is tested, and the router's clock may be wrong.
func tlsProbe(d *net.Dialer, network string, targets []string, timeout time.Duration) error {
	var last error
	for _, t := range targets {
		last = func() error {
			c, err := d.Dial(network, t)
			if err != nil {
				return err
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(timeout))
			host, _, _ := net.SplitHostPort(t)
			tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, ServerName: host})
			if err := tc.Handshake(); err != nil {
				return fmt.Errorf("TLS handshake with %s: %w", t, err)
			}
			return nil
		}()
		if last == nil {
			return nil
		}
	}
	return last
}

func probeNet(network string, mark uint32, targets []string, timeout time.Duration) (time.Duration, error) {
	d := markedDialer(mark, timeout)
	var last error
	for _, t := range targets {
		start := time.Now()
		c, err := d.Dial(network, t)
		if err == nil {
			c.Close()
			return time.Since(start), nil
		}
		last = err
	}
	return 0, last
}

// Speed test limits.
var (
	speedTimeout  = 30 * time.Second
	speedMaxBytes = int64(50 << 20)
	speedMinBytes = int64(256 << 10)
)

// SpeedTest downloads url through the tunnel and returns the throughput
// in Mbit/s, timed from the first byte of the body (so connection setup
// does not count). At most speedMaxBytes are read.
func SpeedTest(mark uint32, url string) (float64, error) {
	d := markedDialer(mark, 10*time.Second)
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return d.DialContext(ctx, "tcp4", addr)
		},
		TLSHandshakeTimeout: 10 * time.Second,
		DisableKeepAlives:   true,
		DisableCompression:  true,
	}
	cl := &http.Client{Transport: tr, Timeout: speedTimeout}
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "snake-router/1")
	resp, err := cl.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return 0, fmt.Errorf("speed test HTTP %d", resp.StatusCode)
	}
	return measure(resp.Body)
}

// measure reads r (up to speedMaxBytes) and returns its rate in Mbit/s,
// timed from the first byte.
func measure(r io.Reader) (float64, error) {
	buf := make([]byte, 64<<10)
	var n int64
	var start time.Time
	var rerr error
	for n < speedMaxBytes {
		k, err := r.Read(buf)
		if k > 0 {
			if start.IsZero() {
				start = time.Now()
			} else {
				n += int64(k)
			}
		}
		if err != nil {
			if err != io.EOF {
				rerr = err
			}
			break
		}
	}
	el := time.Since(start)
	if n < speedMinBytes {
		if rerr != nil {
			return 0, rerr
		}
		return 0, fmt.Errorf("speed test: only %d bytes", n)
	}
	if el <= 0 {
		el = time.Microsecond
	}
	// A timeout after enough data still gives a usable figure.
	return float64(n) * 8 / el.Seconds() / 1e6, nil
}

// speedDue starts a background speed test of tunnel when one is due, and
// returns the last result.
func (m *Monitor) speedDue(s config.Settings, tunnel string, justHealthy bool) speedState {
	m.mu.Lock()
	defer m.mu.Unlock()
	sp := m.speed[tunnel]
	if sp == nil {
		sp = &speedState{}
		m.speed[tunnel] = sp
	}
	due := sp.checked.IsZero() || justHealthy || sp.force || time.Since(sp.checked) >= time.Duration(s.SpeedTestInterval)*time.Second
	if due && !sp.running && s.SpeedTestURL != "" {
		sp.running, sp.force = true, false
		mark, url, test := s.ProbeMark(tunnel), s.SpeedTestURL, m.speedTest
		go func() {
			m.speedMu.Lock()
			mbps, err := test(mark, url)
			m.speedMu.Unlock()
			m.mu.Lock()
			defer m.mu.Unlock()
			sp.running, sp.checked = false, time.Now()
			if err != nil {
				sp.err = err.Error()
			} else {
				sp.mbps, sp.err = mbps, ""
			}
			if st := m.status[tunnel]; st != nil {
				st.ThroughputMbps, st.SpeedChecked, st.SpeedError, st.SpeedTesting = sp.mbps, sp.checked, sp.err, false
			}
		}()
	}
	return *sp
}

// RecheckSpeed makes the next health check speed test each of tunnels
// that is speed tested, however recent its last measurement. Tunnels
// not measured yet are due anyway; one being tested is left alone.
func (m *Monitor) RecheckSpeed(tunnels []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range tunnels {
		if sp := m.speed[t]; sp != nil && !sp.running {
			sp.force = true
			if st := m.status[t]; st != nil {
				st.SpeedTesting = true
			}
		}
	}
}

// Smoothing of the probe metrics (exponentially weighted).
const (
	rttAlpha  = 0.3
	lossAlpha = 0.1
)

// observe records one probe result: failure count, and the smoothed
// round trip and loss.
func (st *Status) observe(rtt time.Duration, err error) {
	if err != nil {
		st.ProbeFails++
		st.Loss += lossAlpha * (1 - st.Loss)
		return
	}
	st.ProbeFails = 0
	st.ProbeRTT = rtt.Round(time.Millisecond).String()
	ms := float64(rtt) / float64(time.Millisecond)
	if st.RTTMs == 0 {
		st.RTTMs = ms
	} else {
		st.RTTMs += rttAlpha * (ms - st.RTTMs)
	}
	st.Loss -= lossAlpha * st.Loss
}

// Geo looks up the tunnel's exit IP and country through the tunnel.
func Geo(mark uint32, s config.Settings) (ip, country string, err error) {
	d := markedDialer(mark, 10*time.Second)
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return d.DialContext(ctx, "tcp4", addr)
		},
		TLSHandshakeTimeout: 10 * time.Second,
		DisableKeepAlives:   true,
	}
	cl := &http.Client{Transport: tr, Timeout: 20 * time.Second}
	req, _ := http.NewRequest("GET", s.GeoURL, nil)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "snake-router/1")
	resp, err := cl.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", "", fmt.Errorf("geo lookup HTTP %d", resp.StatusCode)
	}
	var doc map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&doc); err != nil {
		return "", "", err
	}
	ip = field(doc, s.GeoIPField)
	country = strings.ToUpper(field(doc, s.GeoCountryField))
	if country == "" {
		return ip, "", fmt.Errorf("geo response has no %q field", s.GeoCountryField)
	}
	return ip, country, nil
}

// field walks a dotted path like "location.country_code".
func field(doc map[string]any, path string) string {
	var cur any = doc
	for _, p := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = m[p]
	}
	if s, ok := cur.(string); ok {
		return s
	}
	return ""
}

// Check runs a full health check for a tunnel and updates the stored status.
// geoDue forces an exit-country lookup. speed measures the tunnel's
// throughput in the background when due (Settings.SpeedTestInterval).
func (m *Monitor) Check(s config.Settings, tunnel string, geoDue, speed bool) Status {
	st := m.Link(s, tunnel)
	rtt, probed := m.recheckHandshake(s, &st)
	var perr error
	m.mu.Lock()
	prev := m.status[tunnel]
	m.mu.Unlock()
	if prev != nil {
		st.ProbeFails = prev.ProbeFails
		st.ExitIP, st.Country, st.GeoChecked, st.GeoError = prev.ExitIP, prev.Country, prev.GeoChecked, prev.GeoError
		st.HealthySince = prev.HealthySince
		st.everProbed = prev.everProbed
		st.geoWasHealthy = prev.geoWasHealthy
		st.RTTMs, st.Loss = prev.RTTMs, prev.Loss
		if st.HasIPv6 && st.LinkOK {
			st.IPv6Broken, st.IPv6Fails, st.IPv6Error, st.ipv6Worked = prev.IPv6Broken, prev.IPv6Fails, prev.IPv6Error, prev.ipv6Worked
			st.ipv6Checked = prev.ipv6Checked
		}
	}
	if st.LinkOK {
		if !probed {
			rtt, perr = probe(s.ProbeMark(tunnel), s.ProbeTargets, 5*time.Second)
		}
		st.everProbed = true
		st.observe(rtt, perr)
		st.ProbeOK = st.ProbeFails < s.ProbeFailures
		if !st.ProbeOK {
			st.Reason = fmt.Sprintf("probe failed %d times", st.ProbeFails)
		}
		// An IPv6 address on the interface does not mean the tunnel
		// carries IPv6. Checked only while IPv4 answers, so a tunnel
		// that is down altogether does not count against its IPv6. One
		// that never answered is given up on at once; one that did,
		// after as many failures as IPv4 gets.
		if now := time.Now(); st.HasIPv6 && perr == nil && st.ipv6ProbeDue(now) {
			targets := ProbeTargets6
			if st.IPv6Broken {
				targets = targets[:1] // known dead: do not hold the check up
			}
			st.ipv6Checked = now
			st.observe6(probe6(s.ProbeMark(tunnel), targets, 3*time.Second), s.ProbeFailures)
		}
		// Geo check: periodic, whenever a tunnel just became healthy (a
		// reconnect may land on a different server/country), and after a
		// minute if an earlier lookup failed before the exit was known.
		geoRetry := st.Country == "" && st.GeoError != "" && time.Since(st.GeoChecked) > time.Minute
		if st.ProbeOK && (geoDue || !st.geoWasHealthy || geoRetry || time.Since(st.GeoChecked) > time.Duration(s.GeoInterval)*time.Second) {
			ip, cc, err := Geo(s.ProbeMark(tunnel), s)
			st.GeoChecked = time.Now()
			if err != nil {
				st.GeoError = err.Error()
			} else {
				st.ExitIP, st.Country, st.GeoError = ip, cc, ""
			}
		}
	} else {
		st.ProbeOK = false
		st.ProbeFails = 0
		// A tunnel that went down may come back on another server.
		st.RTTMs, st.Loss = 0, 0
	}
	st.Healthy = st.LinkOK && st.ProbeOK
	if speed && st.Healthy {
		sp := m.speedDue(s, tunnel, !st.geoWasHealthy)
		st.ThroughputMbps, st.SpeedChecked, st.SpeedError, st.SpeedTesting = sp.mbps, sp.checked, sp.err, sp.running
	} else if !st.Healthy {
		m.mu.Lock()
		delete(m.speed, tunnel)
		m.mu.Unlock()
	}
	st.geoWasHealthy = st.Healthy
	if st.Healthy {
		if st.HealthySince.IsZero() {
			st.HealthySince = time.Now()
		}
		st.Reason = ""
	} else {
		st.HealthySince = time.Time{}
	}
	m.mu.Lock()
	m.status[tunnel] = &st
	m.mu.Unlock()
	return st
}

// Seed stores a link-only status (used before the first probe cycle).
func (m *Monitor) Seed(s config.Settings, tunnel string) Status {
	st := m.Link(s, tunnel)
	st.Healthy = st.LinkOK
	if st.Healthy {
		st.HealthySince = time.Now().Add(-24 * time.Hour) // treat as long-healthy for fail-back purposes
	}
	m.mu.Lock()
	if old, ok := m.status[tunnel]; ok && old.everProbed {
		m.mu.Unlock()
		return *old
	}
	m.status[tunnel] = &st
	m.mu.Unlock()
	return st
}

// PolicyOK reports whether a tunnel is acceptable for a policy, including the
// expected exit country.
func PolicyOK(st Status, p config.Policy, strict bool) (bool, string) {
	if !st.Healthy {
		if st.Reason == "" {
			return false, "unhealthy"
		}
		return false, st.Reason
	}
	if p.ExpectedCountry != "" {
		if st.Country == "" {
			if strict {
				return false, "exit country unknown"
			}
			return true, ""
		}
		if st.Country != p.ExpectedCountry {
			return false, fmt.Sprintf("exit country %s, expected %s", st.Country, p.ExpectedCountry)
		}
	}
	return true, ""
}

// Set overrides the stored status of a tunnel (tests and manual overrides).
func (m *Monitor) Set(st Status) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.status[st.Tunnel] = &st
}

// Prune forgets tunnels that are no longer used by any policy.
func (m *Monitor) Prune(keep []string) {
	k := map[string]bool{}
	for _, t := range keep {
		k[t] = true
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for t := range m.status {
		if !k[t] {
			delete(m.status, t)
		}
	}
	for t, sp := range m.speed {
		if !k[t] && !sp.running {
			delete(m.speed, t)
		}
	}
}
