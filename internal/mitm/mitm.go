// Package mitm is the "mitm" experiment: for chosen domains it terminates
// a client's TLS connection with a certificate from the router's own
// authority and opens its own TLS connection to the site with Encrypted
// Client Hello (ECH), so the site name does not appear in clear between
// the router and the site.
//
// It only ever takes a connection when all of this holds:
//   - the experiment is on for the client (router, policy or network),
//   - the server name is one of the listed domains,
//   - the client does not hide the name itself (ECH; see HidesName),
//   - the site publishes an ECH configuration (HTTPS DNS record),
//   - the router's TLS handshake with the site succeeded with ECH accepted
//     and a certificate valid for the name under the router's roots,
//   - the device has not refused the router's certificate for this name
//     recently, nor is it a Firefox that does not know the authority.
//
// In every other case the connection is relayed untouched, exactly as the
// SNI proxy does without this package, and the device does its own TLS
// with the site. The router never accepts an upstream certificate on the
// device's behalf that the device would not have accepted itself.
//
// ECH upstream is crypto/tls's own client implementation
// (tls.Config.EncryptedClientHelloConfigList, Go 1.23+).
package mitm

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	shared "github.com/irisariuan/snake-core/shared/mitm"
	"github.com/irisariuan/snake-core/shared/sitelist"

	"github.com/irisariuan/snake/internal/inspect"
	"github.com/irisariuan/snake/internal/logx"
)

const (
	handshakeTimeout = 10 * time.Second
	bypassFor        = 24 * time.Hour
	// A device that completes the handshake and hangs up without sending
	// anything this many times in a row is taken to pin certificates
	// (pinning apps check after the handshake).
	silentStrikes = 3
	silentWithin  = 5 * time.Second
	bypassMax     = 4096
)

// Config is the proxy's desired state.
type Config struct {
	Enabled bool
	Domains []string // config.MITM.Domains: names, "*" and "!name" exclusions
	// SiteRules is config.MITM.SiteRules: the list in the rule format.
	SiteRules []string
	MaxConns  int // intercepted connections at once
	// Plain also intercepts sites that offer no ECH: the router's
	// connection to them is ordinary TLS, with the server name visible
	// as it was from the device.
	Plain bool
	// BlockRefused drops, for as long as it would otherwise be passed
	// through, the connections of a device to a site whose certificate
	// from the router it refused.
	BlockRefused bool
	Router       bool           // on for every client the SNI proxy sees
	Policies     map[int]bool   // on for these policies' clients
	Nets         []netip.Prefix // on for clients with an address in these networks

	sites *sitelist.List // both lists, compiled by Configure
}

// Proxy intercepts connections handed over by the SNI proxy.
type Proxy struct {
	Dir string // where the authority's files live

	cfg atomic.Pointer[Config]
	ca  atomic.Pointer[CA]
	// Roots verify upstream certificates (nil: the system's).
	Roots *x509.CertPool

	ech    shared.ECHCache
	active atomic.Int64

	mu      sync.Mutex
	bypass  map[string]bypassEntry
	strikes map[string]int
	// firefoxOK are the devices whose Firefox used an intercepted
	// connection: it knows the authority.
	firefoxOK map[netip.Addr]bool
	lastErr   string
	lastAt    time.Time

	intercepted atomic.Uint64
	// interceptedPlain: of intercepted, those sent on as ordinary TLS.
	interceptedPlain atomic.Uint64
	passNoECH        atomic.Uint64
	passUp           atomic.Uint64
	passBusy         atomic.Uint64
	passBypass       atomic.Uint64
	blocked          atomic.Uint64
	echRetried       atomic.Uint64
	clientFail       atomic.Uint64
	quicDropped      atomic.Uint64

	// Hub shows the relayed messages to the live viewer (nil: no viewer).
	Hub *inspect.Hub

	// OnTrust, if set, is told about a device that accepted the router's
	// certificate and sent data over an intercepted connection.
	OnTrust func(client netip.Addr)

	now    func() time.Time
	isFire func(hello []byte) bool // for tests (nil: isFirefox)
}

type bypassEntry struct {
	until  time.Time
	reason string
	// unknown: the program does not know the authority. With
	// Config.BlockRefused it is offered the certificate again on each
	// connection: refusing it blocks as well, and the site opens as soon
	// as the program has been told to trust it. A connection on which it
	// cannot be offered is closed.
	unknown bool
}

// everySite is the name in a bypass that stands for all sites, of the
// device's Firefox only. It only lets through: with Config.BlockRefused it
// does not count.
const everySite = "*"

// Bypass is one device and name that is passed through untouched ("*":
// all sites, for the device's Firefox).
type Bypass struct {
	Client string    `json:"client"`
	Name   string    `json:"name"`
	Until  time.Time `json:"until"`
	Reason string    `json:"reason"`
}

// Stats are the proxy's counters and state.
type Stats struct {
	Enabled      bool     `json:"enabled"`
	CA           *Info    `json:"ca,omitempty"`
	CAError      string   `json:"ca_error,omitempty"` // why nothing is intercepted although enabled
	Active       int64    `json:"active"`
	Intercepted  uint64   `json:"intercepted"`  // connections terminated and re-originated with ECH
	Plain        uint64   `json:"plain"`        // of intercepted: sent on as ordinary TLS (the site offers no ECH)
	NoECH        uint64   `json:"no_ech"`       // passed through: the site publishes no ECH configuration
	UpstreamErr  uint64   `json:"upstream_err"` // passed through: the router's handshake with the site failed or ECH was rejected
	Busy         uint64   `json:"busy"`         // passed through: connection cap reached
	Bypassed     uint64   `json:"bypassed"`     // passed through: the device refused the certificate earlier
	Blocked      uint64   `json:"blocked"`      // dropped: the device refused the certificate earlier (Config.BlockRefused)
	BlockRefused bool     `json:"block_refused,omitempty"`
	ECHRetried   uint64   `json:"ech_retried"`  // handshakes repeated with the site's fresh ECH configuration
	ClientErr    uint64   `json:"client_err"`   // devices that refused the router's certificate
	QUICDropped  uint64   `json:"quic_dropped"` // QUIC connections refused so the device falls back to TCP
	Bypass       []Bypass `json:"bypass,omitempty"`
	LastError    string   `json:"last_error,omitempty"`
	LastErrorAt  string   `json:"last_error_at,omitempty"`
}

func (m *Proxy) clock() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

// Configure sets the desired state. Turning the proxy on loads the
// authority, creating it the first time.
func (m *Proxy) Configure(c Config) error {
	if !c.Enabled {
		m.cfg.Store(&Config{})
		return nil
	}
	// The helper's agent configures every few seconds.
	if was := m.cfg.Load(); was != nil && was.sites != nil && slices.Equal(was.Domains, c.Domains) && slices.Equal(was.SiteRules, c.SiteRules) {
		c.sites = was.sites
	} else {
		c.sites = sitelist.Compile(c.Domains, c.SiteRules)
	}
	if m.ca.Load() == nil {
		ca, err := LoadCA(m.Dir)
		if errors.Is(err, os.ErrNotExist) {
			ca, err = CreateCA(m.Dir, m.clock())
			if err == nil {
				logx.Infof("mitm: created certificate authority %q in %s", ca.Cert.Subject.CommonName, m.Dir)
			}
		}
		if err != nil {
			m.cfg.Store(&c) // enabled, but Wants stays false without an authority
			m.fail("%v", err)
			return err
		}
		m.ca.Store(ca)
	}
	m.cfg.Store(&c)
	return nil
}

// CA returns the authority (nil: none loaded).
func (m *Proxy) CA() *CA { return m.ca.Load() }

// LoadExisting loads the authority if one exists on disk, without
// creating one (so its certificate can be downloaded while the
// experiment is off).
func (m *Proxy) LoadExisting() {
	if m.ca.Load() != nil {
		return
	}
	if ca, err := LoadCA(m.Dir); err == nil {
		m.ca.Store(ca)
	}
}

// Regenerate replaces the authority with a new one. Every device must
// install the new certificate; the old one stops being used at once.
func (m *Proxy) Regenerate() (*CA, error) {
	ca, err := CreateCA(m.Dir, m.clock())
	if err != nil {
		return nil, err
	}
	m.ca.Store(ca)
	m.ClearBypass()
	logx.Infof("mitm: created a new certificate authority %q", ca.Cert.Subject.CommonName)
	return ca, nil
}

// SetCA uses an authority that is kept elsewhere (the helper gets the
// router's). A different authority than before clears the bypass list.
func (m *Proxy) SetCA(ca *CA) {
	old := m.ca.Swap(ca)
	if old != nil && ca != nil && !old.Cert.Equal(ca.Cert) {
		m.ClearBypass()
	}
}

// ClearBypass forgets which devices refused the certificate.
func (m *Proxy) ClearBypass() {
	m.mu.Lock()
	m.bypass, m.strikes, m.firefoxOK = nil, nil, nil
	m.mu.Unlock()
}

func (m *Proxy) fail(f string, a ...any) {
	msg := fmt.Sprintf(f, a...)
	m.mu.Lock()
	m.lastErr, m.lastAt = msg, m.clock()
	m.mu.Unlock()
	logx.Debugf("mitm: %s", msg)
}

func bypassKey(client netip.Addr, name string) string { return client.String() + " " + name }

// Wants reports whether a connection from client (a client of the given
// policies) to name is a candidate for interception. It does no I/O.
func (m *Proxy) Wants(client netip.Addr, policies []int, name string) bool {
	if m == nil || name == "" {
		return false
	}
	c := m.cfg.Load()
	if c == nil || !c.Enabled || !c.sites.Covers(name) {
		return false
	}
	on := c.Router
	for i := 0; !on && i < len(policies); i++ {
		on = c.Policies[policies[i]]
	}
	for i := 0; !on && i < len(c.Nets); i++ {
		on = c.Nets[i].Contains(client)
	}
	if !on {
		return false
	}
	ca := m.ca.Load()
	if ca == nil || ca.Usable() != nil {
		return false
	}
	m.mu.Lock()
	e, by := m.bypass[bypassKey(client, name)]
	if by && !m.clock().Before(e.until) {
		delete(m.bypass, bypassKey(client, name))
		by = false
	}
	m.mu.Unlock()
	if by && !c.BlockRefused {
		m.passBypass.Add(1)
		return false
	}
	// With BlockRefused the connection is still taken: Intercept drops it
	// (and QUIC to the name stays dropped, so there is no way around).
	return true
}

// refused returns the bypass of the device for the name, or the one of its
// Firefox for every site (every), unless there is none or it has run out.
func (m *Proxy) refused(client netip.Addr, name string, every bool) (bypassEntry, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.clock()
	if e, ok := m.bypass[bypassKey(client, name)]; ok && now.Before(e.until) {
		return e, true
	}
	if !every {
		return bypassEntry{}, false
	}
	e, ok := m.bypass[bypassKey(client, everySite)]
	return e, ok && now.Before(e.until)
}

// Blocks reports whether the device refused the certificate for the site and
// its connections there are to be blocked for that.
func (m *Proxy) Blocks(client netip.Addr, name string) bool {
	if c := m.cfg.Load(); c == nil || !c.BlockRefused {
		return false
	}
	_, ok := m.refused(client, name, false)
	return ok
}

// ECH returns the site's ECHConfigList (nil: it publishes none), from the
// cache or the resolver.
func (m *Proxy) ECH(ctx context.Context, d DNS, name string) []byte {
	now := m.clock()
	if cfg, ok := m.ech.Get(name, now); ok {
		return cfg
	}
	ctx, cancel := context.WithTimeout(ctx, shared.LookupTimeout)
	defer cancel()
	cfg, ttl, err := lookupECH(ctx, d, name)
	if err != nil {
		m.fail("ECH configuration of %s: %v", name, err)
		m.ech.Put(name, nil, 30*time.Second, now) // do not ask again for every connection
		return nil
	}
	m.ech.Put(name, cfg, ttl, now)
	return cfg
}

// NoECH reports whether the site is known to publish no ECH
// configuration. It never asks.
func (m *Proxy) NoECH(name string) bool {
	cfg, ok := m.ech.Get(name, m.clock())
	return ok && cfg == nil
}

// Plain reports whether sites without ECH are intercepted too.
func (m *Proxy) Plain() bool {
	c := m.cfg.Load()
	return c != nil && c.Enabled && c.Plain
}

// NoteQUICDrop counts a QUIC connection refused for interception (unless a
// policy has claimed it, which only the kernel knows).
func (m *Proxy) NoteQUICDrop() { m.quicDropped.Add(1) }

// Request is one connection handed over by the SNI proxy.
type Request struct {
	Client     net.Conn   // the device's connection
	ClientAddr netip.Addr // its address
	MAC        string     // and its hardware address ("": not known)
	Prefix     []byte     // what was already read from it (the ClientHello)
	Name       string     // TLS server name
	ALPN       []string   // protocols the device offered
	Up         net.Conn   // connection to the site, nothing sent yet
	// Content are the content rules of the policy that takes this
	// device's connections to this site (nil: none).
	Content *inspect.Set
	Dst     netip.Addr // the site's address (learned by a "route" rule)
	// Redial opens another connection to the site the same way (same
	// tunnel), for a second handshake.
	Redial func(ctx context.Context) (net.Conn, error)
	// Later is how a new connection of the device to the site goes by the
	// policies of then, for a request that was held. Policy is the one that
	// this connection goes by (0: none).
	Later  func() (Route, error)
	Policy int
	DNS    DNS
}

// Intercept tries to take the connection over. done: it did, and both
// connections are closed when it returns. Otherwise up is a connection to
// the site with nothing sent on it (r.Up, or a new one if r.Up was used
// up; nil with an error if none could be opened), and the caller relays
// the device's bytes untouched.
func (m *Proxy) Intercept(r Request) (up net.Conn, done bool, err error) {
	c := m.cfg.Load()
	ca := m.ca.Load()
	if c == nil || !c.Enabled || ca == nil {
		return r.Up, false, nil
	}
	firefox := isFirefox(r.Prefix) || m.isFire != nil && m.isFire(r.Prefix)
	by, refused := m.refused(r.ClientAddr, r.Name, firefox && !c.BlockRefused)
	if refused && !c.BlockRefused {
		m.passBypass.Add(1)
		return r.Up, false, nil
	}
	if refused && !by.unknown {
		m.blocked.Add(1)
		if r.Up != nil {
			_ = r.Up.Close()
		}
		_ = r.Client.Close()
		return nil, true, nil
	}
	// From here on the certificate is offered, also again. A device that
	// refused it, on another connection meanwhile perhaps, is not passed
	// through where that cannot be done.
	shut := func(up net.Conn) (net.Conn, bool, error) {
		m.blocked.Add(1)
		if up != nil {
			_ = up.Close()
		}
		_ = r.Client.Close()
		return nil, true, nil
	}
	// pass hands a connection to the site back, to join the device with.
	pass := func(up net.Conn) (net.Conn, bool, error) {
		if m.Blocks(r.ClientAddr, r.Name) {
			return shut(up)
		}
		return up, false, nil
	}
	max := int64(c.MaxConns)
	if max <= 0 {
		max = 256
	}
	if m.active.Add(1) > max {
		m.active.Add(-1)
		m.passBusy.Add(1)
		return pass(r.Up)
	}
	defer m.active.Add(-1)

	ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	defer cancel()
	ech := m.ECH(ctx, r.DNS, r.Name)
	// plain: the router's connection to the site is ordinary TLS, because
	// the site offers no ECH (only with Config.Plain).
	plain := ech == nil
	if plain && !c.Plain {
		m.passNoECH.Add(1)
		return pass(r.Up)
	}

	// The router's handshake with the site comes first: the device is only
	// answered once it is known that ECH works and the site's certificate
	// is good. Until then nothing was sent to the device, so falling back
	// to an untouched relay is always possible.
	raw := r.Up
	var site *tls.Conn
	for attempt := 0; ; attempt++ {
		tc := &tls.Config{ServerName: r.Name, NextProtos: r.ALPN, RootCAs: m.Roots, MinVersion: tls.VersionTLS12}
		if !plain {
			tc.MinVersion = tls.VersionTLS13 // ECH needs TLS 1.3
			tc.EncryptedClientHelloConfigList = ech
		}
		site = tls.Client(shared.Watch(raw), tc)
		herr := site.HandshakeContext(ctx)
		if herr == nil {
			break
		}
		_ = raw.Close()
		var rej *tls.ECHRejectionError
		retry := errors.As(herr, &rej) && len(rej.RetryConfigList) > 0 && attempt == 0
		if retry {
			// The site rotated its keys: it authenticated itself as the
			// public name and sent its current configuration.
			ech = rej.RetryConfigList
			m.ech.Put(r.Name, ech, shared.MinTTL, m.clock())
			m.echRetried.Add(1)
		} else if errors.As(herr, &rej) {
			m.ech.Put(r.Name, nil, shared.RejectedTTL, m.clock()) // ECH is off at the site
			if c.Plain {
				// The site authenticated itself and turned ECH down:
				// once more, as ordinary TLS.
				plain, retry = true, true
			}
		}
		if !retry && m.Blocks(r.ClientAddr, r.Name) {
			m.fail("%s: handshake with the site: %v", r.Name, herr)
			return shut(nil)
		}
		if !retry {
			m.passUp.Add(1)
			m.fail("%s: handshake with the site: %v; passing through", r.Name, herr)
		}
		raw, err = r.Redial(ctx)
		if err != nil {
			return nil, false, err
		}
		if !retry {
			return pass(raw)
		}
	}
	if !plain && !site.ConnectionState().ECHAccepted {
		// Cannot happen with a configuration list set (the handshake
		// fails instead), but nothing is intercepted without ECH.
		_ = site.Close()
		if m.Blocks(r.ClientAddr, r.Name) {
			return shut(nil)
		}
		m.passUp.Add(1)
		if raw, err = r.Redial(ctx); err != nil {
			return nil, false, err
		}
		return pass(raw)
	}

	leaf, err := ca.Leaf(r.Name)
	if err != nil {
		_ = site.Close()
		m.fail("%s: issuing a certificate: %v", r.Name, err)
		if m.Blocks(r.ClientAddr, r.Name) {
			return shut(nil)
		}
		if raw, err = r.Redial(ctx); err != nil {
			return nil, false, err
		}
		return pass(raw)
	}
	scfg := &tls.Config{Certificates: []tls.Certificate{*leaf}, MinVersion: tls.VersionTLS12}
	if p := site.ConnectionState().NegotiatedProtocol; p != "" {
		scfg.NextProtos = []string{p} // the device speaks what the site chose
	}
	dev := tls.Server(&prefixConn{Conn: r.Client, r: io.MultiReader(bytes.NewReader(r.Prefix), r.Client)}, scfg)
	key := bypassKey(r.ClientAddr, r.Name)
	if herr := dev.HandshakeContext(ctx); herr != nil {
		// The device did not accept the router's certificate (authority
		// not installed, or the app pins the site's). It reconnects, and
		// from now on its connections to this name pass through.
		if m.ca.Load() != ca {
			// It says nothing about the authority there is now.
			_ = site.Close()
			_ = r.Client.Close()
			return nil, true, nil
		}
		if op := (*net.OpError)(nil); m.Blocks(r.ClientAddr, r.Name) && !(errors.As(herr, &op) && op.Op == "remote error") {
			// It only went away: what is noted about it stays.
			_ = site.Close()
			return shut(nil)
		}
		if refused {
			m.blocked.Add(1)
		} else {
			m.clientFail.Add(1)
		}
		e := bypassEntry{reason: "refused the router's certificate: " + herr.Error(), unknown: shared.UnknownCA(herr)}
		if e.unknown && firefox && !c.BlockRefused && !m.knownToFirefox(r.ClientAddr) {
			// It says so for every site. Leaving them all alone now
			// spares the person an error for each: Firefox lets nobody
			// past it on a site with HSTS.
			key = bypassKey(r.ClientAddr, everySite)
			e.reason = "Firefox on this device does not know the router's certificate"
		}
		m.setBypass(key, e)
		then := "passing its connections through"
		if c.BlockRefused {
			then = "dropping its connections to it"
		}
		m.fail("%s refused the certificate for %s: %v; %s for %s", r.ClientAddr, r.Name, herr, then, bypassFor)
		_ = site.Close()
		_ = r.Client.Close()
		return nil, true, nil
	}
	m.intercepted.Add(1)
	if plain {
		m.interceptedPlain.Add(1)
	}
	start := m.clock()
	// With content rules for this device and site, or the live viewer
	// open, the connection is relayed as HTTP; otherwise as bytes.
	var fromDev int64
	var left bool // the device ended it: the site may also end one nobody used
	rules := r.Content.With(c.sites.Actions, r.Name)
	if proto := site.ConnectionState().NegotiatedProtocol; useHTTP(proto, rules, m.Hub) {
		fromDev, left = relayHTTP(dev, site, proto, r.Name, r.ClientAddr, r.MAC, r.Dst, rules, m.Hub,
			func(ctx context.Context) (*tls.Conn, error) { return m.reopen(ctx, r, []string{proto}) })
	} else {
		fromDev, left = shared.Relay(dev, site, nil)
	}
	switch {
	case fromDev > 0:
		m.mu.Lock()
		delete(m.strikes, key)
		// Of an older authority it says nothing about this one.
		current := m.ca.Load() == ca
		if current && m.bypass[key].unknown {
			delete(m.bypass, key)
		}
		if current && firefox {
			if every := bypassKey(r.ClientAddr, everySite); m.bypass[every].unknown {
				delete(m.bypass, every)
			}
			if m.firefoxOK == nil || len(m.firefoxOK) >= bypassMax {
				m.firefoxOK = map[netip.Addr]bool{}
			}
			m.firefoxOK[r.ClientAddr] = true
		}
		m.mu.Unlock()
		if m.OnTrust != nil {
			m.OnTrust(r.ClientAddr)
		}
	case left && m.clock().Sub(start) < silentWithin:
		m.mu.Lock()
		if m.strikes == nil {
			m.strikes = map[string]int{}
		}
		m.strikes[key]++
		n := m.strikes[key]
		if len(m.strikes) > bypassMax {
			m.strikes = map[string]int{}
		}
		m.mu.Unlock()
		if n >= silentStrikes {
			m.setBypass(key, bypassEntry{reason: "hung up right after the handshake several times (certificate pinning?)"})
		}
	}
	return nil, true, nil
}

func (m *Proxy) knownToFirefox(client netip.Addr) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.firefoxOK[client]
}

// isFirefox reports whether a ClientHello is one of Firefox, by the order
// of the TLS 1.3 ciphers, which its library NSS has for itself (AES-128,
// ChaCha20, AES-256; seen from Firefox 162). A program on the router's
// networks cannot be told otherwise. The others are not judged as a whole:
// apps share Chrome's hello but not its list of authorities.
func isFirefox(hello []byte) bool {
	const session = 5 + 4 + 2 + 32 // record, handshake, version, random
	if len(hello) <= session || hello[0] != 0x16 || hello[5] != 1 {
		return false
	}
	at := session + 1 + int(hello[session]) + 2 // the ciphers, after their length
	return len(hello) >= at+6 && bytes.Equal(hello[at:at+6], []byte{0x13, 1, 0x13, 3, 0x13, 2})
}

func (m *Proxy) setBypass(key string, e bypassEntry) {
	now := m.clock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.bypass == nil {
		m.bypass = map[string]bypassEntry{}
	}
	if len(m.bypass) >= bypassMax {
		for k, e := range m.bypass {
			if !now.Before(e.until) {
				delete(m.bypass, k)
			}
		}
		if len(m.bypass) >= bypassMax {
			m.bypass = map[string]bypassEntry{}
		}
	}
	e.until = now.Add(bypassFor)
	m.bypass[key] = e
	delete(m.strikes, key)
}

// prefixConn replays bytes already read from a connection.
type prefixConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// Stats returns a snapshot.
func (m *Proxy) Stats() Stats {
	s := Stats{Active: m.active.Load(), Intercepted: m.intercepted.Load(), Plain: m.interceptedPlain.Load(), NoECH: m.passNoECH.Load(), UpstreamErr: m.passUp.Load(),
		Busy: m.passBusy.Load(), Bypassed: m.passBypass.Load(), ECHRetried: m.echRetried.Load(), ClientErr: m.clientFail.Load(), QUICDropped: m.quicDropped.Load()}
	s.Blocked = m.blocked.Load()
	if c := m.cfg.Load(); c != nil {
		s.BlockRefused = c.BlockRefused
		s.Enabled = c.Enabled
	}
	if ca := m.ca.Load(); ca != nil {
		in := ca.Info()
		s.CA = &in
		if err := ca.Usable(); err != nil {
			s.CAError = err.Error()
		}
	} else if s.Enabled {
		s.CAError = "no certificate authority"
	}
	now := m.clock()
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, e := range m.bypass {
		if !now.Before(e.until) {
			continue
		}
		client, name, _ := strings.Cut(k, " ")
		if name == everySite && s.BlockRefused {
			continue // it does not count
		}
		s.Bypass = append(s.Bypass, Bypass{Client: client, Name: name, Until: e.until, Reason: e.reason})
	}
	sort.Slice(s.Bypass, func(i, j int) bool {
		if s.Bypass[i].Client != s.Bypass[j].Client {
			return s.Bypass[i].Client < s.Bypass[j].Client
		}
		return s.Bypass[i].Name < s.Bypass[j].Name
	})
	if m.lastErr != "" {
		s.LastError, s.LastErrorAt = m.lastErr, m.lastAt.Format(time.RFC3339)
	}
	return s
}
