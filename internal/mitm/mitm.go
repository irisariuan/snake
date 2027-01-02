// Package mitm is the "mitm" experiment: for chosen domains the router
// terminates a client's TLS connection with a certificate from its own
// authority and opens its own TLS connection to the site, with Encrypted
// Client Hello (ECH) where the site offers it (unless AsSent), so the site name does not
// appear in clear between the router and the site.
//
// The engine is the client apps' (snake-core, shared/intercept): it says when
// a connection is taken over, what is noted about a device that refuses the
// certificate, and how the messages are relayed. This package gives it what
// is the router's own:
//   - which clients the experiment is on for (router, policy or network),
//   - the authority's files and texts,
//   - who connects: a device by its address, and apart from it the Firefox
//     on it, which has a list of authorities of its own,
//   - the resolver of the policy, its content rules, and br and zstd bodies.
//
// A connection that is not taken over is relayed untouched, exactly as the
// SNI proxy does without this package, and the device does its own TLS
// with the site.
package mitm

import (
	"bytes"
	"context"
	"crypto/x509"
	"io"
	"maps"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/intercept"
	rules "github.com/irisariuan/snake-core/shared/intercept/inspect"
	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/content"
	"github.com/irisariuan/snake-hiss/ruleset"

	settings "github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/inspect"
	"github.com/irisariuan/snake/internal/logx"
)

// Config is the proxy's desired state.
type Config struct {
	Enabled bool
	// Sites are the rules (config.MITM.SiteLines) for connections that no
	// policy takes, Lists those of the policies (config.Policy.MITM), by id,
	// and by config.Led of it for what its redirect: rules lead elsewhere, if
	// that is another list.
	Sites    []string
	Lists    map[int][]string
	MaxConns int // intercepted connections at once
	// Plain also intercepts sites that offer no ECH: the router's
	// connection to them is ordinary TLS, with the server name visible
	// as it was from the device.
	Plain bool
	// AsSent does not hide the names of sites that offer ECH either, if
	// Plain (config.MITM.ECHAsSent).
	AsSent bool
	// BlockRefused drops, for as long as it would otherwise be passed
	// through, the connections of a device to a site whose certificate
	// from the router it refused.
	BlockRefused bool
	Router       bool           // on for every client the SNI proxy sees
	Policies     map[int]bool   // on for these policies' clients
	Nets         []netip.Prefix // on for clients with an address in these networks
	// Named are the rules for sites of the policies (by id) with "*" in their
	// list, which stands for them.
	Named map[int][]string
	// Hiss are the lists of policies in version 2 of the rules, by id, in place
	// of those in Lists.
	Hiss map[int]Tab
	// Vars are the policies whose other rules have variables: their values stay, also
	// while nothing is intercepted.
	Vars map[int]bool
	// Redirects are the policies' redirect: rules (Request.To). When they
	// change, what was noted about sites that failed is forgotten.
	Redirects []string
}

// Tab are a policy's MITM rules in version 2 of the rules or a later one.
type Tab struct {
	Text []string // the texts that they are in (config.Policy.MITMTexts)
	// Rules are the policy's rules, if they have a "*" (config.Policy.StarTexts).
	Rules config.HissTexts
	// Auto also opens the sites that its rules lead elsewhere.
	Auto bool
	// Extensions are those whose names it can use, if it uses some.
	Extensions []settings.Extension
}

// Proxy intercepts connections handed over by the SNI proxy. It is made by
// New.
type Proxy struct {
	Dir string // where the authority's files live

	engine  intercept.Proxy
	alone   atomic.Uint64 // intercepted without a connection to the site
	cfg     atomic.Pointer[Config]
	onTrust atomic.Pointer[func(client netip.Addr)]
	isFire  func(hello []byte) bool // for tests (nil: isFirefox)
}

// SetClock says what rules are told of the time; ok false: it is not known. Set it before
// use.
func (m *Proxy) SetClock(f func() (now time.Time, ok bool)) { m.engine.Sessions.Clock = f }

// Sessions has what rules in Hiss remember of devices. The variables (var) are those of a
// policy's rules for connections too.
func (m *Proxy) Sessions() *ruleset.Sessions { return m.engine.Sessions }

// New returns a proxy that keeps its authority in dir. roots verify the
// sites' certificates (nil: the system's).
func New(dir string, roots *x509.CertPool) *Proxy {
	m := &Proxy{Dir: dir}
	e := &m.engine
	e.Roots = roots
	e.Sessions = ruleset.NewSessions()
	e.ManyPrograms = true // the router tells devices apart, not programs
	e.Load = func() (*CA, error) { return LoadCA(dir) }
	e.Create = func(now time.Time) (*CA, error) {
		ca, err := CreateCA(dir, now)
		if err == nil {
			logx.Infof("mitm: created certificate authority %q in %s", ca.Cert.Subject.CommonName, dir)
		}
		return ca, err
	}
	e.Blocked = "Blocked by a content rule of this network's router (snake).\n"
	e.Log = func(text string) { logx.Debugf("mitm: %s", text) }
	e.Trusted = func(app config.App, ca *CA) {
		f := m.onTrust.Load()
		if a, err := netip.ParseAddr(app.Device); f != nil && err == nil && m.CA() == ca {
			(*f)(a)
		}
	}
	// The page also shows the requests to sites with rules from before it
	// was opened.
	e.Hub.KeepAll = true
	// No more of a stream than of other texts: the page gets all that is kept
	// again each time more comes.
	e.Hub.Streams = content.CaptureLimit
	return m
}

// SetExtensions says who asks the extensions that extension: lines name, and told
// the functions that they declare for the rules. It is called before the first
// connection comes.
func (m *Proxy) SetExtensions(x rules.Extensions, told func(client netip.Addr, site string, q *hiss.Call) ruleset.Told) {
	m.engine.Extensions = x
	m.engine.Call = func(app config.App, site string, q *hiss.Call) ruleset.Told {
		client, err := netip.ParseAddr(app.Device)
		if err != nil {
			return ruleset.Told{Failed: true}
		}
		return told(client, site, q)
	}
}

// OnTrust sets who is told about a device that accepted the router's
// certificate and sent data over an intercepted connection.
func (m *Proxy) OnTrust(f func(client netip.Addr)) { m.onTrust.Store(&f) }

// Hub shows the relayed messages to the live viewer.
func (m *Proxy) Hub() *inspect.Hub { return &m.engine.Hub }

// firefox is the App.ID of a device's Firefox.
const firefox = "firefox"

// who is a device for the engine, or its Firefox.
func who(client netip.Addr, id string) config.App {
	return config.App{Device: client.Unmap().String(), ID: id}
}

// Configure sets the desired state. Turning the proxy on loads the
// authority, creating it the first time.
func (m *Proxy) Configure(c Config) error {
	// The helper's agent configures every few seconds.
	if was := m.cfg.Load(); was != nil && reflect.DeepEqual(*was, c) && (m.CA() != nil || !c.Enabled) {
		return nil
	}
	c.Sites, c.Lists, c.Named = slices.Clone(c.Sites), maps.Clone(c.Lists), maps.Clone(c.Named)
	// Without content rules: each connection brings its policy's (Request.Content).
	lists := make(map[int]config.Intercept, len(c.Lists)+1)
	for id, l := range c.Lists {
		lists[id] = config.Intercept{Lines: l, Sites: c.Named[max(id, -id)]}
	}
	lists[0] = config.Intercept{Lines: c.Sites}
	c.Hiss = maps.Clone(c.Hiss)
	for id, t := range c.Hiss {
		x := config.Intercept{Hiss: t.Text, Auto: t.Auto, Extensions: t.Extensions}
		if t.Rules.All != nil {
			x.Rules, _ = settings.HissSetOf(t.Rules) // wrong ones are never saved; "*" then has none of their sites
		}
		lists[id] = x
	}
	c.Vars = maps.Clone(c.Vars)
	c.Policies, c.Nets = maps.Clone(c.Policies), slices.Clone(c.Nets)
	c.Redirects = slices.Clone(c.Redirects)
	m.engine.Limit(c.MaxConns)
	was := m.cfg.Swap(&c)
	err := m.engine.Configure(config.MITM{On: c.Enabled, ECHOnly: !c.Plain, ECHAsSent: c.AsSent, BlockRefused: c.BlockRefused}, lists)
	// What rules set ends with the policy.
	m.engine.Sessions.Prune(func(policy int) map[string]bool {
		if _, ok := c.Hiss[policy]; ok || c.Vars[policy] {
			return map[string]bool{}
		}
		return nil
	})
	if was != nil && (was.Router != c.Router || !maps.Equal(was.Policies, c.Policies) || !slices.Equal(was.Nets, c.Nets)) {
		m.EndFakes()
	}
	return err
}

// CA returns the authority (nil: none loaded).
func (m *Proxy) CA() *CA { return m.engine.CA() }

// LoadExisting loads the authority if one exists on disk, without
// creating one (so its certificate can be downloaded while the
// experiment is off).
func (m *Proxy) LoadExisting() {
	if m.CA() != nil {
		return
	}
	if ca, err := LoadCA(m.Dir); err == nil {
		m.SetCA(ca)
	}
}

// Regenerate replaces the authority with a new one. Every device must
// install the new certificate; the old one stops being used at once.
func (m *Proxy) Regenerate() (*CA, error) { return m.engine.NewCA() }

// SetCA uses an authority that is kept elsewhere (the helper gets the
// router's). A different authority than before clears the bypass list.
func (m *Proxy) SetCA(ca *CA) { m.engine.SetCA(ca) }

// ClearBypass forgets which devices refused the certificate.
func (m *Proxy) ClearBypass() { m.engine.Forget() }

// onFor reports whether the experiment is on for client, a client of the
// given policies.
func (m *Proxy) onFor(client netip.Addr, policies []int) bool {
	if m == nil {
		return false
	}
	c := m.cfg.Load()
	return c != nil && c.Enabled && (c.Router || slices.ContainsFunc(policies, func(id int) bool { return c.Policies[id] }) ||
		slices.ContainsFunc(c.Nets, func(n netip.Prefix) bool { return n.Contains(client) }))
}

// Fakes reports whether fake: lines answer some requests from client (a
// client of the given policies) to name, on a connection that the policy taker
// takes (0: none), and whether they answer all, so that the site is not needed.
func (m *Proxy) Fakes(client netip.Addr, policies []int, taker int, name string) (some, all bool) {
	if !m.onFor(client, policies) {
		return false, false
	}
	return m.engine.Fakes(who(client, ""), taker, name)
}

// Ended is for Request.Ended.
func (m *Proxy) Ended() uint64 { return m.engine.Ended() }

// EndFakes ends the connections on which fake: lines may answer, once the
// requests under way are answered. The engine does not know for whom the
// experiment is on, so whoever changes that calls this afterwards.
func (m *Proxy) EndFakes() { m.engine.EndFakes() }

// Wants reports whether a connection from client (a client of the given
// policies), taken by the policy taker (0: by none; config.Led of it for one
// that its rule leads elsewhere), to name is a candidate for
// interception. It does no I/O, but may wait a moment for the function of an
// extension that a rule asks.
func (m *Proxy) Wants(client netip.Addr, policies []int, taker int, name string) bool {
	if !m.onFor(client, policies) {
		return false
	}
	// Which program connects is only seen later: a site that another one
	// could not be given is no way around for a Firefox that is blocked. (The
	// other may then be refused too where it is not known whether it hides
	// the name, for as long as the site fails.)
	if fox := who(client, firefox); m.engine.Blocks(fox, name) && m.engine.Wants(fox, taker, name) {
		return true
	}
	return m.engine.Wants(who(client, ""), taker, name)
}

// Blocks reports whether the device, or its Firefox, refused the certificate
// for the site and its connections there are to be blocked for that. Where it
// is asked, nobody has looked which of the two connects.
func (m *Proxy) Blocks(client netip.Addr, name string) bool {
	return m.engine.Blocks(who(client, ""), name) || m.engine.Blocks(who(client, firefox), name)
}

// NoECH reports whether the site is known to publish no ECH
// configuration. It never asks.
func (m *Proxy) NoECH(name string) bool { return m.engine.NoECH(name) }

// ECHOf is the ECHConfigList with which the router will hide the site's name,
// nil if it has none or hides none (Config.AsSent). dns is asked if that is not
// known.
func (m *Proxy) ECHOf(ctx context.Context, name string, dns DNS) []byte {
	if c := m.cfg.Load(); c == nil || c.AsSent && c.Plain {
		return nil
	}
	return m.engine.ECHOf(ctx, dns.ask, name)
}

// Plain reports whether sites without ECH are intercepted too.
func (m *Proxy) Plain() bool {
	c := m.cfg.Load()
	return c != nil && c.Enabled && c.Plain
}

// ListOf is the taker, for Wants, Fakes and Request.Policy, of a connection that a
// redirect: rule of a policy leads to another site: config.Led of the policy, with
// the sites that it opens by itself. Not for an address: the server there is asked
// for the old name, and needs no other certificate.
func ListOf(policy int, to string) int {
	if _, err := netip.ParseAddr(to); err == nil {
		return policy
	}
	return config.Led(policy)
}

// NoteQUICDrop counts a QUIC connection refused for interception (unless a
// policy has claimed it, which only the kernel knows).
func (m *Proxy) NoteQUICDrop() { m.engine.NoteQUICDrop() }

// Request is one connection handed over by the SNI proxy.
type Request struct {
	Client     net.Conn   // the device's connection
	ClientAddr netip.Addr // its address
	MAC        string     // and its hardware address ("": not known)
	Prefix     []byte     // what was already read from it (the ClientHello)
	Name       string     // TLS server name
	Policy     int        // the policy that takes the connection (0: none), as for Wants
	ALPN       []string   // protocols the device offered
	// Ended is Proxy.Ended from before Wants or Fakes was asked about the
	// connection.
	Ended uint64
	// Ours reports whether the router itself has ended Client, which then says
	// nothing about the device (nil: it does not).
	Ours func() bool
	// Up is a connection to the site, nothing sent yet. nil: there is none,
	// and only fake: lines can answer (Fakes).
	Up net.Conn
	// Content are the content rules of the policy that takes this
	// device's connections to this site (nil: none).
	Content *inspect.Set
	Dst     netip.Addr // the site's address (learned by a "route" rule)
	// Redial opens another connection to the site the same way (same
	// tunnel), for a second handshake. nil without Up.
	Redial func(ctx context.Context) (net.Conn, error)
	// Later is how a new connection of the device to the site goes by the
	// policies of then, for a request that was held. Taker is the one that
	// this connection goes by (0: none).
	Later func() (Route, error)
	Taker int
	DNS   DNS // without Dial: nobody is asked about Name
	// To is where a redirect: rule leads this device's connections to Name (a
	// name or an address), and ToDNS the resolver that is asked about it. If
	// the site cannot prove to be Name, it is asked for as To. "": no rule.
	To    string
	ToDNS DNS
	// Other is the way of this device's requests to another site, to which a
	// rewrite: line leads them. nil: none can go there.
	Other func(site string) Other
	// Elsewhere: Dst is the address of To, not of Name.
	Elsewhere bool
}

// Intercept tries to take the connection over. done: it did, or refused it,
// and both connections are closed when it returns. Otherwise up is a
// connection to the site with nothing sent on it (r.Up, or a new one if r.Up
// was used up; nil with an error if none could be opened, nil without one if
// there was no r.Up), and the caller relays the device's bytes untouched.
func (m *Proxy) Intercept(r Request) (up net.Conn, done bool, err error) {
	id := ""
	if isFirefox(r.Prefix) || m.isFire != nil && m.isFire(r.Prefix) {
		id = firefox
	}
	q := r.shared(id)
	q.Client = &prefixConn{Conn: r.Client, r: io.MultiReader(bytes.NewReader(r.Prefix), r.Client)}
	if r.Up == nil {
		q.Began = func() uint64 { m.alone.Add(1); return 0 }
	}
	if up, done, err = m.engine.Intercept(q); done {
		err = nil // it is in Stats
	}
	return up, done, err
}

// WantsPlain is Wants for a connection without TLS (http://).
func (m *Proxy) WantsPlain(client netip.Addr, policies []int, taker int, name string) bool {
	return m.onFor(client, policies) && m.engine.WantsPlain(who(client, ""), taker, name)
}

// InterceptPlain is Intercept for a connection without TLS, for the site that
// its first request names, which Client gives again. The site is asked for as
// To if that is a name: r.Up leads there. With an error Client is still open;
// without done both are.
func (m *Proxy) InterceptPlain(r Request) (done bool, err error) {
	return m.engine.InterceptPlain(r.shared(""))
}

// shared is the request as the shared engine takes it. id is the program's.
func (r Request) shared(id string) intercept.Request {
	q := intercept.Request{App: who(r.ClientAddr, id), Policy: r.Policy, Name: r.Name, ALPN: r.ALPN,
		Client: r.Client, Ended: r.Ended, Ours: r.Ours, Up: r.Up, Redial: r.Redial,
		Exchange: func(o *inspect.Options) {
			r.Content.Describe(o, r.ClientAddr, r.MAC, r.Dst)
			w := went{policy: max(r.Policy, -r.Policy), elsewhere: r.Elsewhere}
			if r.Content != nil {
				w.content = r.Content.PolicyID
			}
			if r.Other != nil {
				w.other = r.Other
			}
			o.Way = w
		}}
	if r.Later != nil {
		q.Later = r.later
	}
	if r.Other != nil {
		q.Elsewhere = otherWay(r.Other)
	}
	if r.DNS.Dial != nil {
		q.Ask = r.DNS.ask
	}
	if r.To != "" {
		q.To, q.AskTo = r.To, r.ToDNS.ask
	}
	if r.Content != nil {
		q.Rules = &rules.Set{Rules: r.Content.Rules}
	}
	return q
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

// prefixConn replays bytes already read from a connection.
type prefixConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// Bypass is one device and name that is passed through untouched ("*":
// all sites, for the device's Firefox).
type Bypass struct {
	Client string    `json:"client"`
	Name   string    `json:"name"`
	Until  time.Time `json:"until"`
	Reason string    `json:"reason"`
	// Dropped: with Config.BlockRefused, the connections are dropped
	// instead.
	Dropped bool `json:"dropped,omitempty"`
}

// Stats are the proxy's counters and state.
type Stats struct {
	Enabled      bool     `json:"enabled"`
	CA           *Info    `json:"ca,omitempty"`
	CAError      string   `json:"ca_error,omitempty"` // why nothing is intercepted although enabled
	Active       int64    `json:"active"`
	Intercepted  uint64   `json:"intercepted"`     // connections terminated and re-originated
	Plain        uint64   `json:"plain"`           // of intercepted: sent on as ordinary TLS (the site offers no ECH, or AsSent)
	Alone        uint64   `json:"alone,omitempty"` // of intercepted: answered by fake: lines, without a connection to the site
	NoECH        uint64   `json:"no_ech"`          // passed through: the site publishes no ECH configuration
	UpstreamErr  uint64   `json:"upstream_err"`    // passed through: the router's handshake with the site failed or ECH was rejected
	Busy         uint64   `json:"busy"`            // passed through: connection cap reached
	Bypassed     uint64   `json:"bypassed"`        // passed through: the device or the site is in Bypass
	Blocked      uint64   `json:"blocked"`         // dropped: the device refused the certificate earlier (Config.BlockRefused)
	BlockRefused bool     `json:"block_refused,omitempty"`
	ECHRetried   uint64   `json:"ech_retried"`  // handshakes repeated with the site's fresh ECH configuration
	ClientErr    uint64   `json:"client_err"`   // handshakes devices did not finish: they refused the router's certificate
	QUICDropped  uint64   `json:"quic_dropped"` // QUIC connections refused so the device falls back to TCP
	Bypass       []Bypass `json:"bypass,omitempty"`
	LastError    string   `json:"last_error,omitempty"`
	LastErrorAt  string   `json:"last_error_at,omitempty"`
}

// reasons are the engine's in the router's words. The page translates them:
// they are also in web/i18n/daemon.txt.
var reasons = map[string]string{
	intercept.ReasonRefused:     "refused the router's certificate",
	intercept.ReasonUnknown:     "does not know the router's certificate",
	intercept.ReasonSilent:      "hung up right after the handshake several times (certificate pinning?)",
	intercept.ReasonClientCert:  "the site asks for a client certificate",
	intercept.ReasonNotVerified: "the router could not verify the site",
	intercept.ReasonNotReached:  "the router could not reach the site",
}

const (
	firefoxUnknown = "Firefox on this device does not know the router's certificate"
	noAuthority    = "no certificate authority"
)

// Stats returns a snapshot.
func (m *Proxy) Stats() Stats {
	alone := m.alone.Load()
	e := m.engine.Status()
	s := Stats{Enabled: e.On, CA: e.CA, CAError: e.Problem, Active: e.Active, Intercepted: e.Intercepted, Alone: alone, Plain: e.Intercepted - min(e.Hidden+alone, e.Intercepted),
		NoECH: e.NoECH, UpstreamErr: e.SiteErr, Busy: e.Busy, Bypassed: e.Passed, Blocked: e.Refused, ECHRetried: e.ECHRetried, ClientErr: e.Denied,
		QUICDropped: e.QUICDropped, LastError: e.LastError, LastErrorAt: e.LastErrorAt}
	if e.On && e.CA == nil && s.CAError == "" {
		s.CAError = noAuthority
	}
	if c := m.cfg.Load(); c != nil {
		s.BlockRefused = c.Enabled && c.BlockRefused
	}
	for _, p := range e.List {
		b := Bypass{Client: p.App.Device, Name: p.Name, Until: p.Until, Reason: p.Reason, Dropped: p.Blocked}
		if r, ok := reasons[p.Reason]; ok {
			b.Reason = r
		}
		if p.App.ID == firefox {
			b.Client += " (Firefox)"
			if p.Reason == intercept.ReasonUnknown {
				b.Reason = firefoxUnknown
			}
		}
		s.Bypass = append(s.Bypass, b)
	}
	slices.SortStableFunc(s.Bypass, func(a, b Bypass) int {
		if n := strings.Compare(a.Client, b.Client); n != 0 {
			return n
		}
		return strings.Compare(a.Name, b.Name)
	})
	return s
}
