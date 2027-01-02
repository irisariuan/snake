// Package sniproxy is a transparent TLS proxy that routes connections by
// their TLS server name (SNI) instead of by DNS answers.
//
// Domain rules normally work by watching the router's DNS answers. A device
// using DNS over HTTPS or DNS over TLS hides those lookups, so its
// connections to policy domains go via WAN. With SNI sniffing, iptables
// REDIRECTs new TCP 443 connections that no policy claimed (from the
// policy's devices) to this proxy. It reads the ClientHello, which carries
// the server name in clear text, matches it against the domain rules and
// dials the original destination itself with the matching policy's fwmark,
// so the router's ip rules send it through that policy's tunnel (or the
// kill switch, or WAN). Unmatched connections are dialled without a mark
// and leave via WAN as before.
//
// Nothing is decrypted: the bytes are relayed unchanged, and the client
// still verifies the real server's certificate.
//
// With Encrypted Client Hello (ECH) the real server name is encrypted; only
// the outer, public name (e.g. cloudflare-ech.com) is visible. Each policy
// chooses what happens to its clients' ECH connections (Policy.ECH). The
// policies applying to the client are tried in policy order, and the first
// that takes the connection decides:
//   - drop: takes all of them and resets them, so its drop: rules cannot be
//     bypassed by hiding the name;
//   - relay: takes those whose public name its rules match, routed like
//     any other connection; the others go on to the next policy;
//   - route: takes all of them through the policy's tunnel, whatever the
//     public name (its rules for the public name still apply first);
//   - passthrough: takes all of them and sends them via WAN untouched.
//
// With no policy taking it, the connection goes via WAN.
//
// Browsers also send a made-up ECH extension to sites without ECH. Such a
// connection is one like any other, with its real name visible (ech.go).
package sniproxy

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/irisariuan/snake-core/shared/dnslookup"
	"github.com/irisariuan/snake-core/shared/sni"
	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake/internal/decide"
	"github.com/irisariuan/snake/internal/inspect"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/mitm"
)

// Policy is one policy's view for the proxy.
type Policy struct {
	ID   int
	Name string
	Set  *match.Set
	// Content are the policy's content rules for intercepted connections
	// (nil: none).
	Content *inspect.Set
	// MACs and Nets limit the policy to these clients (both empty: every
	// client). VPN server clients have no MAC address at the router and
	// are matched by address.
	MACs map[string]bool
	Nets []netip.Prefix
	// ExcludeMACs and ExcludeNets are clients the policy never applies to.
	ExcludeMACs map[string]bool
	ExcludeNets []netip.Prefix
	Mark        uint32 // fwmark of the policy's routing table
	// Set4/Set6 learn the destination of a matched connection (the
	// policy's domain sets), so later connections to it take the kernel
	// path. "" skips a family.
	Set4, Set6 string
	// Seen is told of the name of an address before it is learned (nil: nobody asks).
	Seen func(name string, dst netip.Addr)
	// DropSet4/6 learn destinations of connections that match drop: rules.
	DropSet4, DropSet6 string
	// HoldSet4/6 learn them instead for drop: rules that pretend (their
	// type= option, or without one DropHold).
	HoldSet4, HoldSet6 string
	// DropHold: the policy's drop mode is "pretend". A connection blocked
	// by a drop: rule that pretends is handed to Config.Hold (kept open,
	// never answered) instead of being reset.
	DropHold bool
	// SessionHold reports whether the client's drop session for a
	// destination pretends (nil: DropHold decides).
	SessionHold func(client, dst netip.Addr) bool
	// Session4/6 are the policy's WebRTC session sets: a matched
	// connection opens the client's session window, like a connection to a
	// learned destination does.
	Session4, Session6 string
	// Session starts a session for a connection matching a session: rule:
	// its destination is routed for that client only, not learned into
	// Set4/Set6. nil: session: rules are treated as plain rules.
	Session func(client, dst netip.Addr, rule, name string, opts match.Opts) error
	// Route handles connections matching route/drop session rules (if:,
	// route: and drop[...]: rules, applied top to bottom; an if: rule's
	// branch is picked by the client's condition). It reports what the
	// client's sessions now do with the destination (match.ActRoute,
	// match.ActDrop, or "": not routed by this policy).
	Route func(client, dst netip.Addr, rule, name string) (string, error)
	// Acts reports whether one of those rules does anything for the client now, or did and
	// it goes on for the destination, without doing it. Where none does, a plain rule or a
	// later policy takes the connection. nil: not known.
	Acts func(client, dst netip.Addr, name string) bool
	// Cond receives destinations of connections matching if: atoms.
	Cond func(dst netip.Addr, hits []match.CondHit)
	// ECH is what happens to the policy's clients' Encrypted Client Hello
	// connections: ECHDrop, ECHRelay ("" = relay), ECHRoute or
	// ECHPassthrough.
	ECH string
	// V6Block: the policy blocks IPv6 (e.g. its active tunnel is IPv4-only,
	// or leak.ipv6 is "block"), so its IPv6 routing table is unreachable.
	// An accepted IPv6 TCP connection resolves ServerName to IPv4 through
	// the policy's DNS and dials over IPv4 with Mark instead of resetting
	// after SYN-ACK (which breaks Happy Eyeballs with PR_CONNECT_RESET_ERROR).
	V6Block bool
	// V6Off: the policy leaves IPv6 alone (leak.ipv6 is "off"); IPv6
	// connections go via WAN unmarked.
	V6Off bool
	// DNSServer is the IPv4 resolver asked (with Mark) when translating an
	// IPv6 connection for a V6Block policy; defaults to 1.1.1.1:53.
	DNSServer string
	// DNSForwarder returns the host:port of the policy's local DoT/DoH
	// forwarder when encrypted tunnel DNS is active ("" if none).
	DNSForwarder func() string
	// Claims (Config.Kernel) reports whether the policy's rules in the kernel
	// take a client's HTTPS connection to dst, or block it. An error: that is
	// not known, or it does not go there.
	Claims func(client, dst netip.Addr) (takes, blocks bool, err error)
	// Leads (Config.Kernel) are the addresses from which what the policy
	// takes is led elsewhere.
	Leads []netip.Prefix
	// Whole (Config.Kernel): the policy takes all that its devices do.
	Whole bool
	// Script (Config.Kernel), if not nil, says what the policy's extension:
	// rules mean for a site when no extension answers: it could take the
	// connection, or blocks it.
	Script func(name string, dst netip.Addr) (perhaps, blocks bool)
	// Guard (Config.Kernel) is how well the policy protects what it takes.
	Guard int
}

// ECH modes (config.ECHDrop, ... ; repeated to keep the package standalone).
const (
	ECHDrop        = "drop"
	ECHRelay       = "relay"
	ECHRoute       = "route"
	ECHPassthrough = "passthrough"
)

// Config is the proxy's desired state.
type Config struct {
	Port     int      // listening port (all addresses; only REDIRECTed connections are served)
	IPv6     bool     // also listen on IPv6
	Policies []Policy // in policy order: the first match wins
	// QUICQueue > 0 is the NFQUEUE number on which QUIC packets of the
	// sniffing policies' clients arrive (quicqueue.go); 0 reads no QUIC.
	QUICQueue uint16
	// MarkMask is the fwmark mask policy marks live in (Settings.MarkMask).
	MarkMask uint32
	// Hold takes over a connection that a policy with DropHold blocks: it
	// keeps the connection open without answering and closes it later
	// (the drop sink). nil: such connections are reset like the others.
	Hold func(*net.TCPConn)
	// RefuseQUIC has the kernel refuse a QUIC connection unless a policy
	// has claimed it or its TCP twin would not reach the proxy either
	// (netfilter.ChainQUIC). false: the proxy is not given TCP connections
	// of that kind at all, so there is nothing to refuse. nil: always so.
	RefuseQUIC func(client netip.AddrPort, dst netip.Addr) (bool, error)
	// KeepRunning runs the proxy with no policies too: whole networks are
	// redirected to it for the mitm experiment.
	KeepRunning bool
	// Content are the policies with content rules, in policy order, with
	// their clients (ID, MACs, Nets, ExcludeMACs, ExcludeNets, Content):
	// every such policy, sniffing or not.
	Content []Policy
	// Taken are policies whose connections come here after the kernel gave them
	// to the policy, each on a port of its own: there is nothing to decide, only
	// to intercept. One whose port cannot be had is not served (TakenPorts).
	Taken []Taken
	// Kernel are all policies that connections go by, in order, for Again:
	// ID, Name, Mark, Set, Route, Leads, their clients, what they do with IPv6 and
	// DNS, and Claims.
	Kernel []Policy
}

// Taken is a policy with its port.
type Taken struct {
	Policy
	Port int
}

// Interceptor is the mitm experiment (package mitm): it may take over a
// connection after the proxy has decided where it goes and dialed there.
type Interceptor interface {
	Wants(client netip.Addr, policies []int, taker int, name string) bool
	// Fakes: fake: lines answer some of the device's requests to the site, or
	// all, so that the site is not needed for them.
	Fakes(client netip.Addr, policies []int, taker int, name string) (some, all bool)
	// Ended is for mitm.Request.Ended.
	Ended() uint64
	// EndFakes ends the connections on which fake: lines may answer.
	EndFakes()
	// NoECH: the site is known to publish no ECH configuration (never asks).
	NoECH(name string) bool
	// ECHOf: the ECHConfigList with which Intercept will hide the site's name
	// (nil: none), asking dns if that is not known.
	ECHOf(ctx context.Context, name string, dns mitm.DNS) []byte
	// Blocks: the device refused the certificate for the site, and nothing
	// of it is to get there.
	Blocks(client netip.Addr, name string) bool
	Intercept(r mitm.Request) (up net.Conn, done bool, err error)
	// WantsPlain and InterceptPlain are for connections without TLS.
	WantsPlain(client netip.Addr, policies []int, taker int, name string) bool
	InterceptPlain(r mitm.Request) (done bool, err error)
	NoteQUICDrop()
	// Plain: sites without ECH are intercepted too.
	Plain() bool
}

// SetAdder adds addresses to ipsets (netfilter.IPSet).
type SetAdder interface {
	AddMany(name string, entries []string) error
}

// Stats are the proxy's counters.
type Stats struct {
	Listen     string         `json:"listen"`
	Active     int64          `json:"active"`
	Conns      uint64         `json:"conns"`
	Matched    uint64         `json:"matched"`
	Dropped    uint64         `json:"dropped"`              // matched a drop: rule
	Held       uint64         `json:"held,omitempty"`       // blocked connections kept open unanswered (drop mode "pretend")
	NoSNI      uint64         `json:"no_sni"`               // not TLS or no server name: sent via WAN
	ECH        uint64         `json:"ech"`                  // connections with the ECH extension seen, browsers' made-up ones included
	ECHRefused uint64         `json:"ech_refused"`          // ECH connections reset (a policy has ech: drop)
	ECHPassed  uint64         `json:"ech_passed"`           // ECH connections relayed untouched (ech: passthrough)
	ECHRouted  uint64         `json:"ech_routed"`           // ECH connections sent through a tunnel by ech: route
	Errors     uint64         `json:"errors"`               // upstream dial failures
	Refused    uint64         `json:"refused"`              // over the connection limit, or not redirected
	QUICQueue  int            `json:"quic_queue,omitempty"` // NFQUEUE QUIC packets arrive on (0: QUIC not read)
	QUIC       uint64         `json:"quic"`                 // QUIC connections whose ClientHello was read
	QUICOther  uint64         `json:"quic_other"`           // long header UDP 443 packets that were not a readable Initial (sent on unchanged)
	ByPolicy   map[int]uint64 `json:"by_policy,omitempty"`
	// OpenByPolicy counts the relayed connections open now that go
	// through each policy's tunnel.
	OpenByPolicy map[int]int `json:"open_by_policy,omitempty"`
	LastError    string      `json:"last_error,omitempty"`
	LastErrAt    time.Time   `json:"last_error_at,omitempty"`
}

// Tunables (variables so tests can shorten them).
var (
	// helloTimeout is how long a client may take to send its ClientHello.
	// A protocol where the server speaks first sends nothing; it is then
	// relayed via WAN.
	helloTimeout    = 5 * time.Second
	dialTimeout     = 10 * time.Second
	v4LookupTimeout = 4 * time.Second
	// learnTTL skips re-adding a destination learned recently.
	learnTTL = 5 * time.Minute
	// learnKeep is how many of them are kept without looking for old ones.
	learnKeep = 8192
	// maxConns bounds concurrent proxied connections.
	maxConns int64 = 4096
)

type v4CacheEntry struct {
	addrs []netip.Addr
	names []string // the other names of the answer
	exp   time.Time
}

// Proxy is the running proxy. The zero value is stopped.
type Proxy struct {
	Sets SetAdder
	// MITM is the mitm experiment (nil: not part of this proxy).
	MITM Interceptor
	// Decided, when set, is told what was decided for a connection by its
	// server name: through policy's tunnel, refused by it (drop), or policy
	// 0, directly. It must return soon.
	Decided func(client, dst netip.Addr, name string, policy int, drop bool)
	// Decider gets the QUIC packets that go on as they came; set before
	// Configure.
	Decider *decide.Decider
	// Claimed returns the policy that has claimed a device's connections to an
	// address where a redirect: rule leads it, and that come here all the same
	// to be intercepted. They go its way whatever name they say.
	Claimed func(client, dst netip.Addr) (Policy, bool)
	// Leads returns where a policy's redirect: rule leads a device's
	// connections to a name, and the resolver for that. mac: the device's
	// ("": not known).
	Leads func(client netip.Addr, mac, name string) (policy int, to string, dns mitm.DNS, ok bool)
	// Moved returns the port that a device's connections to an address get
	// because a redirect: rule of the policy led it there (0: the one they say),
	// and LeadPort the one that the policy's rules for a place lead to.
	Moved    func(policy int, client, dst netip.Addr) uint16
	LeadPort func(policy int, to string) uint16
	// MayReach refuses addresses to which a rewrite: line may not lead a
	// device's requests. nil: they go to no other site.
	MayReach func(netip.Addr) error
	// Roots verify the sites asked about ECH (nil: the system's).
	Roots *x509.CertPool

	// Test hooks.
	origDst  func(*net.TCPConn) (netip.AddrPort, error)
	dial     func(ctx context.Context, mark uint32, addr string) (net.Conn, error)
	lookupV4 func(ctx context.Context, pol Policy, name string) ([]netip.Addr, error)
	askSite  func(ctx context.Context, dial func(context.Context) (net.Conn, error), name string, list []byte, roots *x509.CertPool) (bool, error) // mitm.HidesName

	mu    sync.Mutex
	cfg   Config
	lns   []net.Listener
	taken map[int][]net.Listener // by port
	neigh neighbors

	// The three below are for a proxy that is not on the router (the
	// helper): connections reach it by the router's address translation,
	// so their original destination is unknown. Set before Configure.
	//
	// Resolve returns the address of a server name; with it set, a
	// connection goes to its server name's address, port 443.
	Resolve func(ctx context.Context, name string) (netip.Addr, error)
	// Allow limits whose connections are served (nil: everyone's).
	Allow func(client netip.Addr) bool
	// DNSServer replaces the local resolver for ECH lookups ("ip:53").
	DNSServer string
	pol       atomic.Pointer[[]Policy]
	takenPol  atomic.Pointer[[]Taken] // Config.Taken
	// content: Config.Content.
	content atomic.Pointer[[]Policy]
	// kernel: Config.Kernel.
	kernel atomic.Pointer[[]Policy]
	// errands are what extensions ask for. pols is kernel, or nil while
	// nothing is in force for them (EndErrands).
	errands struct {
		sync.Mutex
		pols atomic.Pointer[[]Policy]
		life context.Context
		end  context.CancelFunc
	}
	// hold: Config.Hold; held counts the connections handed to it.
	hold atomic.Pointer[func(*net.TCPConn)]
	held atomic.Uint64
	// refuseQUIC: Config.RefuseQUIC.
	refuseQUIC atomic.Pointer[func(netip.AddrPort, netip.Addr) (bool, error)]

	learnMu    sync.Mutex
	learned    map[string]time.Time
	learnSweep int // size of learned at which old entries are dropped

	echAnswers echAnswers // ech.go

	v4Mu    sync.Mutex
	v4Cache map[string]v4CacheEntry

	openMu sync.Mutex
	opens  map[*net.TCPConn]*openConn // all that are open to a site (open.go)

	ledMu sync.Mutex
	led   map[*net.TCPConn]*ledConn // connections being intercepted that a rule leads elsewhere

	active  atomic.Int64
	conns   atomic.Uint64
	matched atomic.Uint64
	dropped atomic.Uint64
	noSNI   atomic.Uint64
	ech     atomic.Uint64
	echRef  atomic.Uint64
	echPass atomic.Uint64
	echRout atomic.Uint64
	errs    atomic.Uint64
	refused atomic.Uint64

	quic          *quicState // QUIC queue (nil: not reading QUIC)
	quicConns     atomic.Uint64
	quicUndecoded atomic.Uint64
	statMu        sync.Mutex
	byPol         map[int]uint64
	openPol       map[int]int // relayed connections open now, by policy
	lastErr       string
	lastAt        time.Time
}

// Running reports whether the proxy is listening.
func (p *Proxy) Running() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.lns) > 0
}

// Configure starts, reconfigures or (with no policies) stops the proxy and
// its QUIC queue. Policy changes take effect for new connections without
// restarting the listeners. Running and QUICRunning tell which parts run
// after an error.
func (p *Proxy) Configure(c Config) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	pols := append([]Policy(nil), c.Policies...)
	if was := p.pol.Swap(&pols); was != nil && p.MITM != nil && !slices.EqualFunc(*was, pols, takesSame) {
		p.MITM.EndFakes() // the mitm experiment may be off for some devices now, or another list count
	}
	// Those that are gone are served until Settled, or the kernel would send
	// connections to closed ports.
	taken := append([]Taken(nil), c.Taken...)
	if was := p.takenPol.Load(); was != nil {
		for _, t := range *was {
			if p.taken[t.Port] != nil && !slices.ContainsFunc(taken, func(n Taken) bool { return n.Port == t.Port }) {
				taken = append(taken, t)
			}
		}
	}
	if was := p.takenPol.Swap(&taken); was != nil && p.MITM != nil && !slices.EqualFunc(*was, taken, func(a, b Taken) bool { return takesSame(a.Policy, b.Policy) }) {
		p.MITM.EndFakes()
	}
	content := append([]Policy(nil), c.Content...)
	p.content.Store(&content)
	kernel := append([]Policy(nil), c.Kernel...)
	p.kernel.Store(&kernel)
	if c.Kernel != nil {
		p.errands.pols.Store(&kernel)
	} else {
		p.errands.pols.Store(nil)
	}
	hold := c.Hold
	p.hold.Store(&hold)
	refuse := c.RefuseQUIC
	p.refuseQUIC.Store(&refuse)
	queue := c.QUICQueue
	if len(pols) == 0 && !c.KeepRunning {
		queue = 0
	}
	qerr := p.configureQUICLocked(queue, c.MarkMask)
	family := p.cfg.IPv6 != c.IPv6
	return errors.Join(p.configureTCPLocked(c, pols), p.configureTakenLocked(taken, c.IPv6, family), qerr)
}

// Settled is told that the kernel has the rules for the last configuration: the
// ports of policies that are gone close.
func (p *Proxy) Settled() {
	p.mu.Lock()
	defer p.mu.Unlock()
	taken := append([]Taken(nil), p.cfg.Taken...)
	if was := p.takenPol.Load(); was == nil || len(*was) == len(taken) {
		return
	}
	p.takenPol.Store(&taken)
	_ = p.configureTakenLocked(taken, p.cfg.IPv6, false)
}

// configureTakenLocked has a listener for each port, new ones if
// again.
func (p *Proxy) configureTakenLocked(taken []Taken, v6, again bool) (failed error) {
	want := map[int]bool{}
	for _, t := range taken {
		want[t.Port] = true
	}
	for port, lns := range p.taken {
		if again || !want[port] {
			for _, ln := range lns {
				_ = ln.Close()
			}
			delete(p.taken, port)
		}
	}
	for port := range want {
		if p.taken[port] != nil {
			continue
		}
		lns, err := listen(port, v6)
		if err == nil && v6 && len(lns) < 2 {
			_ = lns[0].Close() // the kernel would send IPv6 connections here
			err = fmt.Errorf("sni proxy: port %d: no IPv6", port)
		}
		if err != nil {
			failed = errors.Join(failed, err)
			continue
		}
		if p.taken == nil {
			p.taken = map[int][]net.Listener{}
		}
		p.taken[port] = lns
		for _, ln := range lns {
			go p.serve(ln, port)
		}
	}
	return failed
}

// TakenPorts are the ports of Config.Taken that are served.
func (p *Proxy) TakenPorts() map[int]bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := map[int]bool{}
	for port := range p.taken {
		out[port] = true
	}
	return out
}

// listen listens on a port of all addresses. IPv6 may fail alone.
func listen(port int, v6 bool) ([]net.Listener, error) {
	ln, err := net.Listen("tcp4", net.JoinHostPort("0.0.0.0", strconv.Itoa(port)))
	if err != nil {
		return nil, fmt.Errorf("sni proxy: %w", err)
	}
	lns := []net.Listener{ln}
	if v6 {
		ln6, err := net.Listen("tcp6", net.JoinHostPort("::", strconv.Itoa(port)))
		if err != nil {
			logx.Warnf("sni proxy: IPv6 listener: %v", err)
			return lns, nil
		}
		lns = append(lns, ln6)
	}
	return lns, nil
}

// takesSame reports whether two policies are the same one, for the same devices
// and sites. (A set that was compiled again counts as another.)
func takesSame(a, b Policy) bool {
	return a.ID == b.ID && a.Set == b.Set && a.ECH == b.ECH && a.V6Off == b.V6Off && maps.Equal(a.MACs, b.MACs) && slices.Equal(a.Nets, b.Nets) &&
		maps.Equal(a.ExcludeMACs, b.ExcludeMACs) && slices.Equal(a.ExcludeNets, b.ExcludeNets)
}

func (p *Proxy) configureTCPLocked(c Config, pols []Policy) error {
	if len(pols) == 0 && !c.KeepRunning {
		p.closeLocked()
		p.cfg = c
		return nil
	}
	if len(p.lns) > 0 && c.Port == p.cfg.Port && c.IPv6 == p.cfg.IPv6 {
		p.cfg = c
		return nil
	}
	p.closeLocked()
	p.cfg = c
	lns, err := listen(c.Port, c.IPv6)
	if err != nil {
		return err
	}
	p.lns = lns
	for _, ln := range p.lns {
		go p.serve(ln, 0)
	}
	logx.Infof("sni proxy listening on port %d", c.Port)
	return nil
}

func (p *Proxy) closeLocked() {
	for _, ln := range p.lns {
		_ = ln.Close()
	}
	if len(p.lns) > 0 {
		logx.Infof("sni proxy stopped")
	}
	p.lns = nil
}

// Stop closes the listeners. Relayed connections keep running, those that
// fake: lines may answer end.
func (p *Proxy) Stop() {
	p.EndErrands()
	_ = p.Configure(Config{})
	p.Settled()
	if p.MITM != nil {
		p.MITM.EndFakes()
	}
}

// Addr is the first listener's address ("" when stopped).
func (p *Proxy) Addr() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.lns) == 0 {
		return ""
	}
	return p.lns[0].Addr().String()
}

// Stats returns a snapshot of the counters.
func (p *Proxy) Stats() Stats {
	p.mu.Lock()
	listen := ""
	if len(p.lns) > 0 {
		listen = ":" + strconv.Itoa(p.cfg.Port)
	}
	quicQueue := 0
	if p.quic != nil {
		quicQueue = int(p.quic.queue)
	}
	p.mu.Unlock()
	s := Stats{
		QUICQueue: quicQueue, QUIC: p.quicConns.Load(), QUICOther: p.quicUndecoded.Load(),
		Listen: listen, Active: p.active.Load(), Conns: p.conns.Load(), Matched: p.matched.Load(),
		Dropped: p.dropped.Load(), Held: p.held.Load(), NoSNI: p.noSNI.Load(), ECH: p.ech.Load(), ECHRefused: p.echRef.Load(), ECHPassed: p.echPass.Load(), ECHRouted: p.echRout.Load(), Errors: p.errs.Load(), Refused: p.refused.Load(),
	}
	p.statMu.Lock()
	if len(p.byPol) > 0 {
		s.ByPolicy = map[int]uint64{}
		for k, v := range p.byPol {
			s.ByPolicy[k] = v
		}
	}
	if len(p.openPol) > 0 {
		s.OpenByPolicy = map[int]int{}
		for k, v := range p.openPol {
			s.OpenByPolicy[k] = v
		}
	}
	s.LastError, s.LastErrAt = p.lastErr, p.lastAt
	p.statMu.Unlock()
	return s
}

func (p *Proxy) fail(format string, a ...any) {
	p.errs.Add(1)
	msg := fmt.Sprintf(format, a...)
	logx.Debugf("sni proxy: %s", msg)
	p.statMu.Lock()
	p.lastErr, p.lastAt = msg, time.Now()
	p.statMu.Unlock()
}

// serve takes the connections of a listener. taken: its port, if it is one of
// Config.Taken (0: no).
func (p *Proxy) serve(ln net.Listener, taken int) {
	var delay time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// Out of file descriptors and the like: back off.
			if delay == 0 {
				delay = 5 * time.Millisecond
			} else if delay < time.Second {
				delay *= 2
			}
			logx.Warnf("sni proxy: accept: %v", err)
			time.Sleep(delay)
			continue
		}
		delay = 0
		tc, ok := c.(*net.TCPConn)
		if !ok {
			_ = c.Close()
			continue
		}
		if p.active.Add(1) > maxConns {
			p.active.Add(-1)
			p.refused.Add(1)
			reset(tc)
			continue
		}
		go func() {
			defer p.active.Add(-1)
			defer func() {
				if r := recover(); r != nil {
					logx.Errorf("sni proxy: panic: %v", r)
					reset(tc)
				}
			}()
			p.handle(tc, taken)
		}()
	}
}

// reset closes a connection with a TCP RST, so the client fails fast.
func reset(c *net.TCPConn) {
	_ = c.SetLinger(0)
	_ = c.Close()
}

// match finds the first policy whose rules match name and that applies to
// the client.
func (p *Proxy) match(name string, client, dst netip.Addr) (Policy, match.Result, bool) {
	return matchIn(name, p.applicable(client), client, dst)
}

// matchFor is what the policy's rules say of a client's connection to name at dst.
func (pol *Policy) matchFor(client, dst netip.Addr, name string) match.Result {
	res := pol.Set.MatchAny(name)
	if !res.Route || pol.Acts == nil || pol.Acts(client, dst, name) {
		return res
	}
	if res.Plain == "" {
		return match.Result{}
	}
	return match.Result{Matched: true, Rule: res.Plain, Name: res.PlainName}
}

// matchIn finds the first of pols whose rules match name. On IPv6, a
// V6Off policy only enforces its drop: rules, leaving routing to later
// policies or WAN (matching 6/mangle).
func matchIn(name string, pols []Policy, client, dst netip.Addr) (Policy, match.Result, bool) {
	if name == "" {
		return Policy{}, match.Result{}, false
	}
	for _, pol := range pols {
		if res := pol.matchFor(client, dst, name); res.Matched {
			if dst.Is6() && pol.V6Off && !res.Drop && !res.Route {
				continue
			}
			return pol, res, true
		}
	}
	return Policy{}, match.Result{}, false
}

// applicable lists, in order, the policies that apply to the client.
func (p *Proxy) applicable(client netip.Addr) []Policy {
	return p.applicableIn(p.pol.Load(), client)
}

// contentFor returns the content rules for a client's connection to a
// site, resolved like domain rules: of the policies that apply to the
// client, in policy order, the first one with a rule for the site.
func (p *Proxy) contentFor(client netip.Addr, name string) *inspect.Set {
	for _, pol := range p.applicableIn(p.content.Load(), client) {
		if pol.Content.Covers(name) {
			return pol.Content
		}
	}
	return nil
}

// ContentPolicy returns the policy whose content rules act on a client's
// connection to a site (0: none's).
func (p *Proxy) ContentPolicy(client netip.Addr, name string) int {
	if set := p.contentFor(client, name); set != nil {
		return set.PolicyID
	}
	return 0
}

// applicableIn lists, in order, the policies of pols that apply to the
// client.
func (p *Proxy) applicableIn(pols *[]Policy, client netip.Addr) []Policy {
	return p.applicableTo(pols, client, "")
}

// applicableTo is applicableIn for a device whose hardware address may be
// known already ("": it is not).
func (p *Proxy) applicableTo(pols *[]Policy, client netip.Addr, known string) []Policy {
	if pols == nil {
		return nil
	}
	mac, looked := known, known != ""
	lookup := func() string {
		if !looked {
			mac, looked = p.neigh.mac(client), true
		}
		return mac
	}
	var out []Policy
	for _, pol := range *pols {
		if inNets(pol.ExcludeNets, client) || (len(pol.ExcludeMACs) > 0 && pol.ExcludeMACs[lookup()]) {
			continue
		}
		if len(pol.MACs)+len(pol.Nets) == 0 || inNets(pol.Nets, client) {
			out = append(out, pol)
			continue
		}
		if len(pol.MACs) == 0 {
			continue
		}
		if pol.MACs[lookup()] {
			out = append(out, pol)
		}
	}
	return out
}

func inNets(nets []netip.Prefix, a netip.Addr) bool {
	a = a.Unmap()
	for _, n := range nets {
		if n.Contains(a) {
			return true
		}
	}
	return false
}

// ECH outcomes of matchECH.
const (
	echNoTaker  = iota // no policy took it: via WAN
	echByRule          // a policy's rules matched the public name: res applies
	echRouteAll        // a route policy took it: through its tunnel, not learned
	echReset           // a drop policy took it: reset
	echPassed          // a passthrough policy took it: via WAN untouched
	echMadeUp          // the extension is made up: matched like any other connection
)

// matchECH finds, in policy order, the first of pols that takes an ECH
// connection with the public name name, and what it does with it. A relay
// policy takes it only when its rules match; drop, route and passthrough
// policies take every ECH connection (route after its own rules). A route
// policy's destination is not learned, since it is a CDN address that
// many unrelated sites share.
func matchECH(name string, pols []Policy, client, dst netip.Addr) (pol Policy, res match.Result, outcome int) {
	for _, pol := range pols {
		switch pol.ECH {
		case ECHDrop:
			return pol, match.Result{}, echReset
		case ECHPassthrough:
			return pol, match.Result{}, echPassed
		}
		if pol, res, ok := matchIn(name, []Policy{pol}, client, dst); ok {
			return pol, res, echByRule
		}
		if pol.ECH == ECHRoute && !(dst.Is6() && pol.V6Off) {
			return pol, match.Result{Matched: true}, echRouteAll
		}
	}
	return Policy{}, match.Result{}, echNoTaker
}

// decision is what the policies do with one connection.
type decision struct {
	pol    Policy
	res    match.Result
	routed bool // through pol's tunnel (or its kill switch)
	reset  bool // refused: a drop: rule or an ech: drop policy
	// echAll: an ech: route policy took an ECH connection; its CDN address
	// is not learned, so only this connection is routed.
	echAll bool
	// hold: a refused connection is kept open unanswered instead of reset
	// (the policy's drop mode is "pretend").
	hold bool
	// dropKernel: a refused connection's destination is in the policy's
	// drop set (or a drop session started), so the router rejects it.
	dropKernel bool
	// byName: an ech: route policy took the connection and it is not known
	// whether its ECH is made up. If it is, one of these would have taken it
	// (0: none).
	byName []int
	// leader is the policy whose redirect: rule leads the name to an address
	// that pol has claimed (0: none does): often pol, but two policies may lead
	// to one address. The list of the leader counts.
	leader int
	to     string // where it leads
}

// taker is the policy that takes the connection (0: none, it goes via WAN).
func (d decision) taker() int {
	if d.routed {
		return d.pol.ID
	}
	return 0
}

// lists are the policies whose lists of sites to intercept count for the
// connection (0: the list for no policy; see mitm.ListOf for one that a rule leads
// elsewhere), the first that has the site.
func (d decision) lists() []int {
	if d.leader != 0 {
		return []int{mitm.ListOf(d.leader, d.to)}
	}
	return append([]int{d.taker()}, d.byName...)
}

// decide applies the policies applicable to client to a connection's
// ClientHello, counts the outcome and runs what must happen before the
// connection is routed: conditions of if: atoms, conditional rules and
// learning the destinations of drop: rules. who prefixes log lines. ask:
// the site may be asked whether its ECH is made up, which takes time and a
// connection to it.
func (p *Proxy) decide(client netip.Addr, dst netip.AddrPort, hello sni.Hello, who string, ask bool) decision {
	var d decision
	ok := false
	v6 := dst.Addr().Is6()
	if hello.ECH {
		p.ech.Add(1)
		var outcome int
		pols := p.applicable(client)
		d.pol, d.res, outcome = matchECH(hello.ServerName, pols, client, dst.Addr())
		if outcome == echReset || outcome == echPassed || outcome == echRouteAll {
			// A made-up extension must not decide: then the connection is
			// matched by its name, like any other.
			pol, res, matched := matchIn(hello.ServerName, pols, client, dst.Addr())
			var plain *Policy
			if matched {
				plain = &pol
			}
			answer := echHides
			switch {
			case outcome == echPassed && !matched: // via WAN either way
			case outcome == echReset && matched && res.Drop: // refused either way
			case ask:
				via := askVia(d.pol, plain, outcome)
				list := func(ctx context.Context) []byte {
					// Whichever policy takes it if it is made up: a route: rule's
					// condition or a redirect: rule may change that yet.
					if _, want := p.wantsMITM(client, dst, hello, decision{byName: p.policyIDs(client)}); !want {
						return nil
					}
					return p.echList(hello.ServerName, via.pol, !(v6 && via.pol.V6Off))(ctx)
				}
				answer = p.askECH(client, hello.ServerName, dst, via.pol.Mark, list, func(ctx context.Context) (net.Conn, error) {
					return p.dialSite(ctx, via, hello.ServerName, dst)
				})
			default:
				answer = p.echKnown(hello.ServerName, dst)
			}
			switch {
			case answer == echOpen:
				d.pol, d.res, ok, outcome = pol, res, matched, echMadeUp
			case answer == echUnknown && matched && (res.Drop || !ask && outcome == echPassed):
				// Not known whether the name is the site's own, and a rule
				// refuses it: so be it, but without learning the address,
				// which many sites may share. Without asking, also what
				// would pass by the rules: the client tries again over
				// TCP, where the site is asked.
				logx.Debugf("%s: %s -> %s (%s) refused: not known whether its Encrypted Client Hello is real (policy %s)", who, client, dst, hello.ServerName, pol.Name)
				d.pol, d.reset, d.hold = pol, true, res.Drop && match.Pretends(res.DropType, pol.DropHold)
				return d
			case answer == echUnknown && outcome == echPassed:
				// Not past the rule for its name (a tunnel that is down
				// must hold it): as the rule says, for this connection only.
				d.pol, d.res, d.echAll, ok, outcome = pol, res, true, true, echMadeUp
			case answer == echUnknown && outcome == echRouteAll:
				d.byName = []int{pol.ID}
				if res.Route {
					d.byName = append(d.byName, 0) // its condition may not hold
				}
			}
		}
		switch outcome {
		case echReset:
			p.echRef.Add(1)
			logx.Debugf("%s: %s -> %s (%s) refused: Encrypted Client Hello (policy %s)", who, client, dst, hello.ServerName, d.pol.Name)
			d.reset, d.hold = true, d.pol.DropHold
			return d
		case echPassed:
			p.echPass.Add(1)
			logx.Debugf("%s: %s -> %s (%s) passed through: Encrypted Client Hello (policy %s)", who, client, dst, hello.ServerName, d.pol.Name)
			d.pol = Policy{}
		case echRouteAll:
			d.echAll, ok = true, true
			p.echRout.Add(1)
			logx.Debugf("%s: %s -> %s (%s) routed: Encrypted Client Hello (policy %s)", who, client, dst, hello.ServerName, d.pol.Name)
		case echByRule:
			ok = true
		}
	} else {
		d.pol, d.res, ok = p.match(hello.ServerName, client, dst.Addr())
	}
	// Destinations of route: rules' if: atoms count for their conditions.
	if hello.ServerName != "" {
		for _, ap := range p.applicable(client) {
			if ap.Cond != nil && ap.Set.HasConds() {
				if hits := ap.Set.CondHits(hello.ServerName); len(hits) > 0 {
					ap.Cond(dst.Addr(), hits)
				}
			}
		}
	}
	routeDrop := false
	if ok && d.res.Route {
		act := ""
		if d.pol.Route != nil {
			var err error
			if act, err = d.pol.Route(client, dst.Addr(), d.res.Rule, hello.ServerName); err != nil {
				logx.Warnf("%s: conditional rule for %s -> %s (%s): %v", who, client, dst, hello.ServerName, err)
			}
		}
		switch act {
		case match.ActDrop:
			d.res.Drop, routeDrop = true, true // drop session started by Route
		case match.ActRoute:
		default:
			// No branch for this client: as a plain rule beside it says, or not
			// routed by this policy.
			ok = d.res.Plain != ""
			d.res = match.Result{Matched: true, Rule: d.res.Plain, Name: d.res.PlainName}
		}
	}
	switch {
	case hello.ServerName == "" && !d.echAll:
		p.noSNI.Add(1)
	case ok && d.res.Drop:
		p.dropped.Add(1)
		// A drop session was started by Route above; otherwise learn
		// the destination into the drop set.
		hold := match.Pretends(d.res.DropType, d.pol.DropHold)
		if d.pol.Seen != nil {
			d.pol.Seen(hello.ServerName, dst.Addr())
		}
		switch {
		case routeDrop:
			d.dropKernel = true
			if d.pol.SessionHold != nil {
				hold = d.pol.SessionHold(client, dst.Addr())
			}
		case hold:
			d.dropKernel = p.learnNow(dst.Addr(), d.pol.HoldSet4, d.pol.HoldSet6)
		default:
			d.dropKernel = p.learnNow(dst.Addr(), d.pol.DropSet4, d.pol.DropSet6)
		}
		logx.Debugf("%s: %s -> %s (%s) blocked by %s rule %s", who, client, dst, hello.ServerName, d.pol.Name, d.res.Rule)
		d.reset, d.hold = true, hold
	case ok && v6 && d.pol.V6Off:
		// Policy leaves IPv6 alone: sent via WAN unmarked.
	case ok:
		d.routed = true
		p.matched.Add(1)
		p.statMu.Lock()
		if p.byPol == nil {
			p.byPol = map[int]uint64{}
		}
		p.byPol[d.pol.ID]++
		p.statMu.Unlock()
		logx.Debugf("%s: %s -> %s (%s) via policy %s", who, client, dst, hello.ServerName, d.pol.Name)
	}
	return d
}

// commit records a routed connection: its destination is learned (or a
// session started) so later connections to it take the kernel path, and
// the client's WebRTC session window opens. now skips the re-add cache, for
// callers that rely on the set entry for this very connection. It reports
// whether the kernel's rules now route the destination for the client
// (false: the connection must carry the policy's mark itself).
func (p *Proxy) commit(client, dst netip.Addr, hello sni.Hello, d decision, now bool) bool {
	kernel := false
	if d.pol.Seen != nil && !d.echAll {
		d.pol.Seen(hello.ServerName, dst)
	}
	switch {
	case d.res.Route:
		kernel = true // session started by Route in decide
	case d.echAll:
		// A route policy's ECH connection: its CDN address is not learned.
	case d.res.Session && d.pol.Session != nil:
		if err := d.pol.Session(client, dst, d.res.Rule, hello.ServerName, d.res.Opts); err != nil {
			logx.Warnf("sni proxy: session for %s -> %s (%s): %v", client, dst, hello.ServerName, err)
		} else {
			kernel = true
		}
	case now:
		kernel = p.learnNow(dst, d.pol.Set4, d.pol.Set6)
	default:
		p.learn(dst, d.pol.Set4, d.pol.Set6)
	}
	if client.IsValid() && !d.echAll {
		p.learn(client, d.pol.Session4, d.pol.Session6)
	}
	return kernel
}

func (p *Proxy) handle(c *net.TCPConn, taken int) {
	p.conns.Add(1)
	od := p.origDst
	if od == nil {
		od = originalDst
	}
	var dst netip.AddrPort
	var err error
	late := p.Resolve != nil
	if !late {
		dst, err = od(c)
	}
	local, _ := c.LocalAddr().(*net.TCPAddr)
	if late {
		// The destination comes from the server name, below.
	} else if err != nil || !dst.IsValid() || (local != nil && local.AddrPort().Addr().Unmap() == dst.Addr().Unmap() && int(dst.Port()) == local.Port) {
		// Not a redirected connection (someone connected to the port
		// directly): refuse, or it would loop back to itself.
		p.refused.Add(1)
		reset(c)
		return
	}
	var client netip.Addr
	if ra, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		client = ra.AddrPort().Addr().Unmap()
	}

	ended := uint64(0) // from before it is asked whose the connection is
	if p.MITM != nil {
		ended = p.MITM.Ended()
	}
	claimed := false
	var d decision
	if taken != 0 {
		// The kernel has decided, and its rules for what is blocked by address
		// come before it sends anything here.
		var pols []Taken
		if l := p.takenPol.Load(); l != nil {
			pols = *l
		}
		i := slices.IndexFunc(pols, func(t Taken) bool { return t.Port == taken })
		if i < 0 {
			p.refused.Add(1)
			reset(c)
			return
		}
		d.pol, d.routed = pols[i].Policy, true
	} else if p.Claimed != nil && !late {
		// Nothing is left to decide or to learn: the kernel's rules did. Asked
		// at once: they may change while the device is slow to say the name.
		d.pol, claimed = p.Claimed(client, dst.Addr())
		d.routed = claimed
	}

	if dst.Port() == 80 && !late {
		p.handlePlain(c, client, dst, d, claimed, taken != 0, ended)
		return
	}

	buf := make([]byte, 0, 4096)
	var hello sni.Hello
	_ = c.SetReadDeadline(time.Now().Add(helloTimeout))
	for {
		if len(buf) == cap(buf) {
			if cap(buf) >= sni.MaxHello {
				break
			}
			nb := make([]byte, len(buf), 2*cap(buf))
			copy(nb, buf)
			buf = nb
		}
		n, rerr := c.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		h, perr := sni.ParseHello(buf)
		if perr == nil {
			hello = h
			break
		}
		if perr != sni.ErrNeedMore || rerr != nil {
			if rerr != nil && len(buf) == 0 && !isTimeout(rerr) {
				_ = c.Close() // client went away
				return
			}
			break // not TLS, timed out or closed early: relay as is
		}
	}
	_ = c.SetReadDeadline(time.Time{})

	if late {
		if p.Allow != nil && !p.Allow(client) {
			p.refused.Add(1)
			reset(c)
			return
		}
		// Sent here by another router's address translation: the packet's
		// own destination is gone, the server name tells where it went.
		var a netip.Addr
		if hello.ServerName != "" {
			rctx, rcancel := context.WithTimeout(context.Background(), v4LookupTimeout)
			a, err = p.Resolve(rctx, hello.ServerName)
			rcancel()
		}
		if hello.ServerName == "" || err != nil || !a.IsValid() {
			if hello.ServerName != "" {
				p.fail("%s: %v", hello.ServerName, err)
			} else {
				p.noSNI.Add(1)
			}
			reset(c)
			return
		}
		dst = netip.AddrPortFrom(a.Unmap(), 443)
	}
	named := hello.ServerName
	if hello.ECH {
		named = "" // it may not be the site's
	}
	o, done := p.opened(c, client, dst.Addr(), named) // from before the rules are asked
	defer done()
	if !claimed && taken == 0 {
		d = p.decide(client, dst, hello, "sni proxy", true)
	}
	if p.Decided != nil && hello.ServerName != "" && !hello.ECH { // with ECH the name may not be the site's
		id := 0
		if d.routed || d.reset {
			id = d.pol.ID
		}
		p.Decided(client, dst.Addr(), hello.ServerName, id, d.reset)
	}
	var mark uint32
	routed := d.routed
	v4Fallback := false
	switch {
	case d.reset:
		if hold := p.hold.Load(); d.hold && hold != nil && *hold != nil {
			// The policy pretends: the connection stays open, unanswered.
			// On its own goroutine: it must not count against the proxy's
			// connection limit for as long as the client waits.
			p.held.Add(1)
			go (*hold)(c)
			return
		}
		reset(c)
		return
	case d.routed && dst.Addr().Is6() && d.pol.V6Off:
		// Policy leaves IPv6 alone: send via WAN unmarked.
		routed = false
	case d.routed && dst.Addr().Is6() && d.pol.V6Block:
		mark = d.pol.Mark
		v4Fallback = true
		if taken == 0 {
			p.commit(client, dst.Addr(), hello, d, false)
		}
	case d.routed:
		mark = d.pol.Mark
		if !claimed && taken == 0 {
			p.commit(client, dst.Addr(), hello, d, false)
		}
	}
	pol, ok := d.pol, routed
	to, toDNS, led := "", mitm.DNS{}, false
	if claimed && p.Leads != nil && hello.ServerName != "" {
		d.leader, to, toDNS, led = p.Leads(client, p.neigh.mac(client), hello.ServerName)
		d.to = to
		if led && p.echKnown(hello.ServerName, dst) != echHides {
			// Whatever the extension says is made up: the router itself told
			// the device that this name has no ECH configuration. The server
			// cannot be asked, it need not have a certificate for the name.
			hello.ECH = false
		}
	}
	if p.fake(c, client, dst, hello, d, ended, buf, true) {
		return // nothing of it is for the site
	}
	site := p.moved(d, client, dst)
	if led && p.LeadPort != nil {
		// What the rule for this name says, whatever else is at the address.
		site = onPort(dst, p.LeadPort(d.leader, to))
	}
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	name := hello.ServerName
	if claimed {
		name = "" // its own server is elsewhere: only this address will do
	}
	up, err := p.dialSite(ctx, d, name, site)
	cancel()
	if err != nil {
		who := "WAN"
		if ok {
			who = "policy " + pol.Name
		}
		p.fail("%s (%s) via %s: %v", dst, hello.ServerName, who, err)
		if p.fake(c, client, dst, hello, d, ended, buf, false) {
			return // what fake: lines answer needs no site
		}
		reset(c)
		return
	}
	if ok {
		// Counted while open: the connection carries no conntrack mark,
		// so nothing else tells that the policy's tunnel is in use.
		p.open(pol.ID, 1)
		defer p.open(pol.ID, -1)
	}
	if !o.to(up) {
		_ = up.Close()
		return
	}
	// redial opens another connection to the site, the way up was.
	upAddr := site.String()
	if ra := up.RemoteAddr(); ra != nil {
		upAddr = ra.String() // the address that worked (IPv4 after a fallback)
	}
	redial := func(ctx context.Context) (net.Conn, error) {
		if v4Fallback {
			return p.dialV4(ctx, p.dialer(), d, hello.ServerName, site.Port())
		}
		return p.dialer()(ctx, mark, upAddr)
	}
	list, want := p.wantsMITM(client, dst, hello, d)
	leader := d.leader
	if want && !claimed && p.Leads != nil {
		leader, to, toDNS, led = p.Leads(client, p.neigh.mac(client), hello.ServerName)
	}
	if want && hello.ECH {
		ech := p.askECH(client, hello.ServerName, dst, mark, p.echList(hello.ServerName, pol, ok), redial)
		if ech == echUnknown && p.MITM.Blocks(client, hello.ServerName) {
			// It refused the certificate for this name and is blocked: that
			// the name may be hidden does not let it through.
			_ = up.Close()
			reset(c)
			return
		}
		want = ech == echOpen
	}
	if want {
		id := 0
		if ok {
			id = pol.ID
		}
		mac := p.neigh.mac(client)
		dns := p.mitmDNS(pol, ok)
		again := func() (mitm.Route, error) { return p.Again(client, mac, dst, hello.ServerName) }
		var ours func() bool
		if led {
			l := &ledConn{lead: p.leadOf(client, mac, hello.ServerName, to, leader), sites: []net.Conn{up}}
			p.track(c, l)
			defer func() { p.track(c, nil); l.end() }()
			ours = l.ended
			open := redial
			redial = func(ctx context.Context) (net.Conn, error) { return l.site(open(ctx)) }
			again = func() (mitm.Route, error) { return p.ledAgain(l, dst, claimed) }
			if claimed {
				dns = mitm.DNS{} // as for the lookup: nobody is asked for this name
			} else {
				l.dns = dns
				dns.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
					now := l.resolver()
					return now.Dial(ctx, network, now.Server)
				}
			}
			toDNS.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
				_, now, dns, still := p.Leads(client, mac, hello.ServerName) // a request may have waited
				if !still || now != to {
					return nil, errLeadGone
				}
				return dns.Dial(ctx, network, dns.Server)
			}
			// The rule may have changed since it was asked (dialing takes a
			// while), when RecheckLeads did not know this connection yet.
			if _, now, _, still := p.Leads(client, mac, hello.ServerName); !still || now != to {
				_ = up.Close()
				reset(c)
				return
			}
		}
		// The mitm experiment may take the connection over. If it does
		// not, it hands back a connection to the site with nothing sent
		// on it, and the relay below goes on as without it.
		nup, done, ierr := p.MITM.Intercept(mitm.Request{Client: c, ClientAddr: client, MAC: mac, Prefix: buf, Name: hello.ServerName, Policy: list,
			ALPN: hello.ALPN, Ended: ended, Ours: ours, Up: up, Redial: redial, Taker: id,
			Later: again, DNS: dns, Content: p.contentFor(client, hello.ServerName), Dst: dst.Addr(), Elsewhere: d.leader != 0,
			To: to, ToDNS: toDNS, Other: p.otherWay(client, mac, dst, hello.ServerName, d)})
		if done {
			return
		}
		if ierr != nil || nup == nil {
			p.fail("%s (%s): %v", dst, hello.ServerName, ierr)
			reset(c)
			return
		}
		up = nup
		if !o.to(up) {
			_ = up.Close()
			return
		}
	}
	if len(buf) > 0 {
		if _, err := up.Write(buf); err != nil {
			_ = up.Close()
			reset(c)
			return
		}
	}
	relay(c, c, up)
}

// wantsMITM reports whether a connection is a candidate for the mitm
// experiment: TLS to port 443 with a server name the experiment covers for
// this client. With the ECH extension, it is one only if that is made up.
func (p *Proxy) wantsMITM(client netip.Addr, dst netip.AddrPort, hello sni.Hello, d decision) (list int, want bool) {
	if p.MITM == nil || hello.ServerName == "" || dst.Port() != 443 {
		return 0, false
	}
	ids := p.policiesFor(client, d)
	for _, list := range d.lists() {
		if p.MITM.Wants(client, ids, list, hello.ServerName) {
			return list, true
		}
	}
	return 0, false
}

// policiesFor is policyIDs with the policies that took the connection and led it
// there, which may be ones that do not sniff.
func (p *Proxy) policiesFor(client netip.Addr, d decision) []int {
	ids := p.policyIDs(client)
	for _, id := range []int{d.taker(), d.leader} {
		if id != 0 && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return ids
}

// lead is where a redirect: rule leads a device's connections to a name.
type lead struct {
	client        netip.Addr
	mac, name, to string // mac: what the device had then, it may be asleep by now
	port          uint16 // LeadPort
}

func (p *Proxy) leadOf(client netip.Addr, mac, name, to string, policy int) lead {
	l := lead{client: client, mac: mac, name: name, to: to}
	if p.LeadPort != nil {
		l.port = p.LeadPort(policy, to)
	}
	return l
}

// moved is where a connection to dst goes that is made the way d says.
func (p *Proxy) moved(d decision, client netip.Addr, dst netip.AddrPort) netip.AddrPort {
	if p.Moved == nil {
		return dst
	}
	id := 0
	if d.routed {
		id = d.pol.ID
	}
	return onPort(dst, p.Moved(id, client, dst.Addr()))
}

func onPort(a netip.AddrPort, port uint16) netip.AddrPort {
	if port == 0 {
		return a
	}
	return netip.AddrPortFrom(a.Addr(), port)
}

// ledConn is a connection that is intercepted where a redirect: rule leads it.
type ledConn struct {
	lead
	mu    sync.Mutex
	over  bool       // the rule leads elsewhere now, or the device's connection has ended
	sites []net.Conn // all that were opened to the site for it
	dns   mitm.DNS   // who is asked about name, for one that is not claimed
}

var errLeadGone = errors.New("the redirect: rule for this site has changed")

// site notes a connection to the site. It is closed at once if the rule does
// not count any more.
func (l *ledConn) site(c net.Conn, err error) (net.Conn, error) {
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.over {
		_ = c.Close()
		return nil, errLeadGone
	}
	l.sites = append(l.sites, c)
	return c, nil
}

// end closes the connections to the site: a request may be waiting that does
// not notice when only the device's ends.
func (l *ledConn) end() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.over = true
	for _, c := range l.sites {
		_ = c.Close()
	}
	l.sites = nil
}

func (l *ledConn) resolver() mitm.DNS {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.dns
}

func (l *ledConn) ended() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.over
}

// track notes such a connection until it ends (nil).
func (p *Proxy) track(c *net.TCPConn, l *ledConn) {
	p.ledMu.Lock()
	defer p.ledMu.Unlock()
	if l == nil {
		delete(p.led, c)
		return
	}
	if p.led == nil {
		p.led = map[*net.TCPConn]*ledConn{}
	}
	p.led[c] = l
}

// RecheckLeads ends the connections whose rule leads elsewhere now, or is gone:
// browsers keep them open for long, and would go on using them.
func (p *Proxy) RecheckLeads() {
	p.ledMu.Lock()
	open := maps.Clone(p.led)
	p.ledMu.Unlock()
	known := map[lead]bool{} // whether it still counts
	for c, l := range open {
		still, ok := known[l.lead]
		if !ok {
			by, to, _, led := p.Leads(l.client, l.mac, l.name)
			still = led && p.leadOf(l.client, l.mac, l.name, to, by) == l.lead
			known[l.lead] = still
		}
		if !still {
			l.end()
			reset(c)
		}
	}
}

// fakes reports whether fake: lines answer some requests on a connection, and
// whether they answer all, and from which list. With the ECH extension they do only once the site
// has said that its name is not one that hides another: the certificate would
// otherwise be shown for the wrong site.
func (p *Proxy) fakes(client netip.Addr, dst netip.AddrPort, hello sni.Hello, d decision) (list int, some, all bool) {
	if hello.ServerName == "" || dst.Port() != 443 || hello.ECH && p.echKnown(hello.ServerName, dst) != echOpen {
		return 0, false, false
	}
	ids := p.policiesFor(client, d)
	for _, list := range d.lists() {
		if some, all := p.MITM.Fakes(client, ids, list, hello.ServerName); some {
			return list, some, all
		}
	}
	return 0, false, false
}

// fake has the mitm experiment answer a connection without one to the site,
// if fake: lines answer something on it, or with whole only if they answer
// everything. Where only sites with ECH are intercepted, a site that may have
// none is left alone unless it is not needed at all. false: nothing of the
// connection was read or answered.
func (p *Proxy) fake(c net.Conn, client netip.Addr, dst netip.AddrPort, hello sni.Hello, d decision, ended uint64, buf []byte, whole bool) bool {
	if p.MITM == nil {
		return false
	}
	list, some, all := p.fakes(client, dst, hello, d)
	if !some || !all && (whole || !p.MITM.Plain()) {
		return false
	}
	_, done, _ := p.MITM.Intercept(mitm.Request{Client: c, ClientAddr: client, MAC: p.neigh.mac(client), Prefix: buf, Name: hello.ServerName, Policy: list, ALPN: hello.ALPN,
		Ended: ended, Content: p.contentFor(client, hello.ServerName), Dst: dst.Addr(), Elsewhere: d.leader != 0,
		Other: p.otherWay(client, p.neigh.mac(client), dst, hello.ServerName, d)})
	return done
}

// PoliciesOf lists the policies that sniff and apply to the client.
func (p *Proxy) PoliciesOf(client netip.Addr) []int { return p.policyIDs(client) }

func (p *Proxy) policyIDs(client netip.Addr) []int {
	var ids []int
	for _, ap := range p.applicable(client) {
		ids = append(ids, ap.ID)
	}
	return ids
}

// echList looks up the ECH configuration of a site that is to be intercepted.
func (p *Proxy) echList(name string, pol Policy, routed bool) func(context.Context) []byte {
	return func(ctx context.Context) []byte { return p.MITM.ECHOf(ctx, name, p.mitmDNS(pol, routed)) }
}

// mitmDNS is the resolver asked for a site's ECH configuration: the
// policy's resolver through its tunnel for a routed connection (the same
// one IPv4 fallback uses), otherwise the router's own.
func (p *Proxy) mitmDNS(pol Policy, routed bool) mitm.DNS {
	if !routed {
		nd := &net.Dialer{Timeout: v4LookupTimeout}
		server := "127.0.0.1:53"
		if p.DNSServer != "" {
			server = p.DNSServer
		}
		return mitm.DNS{Dial: nd.DialContext, Server: server}
	}
	dial, server := p.policyDNS(pol)
	return mitm.DNS{Dial: dial, Server: server}
}

// policyDNS returns how to reach a policy's resolver: its local DoT/DoH
// forwarder when one runs, otherwise its dns_server (default 1.1.1.1)
// with the policy's mark.
func (p *Proxy) policyDNS(pol Policy) (func(ctx context.Context, network, addr string) (net.Conn, error), string) {
	if pol.DNSForwarder != nil {
		if ep := pol.DNSForwarder(); ep != "" {
			nd := &net.Dialer{Timeout: v4LookupTimeout}
			return nd.DialContext, ep
		}
	}
	server := "1.1.1.1:53"
	if ap, err := dnslookup.Server(pol.DNSServer); err == nil && ap.Addr().Is4() {
		server = ap.String()
	}
	return markedDialer(pol.Mark, v4LookupTimeout).DialContext, server
}

// open adds n to the count of open connections relayed through a policy.
func (p *Proxy) open(id, n int) {
	p.statMu.Lock()
	defer p.statMu.Unlock()
	if p.openPol == nil {
		p.openPol = map[int]int{}
	}
	if p.openPol[id] += n; p.openPol[id] <= 0 {
		delete(p.openPol, id)
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// dialV4 resolves name to IPv4 through d.pol's DNS and dials port over IPv4
// with d.pol.Mark, for IPv6 connections accepted when the policy blocks IPv6
// (e.g. an IPv4-only WireGuard tunnel).
func (p *Proxy) dialV4(ctx context.Context, dial func(context.Context, uint32, string) (net.Conn, error), d decision, name string, port uint16) (net.Conn, error) {
	if name == "" {
		return nil, errors.New("IPv6 blocked by policy and connection has no TLS server name")
	}
	lookup := p.lookupV4
	if lookup == nil {
		lookup = p.resolveV4
	}
	addrs, err := lookup(ctx, d.pol, name)
	if err != nil {
		return nil, err
	}
	var lastErr error
	if p.MayReach != nil {
		// The device named the site, not the address: a name must not lead it
		// to the router or a network it is kept away from.
		addrs = slices.DeleteFunc(slices.Clone(addrs), func(a netip.Addr) bool {
			err := p.MayReach(a)
			if err != nil {
				lastErr = err
			}
			return err != nil
		})
	}
	if len(addrs) > 3 {
		addrs = addrs[:3]
	}
	for i, a := range addrs {
		actx := ctx
		var cancel context.CancelFunc
		if i+1 < len(addrs) {
			actx, cancel = context.WithTimeout(ctx, dialTimeout/2)
		}
		up, derr := dial(actx, d.pol.Mark, netip.AddrPortFrom(a, port).String())
		if cancel != nil {
			cancel()
		}
		if derr == nil {
			if !d.echAll && !d.res.Session && !d.res.Route {
				if d.pol.Seen != nil {
					d.pol.Seen(name, a)
				}
				p.learn(a, d.pol.Set4, "")
			}
			return up, nil
		}
		lastErr = derr
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

func (p *Proxy) resolveV4(ctx context.Context, pol Policy, name string) ([]netip.Addr, error) {
	key := strconv.Itoa(pol.ID) + " " + name
	now := time.Now()
	p.v4Mu.Lock()
	if e, ok := p.v4Cache[key]; ok && now.Before(e.exp) && len(e.addrs) > 0 {
		addrs := append([]netip.Addr(nil), e.addrs...)
		p.v4Mu.Unlock()
		return addrs, nil
	}
	p.v4Mu.Unlock()

	dns := p.mitmDNS(pol, pol.ID != 0) // without a policy as the router itself does
	dial, server := dns.Dial, dns.Server
	lctx, cancel := context.WithTimeout(ctx, v4LookupTimeout)
	defer cancel()
	res := dnslookup.Lookup(lctx, dnslookup.Over(func(ctx context.Context, network string) (net.Conn, error) {
		return dial(ctx, network, server)
	}), name, "A")
	if res.Error != "" {
		return nil, errors.New(res.Error)
	}
	var addrs []netip.Addr
	var names []string
	var minTTL uint32
	for _, r := range res.Records {
		if r.Section == "answer" && r.Type == "CNAME" {
			names = append(names, strings.ToLower(strings.TrimSuffix(r.Data, ".")))
		}
		if r.Section != "answer" || r.Type != "A" {
			continue
		}
		a, err := netip.ParseAddr(r.Data)
		if err != nil || !a.Is4() || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() {
			continue
		}
		addrs = append(addrs, a)
		if r.TTL > 0 && (minTTL == 0 || r.TTL < minTTL) {
			minTTL = r.TTL
		}
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no IPv4 address for %s (%s)", name, res.Rcode)
	}
	ttl := 2 * time.Minute
	if minTTL > 0 {
		ttl = time.Duration(minTTL) * time.Second
		if ttl < 30*time.Second {
			ttl = 30 * time.Second
		} else if ttl > 5*time.Minute {
			ttl = 5 * time.Minute
		}
	}
	p.v4Mu.Lock()
	if p.v4Cache == nil {
		p.v4Cache = map[string]v4CacheEntry{}
	}
	if len(p.v4Cache) >= 4096 {
		for k, e := range p.v4Cache {
			if !now.Before(e.exp) {
				delete(p.v4Cache, k)
			}
		}
	}
	p.v4Cache[key] = v4CacheEntry{addrs: append([]netip.Addr(nil), addrs...), names: names, exp: now.Add(ttl)}
	p.v4Mu.Unlock()
	return addrs, nil
}

// aliasesV4 are the other names that the last lookup of resolveV4 went through.
func (p *Proxy) aliasesV4(pol Policy, name string) []string {
	p.v4Mu.Lock()
	defer p.v4Mu.Unlock()
	return p.v4Cache[strconv.Itoa(pol.ID)+" "+name].names
}

// relay copies both ways until both directions finish. Between two TCP
// connections io.Copy uses splice(2), so data does not pass through user
// space buffers.
func relay(a *net.TCPConn, said io.Reader, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, said)
		closeWrite(b)
	}()
	_, _ = io.Copy(a, b)
	closeWrite(a)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

// learn adds addr to the set of its family, at most once per learnTTL.
func (p *Proxy) learn(addr netip.Addr, set4, set6 string) {
	if p.Sets == nil || !addr.IsValid() {
		return
	}
	addr = addr.Unmap()
	set := set4
	if addr.Is6() {
		set = set6
	}
	if set == "" {
		return
	}
	key := set + " " + addr.String()
	now := time.Now()
	p.learnMu.Lock()
	if t, ok := p.learned[key]; ok && now.Sub(t) < learnTTL {
		p.learnMu.Unlock()
		return
	}
	p.noteLearnedLocked(key, now)
	p.learnMu.Unlock()
	if err := p.Sets.AddMany(set, []string{addr.String()}); err != nil {
		logx.Debugf("sni proxy: add %s to %s: %v", addr, set, err)
		p.learnMu.Lock()
		delete(p.learned, key)
		p.learnMu.Unlock()
	}
}

// Forget has addresses added again that were learned: some were taken out of the sets.
func (p *Proxy) Forget() {
	p.learnMu.Lock()
	clear(p.learned)
	p.learnMu.Unlock()
}

// learnNow adds addr to the set of its family at once, whatever the re-add
// cache says, and reports whether it is in the set.
func (p *Proxy) learnNow(addr netip.Addr, set4, set6 string) bool {
	if p.Sets == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	set := set4
	if addr.Is6() {
		set = set6
	}
	if set == "" {
		return false
	}
	if err := p.Sets.AddMany(set, []string{addr.String()}); err != nil {
		logx.Debugf("sni proxy: add %s to %s: %v", addr, set, err)
		return false
	}
	p.learnMu.Lock()
	p.noteLearnedLocked(set+" "+addr.String(), time.Now())
	p.learnMu.Unlock()
	return true
}

// noteLearnedLocked records an address added to a set. The old ones are
// dropped each time their number has doubled, not at every address of a busy
// network. p.learnMu is held.
func (p *Proxy) noteLearnedLocked(key string, now time.Time) {
	if p.learned == nil {
		p.learned = map[string]time.Time{}
	}
	p.learned[key] = now
	if len(p.learned) <= max(p.learnSweep, learnKeep) {
		return
	}
	for k, t := range p.learned {
		if now.Sub(t) >= learnTTL {
			delete(p.learned, k)
		}
	}
	p.learnSweep = 2 * len(p.learned)
}

// PolicyIDs lists the configured policy ids (for status).
func (p *Proxy) PolicyIDs() []int {
	pols := p.pol.Load()
	if pols == nil {
		return nil
	}
	out := make([]int, 0, len(*pols))
	for _, x := range *pols {
		out = append(out, x.ID)
	}
	sort.Ints(out)
	return out
}
