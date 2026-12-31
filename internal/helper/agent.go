package helper

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/sitelist"
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/inspect"
	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/mitm"
	"github.com/irisariuan/snake/internal/sniproxy"
)

// Agent is the helper: it takes the connections the router forwards,
// intercepts them with the router's settings and authority, and tells the
// router what it saw. Nothing is written to its disk.
type Agent struct {
	Router  string // the router's API address, "ip:port"
	Token   string // the pairing token
	Port    int    // forwarded connections arrive here; control is Port+1
	Version string

	// Every is how often the router's settings are fetched (default 2 s).
	Every time.Duration

	key  Key
	hub  *inspect.Hub
	mitm *mitm.Proxy
	sni  *sniproxy.Proxy

	mu      sync.Mutex
	ready   bool
	lastErr string
	caCert  []byte
	dns     string
	nets    []netip.Prefix
	neigh   map[netip.Addr]string
	pending Report
	unwatch func()
	bench   float64

	// Tests: where names resolve to, how sites are reached, whom to trust.
	testResolve func(string) (netip.Addr, error)
	testDial    func(ctx context.Context, mark uint32, addr string) (net.Conn, error)
	testRoots   *x509.CertPool
}

func (a *Agent) every() time.Duration {
	if a.Every > 0 {
		return a.Every
	}
	return 2 * time.Second
}

// Run serves until ctx ends.
func (a *Agent) Run(ctx context.Context) error {
	if a.Port == 0 {
		a.Port = DefaultPort
	}
	if a.Router == "" || len(a.Token) < 16 {
		return errors.New("helper: the router's address and the pairing token are needed")
	}
	a.key = KeyOf(a.Token)
	a.mitm = mitm.New("", a.testRoots)
	a.hub = a.mitm.Hub()
	a.mitm.OnTrust(func(ip netip.Addr) {
		a.mu.Lock()
		if len(a.pending.Trusted) < 256 {
			a.pending.Trusted = append(a.pending.Trusted, ip.Unmap())
		}
		a.mu.Unlock()
	})
	a.sni = &sniproxy.Proxy{MITM: a.mitm, Roots: a.testRoots, Resolve: a.resolve, Allow: a.allow}
	if a.testDial != nil {
		a.sni.SetDial(a.testDial)
	}
	a.sni.SetNeighbors(func() (map[netip.Addr]string, error) {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.neigh, nil
	})

	mux := http.NewServeMux()
	key := func() (Key, bool) { return a.key, true }
	mux.HandleFunc("POST "+PathHealth, Serve(key, PathHealth, func(struct{}, *http.Request) (any, error) { return a.health(), nil }))
	mux.HandleFunc("POST "+PathBench, Serve(key, PathBench, func(struct{}, *http.Request) (any, error) {
		v, err := mitm.Bench(3 * time.Second)
		if err != nil {
			return nil, err
		}
		a.mu.Lock()
		a.bench = v
		a.mu.Unlock()
		return a.health(), nil
	}))
	mux.HandleFunc("POST "+PathSpeed, a.speed)
	mux.HandleFunc("POST "+PathWatch, a.beats)
	ctl := &http.Server{Addr: ":" + strconv.Itoa(a.Port+1), Handler: mux, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 2 * time.Minute}
	ln, err := net.Listen("tcp", ctl.Addr)
	if err != nil {
		return fmt.Errorf("helper: control port: %w", err)
	}
	go func() { _ = ctl.Serve(ln) }()
	defer ctl.Close()
	defer a.sni.Stop()
	logx.Infof("helper: control on port %d, router %s", a.Port+1, a.Router)

	sync := time.NewTicker(a.every())
	defer sync.Stop()
	flush := time.NewTicker(300 * time.Millisecond)
	defer flush.Stop()
	a.sync(ctx)
	for {
		select {
		case <-ctx.Done():
			a.mu.Lock()
			if a.unwatch != nil {
				a.unwatch()
			}
			a.mu.Unlock()
			return nil
		case <-sync.C:
			a.sync(ctx)
		case <-flush.C:
			a.flush(ctx)
		}
	}
}

func (a *Agent) setErr(err error) {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	a.mu.Lock()
	changed := a.lastErr != msg
	a.lastErr = msg
	a.mu.Unlock()
	if changed && msg != "" {
		logx.Warnf("helper: %s", msg)
	} else if changed {
		logx.Infof("helper: in step with the router again")
	}
}

// sync fetches the router's settings and applies them. When the router
// cannot be reached the last settings stay in force.
func (a *Agent) sync(ctx context.Context) {
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	b, err := FetchBundle(c, a.key, a.Router, a.health())
	cancel()
	if err != nil {
		a.setErr(fmt.Errorf("router %s: %w", a.Router, err))
		return
	}
	a.setErr(a.apply(b))
}

func (a *Agent) apply(b Bundle) error {
	a.mu.Lock()
	sameCA := bytes.Equal(a.caCert, b.CACert)
	first := !a.ready
	a.mu.Unlock()
	if !sameCA {
		ca, err := mitm.ParseCA(b.CACert, b.CAKey)
		if err != nil {
			return err
		}
		a.mitm.SetCA(ca)
	}
	if !b.QuotedSites {
		b.SiteRules = config.UpgradeSites(b.SiteRules)
	}
	if !b.NamedStars {
		b.SiteRules = slices.Clone(b.SiteRules)
		for i, l := range b.SiteRules {
			b.SiteRules[i] = sitelist.UpgradeStars(l)
		}
	}
	if err := a.mitm.Configure(mitm.Config{Enabled: true, Sites: config.MITM{Domains: b.Domains, SiteRules: b.SiteRules}.SiteLines(), MaxConns: b.MaxConns, Plain: b.Plain, AsSent: b.ECHAsSent, BlockRefused: b.BlockRefused, Nets: b.Nets}); err != nil {
		return err
	}
	var pols []sniproxy.Policy
	for _, cp := range b.Content {
		set := inspect.Compile(cp.ID, cp.Name, cp.Rules)
		if set == nil {
			continue
		}
		sp := sniproxy.Policy{ID: cp.ID, Name: cp.Name, Content: set}
		sp.MACs, sp.Nets = splitClients(cp.Clients)
		sp.ExcludeMACs, sp.ExcludeNets = splitClients(cp.Excluded)
		if cp.Limited && len(sp.MACs)+len(sp.Nets) == 0 {
			continue
		}
		if cp.CanRoute {
			id := cp.ID
			set.Learn = func(dst netip.Addr) {
				a.mu.Lock()
				if len(a.pending.Learned) < 1024 {
					a.pending.Learned = append(a.pending.Learned, Learned{Policy: id, Addr: dst.Unmap()})
				}
				a.mu.Unlock()
			}
		}
		pols = append(pols, sp)
	}
	a.mu.Lock()
	a.caCert, a.dns, a.nets, a.neigh = b.CACert, b.DNS, b.Nets, b.Neighbors
	a.mu.Unlock()
	if first {
		a.sni.DNSServer = b.DNS
	}
	if err := a.sni.Configure(sniproxy.Config{Port: a.Port, KeepRunning: true, Content: pols}); err != nil {
		return err
	}
	a.watch(b.Watching)
	if a.hub.Content() != b.KeepContent {
		a.hub.SetContent(b.KeepContent)
	}
	a.mu.Lock()
	a.ready = true
	a.mu.Unlock()
	if first {
		logx.Infof("helper: ready, intercepting for %d network(s) on port %d", len(b.Nets), a.Port)
	}
	return nil
}

// watch follows the router's live viewer: while one is open there, this
// machine's requests are parsed and sent to it.
func (a *Agent) watch(on bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if on == (a.unwatch != nil) {
		return
	}
	if !on {
		a.unwatch()
		a.unwatch = nil
		return
	}
	v := a.hub.Subscribe()
	v.Events() // the router shows what comes from now on
	done := make(chan struct{})
	a.unwatch = func() { v.Close(); close(done) }
	go func() {
		for {
			select {
			case <-done:
				return
			case <-v.Wake():
				evs := v.Events()
				a.mu.Lock()
				evs = evs[:min(len(evs), 512-len(a.pending.Events))]
				a.pending.Events = append(a.pending.Events, evs...)
				a.mu.Unlock()
			}
		}
	}()
}

// flush sends what has gathered to the router.
func (a *Agent) flush(ctx context.Context) {
	a.mu.Lock()
	r := a.pending
	a.pending = Report{}
	a.mu.Unlock()
	if len(r.Trusted)+len(r.Learned)+len(r.Events) == 0 {
		return
	}
	c, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := SendReport(c, a.key, a.Router, r); err != nil {
		logx.Debugf("helper: report: %v", err)
		// Trust and learned addresses are worth another try; viewer
		// events are not.
		a.mu.Lock()
		a.pending.Trusted = append(r.Trusted, a.pending.Trusted...)
		a.pending.Learned = append(r.Learned, a.pending.Learned...)
		if len(a.pending.Trusted) > 256 {
			a.pending.Trusted = a.pending.Trusted[:256]
		}
		if len(a.pending.Learned) > 1024 {
			a.pending.Learned = a.pending.Learned[:1024]
		}
		a.mu.Unlock()
	}
}

func (a *Agent) health() Health {
	h := Health{Version: a.Version, Arch: runtime.GOOS + "/" + runtime.GOARCH, CPUs: runtime.NumCPU()}
	if a.sni != nil {
		st := a.sni.Stats()
		h.Listen, h.Conns, h.Active, h.Refused, h.NoName, h.Errors = st.Listen, st.Conns, st.Active, st.Refused, st.NoSNI, st.Errors
		h.MITM = a.mitm.Stats()
		h.MITM.CA = nil // the router knows its own authority
		h.Counters = inspect.Stats(a.hub)
	}
	a.mu.Lock()
	h.Ready, h.Error, h.BenchMBps = a.ready, a.lastErr, a.bench
	a.mu.Unlock()
	return h
}

// allow: only devices of the networks the router forwards are served, so
// the port is no open relay for the rest of the LAN.
func (a *Agent) allow(client netip.Addr) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, n := range a.nets {
		if n.Contains(client) {
			return true
		}
	}
	return false
}

// resolve asks the router's resolver, the one the device asked too.
func (a *Agent) resolve(ctx context.Context, name string) (netip.Addr, error) {
	if a.testResolve != nil {
		return a.testResolve(name)
	}
	a.mu.Lock()
	dns := a.dns
	a.mu.Unlock()
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, dns)
	}}
	if dns == "" {
		r = net.DefaultResolver
	}
	ips, err := r.LookupNetIP(ctx, "ip4", name)
	if err != nil {
		return netip.Addr{}, err
	}
	if len(ips) == 0 {
		return netip.Addr{}, errors.New("no address")
	}
	return ips[0].Unmap(), nil
}

// beats is the beat stream: this machine's state every BeatEvery for as
// long as the router keeps the connection. When this process ends the
// connection closes, and the router knows at once.
func (a *Agent) beats(w http.ResponseWriter, r *http.Request) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<10))
	if err != nil {
		http.Error(w, "too large", http.StatusRequestEntityTooLarge)
		return
	}
	if _, err := Open(a.key, PathWatch, b); err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	rc := http.NewResponseController(w)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	t := time.NewTicker(BeatEvery)
	defer t.Stop()
	for {
		_ = rc.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if err := WriteBeat(w, a.key, a.health()); err != nil {
			return
		}
		if err := rc.Flush(); err != nil {
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-t.C:
		}
	}
}

// speed sends noise for the router's link test.
func (a *Agent) speed(w http.ResponseWriter, r *http.Request) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<10))
	if err != nil {
		http.Error(w, "too large", http.StatusRequestEntityTooLarge)
		return
	}
	if _, err := Open(a.key, PathSpeed, b); err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	const total = 16 << 20
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(total))
	buf := make([]byte, 64<<10)
	_, _ = rand.Read(buf) // noise: a link that compresses must not flatter itself
	for sent := 0; sent < total; sent += len(buf) {
		if _, err := w.Write(buf); err != nil {
			return
		}
	}
}

// SpeedBytes is how much the link test downloads.
const SpeedBytes = 16 << 20

func splitClients(clients []string) (map[string]bool, []netip.Prefix) {
	var macs map[string]bool
	var nets []netip.Prefix
	for _, c := range clients {
		if config.ClientMAC(c) {
			if macs == nil {
				macs = map[string]bool{}
			}
			macs[c] = true
		} else if pf, err := netip.ParsePrefix(c); err == nil {
			nets = append(nets, pf)
		} else if ad, err := netip.ParseAddr(c); err == nil {
			nets = append(nets, netip.PrefixFrom(ad, ad.BitLen()))
		}
	}
	return macs, nets
}
