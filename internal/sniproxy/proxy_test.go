package sniproxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake/pkg/match"
)

// realHello captures the ClientHello crypto/tls sends for serverName.
func realHello(t *testing.T, serverName string) []byte {
	t.Helper()
	a, b := net.Pipe()
	go func() {
		c := tls.Client(a, &tls.Config{ServerName: serverName, InsecureSkipVerify: true})
		_ = c.Handshake()
	}()
	var buf []byte
	tmp := make([]byte, 4096)
	_ = b.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		n, err := b.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if _, perr := parseHello(buf); perr != errNeedMore || err != nil {
			break
		}
	}
	a.Close()
	b.Close()
	return buf
}

// buildHello builds a single-record ClientHello with the given extensions.
func buildHello(exts ...[]byte) []byte {
	var body bytes.Buffer
	body.Write([]byte{3, 3})
	body.Write(make([]byte, 32))
	body.WriteByte(0)                 // session id
	body.Write([]byte{0, 2, 0x13, 1}) // one cipher suite
	body.Write([]byte{1, 0})          // compression: null
	var ext bytes.Buffer
	for _, e := range exts {
		ext.Write(e)
	}
	body.Write([]byte{byte(ext.Len() >> 8), byte(ext.Len())})
	body.Write(ext.Bytes())
	hs := append([]byte{1, 0, byte(body.Len() >> 8), byte(body.Len())}, body.Bytes()...)
	return append([]byte{0x16, 3, 1, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}

func sniExt(name string) []byte {
	n := len(name)
	list := append([]byte{0, byte(n >> 8), byte(n)}, name...)
	data := append([]byte{byte(len(list) >> 8), byte(len(list))}, list...)
	return append([]byte{0, 0, byte(len(data) >> 8), byte(len(data))}, data...)
}

func TestParseRealHello(t *testing.T) {
	b := realHello(t, "WWW.Netflix.com")
	h, err := parseHello(b)
	if err != nil {
		t.Fatal(err)
	}
	if h.ServerName != "www.netflix.com" || h.ECH {
		t.Fatalf("got %+v", h)
	}
	// Every strict prefix asks for more data.
	for i := 0; i < len(b); i += 7 {
		if _, err := parseHello(b[:i]); err != errNeedMore {
			t.Fatalf("prefix %d: %v", i, err)
		}
	}
}

func TestParseFragmentedHello(t *testing.T) {
	one := buildHello(sniExt("api.example.com"))
	hs := one[5:]
	// Split the handshake message over three records.
	var b []byte
	for _, part := range [][]byte{hs[:3], hs[3:20], hs[20:]} {
		b = append(b, 0x16, 3, 1, byte(len(part)>>8), byte(len(part)))
		b = append(b, part...)
	}
	h, err := parseHello(b)
	if err != nil || h.ServerName != "api.example.com" {
		t.Fatalf("got %+v %v", h, err)
	}
}

func TestParseHelloVariants(t *testing.T) {
	ech := []byte{0xfe, 0x0d, 0, 1, 0}
	h, err := parseHello(buildHello(sniExt("cloudflare-ech.com"), ech))
	if err != nil || !h.ECH || h.ServerName != "cloudflare-ech.com" {
		t.Fatalf("ech: %+v %v", h, err)
	}
	h, err = parseHello(buildHello())
	if err != nil || h.ServerName != "" {
		t.Fatalf("no sni: %+v %v", h, err)
	}
	if h, _ := parseHello(buildHello(sniExt("bad name\n.com"))); h.ServerName != "" {
		t.Fatalf("invalid name accepted: %q", h.ServerName)
	}
	for _, b := range [][]byte{[]byte("GET / HTTP/1.1\r\n"), {0x16, 3, 1, 0, 4, 2, 0, 0, 0}, {0x17, 3, 3, 0, 1, 0}} {
		if _, err := parseHello(b); err != errNotTLS {
			t.Errorf("%q: %v, want not TLS", b, err)
		}
	}
	// Truncated extensions are rejected, not read out of bounds.
	b := buildHello(sniExt("example.com"))
	b[len(b)-len(sniExt("example.com"))+2] = 0xff // extension length past the end
	if _, err := parseHello(b); err != errNotTLS {
		t.Errorf("corrupt extension: %v", err)
	}
}

type fakeSets struct {
	mu  sync.Mutex
	add map[string][]string
}

func (f *fakeSets) AddMany(name string, entries []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.add == nil {
		f.add = map[string][]string{}
	}
	f.add[name] = append(f.add[name], entries...)
	return nil
}

func (f *fakeSets) get(name string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.add[name]...)
}

// harness runs a proxy whose "original destination" is an echo server on
// loopback and records the mark of each upstream dial.
type harness struct {
	p     *Proxy
	sets  *fakeSets
	marks chan uint32
	up    net.Listener
}

func newHarness(t *testing.T, pols []Policy, setup ...func(*harness)) *harness {
	t.Helper()
	up, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := up.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); c.Close() }()
		}
	}()
	h := &harness{sets: &fakeSets{}, marks: make(chan uint32, 10), up: up}
	upAddr := up.Addr().(*net.TCPAddr).AddrPort()
	h.p = &Proxy{Sets: h.sets, askSite: realECHSite,
		origDst: func(*net.TCPConn) (netip.AddrPort, error) { return upAddr, nil },
		dial: func(ctx context.Context, mark uint32, addr string) (net.Conn, error) {
			h.marks <- mark
			if addr != upAddr.String() {
				return nil, errors.New("wrong destination " + addr)
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		},
	}
	for _, f := range setup {
		f(h) // before the listener starts
	}
	if err := h.p.Configure(Config{Port: 0, Policies: pols}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.p.Stop(); up.Close() })
	return h
}

// send writes payload through the proxy and returns what came back.
func (h *harness) send(t *testing.T, payload []byte) ([]byte, error) {
	t.Helper()
	c, err := net.Dial("tcp4", h.p.Addr())
	if err != nil {
		// A refused connection can be reset before the dial returns.
		return nil, err
	}
	defer c.Close()
	if _, err := c.Write(payload); err != nil {
		return nil, err
	}
	_ = c.(*net.TCPConn).CloseWrite()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	return io.ReadAll(c)
}

func (h *harness) mark(t *testing.T) uint32 {
	t.Helper()
	select {
	case m := <-h.marks:
		return m
	case <-time.After(3 * time.Second):
		t.Fatal("no upstream dial")
		return 0
	}
}

func netflix() Policy {
	return Policy{ID: 1, Name: "nf", Set: match.MustCompile([]string{"netflix.com", "drop:ads.netflix.com", "!skip.netflix.com"}),
		Mark: 0x10000, Set4: "SNK_1_d4", DropSet4: "SNK_1_x4", Session4: "SNK_1_s4"}
}

func TestProxyRoutesBySNI(t *testing.T) {
	other := Policy{ID: 2, Name: "other", Set: match.MustCompile([]string{"skip.netflix.com"}), Mark: 0x20000, Set4: "SNK_2_d4"}
	h := newHarness(t, []Policy{netflix(), other})

	hello := buildHello(sniExt("www.netflix.com"))
	got, err := h.send(t, append(hello, "data"...))
	if err != nil || !bytes.Equal(got, append(hello, "data"...)) {
		t.Fatalf("relay: %v, got %d bytes", err, len(got))
	}
	if m := h.mark(t); m != 0x10000 {
		t.Fatalf("mark %#x, want policy 1", m)
	}
	if s := h.sets.get("SNK_1_d4"); len(s) != 1 || s[0] != "127.0.0.1" {
		t.Fatalf("destination not learned: %v", s)
	}
	if s := h.sets.get("SNK_1_s4"); len(s) != 1 {
		t.Fatalf("session not opened: %v", s)
	}

	// An exclusion in policy 1 lets the next policy match.
	if _, err := h.send(t, buildHello(sniExt("skip.netflix.com"))); err != nil {
		t.Fatal(err)
	}
	if m := h.mark(t); m != 0x20000 {
		t.Fatalf("excluded name: mark %#x, want policy 2", m)
	}

	// Unmatched and non-TLS traffic leaves unmarked (WAN).
	for _, payload := range [][]byte{buildHello(sniExt("example.org")), []byte("SSH-2.0-x\r\n")} {
		got, err := h.send(t, payload)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("passthrough: %v %q", err, got)
		}
		if m := h.mark(t); m != 0 {
			t.Fatalf("unmatched mark %#x", m)
		}
	}
	st := h.p.Stats()
	if st.Matched != 2 || st.NoSNI != 1 || st.ByPolicy[1] != 1 || st.ByPolicy[2] != 1 {
		t.Fatalf("stats %+v", st)
	}
}

func TestProxyRefusesDrop(t *testing.T) {
	h := newHarness(t, []Policy{netflix()})
	got, _ := h.send(t, buildHello(sniExt("ads.netflix.com")))
	if len(got) != 0 {
		t.Errorf("relayed %d bytes", len(got))
	}
	select {
	case m := <-h.marks:
		t.Fatalf("refused connection dialled upstream (mark %#x)", m)
	case <-time.After(100 * time.Millisecond):
	}
	if s := h.sets.get("SNK_1_x4"); len(s) != 1 {
		t.Fatalf("drop destination not learned: %v", s)
	}
	if st := h.p.Stats(); st.Dropped != 1 || st.Matched != 0 {
		t.Fatalf("stats %+v", st)
	}
}

// Drop mode "pretend": a blocked connection is handed to Hold (kept open,
// unanswered) instead of being reset, and does not use a proxy slot.
func TestProxyHoldsDrop(t *testing.T) {
	pol := netflix()
	pol.DropHold, pol.HoldSet4 = true, "SNK_1_h4"
	held := make(chan *net.TCPConn, 1)
	h := newHarness(t, []Policy{pol})
	if err := h.p.Configure(Config{Port: 0, Policies: []Policy{pol}, Hold: func(c *net.TCPConn) { held <- c }}); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp4", h.p.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write(buildHello(sniExt("ads.netflix.com"))); err != nil {
		t.Fatal(err)
	}
	var hc *net.TCPConn
	select {
	case hc = <-held:
		defer hc.Close()
	case <-time.After(3 * time.Second):
		t.Fatal("blocked connection not handed to Hold")
	}
	_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, err := c.Read(make([]byte, 1)); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read = %d, %v: want an open, silent connection", n, err)
	}
	select {
	case m := <-h.marks:
		t.Fatalf("held connection dialled upstream (mark %#x)", m)
	default:
	}
	if s := h.sets.get("SNK_1_h4"); len(s) != 1 || len(h.sets.get("SNK_1_x4")) != 0 {
		t.Fatalf("held destination not learned into the hold set: %v", s)
	}
	for i := 0; h.p.Stats().Active != 0 && i < 100; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	if st := h.p.Stats(); st.Dropped != 1 || st.Held != 1 || st.Active != 0 {
		t.Fatalf("stats %+v", st)
	}

	// A policy that refuses is still reset, with Hold set; a rule of its
	// own with type=pretend is held, and one with type=reject in a
	// pretending policy is reset.
	rej := netflix()
	rej.HoldSet4 = "SNK_1_h4"
	rej.Set = match.MustCompile([]string{"netflix.com", "drop:ads.netflix.com", "drop[type=pretend]:spy.netflix.com"})
	pre := rej
	pre.DropHold = true
	pre.Set = match.MustCompile([]string{"netflix.com", "drop[type=reject]:ads.netflix.com"})
	for _, c := range []struct {
		pol  Policy
		name string
		hold bool
	}{{rej, "ads.netflix.com", false}, {rej, "spy.netflix.com", true}, {pre, "ads.netflix.com", false}} {
		h2 := newHarness(t, []Policy{c.pol})
		if err := h2.p.Configure(Config{Port: 0, Policies: []Policy{c.pol}, Hold: func(c *net.TCPConn) { held <- c }}); err != nil {
			t.Fatal(err)
		}
		conn, err := net.Dial("tcp4", h2.p.Addr())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = conn.Write(buildHello(sniExt(c.name)))
		select {
		case hc := <-held:
			hc.Close()
			if !c.hold {
				t.Errorf("%s: a refusing rule's connection was held", c.name)
			}
		case <-time.After(300 * time.Millisecond):
			if c.hold {
				t.Errorf("%s: a type=pretend rule's connection was not held", c.name)
			}
		}
		conn.Close()
		want := "SNK_1_x4"
		if c.hold {
			want = "SNK_1_h4"
		}
		if s := h2.sets.get(want); len(s) != 1 {
			t.Errorf("%s: not learned into %s", c.name, want)
		}
	}
}

func TestProxyRoutesECHByOuterName(t *testing.T) {
	ech := Policy{ID: 2, Name: "ech", Set: match.MustCompile([]string{"cloudflare-ech.com"}), Mark: 0x20000}
	h := newHarness(t, []Policy{netflix(), ech})
	ext := []byte{0xfe, 0x0d, 0, 1, 0}
	// The outer name decides: a rule for it routes the connection.
	payload := buildHello(sniExt("cloudflare-ech.com"), ext)
	if got, err := h.send(t, payload); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("relay: %v", err)
	}
	if m := h.mark(t); m != 0x20000 {
		t.Fatalf("ECH by outer name: mark %#x", m)
	}
	// Without a rule for the outer name it goes via WAN, not dropped.
	payload = buildHello(sniExt("public.example.net"), ext)
	if got, err := h.send(t, payload); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("relay: %v", err)
	}
	if m := h.mark(t); m != 0 {
		t.Fatalf("unmatched ECH: mark %#x", m)
	}
	if st := h.p.Stats(); st.ECH != 2 || st.Matched != 1 {
		t.Fatalf("stats %+v", st)
	}
}

func TestProxyServerFirstProtocol(t *testing.T) {
	old := helloTimeout
	helloTimeout = 100 * time.Millisecond
	defer func() { helloTimeout = old }()
	h := newHarness(t, []Policy{netflix()})
	c, err := net.Dial("tcp4", h.p.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// Say nothing: after the timeout the proxy connects via WAN anyway.
	if m := h.mark(t); m != 0 {
		t.Fatalf("mark %#x", m)
	}
	_, _ = c.Write([]byte("hi"))
	buf := make([]byte, 2)
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hi" {
		t.Fatalf("%v %q", err, buf)
	}
}

func TestProxyDeviceScope(t *testing.T) {
	pol := netflix()
	pol.MACs = map[string]bool{"aa:bb:cc:dd:ee:ff": true}
	var mac atomic.Value
	mac.Store("11:22:33:44:55:66")
	h := newHarness(t, []Policy{pol}, func(h *harness) {
		h.p.neigh.dump = func() (map[netip.Addr]string, error) {
			return map[netip.Addr]string{netip.MustParseAddr("127.0.0.1"): mac.Load().(string)}, nil
		}
	})
	if _, err := h.send(t, buildHello(sniExt("www.netflix.com"))); err != nil {
		t.Fatal(err)
	}
	if m := h.mark(t); m != 0 {
		t.Fatalf("other device routed: mark %#x", m)
	}
	mac.Store("aa:bb:cc:dd:ee:ff")
	h.p.neigh.mu.Lock()
	h.p.neigh.fetched = time.Time{}
	h.p.neigh.mu.Unlock()
	if _, err := h.send(t, buildHello(sniExt("www.netflix.com"))); err != nil {
		t.Fatal(err)
	}
	if m := h.mark(t); m != 0x10000 {
		t.Fatalf("policy device not routed: mark %#x", m)
	}
}

func TestProxyRefusesDirectConnections(t *testing.T) {
	// The original destination of a connection nobody redirected is the
	// proxy itself.
	h := newHarness(t, []Policy{netflix()}, func(h *harness) {
		h.p.origDst = func(c *net.TCPConn) (netip.AddrPort, error) {
			return c.LocalAddr().(*net.TCPAddr).AddrPort(), nil
		}
	})
	got, _ := h.send(t, buildHello(sniExt("www.netflix.com")))
	if len(got) != 0 || h.p.Stats().Refused != 1 {
		t.Fatalf("direct connection served: %q %+v", got, h.p.Stats())
	}
}

func TestProxyDialFailureResets(t *testing.T) {
	h := newHarness(t, []Policy{netflix()}, func(h *harness) {
		h.p.dial = func(context.Context, uint32, string) (net.Conn, error) {
			return nil, errors.New("network is unreachable")
		}
	})
	got, _ := h.send(t, buildHello(sniExt("www.netflix.com")))
	st := h.p.Stats()
	if len(got) != 0 || st.Errors != 1 || !strings.Contains(st.LastError, "policy nf") {
		t.Fatalf("got %q, stats %+v", got, st)
	}
}

func TestConfigureKeepsListener(t *testing.T) {
	h := newHarness(t, []Policy{netflix()})
	addr := h.p.Addr()
	if err := h.p.Configure(Config{Port: 0, Policies: []Policy{netflix()}}); err != nil {
		t.Fatal(err)
	}
	if h.p.Addr() != addr {
		t.Fatalf("listener restarted: %s -> %s", addr, h.p.Addr())
	}
	h.p.Stop()
	if h.p.Running() {
		t.Fatal("still running")
	}
}

func TestOriginalDstWithoutRedirect(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := net.Dial("tcp4", ln.Addr().String())
		if err == nil {
			time.Sleep(200 * time.Millisecond)
			c.Close()
		}
	}()
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// Without REDIRECT the kernel either reports the local address (as
	// conntrack saw it) or fails; both are refused by handle.
	ap, err := originalDst(c.(*net.TCPConn))
	if err == nil && ap != c.LocalAddr().(*net.TCPAddr).AddrPort() {
		t.Fatalf("original dst %v, local %v", ap, c.LocalAddr())
	}
}

func TestProxyRefuseECH(t *testing.T) {
	strict := netflix()
	strict.ECH = ECHDrop
	strict.MACs = map[string]bool{"aa:bb:cc:dd:ee:ff": true}
	open := Policy{ID: 2, Name: "ech", Set: match.MustCompile([]string{"cloudflare-ech.com"}), Mark: 0x20000}
	var mac atomic.Value
	mac.Store("aa:bb:cc:dd:ee:ff")
	h := newHarness(t, []Policy{strict, open}, func(h *harness) {
		h.p.neigh.dump = func() (map[netip.Addr]string, error) {
			return map[netip.Addr]string{netip.MustParseAddr("127.0.0.1"): mac.Load().(string)}, nil
		}
	})
	ext := []byte{0xfe, 0x0d, 0, 1, 0}
	echHello := buildHello(sniExt("cloudflare-ech.com"), ext)

	// The strict policy's device: refused, even though a later policy
	// would route the public name.
	if got, _ := h.send(t, echHello); len(got) != 0 {
		t.Fatalf("relayed %d bytes", len(got))
	}
	select {
	case m := <-h.marks:
		t.Fatalf("refused connection dialled upstream (mark %#x)", m)
	case <-time.After(100 * time.Millisecond):
	}
	// Without ECH the same device is routed as usual.
	if _, err := h.send(t, buildHello(sniExt("www.netflix.com"))); err != nil {
		t.Fatal(err)
	}
	if m := h.mark(t); m != 0x10000 {
		t.Fatalf("plain hello: mark %#x", m)
	}

	// Another device: the strict policy does not apply, ECH is routed.
	mac.Store("11:22:33:44:55:66")
	h.p.neigh.mu.Lock()
	h.p.neigh.fetched = time.Time{}
	h.p.neigh.mu.Unlock()
	if got, err := h.send(t, echHello); err != nil || !bytes.Equal(got, echHello) {
		t.Fatalf("relay: %v", err)
	}
	if m := h.mark(t); m != 0x20000 {
		t.Fatalf("other device: mark %#x", m)
	}
	if st := h.p.Stats(); st.ECH != 2 || st.ECHRefused != 1 {
		t.Fatalf("stats %+v", st)
	}
}

// ech: passthrough leaves ECH connections alone: the policy's rules,
// drop: rules included, are not applied to them, while a later policy that
// relays ECH can still route them by the public name.
func TestProxyPassthroughECH(t *testing.T) {
	pass := Policy{ID: 1, Name: "pass", ECH: ECHPassthrough, Mark: 0x10000,
		Set: match.MustCompile([]string{"cloudflare-ech.com", "drop:ech.example.net", "netflix.com"})}
	h := newHarness(t, []Policy{pass})
	ext := []byte{0xfe, 0x0d, 0, 1, 0}
	for _, outer := range []string{"cloudflare-ech.com", "ech.example.net"} {
		hello := buildHello(sniExt(outer), ext)
		if got, err := h.send(t, hello); err != nil || !bytes.Equal(got, hello) {
			t.Fatalf("%s: not relayed: %v", outer, err)
		}
		if m := h.mark(t); m != 0 {
			t.Fatalf("%s: routed by a passthrough policy (mark %#x)", outer, m)
		}
	}
	// Plain TLS is still routed and blocked by the policy as usual.
	if _, err := h.send(t, buildHello(sniExt("www.netflix.com"))); err != nil {
		t.Fatal(err)
	}
	if m := h.mark(t); m != 0x10000 {
		t.Fatalf("plain hello: mark %#x", m)
	}
	if st := h.p.Stats(); st.ECH != 2 || st.ECHPassed != 2 || st.Dropped != 0 || st.ECHRefused != 0 {
		t.Fatalf("stats %+v", st)
	}

	// Policy order decides: passthrough first stops a later relay policy;
	// a relay policy first whose rules match takes it.
	relay := Policy{ID: 2, Name: "relay", ECH: ECHRelay, Mark: 0x20000, Set: match.MustCompile([]string{"cloudflare-ech.com"})}
	hello := buildHello(sniExt("cloudflare-ech.com"), ext)
	for _, c := range []struct {
		pols   []Policy
		mark   uint32
		passed uint64
	}{{[]Policy{pass, relay}, 0, 1}, {[]Policy{relay, pass}, 0x20000, 0}} {
		h2 := newHarness(t, c.pols)
		if _, err := h2.send(t, hello); err != nil {
			t.Fatal(err)
		}
		if m := h2.mark(t); m != c.mark {
			t.Fatalf("%s first: mark %#x, want %#x", c.pols[0].Name, m, c.mark)
		}
		if st := h2.p.Stats(); st.ECHPassed != c.passed {
			t.Fatalf("%s first: stats %+v", c.pols[0].Name, st)
		}
	}
	// A relay policy whose rules do not match passes it on to the next.
	other := Policy{ID: 3, Name: "other", ECH: ECHRelay, Mark: 0x30000, Set: match.MustCompile([]string{"example.org"})}
	h3 := newHarness(t, []Policy{other, pass})
	if _, err := h3.send(t, hello); err != nil {
		t.Fatal(err)
	}
	if m := h3.mark(t); m != 0 {
		t.Fatalf("unmatched relay then passthrough: mark %#x", m)
	}
	if st := h3.p.Stats(); st.ECHPassed != 1 {
		t.Fatalf("stats %+v", st)
	}
}

// ech: route sends every ECH connection through the policy's tunnel,
// whatever the public name, without learning the shared CDN address. Its
// rules for the public name, and policies before it, still come first.
func TestProxyRouteECH(t *testing.T) {
	route := netflix()
	route.ECH = ECHRoute
	route.Set = match.MustCompile([]string{"netflix.com", "drop:blocked-ech.example"})
	h := newHarness(t, []Policy{route})
	ext := []byte{0xfe, 0x0d, 0, 1, 0}
	for _, outer := range []string{"cloudflare-ech.com", "public.example.org"} {
		hello := buildHello(sniExt(outer), ext)
		if got, err := h.send(t, hello); err != nil || !bytes.Equal(got, hello) {
			t.Fatalf("%s: not relayed: %v", outer, err)
		}
		if m := h.mark(t); m != 0x10000 {
			t.Fatalf("%s: not routed by the route policy (mark %#x)", outer, m)
		}
	}
	if s := h.sets.get("SNK_1_d4"); len(s) != 0 {
		t.Fatalf("shared ECH destination learned: %v", s)
	}
	if s := h.sets.get("SNK_1_s4"); len(s) != 0 {
		t.Fatalf("ECH connection opened a session window: %v", s)
	}
	// A drop: rule for the public name still applies.
	if got, _ := h.send(t, buildHello(sniExt("blocked-ech.example"), ext)); len(got) != 0 {
		t.Fatalf("dropped public name relayed %d bytes", len(got))
	}
	// Plain TLS is matched by the rules as usual: unmatched goes via WAN.
	if _, err := h.send(t, buildHello(sniExt("example.org"))); err != nil {
		t.Fatal(err)
	}
	if m := h.mark(t); m != 0 {
		t.Fatalf("plain hello routed (mark %#x)", m)
	}
	if st := h.p.Stats(); st.ECH != 3 || st.ECHRouted != 2 || st.Dropped != 1 || st.ECHPassed != 0 {
		t.Fatalf("stats %+v", st)
	}

	// An earlier relay policy whose rules match the public name takes it;
	// other ECH connections fall to the route policy, which a later
	// passthrough policy does not affect.
	relay := Policy{ID: 2, Name: "relay", ECH: ECHRelay, Mark: 0x20000, Set: match.MustCompile([]string{"cloudflare-ech.com"})}
	pass := Policy{ID: 3, Name: "pass", ECH: ECHPassthrough, Mark: 0x30000, Set: match.MustCompile([]string{"example.org"})}
	h2 := newHarness(t, []Policy{relay, route, pass})
	for outer, want := range map[string]uint32{"cloudflare-ech.com": 0x20000, "public.example.org": 0x10000} {
		if _, err := h2.send(t, buildHello(sniExt(outer), ext)); err != nil {
			t.Fatal(err)
		}
		if m := h2.mark(t); m != want {
			t.Fatalf("%s: mark %#x, want %#x", outer, m, want)
		}
	}
	if st := h2.p.Stats(); st.ECHRouted != 1 || st.ECHPassed != 0 {
		t.Fatalf("stats %+v", st)
	}

	// Between route, drop and passthrough, the first policy decides.
	drop := Policy{ID: 4, Name: "drop", ECH: ECHDrop, Mark: 0x40000, Set: match.MustCompile([]string{"x.example"})}
	hello := buildHello(sniExt("cloudflare-ech.com"), ext)
	h3 := newHarness(t, []Policy{route, drop})
	if _, err := h3.send(t, hello); err != nil {
		t.Fatal(err)
	}
	if m := h3.mark(t); m != 0x10000 {
		t.Fatalf("route before drop: mark %#x", m)
	}
	if st := h3.p.Stats(); st.ECHRefused != 0 || st.ECHRouted != 1 {
		t.Fatalf("route before drop: stats %+v", st)
	}
	h4 := newHarness(t, []Policy{drop, route})
	if got, _ := h4.send(t, hello); len(got) != 0 {
		t.Fatalf("drop before route: relayed %d bytes", len(got))
	}
	if st := h4.p.Stats(); st.ECHRefused != 1 || st.ECHRouted != 0 {
		t.Fatalf("drop before route: stats %+v", st)
	}
	h5 := newHarness(t, []Policy{pass, route})
	if _, err := h5.send(t, hello); err != nil {
		t.Fatal(err)
	}
	if m := h5.mark(t); m != 0 {
		t.Fatalf("passthrough before route: mark %#x", m)
	}
	if st := h5.p.Stats(); st.ECHPassed != 1 || st.ECHRouted != 0 {
		t.Fatalf("passthrough before route: stats %+v", st)
	}
}

// A connection matching a session: rule is routed through the policy and
// starts a session for its client; its destination is not learned into
// the policy's set.
func TestProxySessionRule(t *testing.T) {
	var mu sync.Mutex
	var got []string
	pol := Policy{ID: 1, Name: "p", Set: match.MustCompile([]string{"netflix.com", "session:**.akamaized.net"}), Mark: 0x10000, Set4: "SNK_1_d4",
		Session: func(client, dst netip.Addr, rule, name string, _ match.Opts) error {
			mu.Lock()
			defer mu.Unlock()
			got = append(got, client.String()+" "+dst.String()+" "+rule+" "+name)
			return nil
		}}
	h := newHarness(t, []Policy{pol})
	if _, err := h.send(t, buildHello(sniExt("a1.akamaized.net"))); err != nil {
		t.Fatal(err)
	}
	if m := h.mark(t); m != 0x10000 {
		t.Fatalf("session connection not routed through the policy (mark %#x)", m)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0] != "127.0.0.1 127.0.0.1 session:**.akamaized.net a1.akamaized.net" {
		t.Fatalf("sessions %q", got)
	}
	if l := h.sets.get("SNK_1_d4"); len(l) != 0 {
		t.Fatalf("session destination learned into the set: %v", l)
	}
}

// An IPv6 connection redirected to the proxy whose policy blocks IPv6 (e.g.
// an IPv4-only WireGuard tunnel) cannot dial the IPv6 destination (its policy
// table is unreachable) and must not reset after SYN-ACK (which breaks Happy
// Eyeballs with PR_CONNECT_RESET_ERROR). Instead, the server name is resolved
// to IPv4 and dialled over IPv4 with the policy's mark.
func TestProxyIPv6V6BlockDialsIPv4(t *testing.T) {
	pol := netflix()
	pol.V6Block = true
	pol.Set6 = "SNK_1_d6"
	pol.ECH = ECHRoute

	var dialled []string
	var mu sync.Mutex
	var upPort uint16
	h := newHarness(t, []Policy{pol}, func(h *harness) {
		upAddr := h.up.Addr().(*net.TCPAddr).AddrPort()
		upPort = upAddr.Port()
		v6Dst := netip.AddrPortFrom(netip.MustParseAddr("2606:4700::6810:1"), upPort)
		h.p.origDst = func(*net.TCPConn) (netip.AddrPort, error) { return v6Dst, nil }
		h.p.lookupV4 = func(_ context.Context, _ Policy, name string) ([]netip.Addr, error) {
			if name == "multi.netflix.com" {
				return []netip.Addr{netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("203.0.113.7")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
		}
		h.p.dial = func(ctx context.Context, mark uint32, addr string) (net.Conn, error) {
			mu.Lock()
			dialled = append(dialled, addr)
			mu.Unlock()
			h.marks <- mark
			if strings.HasPrefix(addr, "[") && mark != 0 {
				return nil, errors.New("network is unreachable")
			}
			if strings.HasPrefix(addr, "198.51.100.1:") {
				return nil, errors.New("connection timeout")
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", upAddr.String())
		}
	})

	// Plain SNI over IPv6: dials resolved IPv4 with policy mark, learns IPv6
	// (so future connections reject on SYN) and IPv4 (so IPv4 takes kernel path).
	hello := buildHello(sniExt("www.netflix.com"))
	got, err := h.send(t, append(hello, "ok"...))
	if err != nil || !bytes.Equal(got, append(hello, "ok"...)) {
		t.Fatalf("v6 block relay: %v, got %q", err, got)
	}
	if m := h.mark(t); m != 0x10000 {
		t.Fatalf("mark %#x, want 0x10000", m)
	}
	if s := h.sets.get("SNK_1_d6"); len(s) != 1 || s[0] != "2606:4700::6810:1" {
		t.Fatalf("IPv6 destination not learned into Set6: %v", s)
	}
	if s := h.sets.get("SNK_1_d4"); len(s) != 1 || s[0] != "203.0.113.7" {
		t.Fatalf("resolved IPv4 destination not learned into Set4: %v", s)
	}

	// Multiple A records: falls back to the second IPv4 when the first fails.
	if _, err := h.send(t, buildHello(sniExt("multi.netflix.com"))); err != nil {
		t.Fatalf("multi A fallback: %v", err)
	}
	_ = h.mark(t)
	_ = h.mark(t)

	// ECH with ech: route over IPv6: dials resolved IPv4 of outer name with
	// policy mark, without learning the shared CDN IPv6 or IPv4 addresses.
	h.sets = &fakeSets{}
	h.p.Sets = h.sets
	echHello := buildHello(sniExt("cloudflare-ech.com"), []byte{0xfe, 0x0d, 0, 1, 0})
	got, err = h.send(t, echHello)
	if err != nil || !bytes.Equal(got, echHello) {
		t.Fatalf("ech route v6 block relay: %v", err)
	}
	if m := h.mark(t); m != 0x10000 {
		t.Fatalf("ech route mark %#x, want 0x10000", m)
	}
	if len(h.sets.get("SNK_1_d6")) != 0 || len(h.sets.get("SNK_1_d4")) != 0 {
		t.Fatalf("shared ECH CDN addresses learned: v6=%v v4=%v", h.sets.get("SNK_1_d6"), h.sets.get("SNK_1_d4"))
	}
	mu.Lock()
	defer mu.Unlock()
	for _, a := range dialled {
		if strings.HasPrefix(a, "[") {
			t.Fatalf("dialled unreachable IPv6 upstream %s", a)
		}
	}
}

// A tunnel that should carry IPv6 but does not (an IPv6 address configured
// for a provider that routes IPv4 only): the client's connection to the
// proxy is open already, so it cannot fall back by itself. The proxy tries
// IPv4 by name instead of resetting it.
func TestProxyIPv6RouteFallsBackToIPv4(t *testing.T) {
	pol := netflix()
	pol.Set6 = "SNK_1_d6"
	var dialled []string
	var mu sync.Mutex
	h := newHarness(t, []Policy{pol}, func(h *harness) {
		upAddr := h.up.Addr().(*net.TCPAddr).AddrPort()
		v6Dst := netip.AddrPortFrom(netip.MustParseAddr("2606:4700::6810:1"), upAddr.Port())
		h.p.origDst = func(*net.TCPConn) (netip.AddrPort, error) { return v6Dst, nil }
		h.p.lookupV4 = func(context.Context, Policy, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
		}
		h.p.dial = func(ctx context.Context, mark uint32, addr string) (net.Conn, error) {
			mu.Lock()
			dialled = append(dialled, addr)
			mu.Unlock()
			if strings.HasPrefix(addr, "[") {
				return nil, errors.New("i/o timeout")
			}
			h.marks <- mark
			var d net.Dialer
			return d.DialContext(ctx, "tcp", upAddr.String())
		}
	})
	hello := buildHello(sniExt("www.netflix.com"))
	got, err := h.send(t, append(hello, "ok"...))
	if err != nil || !bytes.Equal(got, append(hello, "ok"...)) {
		t.Fatalf("relay after IPv6 failure: %v, got %q", err, got)
	}
	if m := h.mark(t); m != 0x10000 {
		t.Fatalf("mark %#x, want 0x10000", m)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(dialled) != 2 || !strings.HasPrefix(dialled[0], "[2606:4700::6810:1]") || !strings.HasPrefix(dialled[1], "203.0.113.7:") {
		t.Fatalf("dialled %v, want IPv6 then IPv4", dialled)
	}
	if st := h.p.Stats(); st.Errors != 0 {
		t.Fatalf("stats %+v", st)
	}
}

// A V6Off policy enforces drop: rules on IPv6 but leaves routing to later
// policies or WAN unmarked.
func TestProxyIPv6V6OffLeavesIPv6Alone(t *testing.T) {
	v6Off := netflix()
	v6Off.V6Off = true
	v6Off.Set6 = ""
	v6Off.ECH = ECHRoute

	h := newHarness(t, []Policy{v6Off}, func(h *harness) {
		upAddr := h.up.Addr().(*net.TCPAddr).AddrPort()
		v6Dst := netip.AddrPortFrom(netip.MustParseAddr("2606:4700::2"), upAddr.Port())
		h.p.origDst = func(*net.TCPConn) (netip.AddrPort, error) { return v6Dst, nil }
		h.p.dial = func(ctx context.Context, mark uint32, _ string) (net.Conn, error) {
			h.marks <- mark
			var d net.Dialer
			return d.DialContext(ctx, "tcp", upAddr.String())
		}
	})
	for _, payload := range [][]byte{
		buildHello(sniExt("www.netflix.com")),
		buildHello(sniExt("cloudflare-ech.com"), []byte{0xfe, 0x0d, 0, 1, 0}),
	} {
		if _, err := h.send(t, payload); err != nil {
			t.Fatal(err)
		}
		if m := h.mark(t); m != 0 {
			t.Fatalf("V6Off policy marked IPv6 connection: %#x", m)
		}
	}
	// drop: rules still apply on IPv6.
	if got, _ := h.send(t, buildHello(sniExt("ads.netflix.com"))); len(got) != 0 {
		t.Fatalf("V6Off policy failed to block drop: rule on IPv6")
	}
}

func TestResolveV4AndCache(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	var queries atomic.Int32
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			queries.Add(1)
			var q dnsmessage.Message
			_ = q.Unpack(buf[:n])
			qn := q.Questions[0].Name
			resp := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: q.ID, Response: true, RCode: dnsmessage.RCodeSuccess},
				Questions: q.Questions,
				Answers: []dnsmessage.Resource{
					// Loopback is filtered out; public IPv4 is kept.
					{Header: dnsmessage.ResourceHeader{Name: qn, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}}},
					{Header: dnsmessage.ResourceHeader{Name: qn, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{203, 0, 113, 99}}},
				},
			}
			out, _ := resp.Pack()
			_, _ = pc.WriteTo(out, addr)
		}
	}()
	ep := pc.LocalAddr().String()
	pol := Policy{ID: 1, Name: "nf", V6Block: true, DNSForwarder: func() string { return ep }}
	var p Proxy
	addrs, err := p.resolveV4(context.Background(), pol, "www.netflix.com")
	if err != nil || len(addrs) != 1 || addrs[0].String() != "203.0.113.99" {
		t.Fatalf("resolveV4: %v %v", addrs, err)
	}
	// Second call hits the cache without querying upstream again.
	addrs2, err := p.resolveV4(context.Background(), pol, "www.netflix.com")
	if err != nil || len(addrs2) != 1 || addrs2[0].String() != "203.0.113.99" || queries.Load() != 1 {
		t.Fatalf("cache: %v %v queries=%d", addrs2, err, queries.Load())
	}
}

// A relayed connection counts as open for its policy until it ends: the
// idle disconnect reads this, since the connection has no conntrack mark.
func TestProxyCountsOpenConnections(t *testing.T) {
	h := newHarness(t, []Policy{netflix()})
	c, err := net.Dial("tcp4", h.p.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	hello := buildHello(sniExt("www.netflix.com"))
	if _, err := c.Write(hello); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(c, make([]byte, len(hello))); err != nil {
		t.Fatal(err) // echoed: the relay runs
	}
	if n := h.p.Stats().OpenByPolicy[1]; n != 1 {
		t.Fatalf("open connections of policy 1 = %d, want 1", n)
	}
	c.Close()
	for end := time.Now().Add(3 * time.Second); len(h.p.Stats().OpenByPolicy) > 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("still counted after closing: %v", h.p.Stats().OpenByPolicy)
		}
	}

	// A connection that is not routed by a policy is not counted.
	c2, err := net.Dial("tcp4", h.p.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	other := buildHello(sniExt("example.org"))
	_, _ = c2.Write(other)
	_ = c2.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(c2, make([]byte, len(other))); err != nil {
		t.Fatal(err)
	}
	if n := len(h.p.Stats().OpenByPolicy); n != 0 {
		t.Fatalf("WAN connection counted: %v", h.p.Stats().OpenByPolicy)
	}
}
