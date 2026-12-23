package snakey

import (
	"context"
	"net"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/snakeyconf"
	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/pass"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// passWorld is a router with one connected snakey tunnel whose server's
// pass service is an httptest server (every dial goes there).
func passWorld(t *testing.T, may bool) (*Manager, *pass.Book) {
	t.Helper()
	book := pass.NewBook(pass.Config{Networks: []netip.Prefix{netip.MustParsePrefix("10.98.0.1/24")}})
	me := auth.Device{Name: "router", Pin: "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
	params := tunnel.Params{
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.98.0.2/32")},
		Routes:    []netip.Prefix{netip.MustParsePrefix("10.98.0.0/24")},
		DNS:       []netip.Addr{netip.MustParseAddr("10.98.0.1")},
	}
	srv := httptest.NewServer(pass.Handler(book, func(netip.Addr) (auth.Device, tunnel.Params, bool, bool) {
		return me, params, may, true
	}, nil))
	t.Cleanup(srv.Close)
	target := srv.Listener.Addr().String()
	m := &Manager{DialVia: func(name string) func(ctx context.Context, network, addr string) (net.Conn, error) {
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			if name != "skx1" || !strings.HasPrefix(addr, "10.98.0.1:") {
				t.Errorf("dialled %s via %s", addr, name)
			}
			var d net.Dialer
			return d.DialContext(ctx, network, target)
		}
	}}
	knock, _ := auth.NewKnockKey()
	conf := &Conf{snakeyconf.Conf{Name: "home", ServerPin: me.Pin, QUIC: &snakeyconf.QUIC{Addr: "far.example:443", KnockKey: knock.String()}, Mamba: &snakeyconf.Mamba{Addr: "far.example:7443", ServerKey: "c2VydmVyLWtleS1zZXJ2ZXIta2V5LXNlcnZlci1rZXk="}}}
	c := &client{name: "skx1", conf: conf, params: params}
	c.st.Up = true
	m.run = map[string]*client{"skx1": c}
	return m, book
}

func TestIssueHeartbeatRenew(t *testing.T) {
	m, book := passWorld(t, true)
	ctx := context.Background()
	_, _, guestPin, _ := auth.GenerateIdentity("phone")
	ans, err := m.IssuePass(ctx, "skx1", PassRequest{Name: "phone", Pin: guestPin})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := pass.ParseToken(ans.Token)
	if err != nil {
		t.Fatal(err)
	}
	if tok.ID != ans.ID || tok.QUICAddr != "far.example:443" || tok.Issuer != "home" || ans.HeartbeatSeconds != 20 || ans.TimeoutSeconds != 120 {
		t.Fatalf("answer %+v token %+v", ans, tok)
	}
	if _, ok := book.Device(guestPin); !ok {
		t.Fatal("server has no pass for the guest")
	}
	if alive := m.Heartbeat([]string{ans.ID, "nope"}); len(alive) != 1 {
		t.Fatalf("heartbeat %v", alive)
	}
	// The token tells the app the server's grace time.
	if tok.Grace != int(pass.DefaultGrace/time.Second) {
		t.Errorf("token grace %d s, want the server's %v", tok.Grace, pass.DefaultGrace)
	}
	// A round with a recent heartbeat renews; the pass stays.
	m.renewOnce(m.desk(), time.Now())
	if m.PassCount() != 1 {
		t.Fatal("renewed pass dropped")
	}
	// No heartbeat for over 2 minutes: the router cancels at the server.
	m.renewOnce(m.desk(), time.Now().Add(HeartbeatTimeout+time.Second))
	if m.PassCount() != 0 {
		t.Fatal("silent pass kept")
	}
	if _, ok := book.Device(guestPin); ok {
		t.Fatal("server still holds the cancelled pass")
	}
	if alive := m.Heartbeat([]string{ans.ID}); len(alive) != 0 {
		t.Fatal("heartbeat for a cancelled pass answered alive")
	}

	// A pass that ended at the server (the guest disconnected) is dropped
	// at the next renewal.
	ans, err = m.IssuePass(ctx, "skx1", PassRequest{Name: "phone", Pin: guestPin})
	if err != nil {
		t.Fatal(err)
	}
	book.Cancel("router", ans.ID)
	m.renewOnce(m.desk(), time.Now())
	if m.PassCount() != 0 {
		t.Fatal("pass ended at the server still held")
	}
	// CancelPass ends it at the server too.
	ans, _ = m.IssuePass(ctx, "skx1", PassRequest{Name: "phone", Pin: guestPin})
	m.CancelPass(ans.ID)
	if _, ok := book.Device(guestPin); ok || m.PassCount() != 0 {
		t.Fatal("CancelPass")
	}
}

func TestIssueRefused(t *testing.T) {
	m, _ := passWorld(t, false)
	_, _, guestPin, _ := auth.GenerateIdentity("phone")
	_, err := m.IssuePass(context.Background(), "skx1", PassRequest{Pin: guestPin})
	if err == nil || !strings.Contains(err.Error(), "may not issue") || !strings.Contains(err.Error(), "snakey device passes") {
		t.Fatalf("err %v", err)
	}
	if _, err := m.IssuePass(context.Background(), "skx9", PassRequest{Pin: guestPin}); err == nil {
		t.Fatal("pass through a tunnel that is not running")
	}
	m.DialVia = nil
	if _, err := m.IssuePass(context.Background(), "skx1", PassRequest{Pin: guestPin}); err == nil {
		t.Fatal("pass without DialVia")
	}
}

// Held passes are checked again at each renewal: a policy that no longer
// allows passes ends them, a pass whose renewals failed for a whole lease
// is dropped, and one device may hold only a few.
func TestPassConditions(t *testing.T) {
	m, book := passWorld(t, true)
	ctx := context.Background()
	allowed := true
	m.PassStillOK = func(policy int, tunnel string) bool { return allowed && policy == 2 && tunnel == "skx1" }
	from := netip.MustParseAddr("192.168.50.20")
	newPin := func() string { _, _, p, _ := auth.GenerateIdentity("phone"); return p }

	pin := newPin()
	ans, err := m.IssuePass(ctx, "skx1", PassRequest{Pin: pin, Policy: 2, From: from})
	if err != nil {
		t.Fatal(err)
	}
	m.renewOnce(m.desk(), time.Now())
	if m.PassCount() != 1 {
		t.Fatal("allowed pass dropped")
	}
	allowed = false
	m.renewOnce(m.desk(), time.Now())
	if _, ok := book.Device(pin); ok || m.PassCount() != 0 {
		t.Fatal("pass kept after its policy stopped allowing it")
	}
	if alive := m.Heartbeat([]string{ans.ID}); len(alive) != 0 {
		t.Fatal("heartbeat answered alive")
	}
	allowed = true

	// Per device limit.
	for i := 0; i < maxPerSource; i++ {
		if _, err := m.IssuePass(ctx, "skx1", PassRequest{Pin: newPin(), Policy: 2, From: from}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.IssuePass(ctx, "skx1", PassRequest{Pin: newPin(), Policy: 2, From: from}); err == nil {
		t.Fatal("no per-device limit")
	}
	if _, err := m.IssuePass(ctx, "skx1", PassRequest{Pin: newPin(), Policy: 2, From: netip.MustParseAddr("192.168.50.21")}); err != nil {
		t.Fatalf("another device refused: %v", err)
	}

	// The server cannot be reached for a whole lease: dropped, even
	// with heartbeats.
	m.DialVia = func(string) func(ctx context.Context, network, addr string) (net.Conn, error) {
		return func(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed }
	}
	later := time.Now().Add(pass.DefaultLease + time.Second)
	d := m.desk()
	d.mu.Lock()
	for _, h := range d.passes {
		h.beat = later
	}
	d.mu.Unlock()
	m.renewOnce(d, time.Now())
	if m.PassCount() == 0 {
		t.Fatal("one failed renewal dropped the passes")
	}
	m.renewOnce(d, later)
	if m.PassCount() != 0 {
		t.Fatalf("%d passes kept after a lease of failed renewals", m.PassCount())
	}
	m.StopPasses()
}

func TestTokenCarriesCobra(t *testing.T) {
	_, _, pin, _ := auth.GenerateIdentity("far")
	key := "c2VydmVyLWtleS1zZXJ2ZXIta2V5LXNlcnZlci1rZXk="
	is := pass.Issued{ID: "0123456789abcdef", UseBy: time.Now().Add(time.Minute)}
	// Mamba and Cobra: Cobra shares the mamba block's server key.
	conf := &Conf{snakeyconf.Conf{Name: "home", ServerPin: pin, Mamba: &snakeyconf.Mamba{Addr: "far.example:7443", ServerKey: key}, Cobra: &snakeyconf.Cobra{Addr: "far.example:7443"}, Transports: []string{"mamba", "cobra"}}}
	tok, err := pass.ParseToken(tokenFor(conf, is).String())
	if err != nil {
		t.Fatal(err)
	}
	if tok.CobraAddr != "far.example:7443" || tok.MambaKey != key || strings.Join(tok.Order, ",") != "mamba,cobra" {
		t.Fatalf("token %+v", tok)
	}
	// Cobra alone: the key comes from the cobra block.
	conf = &Conf{snakeyconf.Conf{Name: "home", ServerPin: pin, Cobra: &snakeyconf.Cobra{Addr: "far.example:7443", ServerKey: key}}}
	if tok, err = pass.ParseToken(tokenFor(conf, is).String()); err != nil || tok.CobraAddr != "far.example:7443" || tok.MambaKey != key || tok.MambaAddr != "" {
		t.Fatalf("cobra only: %+v %v", tok, err)
	}
}

// A server whose tunnel address is also one of the router's own (both use
// the same network) cannot be reached: the router says so instead of
// dialling itself and timing out.
func TestIssuePassOwnAddress(t *testing.T) {
	m, _ := passWorld(t, true)
	m.IsLocal = func(a netip.Addr) bool { return a == netip.MustParseAddr("10.98.0.1") }
	dialled := false
	via := m.DialVia
	m.DialVia = func(name string) func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialled = true
		return via(name)
	}
	_, _, guestPin, _ := auth.GenerateIdentity("phone")
	_, err := m.IssuePass(context.Background(), "skx1", PassRequest{Name: "phone", Pin: guestPin})
	if err == nil || !strings.Contains(err.Error(), "10.98.0.1, is also one of this router's own addresses") {
		t.Fatalf("want the clash named, got %v", err)
	}
	if dialled {
		t.Error("the router dialled its own address")
	}
}
