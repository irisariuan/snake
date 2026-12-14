package snakey

import (
	"context"
	"net"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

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
	conf := &Conf{Name: "home", ServerPin: me.Pin, QUIC: &QUIC{Addr: "far.example:443", KnockKey: knock.String()}, Mamba: &Mamba{Addr: "far.example:7443", ServerKey: "c2VydmVyLWtleS1zZXJ2ZXIta2V5LXNlcnZlci1rZXk="}}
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
