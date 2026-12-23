package snakey

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/hop"
	"github.com/irisariuan/snakey-protocol/snakey/pass"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

const cPin = "sha256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA"

// farChain is a server B with a server C after it, and the address of B's
// pass service. mayB: C lets B hand out passes.
func farChain(t *testing.T, mayB bool) (atB string, bookC *pass.Book) {
	t.Helper()
	serve := func(s *pass.Service, name string, may bool) string {
		s.Who = func(netip.Addr) (auth.Device, tunnel.Params, bool, bool) {
			return auth.Device{Name: name, Pin: "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, tunnel.Params{Routes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}, may, true
		}
		srv := httptest.NewServer(s.Handler())
		t.Cleanup(srv.Close)
		return srv.Listener.Addr().String()
	}
	book := func(net string) *pass.Book {
		return pass.NewBook(pass.Config{Networks: []netip.Prefix{netip.MustParsePrefix(net)}})
	}
	bookC = book("10.97.0.1/24")
	atC := serve(&pass.Service{Book: bookC, Name: "c", Kind: "server"}, "server b", mayB)
	knock, _ := auth.NewKnockKey()
	b := &pass.Service{Book: book("10.98.0.1/24"), Name: "b", Kind: "server", Next: func(auth.Device) (*pass.Onward, error) {
		return &pass.Onward{Name: "next", Client: &pass.Client{Gateway: netip.MustParseAddr("10.97.0.1"), HTTP: dialTo(atC)},
			Token: pass.Token{ServerPin: cPin, QUICAddr: "c.example:443", KnockKey: knock.String()},
			Rule:  hop.Rule{Own: []netip.Prefix{netip.MustParsePrefix("10.98.0.0/24")}}}, nil
	}}
	return serve(b, "my router", true), bookC
}

func dialTo(addr string) *http.Client {
	return &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, addr)
	}}}
}

func chainWorld(t *testing.T, mayB bool) (*Manager, *pass.Book) {
	m, _ := passWorld(t, true)
	atB, bookC := farChain(t, mayB)
	m.DialVia = func(string) func(ctx context.Context, network, addr string) (net.Conn, error) {
		return func(ctx context.Context, network, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, network, atB)
		}
	}
	return m, bookC
}

// An app that asks for more hops gets a token for the last server, one that
// does not ask gets the tunnel's own.
func TestIssueForServerFurtherOn(t *testing.T) {
	ctx := t.Context()
	_, _, pin, _ := auth.GenerateIdentity("phone")
	m, bookC := chainWorld(t, true)
	ans, err := m.IssuePass(ctx, "skx1", PassRequest{Name: "phone", Pin: pin, Hops: 1000})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := pass.ParseToken(ans.Token)
	if err != nil || tok.ServerPin != cPin || len(tok.Through) != 1 || ans.End != pass.WhyLast {
		t.Fatalf("%v %+v %+v", err, tok, ans)
	}
	if _, ok := bookC.Device(pin); !ok {
		t.Error("the last server has no pass")
	}
	m.renewOnce(m.desk(), time.Now())
	if m.PassCount() != 1 {
		t.Error("the pass was not renewed")
	}
	m.CancelPass(ans.ID)

	if ans, err = m.IssuePass(ctx, "skx1", PassRequest{Name: "phone", Pin: pin}); err != nil {
		t.Fatal(err)
	}
	if tok, _ = pass.ParseToken(ans.Token); tok.QUICAddr != "far.example:443" || tok.Version != 1 {
		t.Errorf("an older app got %+v", tok)
	}

	// The last server refuses: the pass is for the one before it.
	m, _ = chainWorld(t, false)
	if ans, err = m.IssuePass(ctx, "skx1", PassRequest{Name: "phone", Pin: pin, Hops: 8}); err != nil {
		t.Fatal(err)
	}
	if tok, _ = pass.ParseToken(ans.Token); tok.QUICAddr != "far.example:443" || ans.End != pass.WhyRefused {
		t.Errorf("%+v %+v", tok, ans)
	}
}

func TestPath(t *testing.T) {
	m, _ := chainWorld(t, false)
	path, why := m.Path(t.Context(), "skx1")
	if why != "" || len(path) != 2 || path[0].Asker != "my router" || !path[0].Passes || path[1].Asker != "server b" || path[1].Passes || path[1].End != pass.WhyLast {
		t.Errorf("%q %+v", why, path)
	}
	if _, why := m.Path(t.Context(), "skx7"); why != pass.WhyDown {
		t.Errorf("a tunnel that does not run: %q", why)
	}
	m.IsLocal = func(netip.Addr) bool { return true }
	if _, why := m.Path(t.Context(), "skx1"); why != WhyClash {
		t.Errorf("the same network on both sides: %q", why)
	}
}

// This router is the hop in the middle: a device of its own server skips it
// and server B.
func TestRouterPassesOn(t *testing.T) {
	m, bookC := chainWorld(t, true)
	own := []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")}
	svc := &pass.Service{Book: pass.NewBook(pass.Config{Networks: []netip.Prefix{netip.MustParsePrefix("10.99.0.1/24")}}), Kind: "router",
		Who: func(netip.Addr) (auth.Device, tunnel.Params, bool, bool) {
			return auth.Device{Name: "laptop"}, tunnel.Params{}, true, true
		},
		Next: func(auth.Device) (*pass.Onward, error) { return m.Onward("skx1", own) }}
	srv := httptest.NewServer(svc.Handler())
	defer srv.Close()
	c := &pass.Client{Gateway: netip.MustParseAddr("10.99.0.1"), HTTP: dialTo(srv.Listener.Addr().String())}
	_, _, pin, _ := auth.GenerateIdentity("laptop")
	is, err := c.Issue(t.Context(), pass.Request{Name: "laptop", Pin: pin, Hops: 8, NotHere: true})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := pass.ParseToken(is.Token)
	if err != nil || tok.ServerPin != cPin || len(tok.Through) != 2 {
		t.Fatalf("%v %+v", err, tok)
	}
	if tok.Carries(netip.MustParseAddr("192.168.1.5")) || !tok.Carries(netip.MustParseAddr("1.1.1.1")) {
		t.Error("the home network must stay with the router, the internet not")
	}
	if _, ok := bookC.Device(pin); !ok {
		t.Error("the last server has no pass")
	}
	path, err := c.Path(t.Context(), 8)
	if err != nil || len(path) != 3 || path[0].Kind != "router" || pass.Reach(path) != 2 {
		t.Errorf("%v %+v", err, path)
	}
	m.run["skx1"].set(func(st *ClientStatus) { st.Up = false })
	if _, err := c.Issue(t.Context(), pass.Request{Pin: pin, Hops: 8, NotHere: true}); err == nil || strings.Contains(err.Error(), "token") {
		t.Errorf("without the tunnel: %v", err)
	}
}
