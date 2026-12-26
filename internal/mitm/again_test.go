package mitm

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	shared "github.com/irisariuan/snake-core/shared/inspect"

	"github.com/irisariuan/snake/internal/inspect"
)

// A request that a person sends again goes to the same site and address, the
// way route says, with the site's certificate checked.
func TestSendAgain(t *testing.T) {
	keys := newSite(t) // for its certificate alone
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_, _ = io.WriteString(w, r.Method+" "+r.Host+" "+r.Header.Get("X-A")+" "+string(b))
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{Certificates: keys.cfg.Certificates}
	srv.StartTLS()
	defer srv.Close()
	m := newProxy(t, keys)
	cfg := *m.cfg.Load()
	cfg.Plain = true
	if err := m.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	m.Hub().SetContent(true)
	defer m.Hub().Subscribe().Close()

	o := inspect.Options{Hub: m.Hub(), Host: secretName, Proto: "h2"}
	(*inspect.Set)(nil).Describe(&o, netip.MustParseAddr("192.168.52.9"), "aa:bb:cc:00:00:01", netip.MustParseAddr("203.0.113.5"))
	o.Way = went{policy: 3, content: 5}
	x := shared.Begin(o)
	req, _ := http.NewRequest("GET", "https://"+secretName+"/a", nil)
	x.Request(req, secretName)
	x.Finish(nil)
	d, err := m.Hub().Draft(m.Hub().Has(nil)[0])
	if err != nil {
		t.Fatal(err)
	}
	if policy, content, ok := m.Took(d.From, nil); policy != 3 || content != 5 || !ok {
		t.Errorf("the rules of policies %d and %d, %v", policy, content, ok)
	}
	done := make(chan struct{}, 1)
	var client netip.Addr
	var mac string
	var dst netip.AddrPort
	var no error
	route := func(c netip.Addr, m string, to netip.AddrPort, name string) (Route, error) {
		if client, dst, mac = c, to, m; no != nil {
			return Route{}, no
		}
		return Route{DNS: (&front{}).dns(t), Done: func() { done <- struct{}{} }, Dial: func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
		}}, nil
	}
	send := func(d inspect.Draft) inspect.Event {
		t.Helper()
		id, err := m.Send(d, route)
		if err != nil {
			t.Fatal(err)
		}
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
			if ev, _ := m.Hub().Event(id); ev.Done {
				return ev
			}
		}
		t.Fatal("no answer")
		return inspect.Event{}
	}
	d.Method, d.Body, d.Headers = "POST", "hi", []string{"x-a: 1", "content-type: text/plain"}
	if ev := send(d); ev.RespBody != "POST "+secretName+" 1 hi" || !ev.Again || ev.Client != "192.168.52.9" || ev.Error != "" {
		t.Errorf("%+v", ev)
	}
	if client.String() != "192.168.52.9" || mac != "aa:bb:cc:00:00:01" || dst.String() != "203.0.113.5:443" {
		t.Errorf("%s to %s", client, dst)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("the way is never given back")
	}
	no = errors.New(`the policy "Work" blocks this site`)
	if ev := send(d); ev.Error != no.Error() {
		t.Errorf("%+v", ev)
	}

	other := d
	other.URL = "https://else.example/"
	if _, err := m.Send(other, route); !errors.Is(err, errOtherSite) {
		t.Error(err)
	}
	other.URL = " https://else.example/"
	if _, err := m.Send(other, route); !errors.Is(err, errOtherSite) {
		t.Error(err)
	}
	other.URL = "https://" + secretName + ":8443/"
	if _, err := m.Send(other, route); !errors.Is(err, errOtherSite) {
		t.Error(err)
	}
	// The helper device made it.
	m.Hub().Remote(inspect.Event{ID: 5, Client: "192.168.52.9", Host: secretName, Method: "GET", Path: "/"})
	for _, id := range m.Hub().Has(nil) {
		ev, _ := m.Hub().Event(id)
		if ev.ID == d.From || ev.Again {
			continue
		}
		_, _ = m.Hub().Draft(ev.ID) // remembers whose it is
		if _, err := m.Send(inspect.Draft{Method: "GET", URL: "https://" + secretName + "/", From: ev.ID}, route); err == nil || !strings.Contains(err.Error(), "helper") {
			t.Error(err)
		}
	}
	if err := m.Configure(Config{}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Send(d, route); err == nil {
		t.Error("sent while interception is off")
	}
}

// A request that waited goes by the policies of now, or not at all. The
// connection counts for the policy until it is closed.
func TestLater(t *testing.T) {
	policy, dials, open := 7, 0, 0
	var no, failed error
	r := Request{Taker: 7, Later: func() (Route, error) {
		if no != nil {
			return Route{}, no
		}
		open++
		return Route{Policy: policy, Done: func() { open-- }, Dial: func(context.Context) (net.Conn, error) {
			dials++
			c, _ := net.Pipe()
			return c, failed
		}}, nil
	}}
	c, _, err := r.later(t.Context())
	if err != nil || dials != 1 || open != 1 {
		t.Fatalf("%v, %d dials, %d counted", err, dials, open)
	}
	_ = c.Close()
	_ = c.Close()
	if open != 0 {
		t.Errorf("%d counted", open)
	}
	policy = 0
	if _, _, err := r.later(t.Context()); !errors.Is(err, errOtherWay) || dials != 1 {
		t.Errorf("another way: %v, %d dials", err, dials)
	}
	policy, failed = 7, errors.New("no route")
	if _, _, err := r.later(t.Context()); !errors.Is(err, failed) {
		t.Error(err)
	}
	no = errors.New("blocked")
	if _, _, err := r.later(t.Context()); !errors.Is(err, no) || dials != 2 {
		t.Errorf("blocked: %v, %d dials", err, dials)
	}
	if open != 0 {
		t.Errorf("%d still counted", open)
	}
}

// One that a rewrite: line led to another site goes there again, the way that
// the connection gave, also when that one is sent once more.
func TestSendAgainToOther(t *testing.T) {
	keys := newSite(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, r.Host) }))
	srv.TLS = &tls.Config{Certificates: keys.cfg.Certificates}
	srv.StartTLS()
	defer srv.Close()
	m := newProxy(t, keys)
	cfg := *m.cfg.Load()
	cfg.Plain = true
	if err := m.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	m.Hub().SetContent(true)
	defer m.Hub().Subscribe().Close()
	asked := make(chan string, 9)
	o := inspect.Options{Hub: m.Hub(), Host: "first.example", Proto: "h2"}
	(*inspect.Set)(nil).Describe(&o, netip.MustParseAddr("192.168.52.9"), "aa:bb:cc:00:00:01", netip.MustParseAddr("203.0.113.5"))
	o.Way = wentOther{to: secretName, other: func(site string) Other {
		return Other{DNS: func() (DNS, error) { return (&front{}).dns(t), nil }, Dial: func(ctx context.Context) (net.Conn, error) {
			asked <- site
			return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
		}}
	}}
	x := shared.Begin(o)
	req, _ := http.NewRequest("GET", "https://first.example/a", nil)
	x.Request(req, "first.example")
	x.Finish(nil)
	id := m.Hub().Has(nil)[0]
	never := func(netip.Addr, string, netip.AddrPort, string) (Route, error) {
		t.Error("asked for a way to the first site")
		return Route{}, errOtherSite
	}
	for range 2 {
		d, err := m.Hub().Draft(id)
		if err != nil {
			t.Fatal(err)
		}
		d.URL = "https://" + secretName + "/b"
		if id, err = m.Send(d, never); err != nil {
			t.Fatal(err)
		}
		ev, _ := m.Hub().Event(id)
		for end := time.Now().Add(5 * time.Second); !ev.Done && time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
			ev, _ = m.Hub().Event(id)
		}
		if ev.RespBody != secretName || ev.Client != "192.168.52.9" || <-asked != secretName {
			t.Errorf("%+v", ev)
		}
		if _, _, ok := m.Took(id, nil); ok {
			t.Error("a person's request has no list")
		}
		d.URL = "https://else.example/"
		if _, err := m.Send(d, never); !errors.Is(err, errOtherSite) {
			t.Error(err)
		}
	}
}
