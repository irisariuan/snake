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
	m.Hub = inspect.NewHub()
	cfg := *m.cfg.Load()
	cfg.Plain = true
	if err := m.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	m.ech.Put(secretName, nil, time.Hour, time.Now())
	m.Hub.SetContent(true)
	defer m.Hub.Subscribe().Close()

	x := inspect.Begin(nil, m.Hub, netip.MustParseAddr("192.168.52.9"), "aa:bb:cc:00:00:01", netip.MustParseAddr("203.0.113.5"), secretName, "h2")
	req, _ := http.NewRequest("GET", "https://"+secretName+"/a", nil)
	x.Request(req, secretName)
	x.Finish(nil)
	d, err := m.Hub.Draft(m.Hub.Whole(nil)[0].ID)
	if err != nil {
		t.Fatal(err)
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
		return Route{Done: func() { done <- struct{}{} }, Dial: func(ctx context.Context) (net.Conn, error) {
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
			if evs := m.Hub.Whole([]uint64{id}); len(evs) == 1 && evs[0].Done {
				return evs[0]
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
	m.Hub.Remote(inspect.Event{ID: 5, Client: "192.168.52.9", Host: secretName, Method: "GET", Path: "/"})
	for _, ev := range m.Hub.Whole(nil) {
		if ev.ID == d.From || ev.Again {
			continue
		}
		_, _ = m.Hub.Draft(ev.ID) // remembers whose it is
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

// A request that waited goes by the policies of now, or not at all.
func TestReopen(t *testing.T) {
	s := newSite(t)
	m := newProxy(t, s)
	cfg := *m.cfg.Load()
	cfg.Plain = true
	if err := m.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	m.ech.Put(secretName, nil, time.Hour, time.Now())
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{Certificates: s.cfg.Certificates}
	srv.StartTLS()
	defer srv.Close()
	policy, dials, open := 7, 0, 0
	var no error
	r := Request{Name: secretName, Policy: 7, Later: func() (Route, error) {
		if no != nil {
			return Route{}, no
		}
		open++
		return Route{Policy: policy, Done: func() { open-- }, Dial: func(ctx context.Context) (net.Conn, error) {
			dials++
			return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
		}}, nil
	}}
	c, err := m.reopen(t.Context(), r, []string{"http/1.1"})
	if err != nil || dials != 1 {
		t.Fatalf("%v, %d dials", err, dials)
	}
	_ = c.Close()
	policy = 0
	if _, err := m.reopen(t.Context(), r, nil); !errors.Is(err, errOtherWay) || dials != 1 {
		t.Errorf("another way: %v, %d dials", err, dials)
	}
	no = errors.New("blocked")
	if _, err := m.reopen(t.Context(), r, nil); !errors.Is(err, no) || dials != 1 {
		t.Errorf("blocked: %v, %d dials", err, dials)
	}
	if open != 0 {
		t.Errorf("%d still counted", open)
	}
}
