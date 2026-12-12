package mitm

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"

	"github.com/irisariuan/snake/internal/inspect"
)

// httpRelay relays an intercepted connection as HTTP instead of as bytes,
// so that content rules can match and edit the messages and the live
// viewer can show them. The device and the site speak the same protocol
// (the site's choice, mirrored to the device): HTTP/2 or HTTP/1.1.
//
// The messages are forwarded by net/http's reverse proxy: hop-by-hop
// headers are handled per connection, bodies are streamed and flushed as
// they arrive, trailers are kept, and an Upgrade (WebSocket over
// HTTP/1.1) is relayed as bytes after the handshake. The proxy does not
// offer WebSocket over HTTP/2, so browsers open it over HTTP/1.1.
type httpRelay struct {
	set    *inspect.Set
	hub    *inspect.Hub
	client netip.Addr
	dst    netip.Addr
	host   string
	proto  string
	up     http.RoundTripper
	reqs   atomic.Int64
}

// useHTTP reports whether a connection is relayed as HTTP.
func useHTTP(proto string, set *inspect.Set, hub *inspect.Hub) bool {
	if proto != "h2" && proto != "http/1.1" {
		return false
	}
	return set != nil || hub.Watching()
}

func (h *httpRelay) RoundTrip(req *http.Request) (*http.Response, error) {
	h.reqs.Add(1)
	x := inspect.Begin(h.set, h.hub, h.client, h.dst, h.host, h.proto)
	if x.Request(req, h.host) {
		x.Finish(nil)
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return blockedResponse(req), nil
	}
	resp, err := h.up.RoundTrip(req)
	if err != nil {
		if errors.Is(err, inspect.ErrBlocked) {
			x.Finish(nil)
			return blockedResponse(req), nil
		}
		x.Finish(err)
		return nil, err
	}
	if x.Response(resp, h.host) {
		_ = resp.Body.Close()
		return blockedResponse(req), nil
	}
	return resp, nil
}

// blockedResponse is what the device gets for a blocked message.
func blockedResponse(req *http.Request) *http.Response {
	const body = "Blocked by a content rule of this network's router (snake).\n"
	return &http.Response{StatusCode: http.StatusForbidden, Status: "403 Forbidden", Proto: req.Proto,
		ProtoMajor: req.ProtoMajor, ProtoMinor: req.ProtoMinor, Request: req, ContentLength: int64(len(body)),
		Header: http.Header{"Content-Type": {"text/plain; charset=utf-8"}, "Cache-Control": {"no-store"}},
		Body:   io.NopCloser(strings.NewReader(body))}
}

// relayHTTP serves the device's connection until it ends and returns how
// many requests the device sent.
func relayHTTP(dev, site *tls.Conn, proto, host string, client, dst netip.Addr, set *inspect.Set, hub *inspect.Hub) int64 {
	defer dev.Close()
	defer site.Close()
	h := &httpRelay{set: set, hub: hub, client: client, dst: dst, host: host, proto: proto}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "https"
			pr.Out.URL.Host = host
			pr.Out.Host = pr.In.Host
		},
		Transport:     h,
		FlushInterval: -1, // pass on what arrives at once (streams, events)
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			// The site's side failed: the device's request fails too.
			panic(http.ErrAbortHandler)
		},
		ErrorLog: nil,
	}
	if proto == "h2" {
		cc, err := (&http2.Transport{DisableCompression: true, AllowHTTP: false}).NewClientConn(site)
		if err != nil {
			return 0
		}
		h.up = cc
		(&http2.Server{IdleTimeout: 5 * time.Minute}).ServeConn(dev, &http2.ServeConnOpts{Handler: rp})
		return h.reqs.Load()
	}
	// HTTP/1.1: one connection each way.
	var once sync.Once
	tr := &http.Transport{
		DisableCompression: true, MaxConnsPerHost: 1, MaxIdleConnsPerHost: 1, IdleConnTimeout: 0,
		ForceAttemptHTTP2: false, TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{},
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var c net.Conn
			once.Do(func() { c = site })
			if c == nil {
				return nil, errors.New("the connection to the site has ended")
			}
			return c, nil
		},
	}
	defer tr.CloseIdleConnections()
	h.up = tr
	ln := &oneConnListener{conn: dev, done: make(chan struct{})}
	// A switched protocol (WebSocket) keeps its handler running after the
	// server let go of the connection: wait for it too.
	var handlers sync.WaitGroup
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlers.Add(1)
		defer handlers.Done()
		rp.ServeHTTP(w, r)
	})
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 60 * time.Second, IdleTimeout: 5 * time.Minute,
		ConnState: func(c net.Conn, st http.ConnState) {
			if st == http.StateClosed || st == http.StateHijacked {
				ln.finish()
			}
		}}
	_ = srv.Serve(ln)
	<-ln.done
	handlers.Wait()
	_ = srv.Close()
	return h.reqs.Load()
}

// oneConnListener hands out one connection, then waits until it is done.
type oneConnListener struct {
	conn net.Conn
	mu   sync.Mutex
	gave bool
	done chan struct{}
	fin  sync.Once
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if !l.gave {
		l.gave = true
		l.mu.Unlock()
		return l.conn, nil
	}
	l.mu.Unlock()
	<-l.done
	return nil, net.ErrClosed
}

func (l *oneConnListener) finish()        { l.fin.Do(func() { close(l.done) }) }
func (l *oneConnListener) Close() error   { return nil }
func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }
