package helper

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/inspect"
	"github.com/irisariuan/snake/internal/mitm"
)

// DefaultPort is the helper's default port for forwarded connections; its
// control port is the next one.
const DefaultPort = 5350

// Paths. The router serves the first two, the helper the rest (on its
// control port).
const (
	PathBundle = "/helper/bundle"
	PathReport = "/helper/report"
	PathHealth = "/health"
	PathBench  = "/bench"
	PathSpeed  = "/speed"
)

// ContentPolicy is one policy's content rules and the devices it applies
// to, as the router resolved them.
type ContentPolicy struct {
	ID       int                  `json:"id"`
	Name     string               `json:"name"`
	Rules    []config.ContentRule `json:"rules"`
	Clients  []string             `json:"clients,omitempty"`  // MAC addresses, addresses, prefixes; empty: every device
	Excluded []string             `json:"excluded,omitempty"` // never these
	Limited  bool                 `json:"limited,omitempty"`  // the policy names devices (Clients may still be empty: nobody)
	CanRoute bool                 `json:"can_route,omitempty"`
}

// Bundle is everything the helper needs from the router.
type Bundle struct {
	CACert   []byte   `json:"ca_cert"`
	CAKey    []byte   `json:"ca_key"`
	Domains  []string `json:"domains"`
	MaxConns int      `json:"max_conns"`
	Plain    bool     `json:"plain"`
	// Nets are the networks whose HTTPS the router forwards here.
	Nets    []netip.Prefix  `json:"nets"`
	Content []ContentPolicy `json:"content,omitempty"`
	// Neighbors is the router's neighbour table (address to MAC address):
	// the helper sees the devices' addresses only.
	Neighbors map[netip.Addr]string `json:"neighbors,omitempty"`
	// DNS is the resolver to use ("ip:53", the router's).
	DNS string `json:"dns"`
	// Watching: a live viewer is open; Content: it keeps headers and bodies.
	Watching    bool `json:"watching"`
	KeepContent bool `json:"keep_content"`
}

// Learned is a site address a "route" content rule sends through a policy.
type Learned struct {
	Policy int        `json:"policy"`
	Addr   netip.Addr `json:"addr"`
}

// Report is what the helper tells the router between health checks.
type Report struct {
	Trusted []netip.Addr    `json:"trusted,omitempty"` // devices that accepted the certificate
	Learned []Learned       `json:"learned,omitempty"`
	Events  []inspect.Event `json:"events,omitempty"` // for the live viewer
}

// Health is the helper's answer to the router's check.
type Health struct {
	Version  string           `json:"version"`
	Arch     string           `json:"arch"`
	CPUs     int              `json:"cpus"`
	Ready    bool             `json:"ready"` // it has the router's settings and listens
	Error    string           `json:"error,omitempty"`
	Listen   string           `json:"listen,omitempty"`
	Conns    uint64           `json:"conns"`   // connections received
	Active   int64            `json:"active"`  // open now
	Refused  uint64           `json:"refused"` // not from a forwarded network
	NoName   uint64           `json:"no_name"` // without a server name: cannot be forwarded
	Errors   uint64           `json:"errors"`
	MITM     mitm.Stats       `json:"mitm"`
	Counters inspect.Counters `json:"counters"`
	// BenchMBps is the last measured interception throughput of one
	// processor core (megabytes per second), 0 if never measured.
	BenchMBps float64 `json:"bench_mbps,omitempty"`
}

var httpc = &http.Client{Transport: &http.Transport{
	DialContext:           (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
	MaxIdleConnsPerHost:   2,
	IdleConnTimeout:       60 * time.Second,
	ResponseHeaderTimeout: 20 * time.Second,
	Proxy:                 nil,
}}

// call posts a sealed request and opens the sealed answer.
func call(ctx context.Context, k Key, host, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+host+path, bytes.NewReader(Seal(k, path, body)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	res, err := httpc.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("helper: %s%s: HTTP %d %s", host, path, res.StatusCode, bytes.TrimSpace(b[:min(len(b), 200)]))
	}
	plain, err := Open(k, path+" answer", b)
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(plain, out)
}

// Serve answers one sealed request: it opens the body, calls f and seals
// what f returns. Used by both sides.
func Serve[In any](k func() (Key, bool), path string, f func(in In, r *http.Request) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key, ok := k()
		if !ok {
			http.Error(w, "not paired", http.StatusNotFound)
			return
		}
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<20))
		if err != nil {
			http.Error(w, "too large", http.StatusRequestEntityTooLarge)
			return
		}
		plain, err := Open(key, path, b)
		if err != nil {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		var in In
		if err := json.Unmarshal(plain, &in); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		out, err := f(in, r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		ob, err := json.Marshal(out)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(Seal(key, path+" answer", ob))
	}
}

// Control is the helper's control address for a forwarding port.
func Control(addr netip.Addr, port int) string {
	return net.JoinHostPort(addr.String(), strconv.Itoa(port+1))
}

// CheckHealth asks the helper how it is. told carries what the router
// wants it to know right away.
func CheckHealth(ctx context.Context, k Key, control string) (Health, error) {
	var h Health
	err := call(ctx, k, control, PathHealth, struct{}{}, &h)
	return h, err
}

// RunBench has the helper measure its interception throughput.
func RunBench(ctx context.Context, k Key, control string) (Health, error) {
	var h Health
	err := call(ctx, k, control, PathBench, struct{}{}, &h)
	return h, err
}

// LinkSpeed measures the link from the helper to here: megabits per
// second over a download of n bytes of noise.
func LinkSpeed(ctx context.Context, k Key, control string, n int64) (float64, error) {
	body, _ := json.Marshal(struct {
		Bytes int64 `json:"bytes"`
	}{n})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+control+PathSpeed, bytes.NewReader(Seal(k, PathSpeed, body)))
	if err != nil {
		return 0, err
	}
	res, err := httpc.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("helper: speed test: HTTP %d", res.StatusCode)
	}
	start := time.Now()
	got, err := io.Copy(io.Discard, res.Body)
	el := time.Since(start).Seconds()
	if err != nil || got < n || el <= 0 {
		return 0, fmt.Errorf("helper: speed test stopped after %d of %d bytes: %v", got, n, err)
	}
	return float64(got) * 8 / 1e6 / el, nil
}

// FetchBundle gets the router's settings (helper side).
func FetchBundle(ctx context.Context, k Key, router string, h Health) (Bundle, error) {
	var b Bundle
	err := call(ctx, k, router, PathBundle, h, &b)
	return b, err
}

// SendReport tells the router what happened (helper side).
func SendReport(ctx context.Context, k Key, router string, r Report) error {
	return call(ctx, k, router, PathReport, r, nil)
}
