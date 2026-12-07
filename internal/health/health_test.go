package health

import (
	"bytes"
	"errors"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/system"
)

const key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

func TestObserve(t *testing.T) {
	var st Status
	st.observe(40*time.Millisecond, nil)
	if st.RTTMs != 40 || st.Loss != 0 {
		t.Fatalf("first sample: %+v", st)
	}
	st.observe(80*time.Millisecond, nil)
	if math.Abs(st.RTTMs-52) > 0.01 {
		t.Fatalf("smoothed rtt %v, want 52", st.RTTMs)
	}
	st.observe(0, errors.New("timeout"))
	if st.ProbeFails != 1 || math.Abs(st.Loss-0.1) > 1e-9 || math.Abs(st.RTTMs-52) > 0.01 {
		t.Fatalf("failure: %+v", st)
	}
	st.observe(52*time.Millisecond, nil)
	if st.ProbeFails != 0 || math.Abs(st.Loss-0.09) > 1e-9 {
		t.Fatalf("recovery: %+v", st)
	}
}

func TestMeasure(t *testing.T) {
	if _, err := measure(bytes.NewReader(make([]byte, 1000))); err == nil {
		t.Fatal("tiny body measured")
	}
	mbps, err := measure(bytes.NewReader(make([]byte, 4<<20)))
	if err != nil || mbps <= 0 {
		t.Fatalf("measure: %v %v", mbps, err)
	}
}

func TestSpeedDue(t *testing.T) {
	s := config.DefaultSettings()
	m := NewMonitor(nil)
	var calls atomic.Int32
	done := make(chan struct{}, 4)
	m.speedTest = func(mark uint32, url string) (float64, error) {
		calls.Add(1)
		done <- struct{}{}
		return 123.4, nil
	}
	m.Set(Status{Tunnel: "wgc1"})
	if sp := m.speedDue(s, "wgc1", false); sp.mbps != 0 {
		t.Fatalf("result before the test ran: %+v", sp)
	}
	<-done
	deadline := time.Now().Add(2 * time.Second)
	for {
		m.mu.Lock()
		running := m.speed["wgc1"].running
		m.mu.Unlock()
		if !running {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("speed test did not finish")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if st, _ := m.Get("wgc1"); st.ThroughputMbps != 123.4 || st.SpeedChecked.IsZero() {
		t.Fatalf("status not updated: %+v", st)
	}
	// Not due again within the interval...
	if sp := m.speedDue(s, "wgc1", false); sp.mbps != 123.4 {
		t.Fatalf("cached result: %+v", sp)
	}
	time.Sleep(20 * time.Millisecond)
	if n := calls.Load(); n != 1 {
		t.Fatalf("%d speed tests, want 1", n)
	}
	// ...but due when the tunnel just became healthy again.
	m.speedDue(s, "wgc1", true)
	<-done
	if n := calls.Load(); n != 2 {
		t.Fatalf("%d speed tests, want 2", n)
	}
	waitIdle := func() {
		deadline := time.Now().Add(2 * time.Second)
		for {
			m.mu.Lock()
			running := m.speed["wgc1"].running
			m.mu.Unlock()
			if !running {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("speed test did not finish")
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	waitIdle()
	// ...and when re-checked by hand, once.
	m.RecheckSpeed([]string{"wgc1", "wgc2"})
	if st, _ := m.Get("wgc1"); !st.SpeedTesting {
		t.Fatal("re-checked tunnel not shown as testing")
	}
	m.speedDue(s, "wgc1", false)
	<-done
	waitIdle()
	if st, _ := m.Get("wgc1"); st.SpeedTesting {
		t.Fatal("still shown as testing after the test")
	}
	m.speedDue(s, "wgc1", false)
	time.Sleep(20 * time.Millisecond)
	if n := calls.Load(); n != 3 {
		t.Fatalf("%d speed tests, want 3", n)
	}
}

func TestSpeedTestHTTP(t *testing.T) {
	body := make([]byte, 2<<20)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	mbps, err := SpeedTest(0, srv.URL)
	if err != nil && strings.Contains(err.Error(), "operation not permitted") {
		t.Skip("SO_MARK needs CAP_NET_ADMIN")
	}
	if err != nil || mbps <= 0 {
		t.Fatalf("speed test: %v %v", mbps, err)
	}
	if _, err := SpeedTest(0, srv.URL+"/missing"); err == nil || !strings.Contains(err.Error(), "HTTP 404") {
		t.Fatalf("404: %v", err)
	}
}

// A handshake that just passed the limit on an idle tunnel is checked
// again with traffic before the tunnel counts as down: failing over would
// cut every connection.
func TestRecheckHandshake(t *testing.T) {
	s := config.DefaultSettings()
	old := probe
	defer func() { probe = old }()
	var probes int
	probeErr := error(nil)
	probe = func(uint32, []string, time.Duration) (time.Duration, error) {
		probes++
		return 30 * time.Millisecond, probeErr
	}
	rec := &system.Recorder{Responses: map[string]string{}}
	m := NewMonitor(rec)
	stale := func(age time.Duration) Status {
		return Status{Tunnel: "wgx1", Iface: "wgx1", Exists: true, Up: true, Reason: ReasonStaleHandshake,
			Handshake: time.Now().Add(-age)}
	}
	setHS := func(age time.Duration) {
		rec.Responses["wg show wgx1 latest-handshakes"] = key + "\t" + strconv.FormatInt(time.Now().Add(-age).Unix(), 10) + "\n"
	}

	// The probe made WireGuard handshake again: up.
	setHS(2 * time.Second)
	st := stale(185 * time.Second)
	if rtt, ok := m.recheckHandshake(s, &st); !ok || rtt != 30*time.Millisecond || !st.LinkOK || st.Reason != "" {
		t.Fatalf("fresh after probe: ok=%v %+v", ok, st)
	}
	// The probe passed but no new handshake: still stale.
	setHS(185 * time.Second)
	st = stale(185 * time.Second)
	if _, ok := m.recheckHandshake(s, &st); ok || st.LinkOK || st.Reason != ReasonStaleHandshake {
		t.Fatalf("still stale: ok=%v %+v", ok, st)
	}
	// The probe failed: down.
	probeErr = errors.New("timeout")
	setHS(2 * time.Second)
	st = stale(185 * time.Second)
	if _, ok := m.recheckHandshake(s, &st); ok || st.LinkOK {
		t.Fatalf("probe failed: ok=%v %+v", ok, st)
	}
	// Long past the limit, or never connected: down without a probe.
	probeErr, probes = nil, 0
	for _, st := range []Status{stale(time.Duration(s.HandshakeMaxAge)*time.Second + handshakeGrace + time.Minute), {Tunnel: "wgx1", Iface: "wgx1", Reason: ReasonStaleHandshake}} {
		if _, ok := m.recheckHandshake(s, &st); ok || probes != 0 {
			t.Fatalf("rechecked a dead tunnel: %+v (%d probes)", st, probes)
		}
	}
}

// A tunnel with an IPv6 address whose IPv6 never answered is not used for
// IPv6 from the first failed probe; one that worked gets as many failures
// as IPv4 does, and a success makes it usable again.
func TestIPv6Probe(t *testing.T) {
	fail := errors.New("i/o timeout")
	st := Status{HasIPv6: true}
	if !st.IPv6Usable() {
		t.Fatal("unprobed IPv6 not usable")
	}
	st.observe6(fail, 3)
	if st.IPv6Usable() || st.IPv6Error == "" {
		t.Fatalf("dead IPv6 still used: %+v", st)
	}
	st.observe6(nil, 3)
	if !st.IPv6Usable() || st.IPv6Error != "" || st.IPv6Fails != 0 {
		t.Fatalf("working IPv6 not used: %+v", st)
	}
	st.observe6(fail, 3)
	st.observe6(fail, 3)
	if !st.IPv6Usable() {
		t.Fatalf("IPv6 given up on after two failures: %+v", st)
	}
	st.observe6(fail, 3)
	if st.IPv6Usable() {
		t.Fatalf("IPv6 still used after three failures: %+v", st)
	}
	if (Status{}).IPv6Usable() {
		t.Fatal("IPv6 usable without an address")
	}
}

// IPv6 found dead is probed again once a minute, not at every check (the
// probe of a dead path costs its whole timeout each time).
func TestIPv6ProbeBackoff(t *testing.T) {
	now := time.Now()
	st := Status{HasIPv6: true}
	if !st.ipv6ProbeDue(now) {
		t.Fatal("first IPv6 probe not due")
	}
	st.ipv6Checked = now
	st.observe6(errors.New("i/o timeout"), 3)
	if st.ipv6ProbeDue(now.Add(30 * time.Second)) {
		t.Error("dead IPv6 probed again after 30 s")
	}
	if !st.ipv6ProbeDue(now.Add(61 * time.Second)) {
		t.Error("dead IPv6 not probed again after a minute")
	}
	st.observe6(nil, 3)
	if !st.ipv6ProbeDue(now.Add(time.Second)) {
		t.Error("working IPv6 not probed at every check")
	}
}

// The IPv6 probe needs a completed TLS handshake: a target that accepts
// the connection and then says nothing (a path that only passes small
// packets looks like this) fails; the next target is tried.
func TestTLSProbe(t *testing.T) {
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	go func() {
		for {
			c, err := silent.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	good := srv.Listener.Addr().String()
	d := &net.Dialer{Timeout: time.Second}
	if err := tlsProbe(d, "tcp4", []string{silent.Addr().String()}, 300*time.Millisecond); err == nil || !strings.Contains(err.Error(), "TLS handshake") {
		t.Fatalf("silent target: %v", err)
	}
	if err := tlsProbe(d, "tcp4", []string{silent.Addr().String(), good}, 300*time.Millisecond); err != nil {
		t.Fatalf("second target answers: %v", err)
	}
	if err := tlsProbe(d, "tcp4", []string{"127.0.0.1:1"}, 300*time.Millisecond); err == nil {
		t.Fatal("closed port passed")
	}
}
