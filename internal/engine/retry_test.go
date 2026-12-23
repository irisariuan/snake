package engine

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestApplyRetryWaits(t *testing.T) {
	var r applyRetry
	now := time.Now()
	r.note("lock, line 1", now)
	first := r.at
	if first != now.Add(retryFirst) {
		t.Fatalf("first retry after %v", first.Sub(now))
	}
	// Several applies within seconds: the retry stays when it is.
	for i := range 6 {
		r.note("lock, line 1", now.Add(time.Duration(i)*2*time.Second))
	}
	if r.at != first {
		t.Errorf("applies before the retry moved it by %v", r.at.Sub(first))
	}
	// An error that stays: less and less often, but never given up.
	var waits []time.Duration
	for i := range 10 {
		now = r.at
		r.note(fmt.Sprintf("lock, line %d", i), now)
		waits = append(waits, r.at.Sub(now))
	}
	if waits[0] != 2*retryFirst || waits[9] != retryMax {
		t.Errorf("waits %v", waits)
	}
	// Another error starts from the beginning, a success ends it.
	r.note("port taken", now)
	if r.at != now.Add(retryFirst) {
		t.Errorf("a new error waits %v", r.at.Sub(now))
	}
	if r.note("", now); r != (applyRetry{}) {
		t.Errorf("after a success: %+v", r)
	}
}

func TestApplyRetry(t *testing.T) {
	e, rec := learnEngine(t)
	restores := func() (n int) {
		rec.Commands = nil
		e.checkRules(time.Now().Add(retryFirst))
		for _, c := range rec.Commands {
			if strings.HasPrefix(c, "iptables-restore") {
				n++
			}
		}
		return n
	}
	rec.Fail = map[string]bool{"iptables-restore": true}
	if err := e.Apply("test"); err == nil {
		t.Fatal("apply: no error from a failing iptables-restore")
	}
	e.checkRules(time.Now()) // not yet
	if e.applyCount != 1 {
		t.Fatalf("%d applies, want 1", e.applyCount)
	}
	rec.Fail = nil
	if n := restores(); n == 0 || e.applyCount != 2 || e.lastError != "" {
		t.Errorf("the retry restored %d tables, %d applies, error %q", n, e.applyCount, e.lastError)
	}
	if n := restores(); n != 0 {
		t.Errorf("applied again after a success (%d tables)", n)
	}
}

// A restart of dnsmasq that failed is owed: the file it did not read yet is
// the same at the next apply.
func TestDnsmasqRestartOwed(t *testing.T) {
	e, rec := learnEngine(t)
	e.DryRun = false
	restarts := func() int { return strings.Count(rec.Joined(), "service restart_dnsmasq") }
	rec.Fail = map[string]bool{"service restart_dnsmasq": true}
	if err := e.Apply("test"); err == nil {
		t.Fatal("no error")
	}
	rec.Fail = nil
	rec.Commands = nil
	if err := e.Apply("again"); err != nil || restarts() != 1 {
		t.Errorf("error %v, %d restarts, want 1", err, restarts())
	}
	rec.Commands = nil
	if err := e.Apply("and again"); err != nil || restarts() != 0 {
		t.Errorf("error %v, %d restarts, want none", err, restarts())
	}
}

// A WebRTC queue that did not open stays an error until a retry opens it.
func TestWebRTCQueueRetried(t *testing.T) {
	e, _ := learnEngine(t)
	e.DryRun, e.daemon = false, true
	t.Cleanup(e.rtc.Stop)
	if err := e.Apply("first"); err != nil {
		t.Skip(err) // no queues in this environment
	}
	e.rtcErr = "nfqueue 101: in use"
	if err := e.Apply("before it is time"); err == nil || e.lastError != e.rtcErr {
		t.Errorf("the error is hidden: %v, %q", err, e.lastError)
	}
	e.retry.at = time.Now()
	if err := e.Apply("retry"); err != nil || e.rtcErr != "" {
		t.Errorf("the retry did not open it: %v, %q", err, e.rtcErr)
	}
}
