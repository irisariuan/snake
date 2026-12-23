package engine

import (
	"testing"
	"time"
)

func TestApplyRetry(t *testing.T) {
	e, rec := learnEngine(t)
	rec.Fail = map[string]bool{"iptables-restore": true}
	if err := e.Apply("test"); err == nil {
		t.Fatal("apply: no error from a failing iptables-restore")
	}
	now := time.Now()
	if e.retryDue(now) {
		t.Error("a retry is due at once")
	}
	if !e.retryDue(now.Add(retryFirst)) {
		t.Errorf("no retry is due after %v", retryFirst)
	}
	// The same error again: less and less often, but never given up.
	for range 20 {
		_ = e.Apply("test")
	}
	if now = time.Now(); e.retryDue(now.Add(retryMax-time.Minute)) || !e.retryDue(now.Add(retryMax)) {
		t.Errorf("an error that stays is not tried every %v", retryMax)
	}
	rec.Fail = nil
	if err := e.Apply("test"); err != nil {
		t.Fatal(err)
	}
	if e.retryDue(time.Now().Add(24 * time.Hour)) {
		t.Error("a retry is due after an apply without errors")
	}
	// A new error starts from the beginning.
	rec.Fail = map[string]bool{"iptables-restore": true}
	_ = e.Apply("test")
	if !e.retryDue(time.Now().Add(retryFirst)) {
		t.Error("a new error does not start at the first wait")
	}
}
