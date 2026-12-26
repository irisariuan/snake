package engine

import (
	"strings"
	"time"
)

// An apply can fail for a moment: the firmware holds the firewall's lock
// while it restarts its own rules, a port is still taken. Nothing else may
// change for hours, and the rules would stay as the failed apply left them,
// so the daemon applies again.
const (
	retryFirst = 30 * time.Second
	// retryMax is the pace for an error that stays (a kernel that lacks
	// something): an apply starts up to a hundred processes.
	retryMax = 30 * time.Minute
)

// applyRetry is when to apply again after an apply that had errors.
type applyRetry struct {
	err  string // of the last apply, without its numbers; "" when it had none
	wait time.Duration
	at   time.Time
}

// note records how an apply ended. The same error at a retry doubles the
// wait; at an apply before it is time (a firewall restart brings several
// within seconds) the retry stays when it is.
func (r *applyRetry) note(err string, now time.Time) {
	// Numbers aside: the line that iptables-restore names moves with the
	// number of live sessions.
	err = strings.Map(func(c rune) rune {
		if c >= '0' && c <= '9' {
			return -1
		}
		return c
	}, err)
	switch {
	case err == "":
		*r = applyRetry{}
		return
	case err == r.err && now.Before(r.at):
		return
	case err == r.err:
		r.wait = min(2*r.wait, retryMax)
	default:
		r.err, r.wait = err, retryFirst
	}
	r.at = now.Add(r.wait)
}

// retryDue reports whether the last apply had errors and it is time to try
// again.
func (e *Engine) retryDue(now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.retry.err != "" && !now.Before(e.retry.at)
}
