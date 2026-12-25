package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	shared "github.com/irisariuan/snake-core/shared/config"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/logx"
)

// maxMITMText is the most of a MITM rule list that is downloaded. The settings
// may hold it twice, and are written to the router's flash.
const maxMITMText = 512 << 10

// ErrNotHTTPS is said of an address that a list cannot come from.
var ErrNotHTTPS = errors.New("the web address must start with https://")

// FetchMITMList downloads the text of a MITM rule list. It decides whose
// traffic is opened, so nobody on the way may change it: https alone.
func (e *Engine) FetchMITMList(ctx context.Context, address string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(address))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", ErrNotHTTPS
	}
	cl := &http.Client{Timeout: 30 * time.Second, Transport: e.listRT, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if r.URL.Scheme != "https" {
			return ErrNotHTTPS
		}
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		return nil
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", ErrNotHTTPS
	}
	req.Header.Set("User-Agent", "snake-router/1")
	resp, err := cl.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxMITMText+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxMITMText {
		return "", errors.New("the list is larger than 512 KB")
	}
	if strings.HasPrefix(strings.TrimSpace(strings.TrimPrefix(string(b), "\ufeff")), "<") {
		return "", errors.New("the address answered with a web page, not a list")
	}
	return string(b), nil
}

// errSame: nothing to save.
var errSame = errors.New("nothing changed")

// MITMLook is how a look at an address went.
type MITMLook struct {
	Config  *config.Config // the settings now, also with an ApplyError
	Before  string         // PoliciesRevision of those it was made to
	LeftOut int            // lines that could not be used
}

// LookAtMITMList asks the address of a list what it has now. Something else
// than the lines in use waits for the person's yes.
func (e *Engine) LookAtMITMList(ctx context.Context, name string) (MITMLook, error) {
	l, ok := e.Config().MITMList(name)
	if !ok || l.Source == "" {
		return MITMLook{}, config.ErrNoMITMList
	}
	text, err := e.FetchMITMList(ctx, l.Source)
	if err != nil {
		return MITMLook{}, err
	}
	got, err := config.ReadMITMList(text)
	if err != nil {
		return MITMLook{}, err
	}
	out := MITMLook{LeftOut: got.LeftOutCount}
	c, err := e.UpdateConfig(func(c *config.Config) error {
		out.Config, out.Before = c, PoliciesRevision(c)
		i := slices.IndexFunc(c.MITMLists, func(x config.MITMList) bool { return x.Name == name && x.Source == l.Source })
		if i < 0 {
			return config.ErrNoMITMList
		}
		was := slices.Clone(c.MITMLists)
		c.MITMLists[i].Offer(got.List.Lines)
		if shared.SameMITMLists(was, c.MITMLists) {
			return errSame
		}
		return c.CheckMITMSize()
	})
	if errors.Is(err, errSame) {
		return out, nil
	}
	out.Config = c
	return out, err
}

// The router looks at an address once a day, and again soon after a failure.
const (
	mitmListEvery = 23*time.Hour + 30*time.Minute // it looks at the clock once an hour
	mitmListRetry = 50 * time.Minute
)

// mitmLooks says when the address of a list is to be asked again, by name and
// address.
type mitmLooks struct {
	busy sync.Mutex
	next map[[2]string]time.Time
	wait map[[2]string]time.Duration // after failures
}

// lookAtMITMLists asks the addresses of the lists whose time has come, while the
// mitm experiment is on.
func (e *Engine) lookAtMITMLists(now time.Time) {
	m := &e.mitmLooks
	if !m.busy.TryLock() {
		return
	}
	defer m.busy.Unlock()
	if m.next == nil {
		m.next, m.wait = map[[2]string]time.Time{}, map[[2]string]time.Duration{}
	}
	cfg := e.Config()
	if e.Disabled() || !cfg.Experiment(config.FlagMITM, Experimental()).Any() {
		return
	}
	for _, l := range cfg.MITMLists {
		at := [2]string{l.Name, l.Source}
		if l.Source == "" || now.Before(m.next[at]) {
			continue
		}
		_, err := e.LookAtMITMList(context.Background(), l.Name)
		var apply *ApplyError
		if err == nil || errors.As(err, &apply) {
			delete(m.wait, at)
			m.next[at] = now.Add(mitmListEvery)
			continue
		}
		wait := min(max(2*m.wait[at], mitmListRetry), mitmListEvery)
		m.wait[at], m.next[at] = wait, now.Add(wait)
		logx.Warnf("MITM rule list %q: %v", l.Name, err)
	}
}

// inUse are the lists without what waits for a yes.
func inUse(lists []config.MITMList) []config.MITMList {
	out := append([]config.MITMList{}, lists...) // never nil: none and empty are the same
	for i := range out {
		out[i].Waiting, out[i].Skipped = nil, ""
	}
	return out
}

// keepWaiting has the lists of c keep what cur knows of their addresses: a page
// that was open for a while does not.
func keepWaiting(c, cur *config.Config) {
	for i := range c.MITMLists {
		l := &c.MITMLists[i]
		if was, ok := cur.MITMList(l.Name); ok && was.Source == l.Source && slices.Equal(was.Lines, l.Lines) {
			l.Waiting, l.Skipped = was.Waiting, was.Skipped
		}
	}
}
