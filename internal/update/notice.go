package update

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake/internal/logx"
)

// DefaultNoticeURL is the ntfy topic the release workflow publishes to
// when a release is out (.github/workflows/release.yml uses the same URL).
const DefaultNoticeURL = "https://ntfy.sh/snake-releases-42vgmndkbin6gyjjs62q"

// NoticeOff as the topic URL turns release notices off.
const NoticeOff = "off"

// Notice states, shown in the web UI.
const (
	NoticeStateOff        = "off"
	NoticeStateConnecting = "connecting"
	NoticeStateConnected  = "connected"
)

// CheckNoticeURL validates a release notice setting: "off" or the
// http(s) URL of an ntfy topic (https://host/topic).
func CheckNoticeURL(s string) error {
	if s == NoticeOff {
		return nil
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%q must be the http(s) URL of an ntfy topic, or %q", s, NoticeOff)
	}
	p := strings.Trim(u.Path, "/")
	if p == "" {
		return fmt.Errorf("%q has no topic: use a URL like https://ntfy.sh/my-topic", s)
	}
	return nil
}

// Listener keeps a subscription to an ntfy topic (its JSON stream) open
// and calls OnNotice for every message published there. A message is only
// a hint that a release may be out: its content is never used, and the
// caller runs the normal, verified update check.
//
// The connection is outbound only. When it drops the listener reconnects
// with a growing delay and asks ntfy for the messages it missed.
type Listener struct {
	URL      func() string // topic URL, read again on every connect; "" or "off" = no subscription
	OnNotice func()
	OnState  func(state string) // optional
	Client   *http.Client       // must not have a Timeout: the stream stays open

	// Idle is how long the stream may stay silent before it counts as
	// dead (ntfy sends a keepalive every 45 s). Poll is how often the
	// setting is read for changes. MinBackoff and MaxBackoff bound the
	// delay between reconnects. Zero means the default.
	Idle, Poll, MinBackoff, MaxBackoff time.Duration

	state     string
	announced string // topic whose first connection was logged
}

func (l *Listener) idle() time.Duration       { return orDur(l.Idle, 2*time.Minute) }
func (l *Listener) poll() time.Duration       { return orDur(l.Poll, 15*time.Second) }
func (l *Listener) minBackoff() time.Duration { return orDur(l.MinBackoff, 5*time.Second) }
func (l *Listener) maxBackoff() time.Duration { return orDur(l.MaxBackoff, 10*time.Minute) }

func orDur(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

func (l *Listener) url() string {
	s := strings.TrimSpace(l.URL())
	if s == NoticeOff || CheckNoticeURL(s) != nil {
		return ""
	}
	return strings.TrimRight(s, "/")
}

func (l *Listener) setState(s string) {
	if l.state == s {
		return
	}
	l.state = s
	if l.OnState != nil {
		l.OnState(s)
	}
}

func (l *Listener) client() *http.Client {
	if l.Client != nil {
		return l.Client
	}
	return noticeClient
}

// No overall timeout (the response never ends), but connecting and the
// response headers are bounded.
var noticeClient = &http.Client{Transport: &http.Transport{
	Proxy:                 http.ProxyFromEnvironment,
	DialContext:           (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
	TLSHandshakeTimeout:   30 * time.Second,
	ResponseHeaderTimeout: 30 * time.Second,
	ForceAttemptHTTP2:     true,
}}

// Run blocks until ctx is done.
func (l *Listener) Run(ctx context.Context) {
	var (
		cur     string // topic the resume position belongs to
		pos     resume
		backoff time.Duration
		warned  bool
	)
	for ctx.Err() == nil {
		topic := l.url()
		if topic == "" {
			l.setState(NoticeStateOff)
			cur, warned, backoff = "", false, 0
			sleep(ctx, l.poll())
			continue
		}
		if topic != cur {
			cur, pos, backoff, warned = topic, resume{}, 0, false
		}
		l.setState(NoticeStateConnecting)
		opened, err := l.stream(ctx, topic, &pos)
		if ctx.Err() != nil {
			return
		}
		if l.url() != topic {
			continue // setting changed: connect to the new topic at once
		}
		if opened {
			backoff, warned = 0, false
		}
		if !warned && !opened {
			logx.Warnf("update: release notices from %s: %v (retrying; the regular checks continue)", hostOf(topic), err)
			warned = true
		}
		l.setState(NoticeStateConnecting)
		if backoff = backoff * 2; backoff < l.minBackoff() {
			backoff = l.minBackoff()
		}
		if backoff > l.maxBackoff() {
			backoff = l.maxBackoff()
		}
		// Up to half as much again, so routers do not reconnect in step.
		sleep(ctx, backoff+time.Duration(rand.Int63n(int64(backoff)/2+1)))
	}
}

// resume is where to pick the stream up after a reconnect.
type resume struct {
	id   string // last message seen
	time int64  // time of the last event seen (unix seconds)
}

func (r resume) since() string {
	if r.id != "" {
		return r.id
	}
	if r.time > 0 {
		return strconv.FormatInt(r.time, 10)
	}
	return ""
}

type noticeEvent struct {
	ID    string `json:"id"`
	Time  int64  `json:"time"`
	Event string `json:"event"`
}

// stream reads one connection until it ends. opened reports whether the
// server accepted the subscription.
func (l *Listener) stream(ctx context.Context, topic string, pos *resume) (opened bool, err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	u := topic + "/json"
	if s := pos.since(); s != "" {
		u += "?since=" + url.QueryEscape(s)
	}
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("User-Agent", "snake-updater")

	// Watchdog: a silent stream is dead (a NAT or modem forgot it), and a
	// changed setting needs another topic.
	var mu sync.Mutex
	last := time.Now()
	reason := ""
	touch := func() { mu.Lock(); last = time.Now(); mu.Unlock() }
	go func() {
		tick := l.poll()
		if i := l.idle() / 4; i < tick {
			tick = i
		}
		t := time.NewTicker(tick)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			mu.Lock()
			silent := time.Since(last) > l.idle()
			if silent {
				reason = "connection went silent"
			}
			mu.Unlock()
			if silent || l.url() != topic {
				cancel()
				return
			}
		}
	}()
	why := func(err error) error {
		mu.Lock()
		defer mu.Unlock()
		if reason != "" {
			return errors.New(reason)
		}
		return err
	}

	resp, err := l.client().Do(req)
	if err != nil {
		return false, why(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("server answered %s", resp.Status)
	}
	touch()
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	for sc.Scan() {
		touch()
		var ev noticeEvent
		if json.Unmarshal(sc.Bytes(), &ev) != nil || ev.Event == "" {
			continue
		}
		if !opened {
			opened = true
			l.setState(NoticeStateConnected)
			if l.announced != topic {
				l.announced = topic
				logx.Infof("update: listening for release notices from %s", hostOf(topic))
			}
		}
		if ev.Time > pos.time {
			pos.time = ev.Time
		}
		if ev.Event != "message" || (ev.ID != "" && ev.ID == pos.id) {
			continue
		}
		pos.id = ev.ID
		if l.OnNotice != nil {
			l.OnNotice()
		}
	}
	if err = sc.Err(); err == nil {
		err = errors.New("connection closed")
	}
	return opened, why(err)
}

func hostOf(topic string) string {
	if u, err := url.Parse(topic); err == nil && u.Host != "" {
		return u.Host
	}
	return "the notice server"
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
