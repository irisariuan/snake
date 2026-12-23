package inspect

import (
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/content"

	"github.com/irisariuan/snake/internal/config"
)

// Match is one rule's matches in one message.
type Match struct {
	Policy    string `json:"policy"`
	Rule      string `json:"rule"`
	Index     int    `json:"index"`
	Direction string `json:"direction"`
	Where     string `json:"where"`
	Action    string `json:"action"`
	Count     int    `json:"count"`
}

// Event is one request and its answer, for the live viewer.
type Event struct {
	ID      uint64    `json:"id"`
	Time    time.Time `json:"time"`
	Client  string    `json:"client"`
	Host    string    `json:"host"`
	Proto   string    `json:"proto"`
	Method  string    `json:"method"`
	Path    string    `json:"path"`
	Status  int       `json:"status,omitempty"`
	Sent    int64     `json:"sent"`     // body bytes the device sent
	Recv    int64     `json:"received"` // body bytes the site answered
	Millis  int64     `json:"ms"`
	Done    bool      `json:"done"`
	Blocked string    `json:"blocked,omitempty"` // "upload" or "download"
	Edited  bool      `json:"edited,omitempty"`
	Matches []Match   `json:"matches,omitempty"`
	Error   string    `json:"error,omitempty"`
	// Only while the viewer shows content:
	ReqHeaders  []string `json:"req_headers,omitempty"`
	RespHeaders []string `json:"resp_headers,omitempty"`
	ReqBody     string   `json:"req_body,omitempty"`
	RespBody    string   `json:"resp_body,omitempty"`
}

// Exchange inspects one request and its answer.
type Exchange struct {
	set     *Set
	hub     *Hub
	content bool
	path    string // the request's path, as the device asked for it
	dst     netip.Addr

	mu sync.Mutex
	ev Event
}

// Begin starts an exchange. set may be nil (viewer only); hub may be nil.
func Begin(set *Set, hub *Hub, client, dst netip.Addr, host, proto string) *Exchange {
	x := &Exchange{set: set, hub: hub, dst: dst}
	x.ev = Event{Time: time.Now(), Client: client.Unmap().String(), Host: host, Proto: proto}
	if hub != nil {
		x.ev.ID = hub.nextID()
		x.content = hub.Content()
	}
	return x
}

func (x *Exchange) hit(r *content.Rule) {
	if x.hub != nil {
		x.hub.count(r.Action)
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	for i := range x.ev.Matches {
		if m := &x.ev.Matches[i]; m.Index == r.Index && m.Direction == r.Direction {
			m.Count++
			return
		}
	}
	pol := ""
	if x.set != nil {
		pol = x.set.PolicyName
	}
	x.ev.Matches = append(x.ev.Matches, Match{Policy: pol, Rule: r.Label(), Index: r.Index, Direction: r.Direction,
		Where: r.Where, Action: r.Action, Count: 1})
	switch r.Action {
	case config.ContentRoute:
		if x.set != nil && x.set.Learn != nil && x.dst.IsValid() {
			x.set.Learn(x.dst)
		}
	case config.ContentReplace:
		x.ev.Edited = true
	case config.ContentBlock:
		x.ev.Blocked = r.Direction
	}
}

func (x *Exchange) publish() {
	if x.hub == nil {
		return
	}
	x.mu.Lock()
	ev := x.ev
	ev.Matches = append([]Match(nil), ev.Matches...)
	x.mu.Unlock()
	x.hub.publish(ev)
}

// Request applies the upload rules to the request's address and headers.
// It may change req.URL's path and query and req.Header. blocked: answer
// the device with Blocked and do not contact the site.
func (x *Exchange) Request(req *http.Request, host string) (blocked bool) {
	x.mu.Lock()
	x.ev.Method = req.Method
	x.ev.Path = req.URL.RequestURI()
	// Rules with a path go by the path the device asked for, also after
	// a rule rewrote the address.
	x.path = req.URL.Path
	if x.path == "" {
		x.path = "/"
	}
	x.mu.Unlock()
	blocked = content.EditURL(x.set.pick(host, x.path, config.ContentUpload, config.ContentURL), req.URL, host, x.hit) ||
		content.EditHeaders(x.set.pick(host, x.path, config.ContentUpload, config.ContentHeaders), req.Header, x.hit)
	x.mu.Lock()
	if blocked {
		x.ev.Blocked = config.ContentUpload
	}
	if x.content {
		x.ev.ReqHeaders = content.HeaderLines(req.Header)
	}
	x.mu.Unlock()
	if !blocked && req.Body != nil && req.Body != http.NoBody {
		rules := x.set.pick(host, x.path, config.ContentUpload, config.ContentBody)
		if p := content.NewPlan(rules, req.Header, x.content, decoder, x.hit); p != nil {
			enc := req.Header.Get("Content-Encoding")
			if p.Edits {
				req.Header.Del("Content-Encoding")
				req.Header.Del("Content-Length")
				req.Header.Del("Content-MD5")
				req.Header.Del("Digest")
				req.ContentLength = -1
			}
			req.Body = p.Wrap(&countBody{rc: req.Body, n: &x.ev.Sent, mu: &x.mu}, enc, func() {
				if b, ok := p.Captured(); ok {
					x.mu.Lock()
					x.ev.ReqBody = b
					x.mu.Unlock()
				}
			})
		} else {
			req.Body = &countBody{rc: req.Body, n: &x.ev.Sent, mu: &x.mu}
		}
	}
	x.publish()
	return blocked
}

// Response applies the download rules to the answer's headers and wraps
// its body. blocked: do not pass the answer on.
func (x *Exchange) Response(resp *http.Response, host string) (blocked bool) {
	blocked = content.EditHeaders(x.set.pick(host, x.path, config.ContentDownload, config.ContentHeaders), resp.Header, x.hit)
	x.mu.Lock()
	x.ev.Status = resp.StatusCode
	if blocked {
		x.ev.Blocked = config.ContentDownload
	}
	if x.content {
		x.ev.RespHeaders = content.HeaderLines(resp.Header)
	}
	x.mu.Unlock()
	if blocked {
		x.Finish(nil)
		return true
	}
	// A switch of protocols (WebSocket) is relayed as bytes afterwards.
	if resp.StatusCode == http.StatusSwitchingProtocols || resp.Body == nil || resp.Body == http.NoBody {
		x.Finish(nil)
		return false
	}
	body := &countBody{rc: resp.Body, n: &x.ev.Recv, mu: &x.mu}
	rules := x.set.pick(host, x.path, config.ContentDownload, config.ContentBody)
	if p := content.NewPlan(rules, resp.Header, x.content, decoder, x.hit); p != nil {
		enc := resp.Header.Get("Content-Encoding")
		if p.Edits {
			resp.Header.Del("Content-Encoding")
			resp.Header.Del("Content-Length")
			resp.Header.Del("Content-MD5")
			resp.Header.Del("Digest")
			resp.Header.Del("Accept-Ranges")
			resp.ContentLength = -1
			resp.Uncompressed = false
		}
		resp.Body = p.Wrap(body, enc, func() {
			if b, ok := p.Captured(); ok {
				x.mu.Lock()
				x.ev.RespBody = b
				x.mu.Unlock()
			}
			x.Finish(nil)
		})
		return false
	}
	body.end = func(err error) { x.Finish(nil) }
	resp.Body = body
	return false
}

// Finish ends the exchange (once).
func (x *Exchange) Finish(err error) {
	x.mu.Lock()
	if x.ev.Done {
		x.mu.Unlock()
		return
	}
	x.ev.Done = true
	x.ev.Millis = time.Since(x.ev.Time).Milliseconds()
	if err != nil {
		x.ev.Error = err.Error()
	}
	x.mu.Unlock()
	x.publish()
}

// countBody counts a body's bytes and reports its end.
type countBody struct {
	rc interface {
		Read([]byte) (int, error)
		Close() error
	}
	n     *int64
	mu    *sync.Mutex
	end   func(error)
	ended sync.Once // Close may come during a Read
}

func (c *countBody) Read(p []byte) (int, error) {
	n, err := c.rc.Read(p)
	if n > 0 {
		c.mu.Lock()
		*c.n += int64(n)
		c.mu.Unlock()
	}
	if err != nil {
		c.finish(err)
	}
	return n, err
}

func (c *countBody) finish(err error) {
	c.ended.Do(func() {
		if c.end != nil {
			c.end(err)
		}
	})
}

func (c *countBody) Close() error {
	err := c.rc.Close()
	c.finish(nil)
	return err
}
