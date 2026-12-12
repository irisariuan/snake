package inspect

import (
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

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

func (x *Exchange) hit(r *Rule) {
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

// headerLines renders headers as "name: value" lines, names in lower
// case and sorted.
func headerLines(h http.Header) []string {
	var out []string
	for k, vs := range h {
		for _, v := range vs {
			out = append(out, strings.ToLower(k)+": "+v)
		}
	}
	sort.Strings(out)
	return out
}

// headers applies header rules to h in place and reports a block.
func (x *Exchange) headers(h http.Header, host, direction string) (blocked bool) {
	rules := x.set.pick(host, x.path, direction, config.ContentHeaders)
	for _, r := range rules {
		for k, vs := range h {
			name := strings.ToLower(k)
			for i, v := range vs {
				line := []byte(name + ": " + v)
				locs := r.re.FindAllSubmatchIndex(line, -1)
				if len(locs) == 0 {
					continue
				}
				for range locs {
					x.hit(r)
				}
				switch r.Action {
				case config.ContentBlock:
					return true
				case config.ContentReplace:
					var out []byte
					pos := 0
					for _, loc := range locs {
						out = append(out, line[pos:loc[0]]...)
						out = r.expand(out, line, loc)
						pos = loc[1]
					}
					out = append(out, line[pos:]...)
					// Only the value may change; a result that is no
					// longer this header's line is not applied.
					if nv, ok := strings.CutPrefix(string(out), name+": "); ok && !strings.ContainsAny(nv, "\r\n\x00") {
						h[k][i] = nv
					}
				}
			}
		}
	}
	return false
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
	for _, r := range x.set.pick(host, x.path, config.ContentUpload, config.ContentURL) {
		full := []byte("https://" + host + req.URL.RequestURI())
		locs := r.re.FindAllSubmatchIndex(full, -1)
		if len(locs) == 0 {
			continue
		}
		for range locs {
			x.hit(r)
		}
		switch r.Action {
		case config.ContentBlock:
			blocked = true
		case config.ContentReplace:
			var out []byte
			pos := 0
			for _, loc := range locs {
				out = append(out, full[pos:loc[0]]...)
				out = r.expand(out, full, loc)
				pos = loc[1]
			}
			out = append(out, full[pos:]...)
			// The connection stays with this site: only the path and
			// query of the result are used.
			if u, err := url.Parse(string(out)); err == nil && u.Path != "" && strings.HasPrefix(u.Path, "/") {
				req.URL.Path, req.URL.RawPath, req.URL.RawQuery = u.Path, u.RawPath, u.RawQuery
			}
		}
		if blocked {
			break
		}
	}
	if !blocked {
		blocked = x.headers(req.Header, host, config.ContentUpload)
	}
	x.mu.Lock()
	if blocked {
		x.ev.Blocked = config.ContentUpload
	}
	if x.content {
		x.ev.ReqHeaders = headerLines(req.Header)
	}
	x.mu.Unlock()
	if !blocked && req.Body != nil && req.Body != http.NoBody {
		rules := x.set.pick(host, x.path, config.ContentUpload, config.ContentBody)
		if p := plan(rules, req.Header, x.content, x.hit); p != nil {
			enc := req.Header.Get("Content-Encoding")
			if p.edit {
				req.Header.Del("Content-Encoding")
				req.Header.Del("Content-Length")
				req.Header.Del("Content-MD5")
				req.Header.Del("Digest")
				req.ContentLength = -1
			}
			req.Body = p.wrap(&countBody{rc: req.Body, n: &x.ev.Sent, mu: &x.mu}, enc, func() {
				if p.capture != nil {
					x.mu.Lock()
					x.ev.ReqBody = p.capture.String()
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
	blocked = x.headers(resp.Header, host, config.ContentDownload)
	x.mu.Lock()
	x.ev.Status = resp.StatusCode
	if blocked {
		x.ev.Blocked = config.ContentDownload
	}
	if x.content {
		x.ev.RespHeaders = headerLines(resp.Header)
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
	if p := plan(rules, resp.Header, x.content, x.hit); p != nil {
		enc := resp.Header.Get("Content-Encoding")
		if p.edit {
			resp.Header.Del("Content-Encoding")
			resp.Header.Del("Content-Length")
			resp.Header.Del("Content-MD5")
			resp.Header.Del("Digest")
			resp.Header.Del("Accept-Ranges")
			resp.ContentLength = -1
			resp.Uncompressed = false
		}
		resp.Body = p.wrap(body, enc, func() {
			x.mu.Lock()
			if p.capture != nil {
				x.ev.RespBody = p.capture.String()
			}
			x.mu.Unlock()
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

// MarkBlocked notes that a body rule cut the message.
func (x *Exchange) MarkBlocked(direction string) {
	x.mu.Lock()
	x.ev.Blocked = direction
	x.mu.Unlock()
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
	ended bool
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
	if !c.ended {
		c.ended = true
		if c.end != nil {
			c.end(err)
		}
	}
}

func (c *countBody) Close() error {
	err := c.rc.Close()
	c.finish(nil)
	return err
}
