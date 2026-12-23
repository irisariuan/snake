package inspect

import (
	"sync"
	"sync/atomic"
	"time"
)

const (
	hubKeep = 200 // events kept for a viewer that opens later
	// contentFor is how long "show content" stays on without a viewer.
	contentFor = 10 * time.Minute
)

// Counters are the rules' matches since the daemon started.
type Counters struct {
	Recorded uint64 `json:"recorded"`
	Blocked  uint64 `json:"blocked"`
	Replaced uint64 `json:"replaced"`
	Routed   uint64 `json:"routed"`
	Viewers  int    `json:"viewers"`
	Content  bool   `json:"content"`
}

// Hub hands events to the live viewers. Everything it keeps is in memory.
type Hub struct {
	id atomic.Uint64

	recorded, blocked, replaced, routed atomic.Uint64

	mu           sync.Mutex
	subs         map[chan Event]struct{}
	ring         []Event
	content      bool
	contentUntil time.Time
}

func (h *Hub) nextID() uint64 { return h.id.Add(1) }

func (h *Hub) count(action string) {
	switch action {
	case "block":
		h.blocked.Add(1)
	case "replace":
		h.replaced.Add(1)
	case "route":
		h.routed.Add(1)
	default:
		h.recorded.Add(1)
	}
}

// Watching reports whether a viewer is open: only then is traffic of
// sites without rules parsed.
func (h *Hub) Watching() bool {
	if h == nil {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs) > 0
}

// Content reports whether headers and bodies are kept for the viewer.
func (h *Hub) Content() bool {
	if h == nil {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.content && len(h.subs) == 0 && time.Now().After(h.contentUntil) {
		h.content = false
		h.scrub()
	}
	return h.content
}

// SetContent turns keeping headers and bodies on or off. Off also drops
// what was kept.
func (h *Hub) SetContent(on bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.content = on
	h.contentUntil = time.Now().Add(contentFor)
	if !on {
		h.scrub()
	}
}

// scrub removes kept content. h.mu is held.
func (h *Hub) scrub() {
	for i := range h.ring {
		h.ring[i].scrub()
	}
}

func (e *Event) scrub() {
	e.ReqHeaders, e.RespHeaders, e.ReqBody, e.RespBody = nil, nil, "", ""
}

// Stats returns the counters.
func (h *Hub) Stats() Counters {
	h.mu.Lock()
	n, c := len(h.subs), h.content
	h.mu.Unlock()
	return Counters{Recorded: h.recorded.Load(), Blocked: h.blocked.Load(), Replaced: h.replaced.Load(),
		Routed: h.routed.Load(), Viewers: n, Content: c}
}

func (h *Hub) publish(ev Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.content { // turned off since the exchange began
		ev.scrub()
	}
	// A later state of an event replaces the earlier one.
	replaced := false
	for i := len(h.ring) - 1; i >= 0 && i >= len(h.ring)-64; i-- {
		if h.ring[i].ID == ev.ID {
			h.ring[i] = ev
			replaced = true
			break
		}
	}
	if !replaced {
		h.ring = append(h.ring, ev)
		if len(h.ring) > hubKeep {
			h.ring = append(h.ring[:0], h.ring[len(h.ring)-hubKeep:]...)
		}
	}
	for ch := range h.subs {
		select {
		case ch <- ev:
		default: // a slow viewer misses events rather than slowing traffic
		}
	}
}

// remoteIDs keeps events of the helper apart from the router's own.
const remoteIDs = 1 << 52

// Remote shows an event that another machine (the helper) intercepted.
func (h *Hub) Remote(ev Event) {
	ev.ID |= remoteIDs
	h.publish(ev)
}

// Subscribe returns the kept events and a channel of new ones. cancel
// must be called.
func (h *Hub) Subscribe() (past []Event, ch <-chan Event, cancel func()) {
	c := make(chan Event, 256)
	h.mu.Lock()
	if h.subs == nil {
		h.subs = map[chan Event]struct{}{}
	}
	h.subs[c] = struct{}{}
	past = append([]Event(nil), h.ring...)
	h.mu.Unlock()
	return past, c, func() {
		h.mu.Lock()
		delete(h.subs, c)
		h.contentUntil = time.Now().Add(contentFor)
		h.mu.Unlock()
	}
}

// Clear drops the kept events.
func (h *Hub) Clear() {
	h.mu.Lock()
	h.ring = nil
	h.mu.Unlock()
}
