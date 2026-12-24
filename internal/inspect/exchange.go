package inspect

import (
	"net/netip"

	"github.com/irisariuan/snake-core/shared/inspect"
)

// The viewer's parts, which the client apps use too.
type (
	Hub      = inspect.Hub
	Event    = inspect.Event
	Exchange = inspect.Exchange
	Viewer   = inspect.Viewer
	Draft    = inspect.Draft
	Answer   = inspect.Answer
	Options  = inspect.Options
)

// ErrGone: an event is no longer kept.
var ErrGone = inspect.ErrGone

// NewHub returns the hub of a program that intercepts. The page also shows
// the requests to sites with rules from before it was opened.
func NewHub() *Hub { return &Hub{KeepAll: true} }

// Counters are the rules' matches since the daemon started.
type Counters struct {
	Recorded uint64 `json:"recorded"`
	Blocked  uint64 `json:"blocked"`
	Replaced uint64 `json:"replaced"`
	Routed   uint64 `json:"routed"`
	Viewers  int    `json:"viewers"`
	Content  bool   `json:"content"`
}

// Stats returns a hub's counters.
func Stats(h *Hub) Counters {
	c := h.Counters()
	return Counters{Recorded: c.Recorded, Blocked: c.Blocked, Replaced: c.Replaced, Routed: c.Routed, Viewers: h.Viewers(), Content: h.Content()}
}

// Begin starts an exchange of a device with a site at dst. mac is the
// device's, "" when not known. set may be nil (viewer only); hub may be nil.
func Begin(set *Set, hub *Hub, client netip.Addr, mac string, dst netip.Addr, host, proto string) *Exchange {
	o := Options{Hub: hub, App: mac, Client: client.Unmap().String(), Host: host, Dst: dst.Unmap().String(), Proto: proto, Decoder: Decoder, AllEncodings: true}
	if set != nil {
		o.Rules, o.Policy = set.Rules, set.PolicyName
		if set.Learn != nil && dst.IsValid() {
			o.Route = func() { set.Learn(dst) }
		}
	}
	return inspect.Begin(o)
}
