package inspect

import (
	"net/netip"

	"github.com/irisariuan/snake-core/shared/inspect"
)

// The viewer's parts, which the client apps use too.
type (
	Hub         = inspect.Hub
	Event       = inspect.Event
	Exchange    = inspect.Exchange
	Viewer      = inspect.Viewer
	Draft       = inspect.Draft
	Answer      = inspect.Answer
	Reply       = inspect.Reply
	ReplyAnswer = inspect.ReplyAnswer
	Options     = inspect.Options
	Origin      = inspect.Origin
)

// ErrGone: an event is no longer kept.
var ErrGone = inspect.ErrGone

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

// Describe adds what the router knows of an exchange of a device with a site
// at dst: the policy whose rules s are (nil: none), and what else a router can
// do that a phone cannot. mac is the device's hardware address ("": not known).
func (s *Set) Describe(o *Options, client netip.Addr, mac string, dst netip.Addr) {
	o.App, o.Client = mac, client.Unmap().String()
	if dst.IsValid() {
		o.Dst = dst.Unmap().String()
	}
	o.Decoder, o.AllEncodings = decoder, true
	if s == nil {
		return
	}
	o.Policy = s.PolicyName
	if s.Learn != nil && dst.IsValid() {
		o.Route = func() { s.Learn(dst) }
	}
}
