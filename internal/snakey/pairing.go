package snakey

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"rsc.io/qr"

	"github.com/irisariuan/snake-core/shared/snakeypair"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

// Pairing by icons (snake-core shared/snakeypair): the router either waits
// for a device to join its own snakey server (Waiting), or joins someone
// else's server as a device (Joining). The server shows 5 coloured icons and
// the person enters them on the device. With an older version on the other
// side both show the same 7 icons, and the person compares them.

// Icon is one icon to show: its number, name (for screen readers), the
// group the page lists it in and its SVG picture (32x32; fill is
// currentColor so it follows the page's colour).
type Icon struct {
	N     int    `json:"n"`
	Name  string `json:"name"`
	Group string `json:"group"`
	SVG   string `json:"svg"`
}

// ColorIcon is an icon to enter, in one of 5 colours (0-4, PAIR_COLORS in
// app.js); its name says both.
type ColorIcon struct {
	Icon
	Color int `json:"color"`
}

func colorIconsOf(in []snakeypair.ColorIcon) []ColorIcon {
	out := make([]ColorIcon, len(in))
	for i, c := range in {
		out[i] = ColorIcon{Icon: IconOf(c.N), Color: c.Color}
		out[i].Name = c.Name
	}
	return out
}

// IconsOf adds the pictures.
func IconsOf(in []snakeypair.Icon) []Icon {
	out := make([]Icon, len(in))
	for i, n := range in {
		out[i] = IconOf(n.N)
	}
	return out
}

var svgTitle = regexp.MustCompile(`\s*<title>[^<]*</title>`)

// IconOf is the icon with the number n, with its picture.
func IconOf(n int) Icon {
	svg, _ := pair.IconSVG(n)
	svg = bytes.ReplaceAll(svg, []byte(`"#153f35"`), []byte(`"currentColor"`)) // fill and stroke
	svg = svgTitle.ReplaceAll(svg, nil)                                        // a browser shows it as a tooltip
	return Icon{N: n, Name: pair.IconName(n), Group: pair.GroupOf(n), SVG: string(svg)}
}

// QRSVG draws text as a QR code in SVG, black on white with the 4-module
// quiet zone.
func QRSVG(text string) (string, error) {
	c, err := qr.Encode(text, qr.M)
	if err != nil {
		return "", err
	}
	n := c.Size + 8
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges"><rect width="%d" height="%d" fill="#fff"/><path fill="#000" d="`, n, n, n, n)
	for y := 0; y < c.Size; y++ {
		for x := 0; x < c.Size; x++ {
			if c.Black(x, y) {
				fmt.Fprintf(&b, "M%d %dh1v1h-1z", x+4, y+4)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String(), nil
}

// AllIcons are the 64 icons to choose from, group by group: not in the order
// of their numbers (see IconOf).
var AllIcons = sync.OnceValue(func() []Icon {
	var out []Icon
	for _, g := range pair.IconGroups {
		for _, n := range g.Icons {
			out = append(out, IconOf(n))
		}
	}
	return out
})

// Pairing states.
const (
	PairWaiting  = snakeypair.StateWaiting  // no device yet
	PairEnter    = "enter"                  // the person enters the server's icons here (Joining)
	PairIcons    = snakeypair.StateIcons    // the person compares icons here (Joining an older server)
	PairOther    = snakeypair.StateOther    // answered here, waiting for the other side
	PairDone     = snakeypair.StateDone     // paired
	PairFailed   = snakeypair.StateFailed   // stopped; Error says why
	PairCanceled = snakeypair.StateCanceled // stopped by the person
)

// PairStatus is what the web UI shows.
type PairStatus struct {
	ID    string `json:"id"`
	State string `json:"state"`
	// Enter is the icons to enter on the device (Waiting).
	Enter []ColorIcon `json:"enter,omitempty"`
	// Older is a connected device of an older version, while waiting:
	// the person may compare its icons and Answer.
	Older *OlderDevice `json:"older,omitempty"`
	// OlderRefused says that an older device came that this wait cannot
	// take any more: a new one can.
	OlderRefused bool `json:"older_refused,omitempty"`
	// OlderAgain says that an older device came that asks for 7 icons:
	// once it connects again it can compare.
	OlderAgain bool `json:"older_again,omitempty"`
	// Icons are the icons to compare.
	Icons []Icon `json:"icons,omitempty"`
	// From is where the device connected from (Waiting).
	From string `json:"from,omitempty"`
	// Device is the name the device was added under (Waiting: done, or
	// failed when it did not get the invite), or
	// the name the server listed this router under (Joining, done).
	Device string `json:"device,omitempty"`
	// Pin is the pin of the device the router adds (Waiting), set before
	// it does: whatever happens then, the device may be on the list.
	Pin   string `json:"pin,omitempty"`
	Error string `json:"error,omitempty"`
	// Addresses and QR (an SVG) say where devices reach the router
	// (Waiting).
	Addresses []string `json:"addresses,omitempty"`
	QR        string   `json:"qr,omitempty"`
	// Nearby says whether devices on the LAN can list the router.
	Nearby bool `json:"nearby"`
	// Until is when the router stops waiting (Unix ms).
	Until int64 `json:"until,omitempty"`
}

// OlderDevice is a device that cannot take the icons to enter.
type OlderDevice struct {
	From  string `json:"from"`
	Icons []Icon `json:"icons"`
}

// AddDevice adds a paired device to the router's own server and returns
// the name it was added under and the invite to hand it.
type AddDevice func(d pair.Device) (name, invite string, err error)

// Waiting is the router's server waiting for one device.
type Waiting struct {
	*snakeypair.Waiting
	qr string

	mu  sync.Mutex
	pin string // PairStatus.Pin
}

// WaitForDevice starts waiting on listen (":7445") for one device, listed
// nearby as name; addrs are the addresses to show (and put in the QR code),
// without a port.
func WaitForDevice(listen, name string, addrs []string, add AddDevice) (*Waiting, error) {
	w := &Waiting{}
	var err error
	w.Waiting, err = snakeypair.WaitForDevice(snakeypair.WaitOptions{Name: name, Listen: listen, Addrs: addrs, Self: "router", Enter: true},
		func(d pair.Device, _ string) (string, string, func(), error) {
			w.mu.Lock()
			w.pin = d.Pin
			w.mu.Unlock()
			name, invite, err := add(d)
			return name, invite, nil, err
		})
	if err != nil {
		return nil, err
	}
	if text := w.Waiting.Status().QR; text != "" {
		w.qr, _ = QRSVG(text)
	}
	return w, nil
}

// Status is the current state.
func (w *Waiting) Status() PairStatus {
	out := shown(w.Waiting.Status(), w.qr)
	w.mu.Lock()
	out.Pin = w.pin
	w.mu.Unlock()
	return out
}

// ShownPairing is the state of a wait with its pictures.
func ShownPairing(st snakeypair.Status) PairStatus {
	qr := ""
	if st.QR != "" && st.State == PairWaiting {
		qr, _ = QRSVG(st.QR)
	}
	return shown(st, qr)
}

func shown(st snakeypair.Status, qr string) PairStatus {
	out := PairStatus{ID: st.ID, State: st.State, Enter: colorIconsOf(st.Enter), OlderRefused: st.OlderRefused, OlderAgain: st.OlderAgain, Icons: IconsOf(st.Icons),
		From: st.From, Device: st.Device, Error: st.Error, Addresses: st.Addresses, QR: qr, Nearby: st.Nearby, Until: st.Until}
	if st.Older != nil {
		out.Older = &OlderDevice{From: st.Older.From, Icons: IconsOf(st.Older.Icons)}
	}
	return out
}

// Joining is this router joining someone else's server as a device: a
// new outbound snakey tunnel.
type Joining struct {
	j  *snakeypair.Joining
	mu sync.Mutex
	st PairStatus
}

// Verdict is the person's answer when joining a server: the icons
// entered (state enter), or whether the compared ones match (state
// icons). The zero value stops the pairing.
type Verdict = snakeypair.Verdict

// JoinServer connects to a server that waits for a device (where: an
// address, host:port, or its snakey-pair: line) and runs the key
// agreement; name is what this router asks to be listed as.
func JoinServer(ctx context.Context, where, name string) (*Joining, error) {
	sj, err := snakeypair.Join(ctx, where, snakeypair.JoinOptions{Name: orRouter(name), Self: "router", Enter: true})
	if errors.Is(err, snakeypair.ErrNoTarget) {
		return nil, errors.New("enter the server's address, or paste its " + snakeypair.Prefix + " line")
	}
	if err != nil {
		return nil, err
	}
	j := &Joining{j: sj, st: PairStatus{ID: sj.ID, State: PairEnter}}
	if !sj.Enter {
		j.st.State, j.st.Icons = PairIcons, IconsOf(sj.Icons)
	}
	return j, nil
}

// Status is the current state.
func (j *Joining) Status() PairStatus {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.st
}

// Answer passes the person's answer. When it is right it sends this
// router's public keys, waits for the server to add them, and returns the
// new tunnel's configuration.
func (j *Joining) Answer(v Verdict) (*Conf, error) {
	j.mu.Lock()
	if j.st.State != PairEnter && j.st.State != PairIcons {
		j.mu.Unlock()
		return nil, errors.New("no icons to confirm")
	}
	j.st.State = PairOther
	j.mu.Unlock()
	p, err := j.j.Answer(v)
	err = said(err)
	j.mu.Lock()
	defer j.mu.Unlock()
	if err != nil {
		j.st.State, j.st.Error = PairFailed, err.Error()
		return nil, err
	}
	j.st.State, j.st.Device = PairDone, p.Listed
	return served(p.Conf), nil
}

// Cancel stops the pairing. Once answered it goes on: the server may
// already be adding this router.
func (j *Joining) Cancel() {
	j.mu.Lock()
	stop := j.st.State == PairEnter || j.st.State == PairIcons
	if stop {
		j.st.State = PairCanceled
	}
	j.mu.Unlock()
	if stop {
		j.j.Cancel()
	}
}
