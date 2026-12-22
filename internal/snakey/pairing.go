package snakey

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"rsc.io/qr"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

// Pairing by icons (snakey-protocol snakey/pair): the router either waits
// for a device to join its own snakey server (Waiting), or joins someone
// else's server as a device (Joining). The server shows 7 icons and the
// person enters them on the device. With an older version on the other
// side both show the same 7 icons, and the person compares them.

const (
	// PairWait is how long the router waits for a device.
	PairWait = 10 * time.Minute
	// pairGreet is how long the key agreement may take.
	pairGreet = 15 * time.Second
	// pairConfirm is how long the person joining a server may take.
	pairConfirm = 5 * time.Minute
	// pairFinish is how long handing over the invite may take, pairAdd
	// how long the other side may take to add this router: longer than
	// restarting its servers takes.
	pairFinish = 30 * time.Second
	pairAdd    = 2 * time.Minute
	// PairPrefix starts the text of the QR code: where to connect.
	PairPrefix = "snakey-pair:"
)

// Icon is one icon to show: its number, name and SVG picture (32x32;
// fill is currentColor so it follows the page's colour).
type Icon struct {
	N    int    `json:"n"`
	Name string `json:"name"`
	SVG  string `json:"svg"`
}

// IconsOf turns icon numbers into icons to show.
func IconsOf(ns pair.Icons) []Icon {
	out := make([]Icon, len(ns))
	for i, n := range ns {
		out[i] = icon(n)
	}
	return out
}

func icon(n int) Icon {
	svg, _ := pair.IconSVG(n)
	svg = bytes.ReplaceAll(svg, []byte(`"#153f35"`), []byte(`"currentColor"`)) // fill and stroke
	return Icon{N: n, Name: pair.IconName(n), SVG: string(svg)}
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

// AllIcons are the 64 icons to choose from, by number.
var AllIcons = sync.OnceValue(func() []Icon {
	out := make([]Icon, 64)
	for n := range out {
		out[n] = icon(n)
	}
	return out
})

func newID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// Pairing states.
const (
	PairWaiting  = "waiting"  // no device yet
	PairEnter    = "enter"    // the person enters the server's icons here (Joining)
	PairIcons    = "icons"    // the person compares icons here (Joining an older server)
	PairOther    = "other"    // answered here, waiting for the other side
	PairDone     = "done"     // paired
	PairFailed   = "failed"   // stopped; Error says why
	PairCanceled = "canceled" // stopped by the person
)

// PairStatus is what the web UI shows.
type PairStatus struct {
	ID    string `json:"id"`
	State string `json:"state"`
	// Enter is the icons to enter on the device (Waiting).
	Enter []Icon `json:"enter,omitempty"`
	// Older is a connected device of an older version, while waiting:
	// the person may compare its icons and Answer.
	Older *OlderDevice `json:"older,omitempty"`
	// OlderRefused says that an older device came that this wait cannot
	// take any more: a new one can.
	OlderRefused bool `json:"older_refused,omitempty"`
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
	mu     sync.Mutex
	st     PairStatus // while an older device waits, see Status
	adding bool       // the device is being added: Cancel waits for the outcome
	ann    *pair.Announcer
	wait   *pair.Waiter
	addr   net.Addr
	add    AddDevice
	cancel context.CancelFunc
}

// WaitForDevice starts waiting on listen (":7445") for one device, listed
// nearby as name; addrs are the addresses to show (and put in the QR code).
func WaitForDevice(listen, name string, addrs []string, add AddDevice) (*Waiting, error) {
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, fmt.Errorf("cannot wait for a device on %s: %w", listen, err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	for i, a := range addrs {
		if _, _, err := net.SplitHostPort(a); err != nil {
			addrs[i] = net.JoinHostPort(a, strconv.Itoa(port))
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), PairWait)
	code := pair.NewCode()
	w := &Waiting{addr: ln.Addr(), add: add, cancel: cancel}
	w.st = PairStatus{ID: newID(), State: PairWaiting, Enter: IconsOf(code.Icons()), Addresses: addrs, Until: time.Now().Add(PairWait).UnixMilli()}
	if len(addrs) > 0 {
		w.st.QR, _ = QRSVG(PairPrefix + strings.Join(addrs, ","))
	}
	if a, err := pair.Announce(name, port); err == nil {
		w.ann, w.st.Nearby = a, true
	}
	w.wait = pair.Tunnel.Wait(ctx, ln, pair.WaitOptions{Code: code})
	go w.run()
	return w, nil
}

// Status is the current state.
func (w *Waiting) Status() PairStatus {
	w.mu.Lock()
	defer w.mu.Unlock()
	st := w.st
	if st.State == PairWaiting {
		st.OlderRefused = w.wait.TurnedAway()
		if o := w.wait.Older(); o != nil {
			st.Older = &OlderDevice{From: o.From.String(), Icons: IconsOf(o.Icons)}
		}
	}
	return st
}

// end ends the wait, unless it has already ended.
func (w *Waiting) end(state, msg string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	switch w.st.State {
	case PairWaiting, PairOther:
		w.st.State, w.st.Error = state, msg
	}
}

// Answer passes the person's verdict on the icons of an older device.
func (w *Waiting) Answer(match bool) error {
	w.mu.Lock()
	o, waiting := w.wait.Older(), w.st.State == PairWaiting
	w.mu.Unlock()
	if !waiting {
		return errors.New("no icons to confirm")
	}
	// Not under w.mu: a no is sent to the device.
	if err := w.wait.Compare(match); err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if match && o != nil && w.st.State == PairWaiting {
		w.st.State, w.st.From, w.st.Icons = PairOther, o.From.String(), IconsOf(o.Icons)
	}
	return nil
}

// Cancel stops waiting. A device already being added is added (and the
// state says so).
func (w *Waiting) Cancel() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.adding {
		return
	}
	if w.st.State == PairWaiting || w.st.State == PairOther {
		w.st.State = PairCanceled
	}
	w.cancel()
}

// Active reports whether the router still waits or pairs.
func (w *Waiting) Active() bool {
	switch w.Status().State {
	case PairWaiting, PairOther:
		return true
	}
	return false
}

func (w *Waiting) run() {
	defer w.cancel()
	r := <-w.wait.Done()
	if w.ann != nil {
		w.ann.Close()
	}
	switch {
	case errors.Is(r.Err, context.DeadlineExceeded):
		if w.Status().State == PairOther {
			w.end(PairFailed, "the device did not confirm in time")
			return
		}
		w.end(PairFailed, "no device was paired within 10 minutes")
	case errors.Is(r.Err, context.Canceled):
		w.end(PairCanceled, "")
	case errors.Is(r.Err, pair.ErrWrongIcons):
		w.end(PairFailed, "a device sent wrong icons, by mistake or as a guess: start again for new ones")
	case r.Err != nil:
		w.end(PairFailed, r.Err.Error())
	default:
		w.pair(r.Session, r.Device)
	}
}

// pair adds the device and hands it the invite.
func (w *Waiting) pair(s *pair.Session, d pair.Device) {
	defer s.Close()
	s.SetDeadline(time.Now().Add(pairFinish))
	if !auth.ValidPin(d.Pin) {
		s.Send(pair.Message{Type: pair.NoMatch, Error: "bad pin"})
		w.end(PairFailed, "the device sent a bad pin")
		return
	}
	if d.MambaKey != "" {
		if _, err := mamba.ParseKey(d.MambaKey); err != nil {
			d.MambaKey = ""
		}
	}
	w.mu.Lock()
	canceled := w.st.State != PairWaiting && w.st.State != PairOther
	w.adding = !canceled
	if w.adding {
		w.st.Pin = d.Pin
	}
	w.mu.Unlock()
	if canceled {
		s.Send(pair.Message{Type: pair.NoMatch, Error: "the router's owner stopped the pairing"})
		return
	}
	name, invite, err := w.add(d)
	s.SetDeadline(time.Now().Add(pairFinish)) // adding may have taken a while
	if err != nil {
		s.Send(pair.Message{Type: pair.NoMatch, Error: "the router could not add the device: " + err.Error()})
		w.end(PairFailed, "could not add the device: "+err.Error())
		return
	}
	if err := s.Send(pair.Message{Type: pair.Match, Name: name, Invite: invite}); err != nil {
		w.mu.Lock()
		w.st.Device = name
		w.mu.Unlock()
		w.end(PairFailed, name+" was added, but went away before it got the invite: give it the invite by hand, or remove it and pair again")
		return
	}
	w.mu.Lock()
	w.st.State, w.st.Device = PairDone, name
	w.mu.Unlock()
}

// Joining is this router joining someone else's server as a device: a
// new outbound snakey tunnel.
type Joining struct {
	mu   sync.Mutex
	st   PairStatus
	s    *pair.Session
	conn net.Conn
	name string
	keys deviceKeys
	conf *Conf
}

// deviceKeys are a device's keys, made before pairing because their
// public halves cross over during it.
type deviceKeys struct {
	cert, key, pin string
	mambaPriv      mamba.Key
	mambaPub       string
}

func newDeviceKeys(name string) (deviceKeys, error) {
	var k deviceKeys
	certPEM, keyPEM, pin, err := auth.GenerateIdentity(name)
	if err != nil {
		return k, err
	}
	priv, pub, err := mamba.GenerateKey()
	if err != nil {
		return k, err
	}
	k.cert, k.key, k.pin, k.mambaPriv, k.mambaPub = string(certPEM), string(keyPEM), pin, priv, pub.String()
	return k, nil
}

// PairTargets turns what the person typed (an address, host:port, or a
// snakey-pair: line) into addresses to try, in order.
func PairTargets(s string) ([]string, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, PairPrefix)
	var out []string
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(part); err != nil {
			part = net.JoinHostPort(strings.Trim(part, "[]"), strconv.Itoa(pair.Port))
		}
		out = append(out, part)
	}
	if len(out) == 0 {
		return nil, errors.New("enter the server's address, or paste its snakey-pair: line")
	}
	return out, nil
}

// JoinServer connects to a server that waits for a device and runs the
// key agreement; name is what this router asks to be listed as. dial
// connects (through the right interface); nil uses a plain dial.
func JoinServer(ctx context.Context, targets []string, name string, dial func(ctx context.Context, addr string) (net.Conn, error)) (*Joining, error) {
	if dial == nil {
		dial = func(ctx context.Context, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		}
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = "router"
	}
	keys, err := newDeviceKeys(name)
	if err != nil {
		return nil, err
	}
	var conn net.Conn
	lastErr := errors.New("no address")
	for _, t := range targets {
		dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		conn, lastErr = dial(dctx, t)
		cancel()
		if lastErr == nil {
			break
		}
	}
	if conn == nil {
		return nil, fmt.Errorf("cannot reach the server (does it wait for a device?): %w", lastErr)
	}
	// The person has not been asked anything yet: a server that does not
	// answer, or a page that has gone, ends it soon.
	conn.SetDeadline(time.Now().Add(pairGreet))
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	s, err := pair.Tunnel.DialEnter(conn)
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(pairConfirm))
	j := &Joining{s: s, conn: conn, name: name, keys: keys}
	j.st = PairStatus{ID: newID(), State: PairEnter}
	if !s.Entering {
		j.st.State, j.st.Icons = PairIcons, IconsOf(s.Icons)
	}
	return j, nil
}

// Status is the current state.
func (j *Joining) Status() PairStatus {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.st
}

// Verdict is the person's answer when joining a server: the icons
// entered (state enter), or whether the compared ones match (state
// icons). The zero value stops the pairing.
type Verdict struct {
	Icons []int
	Match bool
}

// Answer passes the person's answer. When it is right it sends this
// router's public keys, waits for the server to add them, and returns the
// new tunnel's configuration.
func (j *Joining) Answer(v Verdict) (*Conf, error) {
	j.mu.Lock()
	enter := j.st.State == PairEnter
	if !enter && j.st.State != PairIcons {
		j.mu.Unlock()
		return nil, errors.New("no icons to confirm")
	}
	j.st.State = PairOther
	j.mu.Unlock()
	defer j.conn.Close()
	fail := func(msg string) (*Conf, error) {
		j.mu.Lock()
		j.st.State, j.st.Error = PairFailed, msg
		j.mu.Unlock()
		return nil, errors.New(msg)
	}
	if enter {
		if len(v.Icons) == 0 {
			return fail("pairing stopped") // the server goes on waiting
		}
		var icons pair.Icons
		if len(v.Icons) != len(icons) {
			return fail(fmt.Sprintf("enter all %d icons: start again", len(icons)))
		}
		copy(icons[:], v.Icons)
		j.conn.SetDeadline(time.Now().Add(pairFinish))
		if err := j.s.Enter(icons); errors.Is(err, pair.ErrWrongIcons) {
			return fail("the icons differ from those of the server: start again there and enter its new ones. If it still shows the same icons, something else answered in its place: pair on a network you trust")
		} else if err != nil {
			return fail("the connection to the server ended: connect again, and if it no longer waits, start again there")
		}
		j.conn.SetDeadline(time.Now().Add(pairAdd))
	} else if !v.Match {
		j.s.Send(pair.Message{Type: pair.NoMatch, Error: "the router's owner said the icons differ"})
		return fail("the icons differ, so someone may be in between: stopped")
	}
	if err := j.s.Send(pair.Message{Type: pair.Match, Device: &pair.Device{Name: j.name, Pin: j.keys.pin, MambaKey: j.keys.mambaPub}}); err != nil {
		return fail("the server went away")
	}
	m, err := j.s.Recv()
	if err != nil {
		return fail("the server went away before it confirmed")
	}
	if m.Type != pair.Match {
		if m.Error != "" {
			return fail("the server did not add this router: " + m.Error)
		}
		return fail("the server did not add this router")
	}
	c, err := importWith(m.Invite, j.name, &j.keys)
	if err != nil {
		return fail("the server sent a bad invite: " + err.Error())
	}
	j.mu.Lock()
	j.st.State, j.st.Device, j.conf = PairDone, m.Name, c
	j.mu.Unlock()
	return c, nil
}

// Cancel stops the pairing.
func (j *Joining) Cancel() {
	j.mu.Lock()
	switch j.st.State {
	case PairEnter, PairIcons, PairOther:
		j.st.State = PairCanceled
	}
	j.mu.Unlock()
	j.conn.Close()
}
