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

// Pairing by matching icons (snakey-protocol snakey/pair): the router
// either waits for a device to join its own snakey server (Waiting), or
// joins someone else's server as a device (Joining). Both show the same 7
// icons; the person confirms in the web UI.

const (
	// PairWait is how long the router waits for a device.
	PairWait = 10 * time.Minute
	// pairConfirm is how long one pairing may take once connected.
	pairConfirm = 5 * time.Minute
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
func IconsOf(ns [pair.IconCount]int) []Icon {
	out := make([]Icon, len(ns))
	for i, n := range ns {
		svg, _ := pair.IconSVG(n)
		svg = bytes.ReplaceAll(svg, []byte(`"#153f35"`), []byte(`"currentColor"`)) // fill and stroke
		out[i] = Icon{N: n, Name: pair.IconName(n), SVG: string(svg)}
	}
	return out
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

func newID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// Pairing states.
const (
	PairWaiting  = "waiting"  // no device yet
	PairIcons    = "icons"    // icons shown, waiting for the person here
	PairOther    = "other"    // confirmed here, waiting for the other side
	PairDone     = "done"     // paired
	PairFailed   = "failed"   // stopped; Error says why
	PairCanceled = "canceled" // stopped by the person
)

// PairStatus is what the web UI shows.
type PairStatus struct {
	ID    string `json:"id"`
	State string `json:"state"`
	Icons []Icon `json:"icons,omitempty"`
	// From is where the device connected from (Waiting).
	From string `json:"from,omitempty"`
	// Device is the name the device was added under (Waiting, done), or
	// the name the server listed this router under (Joining, done).
	Device string `json:"device,omitempty"`
	Error  string `json:"error,omitempty"`
	// Addresses and QR (an SVG) say where devices reach the router
	// (Waiting).
	Addresses []string `json:"addresses,omitempty"`
	QR        string   `json:"qr,omitempty"`
	// Nearby says whether devices on the LAN can list the router.
	Nearby bool `json:"nearby"`
	// Until is when the router stops waiting (Unix ms).
	Until int64 `json:"until,omitempty"`
}

// AddDevice adds a paired device to the router's own server and returns
// the name it was added under and the invite to hand it.
type AddDevice func(d pair.Device) (name, invite string, err error)

// Waiting is the router's server waiting for one device.
type Waiting struct {
	mu     sync.Mutex
	st     PairStatus
	ln     net.Listener
	ann    *pair.Announcer
	answer chan bool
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
	w := &Waiting{ln: ln, answer: make(chan bool, 1), add: add, cancel: cancel}
	w.st = PairStatus{ID: newID(), State: PairWaiting, Addresses: addrs, Until: time.Now().Add(PairWait).UnixMilli()}
	if len(addrs) > 0 {
		w.st.QR, _ = QRSVG(PairPrefix + strings.Join(addrs, ","))
	}
	if a, err := pair.Announce(name, port); err == nil {
		w.ann, w.st.Nearby = a, true
	}
	go w.run(ctx)
	return w, nil
}

// Status is the current state.
func (w *Waiting) Status() PairStatus {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.st
}

func (w *Waiting) set(f func(s *PairStatus)) {
	w.mu.Lock()
	f(&w.st)
	w.mu.Unlock()
}

func (w *Waiting) fail(state, msg string) {
	w.set(func(s *PairStatus) {
		if s.State != PairDone && s.State != PairCanceled {
			s.State, s.Error = state, msg
		}
	})
}

// Answer passes the person's verdict on the icons.
func (w *Waiting) Answer(match bool) error {
	if w.Status().State != PairIcons {
		return errors.New("no icons to confirm")
	}
	select {
	case w.answer <- match:
	default:
	}
	if match {
		w.set(func(s *PairStatus) { s.State = PairOther })
	}
	return nil
}

// Cancel stops waiting.
func (w *Waiting) Cancel() {
	w.set(func(s *PairStatus) {
		if s.State != PairDone && s.State != PairFailed {
			s.State = PairCanceled
		}
	})
	w.cancel()
}

// Active reports whether the router still waits or pairs.
func (w *Waiting) Active() bool {
	switch w.Status().State {
	case PairWaiting, PairIcons, PairOther:
		return true
	}
	return false
}

func (w *Waiting) run(ctx context.Context) {
	defer w.cancel()
	defer w.ln.Close()
	defer func() {
		if w.ann != nil {
			w.ann.Close()
		}
	}()
	go func() { <-ctx.Done(); w.ln.Close() }()
	conn, err := w.ln.Accept()
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			w.fail(PairFailed, "no device came within 10 minutes")
		} else {
			w.fail(PairCanceled, "")
		}
		return
	}
	w.ln.Close() // one device per wait
	if w.ann != nil {
		w.ann.Close()
	}
	defer conn.Close()
	go func() { <-ctx.Done(); conn.Close() }()
	conn.SetDeadline(time.Now().Add(pairConfirm))
	s, err := pair.Accept(conn)
	if err != nil {
		w.fail(PairFailed, err.Error())
		return
	}
	w.set(func(st *PairStatus) {
		st.State, st.Icons, st.From = PairIcons, IconsOf(s.Icons), conn.RemoteAddr().String()
	})
	var match bool
	select {
	case match = <-w.answer:
	case <-ctx.Done():
		w.fail(PairCanceled, "")
		return
	}
	if !match {
		s.Send(pair.Message{Type: pair.NoMatch, Error: "the router's owner said the icons differ"})
		w.fail(PairFailed, "the icons differ, so someone may be in between: nothing was added")
		return
	}
	m, err := s.Recv()
	if err != nil {
		w.fail(PairFailed, "the device went away before it confirmed")
		return
	}
	if m.Type != pair.Match || m.Device == nil {
		w.fail(PairFailed, "the device said the icons differ: nothing was added")
		return
	}
	if !auth.ValidPin(m.Device.Pin) {
		s.Send(pair.Message{Type: pair.NoMatch, Error: "bad pin"})
		w.fail(PairFailed, "the device sent a bad pin")
		return
	}
	if m.Device.MambaKey != "" {
		if _, err := mamba.ParseKey(m.Device.MambaKey); err != nil {
			m.Device.MambaKey = ""
		}
	}
	name, invite, err := w.add(*m.Device)
	if err != nil {
		s.Send(pair.Message{Type: pair.NoMatch, Error: "the router could not add the device: " + err.Error()})
		w.fail(PairFailed, "could not add the device: "+err.Error())
		return
	}
	if err := s.Send(pair.Message{Type: pair.Match, Name: name, Invite: invite}); err != nil {
		w.fail(PairFailed, name+" was added, but went away before it got the invite: give it the invite by hand, or remove it and pair again")
		return
	}
	w.set(func(st *PairStatus) { st.State, st.Device = PairDone, name })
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
	conn.SetDeadline(time.Now().Add(pairConfirm))
	s, err := pair.Dial(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	j := &Joining{s: s, conn: conn, name: name, keys: keys}
	j.st = PairStatus{ID: newID(), State: PairIcons, Icons: IconsOf(s.Icons)}
	return j, nil
}

// Status is the current state.
func (j *Joining) Status() PairStatus {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.st
}

// Answer passes the person's verdict. On a match it sends this router's
// public keys, waits for the server to confirm too, and returns the new
// tunnel's configuration.
func (j *Joining) Answer(match bool) (*Conf, error) {
	j.mu.Lock()
	if j.st.State != PairIcons {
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
	if !match {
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
	if j.st.State == PairIcons || j.st.State == PairOther {
		j.st.State = PairCanceled
	}
	j.mu.Unlock()
	j.conn.Close()
}
