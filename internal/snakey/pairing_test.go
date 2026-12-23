package snakey

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/snakeyconf"
	"github.com/irisariuan/snake-core/shared/snakeypair"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

func pairServer(t *testing.T) (*Waiting, string, chan pair.Device) {
	t.Helper()
	sc := testServer(t)
	sc.MambaPort = 7443
	var err error
	if sc.MambaKey, err = NewMambaKey(); err != nil {
		t.Fatal(err)
	}
	invite, err := sc.Invite("home.example.net")
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan pair.Device, 1)
	w, err := WaitForDevice("127.0.0.1:0", "test", nil, func(d pair.Device) (string, string, error) {
		got <- d
		return "added-" + d.Name, invite, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.Cancel)
	return w, w.Addr().String(), got
}

func waitState(t *testing.T, f func() PairStatus, want string) PairStatus {
	t.Helper()
	for i := 0; i < 300; i++ {
		if st := f(); st.State == want {
			return st
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("state %q never came (now %+v)", want, f())
	return PairStatus{}
}

func numbers(icons []Icon) []int {
	var out []int
	for _, i := range icons {
		out = append(out, i.N)
	}
	return out
}

func entered(icons []ColorIcon) (out []snakeypair.ColorIcon) {
	for _, i := range icons {
		out = append(out, snakeypair.ColorIcon{N: i.N, Color: i.Color})
	}
	return out
}

// The page lists the icons group by group, each once.
func TestAllIcons(t *testing.T) {
	seen := map[int]bool{}
	for i, ic := range AllIcons() {
		if seen[ic.N] || ic.Group != pair.IconGroups[i/8].Name || !strings.Contains(ic.SVG, "currentColor") || strings.Contains(ic.SVG, "<title") {
			t.Errorf("place %d: %d in %q", i, ic.N, ic.Group)
		}
		seen[ic.N] = true
	}
	if len(seen) != len(pair.IconNames) {
		t.Errorf("%d icons", len(seen))
	}
}

// One router waits, another joins and enters its icons: the joiner has a
// working configuration with the keys it sent.
func TestPairRouterToRouter(t *testing.T) {
	w, addr, got := pairServer(t)
	icons := w.Status().Enter
	if len(icons) != pair.EntryCount || icons[0].Group == "" || strings.Contains(icons[0].SVG, "#153f35") {
		t.Fatalf("icons to enter: %+v", icons)
	}
	j, err := JoinServer(context.Background(), addr, "r2")
	if err != nil {
		t.Fatal(err)
	}
	if st := j.Status(); st.State != PairEnter || len(st.Icons) != 0 {
		t.Fatalf("joiner: %+v", st)
	}
	conf, err := j.Answer(Verdict{Entered: entered(icons)})
	if err != nil {
		t.Fatal(err)
	}
	dev := <-got
	if dev.Name != "r2" || dev.Pin != conf.Pin || dev.MambaKey != conf.MambaPub() || conf.Mamba == nil {
		t.Fatalf("sent %+v, conf pin %s mamba %s", dev, conf.Pin, conf.MambaPub())
	}
	if _, err := Parse(conf.Text()); err != nil {
		t.Fatal(err)
	}
	if st := waitState(t, w.Status, PairDone); st.Device != "added-r2" || st.Pin == "" {
		t.Fatalf("%+v", st)
	}
	if j.Status().Device != "added-r2" {
		t.Fatalf("joiner: %+v", j.Status())
	}
}

// Wrong icons end the wait: nobody gets a second guess. Stopping, or too
// few icons, is no guess.
func TestPairWrongIcons(t *testing.T) {
	w, addr, got := pairServer(t)
	join := func() *Joining {
		// The server takes two connections of an address at a time. It may
		// not have seen yet that the last ones ended.
		for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			j, err := JoinServer(context.Background(), addr, "r2")
			if err == nil {
				return j
			}
			if time.Now().After(end) {
				t.Fatal(err)
			}
		}
	}
	wrong := entered(w.Status().Enter)
	wrong[4].Color = (wrong[4].Color + 1) % 5
	for _, v := range []Verdict{{}, {Entered: wrong[:3]}, {Match: true}} {
		if _, err := join().Answer(v); err == nil {
			t.Fatalf("%+v paired", v)
		}
	}
	if st := w.Status(); st.State != PairWaiting {
		t.Fatalf("a stopped pairing ended the wait: %+v", st)
	}
	if _, err := join().Answer(Verdict{Entered: wrong}); err == nil || !strings.Contains(err.Error(), "icons differ") {
		t.Fatalf("wrong icons: %v", err)
	}
	waitState(t, w.Status, PairFailed)
	select {
	case <-got:
		t.Fatal("a device was added with wrong icons")
	default:
	}
}

// A device from before entering icons compares them, once the person here
// chooses to.
func TestPairOlderDevice(t *testing.T) {
	for _, tc := range []struct{ here, there bool }{{true, true}, {true, false}, {false, true}} {
		w, addr, got := pairServer(t)
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		s, err := pair.Tunnel.Dial(conn)
		if err != nil {
			t.Fatal(err)
		}
		var older *OlderDevice
		for i := 0; i < 300 && older == nil; i++ {
			time.Sleep(10 * time.Millisecond)
			older = w.Status().Older
		}
		if older == nil || w.Status().State != PairWaiting || [7]int(numbers(older.Icons)) != s.Icons {
			t.Fatalf("older device: %+v", w.Status())
		}
		keys, err := snakeyconf.NewKeys("old")
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Answer(tc.here); err != nil {
			t.Fatal(err)
		}
		msg := pair.Message{Type: pair.NoMatch}
		if tc.there {
			msg = pair.Message{Type: pair.Match, Device: &pair.Device{Name: "old", Pin: keys.Pin}}
		}
		s.Send(msg)
		if tc.here && tc.there {
			if m, err := s.Recv(); err != nil || m.Name != "added-old" || m.Invite == "" {
				t.Fatalf("%+v, %v", m, err)
			}
			waitState(t, w.Status, PairDone)
			continue
		}
		waitState(t, w.Status, PairFailed)
		select {
		case <-got:
			t.Fatal("a device was added after a no")
		default:
		}
	}
}

// At an older server this router compares the icons, as before.
func TestPairJoinsOlderServer(t *testing.T) {
	sc := testServer(t)
	invite, err := sc.Invite("home.example.net")
	if err != nil {
		t.Fatal(err)
	}
	for _, match := range []bool{true, false} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		icons := make(chan pair.Icons, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			s, err := pair.Tunnel.Accept(conn)
			if err != nil {
				return
			}
			icons <- s.Icons
			if m, err := s.Recv(); err == nil && m.Type == pair.Match {
				s.Send(pair.Message{Type: pair.Match, Name: "r2", Invite: invite})
			}
		}()
		j, err := JoinServer(context.Background(), ln.Addr().String(), "r2")
		if err != nil {
			t.Fatal(err)
		}
		if st := j.Status(); st.State != PairIcons || [7]int(numbers(st.Icons)) != <-icons {
			t.Fatalf("joiner: %+v", st)
		}
		if _, err := j.Answer(Verdict{Match: match}); (err == nil) != match {
			t.Fatalf("match %v: %v", match, err)
		}
	}
}

func TestPairWaitCancel(t *testing.T) {
	w, addr, _ := pairServer(t)
	w.Cancel()
	waitState(t, w.Status, PairCanceled)
	if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		c.Close()
		// The listener may close a moment later; give it that moment.
		time.Sleep(50 * time.Millisecond)
		if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			c.Close()
			t.Fatal("still listening after cancel")
		}
	}
}

func TestPairAddFails(t *testing.T) {
	w, err := WaitForDevice("127.0.0.1:0", "test", nil, func(d pair.Device) (string, string, error) {
		return "", "", errors.New("full")
	})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Cancel()
	j, err := JoinServer(context.Background(), w.Addr().String(), "r2")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.Answer(Verdict{Entered: entered(w.Status().Enter)}); err == nil || !strings.Contains(err.Error(), "full") {
		t.Fatalf("joiner: %v", err)
	}
}

func TestQRSVGAndNoTarget(t *testing.T) {
	svg, err := QRSVG(snakeypair.Prefix + "192.168.50.1:7445")
	if err != nil || !strings.HasPrefix(svg, "<svg") {
		t.Fatal(err)
	}
	if _, err := JoinServer(context.Background(), " ", "r2"); err == nil || err.Error() != "enter the server's address, or paste its snakey-pair: line" {
		t.Fatal(err)
	}
}

// A server that connects and says nothing does not hold the page.
func TestPairSilentServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := JoinServer(ctx, ln.Addr().String(), "r2"); err == nil {
		t.Fatal("joined a silent server")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("gave up after %v", d)
	}
}
