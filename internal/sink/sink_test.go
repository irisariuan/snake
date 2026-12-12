package sink

import (
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func listen(t *testing.T, s *Sink) string {
	t.Helper()
	if err := s.Listen(0, false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	return s.Addr()
}

func waitOpen(t *testing.T, s *Sink, want int) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if s.Stats().Open == want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("open = %d, want %d", s.Stats().Open, want)
}

// The connection opens, what is sent is taken, and nothing ever comes back.
func TestHoldsSilently(t *testing.T) {
	s := &Sink{}
	addr := listen(t, s)
	c, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatalf("the sink must accept: %v", err)
	}
	defer c.Close()
	if _, err := c.Write(make([]byte, 64<<10)); err != nil {
		t.Fatalf("write: %v", err)
	}
	waitOpen(t, s, 1)
	_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	n, err := c.Read(make([]byte, 16))
	if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read = %d, %v: want silence (a timeout)", n, err)
	}
	// The client giving up frees the slot.
	c.Close()
	waitOpen(t, s, 0)
	if st := s.Stats(); st.Total != 1 || st.Evicted != 0 {
		t.Fatalf("stats %+v", st)
	}
}

// Beyond Max the oldest connection is closed to make room.
func TestEvictsOldest(t *testing.T) {
	s := &Sink{Max: 2}
	addr := listen(t, s)
	var cs []net.Conn
	for i := 0; i < 3; i++ {
		c, err := net.Dial("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		cs = append(cs, c)
		if i < 2 {
			waitOpen(t, s, i+1) // accepted in order
		}
	}
	_ = cs[0].SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := cs[0].Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("oldest connection still held: %v", err)
	}
	waitOpen(t, s, 2)
	_ = cs[2].SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := cs[2].Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("newest connection not held: %v", err)
	}
	if st := s.Stats(); st.Evicted != 1 || st.Total != 3 {
		t.Fatalf("stats %+v", st)
	}
}

// A connection is not held for ever.
func TestMaxAge(t *testing.T) {
	s := &Sink{MaxAge: 100 * time.Millisecond}
	addr := listen(t, s)
	c, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, io.ErrNoProgress) {
		t.Fatalf("connection outlived MaxAge: %v", err)
	}
	waitOpen(t, s, 0)
}

// Stop closes what is held and the port.
func TestStop(t *testing.T) {
	s := &Sink{}
	addr := listen(t, s)
	c, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	waitOpen(t, s, 1)
	s.Stop()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("held connection survived Stop: %v", err)
	}
	if s.Running() {
		t.Fatal("still running")
	}
	if c2, err := net.DialTimeout("tcp4", addr, time.Second); err == nil {
		c2.Close()
		t.Fatal("port still open after Stop")
	}
}
