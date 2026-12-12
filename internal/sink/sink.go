// Package sink holds blocked TCP connections open instead of refusing
// them: the "pretend" drop mode. The client's connection is accepted (its
// handshake completes), whatever it sends is read and thrown away, and
// nothing is ever sent back. To the client the server looks reachable but
// silent, where a refused connection tells it at once that it is blocked.
//
// A held connection costs a file descriptor and a goroutine, so their
// number and lifetime are bounded: beyond Max the oldest is closed, and
// each is closed after MaxAge.
package sink

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/irisariuan/snake/internal/logx"
)

// Defaults.
const (
	DefaultMax    = 512
	DefaultMaxAge = 10 * time.Minute
)

// Stats are the sink's counters.
type Stats struct {
	Listen  string `json:"listen,omitempty"` // "" when not listening
	Open    int    `json:"open"`             // connections held now
	Total   uint64 `json:"total"`            // connections held since start
	Evicted uint64 `json:"evicted"`          // closed early to make room
}

// Sink holds connections. The zero value is ready to use.
type Sink struct {
	// Max is the most connections held at once (0: DefaultMax).
	Max int
	// MaxAge is how long a connection is held at most (0: DefaultMaxAge).
	MaxAge time.Duration

	mu      sync.Mutex
	lns     []net.Listener
	port    int
	v6      bool
	held    map[uint64]*net.TCPConn
	next    uint64 // id of the next held connection; ids grow with age order
	oldest  uint64 // no held connection has a smaller id
	total   atomic.Uint64
	evicted atomic.Uint64
}

func (s *Sink) max() int {
	if s.Max > 0 {
		return s.Max
	}
	return DefaultMax
}

func (s *Sink) maxAge() time.Duration {
	if s.MaxAge > 0 {
		return s.MaxAge
	}
	return DefaultMaxAge
}

// Listen makes the sink accept connections on port (all addresses; IPv6
// too with v6). Calling it again with the same arguments changes nothing.
func (s *Sink) Listen(port int, v6 bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.lns) > 0 && s.port == port && s.v6 == v6 {
		return nil
	}
	s.closeListenersLocked()
	p := strconv.Itoa(port)
	ln, err := net.Listen("tcp4", net.JoinHostPort("0.0.0.0", p))
	if err != nil {
		return fmt.Errorf("drop sink: %w", err)
	}
	s.lns = append(s.lns, ln)
	if v6 {
		if ln6, err := net.Listen("tcp6", net.JoinHostPort("::", p)); err == nil {
			s.lns = append(s.lns, ln6)
		} else {
			logx.Warnf("drop sink: IPv6 listener: %v", err)
		}
	}
	s.port, s.v6 = port, v6
	for _, l := range s.lns {
		go s.serve(l)
	}
	logx.Infof("drop sink listening on port %d", port)
	return nil
}

// Running reports whether the sink is listening.
func (s *Sink) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.lns) > 0
}

// Addr is the first listener's address ("" when not listening).
func (s *Sink) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.lns) == 0 {
		return ""
	}
	return s.lns[0].Addr().String()
}

// Stop closes the listeners and every held connection.
func (s *Sink) Stop() {
	s.mu.Lock()
	was := len(s.lns) > 0
	s.closeListenersLocked()
	held := s.held
	s.held = nil
	s.mu.Unlock()
	for _, c := range held {
		reset(c)
	}
	if was {
		logx.Infof("drop sink stopped")
	}
}

func (s *Sink) closeListenersLocked() {
	for _, l := range s.lns {
		_ = l.Close()
	}
	s.lns = nil
}

// Stats returns the counters.
func (s *Sink) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Stats{Open: len(s.held), Total: s.total.Load(), Evicted: s.evicted.Load()}
	if len(s.lns) > 0 {
		st.Listen = s.lns[0].Addr().String()
	}
	return st
}

func (s *Sink) serve(ln net.Listener) {
	var delay time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// Out of file descriptors and the like: back off.
			if delay == 0 {
				delay = 5 * time.Millisecond
			} else if delay < time.Second {
				delay *= 2
			}
			logx.Warnf("drop sink: accept: %v", err)
			time.Sleep(delay)
			continue
		}
		delay = 0
		tc, ok := c.(*net.TCPConn)
		if !ok {
			_ = c.Close()
			continue
		}
		go s.Hold(tc)
	}
}

// Hold keeps c open, reading and discarding what the client sends, until
// the client closes it, MaxAge passes, or room is needed for a newer one.
// It returns when the connection is closed.
func (s *Sink) Hold(c *net.TCPConn) {
	s.mu.Lock()
	if s.held == nil {
		s.held = map[uint64]*net.TCPConn{}
	}
	var evict []*net.TCPConn
	for len(s.held) >= s.max() {
		// Ids are handed out in order, so the smallest is the oldest.
		for ; s.oldest < s.next; s.oldest++ {
			if old, ok := s.held[s.oldest]; ok {
				delete(s.held, s.oldest)
				evict = append(evict, old)
				break
			}
		}
	}
	id := s.next
	s.next++
	s.held[id] = c
	s.mu.Unlock()
	s.total.Add(1)
	for _, old := range evict {
		s.evicted.Add(1)
		reset(old)
	}

	_ = c.SetReadDeadline(time.Now().Add(s.maxAge()))
	_, _ = io.Copy(io.Discard, c)

	s.mu.Lock()
	_, mine := s.held[id]
	delete(s.held, id)
	s.mu.Unlock()
	if mine {
		reset(c)
	}
}

// reset closes a connection at once, without waiting for unsent data
// (there is none: the sink never writes).
func reset(c *net.TCPConn) {
	_ = c.SetLinger(0)
	_ = c.Close()
}
