package inspect

import (
	"bytes"
	"errors"
)

// ErrBlocked ends a message a block rule matched.
var ErrBlocked = errors.New("blocked by a content rule")

// maxWindow bounds how long a stage waits for a match to end.
const maxWindow = 64 << 10

// stage applies one rule to a stream. Write feeds it; what it lets
// through goes to out.
type stage struct {
	rule  *Rule
	out   func([]byte) error
	hit   func(*Rule) // called once per match
	buf   []byte
	low   []byte // buf in ASCII lower case, for a plain pattern
	seen  int    // bytes taken so far
	done  bool
	block bool
}

// write takes more of the stream. eof: nothing follows.
func (s *stage) write(p []byte, eof bool) error {
	if s.block {
		return ErrBlocked
	}
	if s.done {
		if len(p) == 0 {
			return nil
		}
		return s.out(p)
	}
	s.buf = append(s.buf, p...)
	s.seen += len(p)
	over := s.seen >= ScanLimit
	limit := len(s.buf) - s.rule.hold
	if eof || over {
		limit = len(s.buf)
	}
	if limit <= 0 {
		return nil
	}
	pos := 0
	var outb []byte
	final := eof || over
	if s.rule.plain != nil {
		s.low = lowerASCII(s.low[:0], s.buf)
	}
	for pos < limit {
		loc := s.find(pos)
		if loc == nil || pos+loc[0] >= limit {
			break
		}
		if !final && pos+loc[1] > limit && len(s.buf)-(pos+loc[0]) < maxWindow {
			// The match reaches into the held end: more data may make
			// it longer ("id-12" before "345" arrives). Wait for it.
			limit = pos + loc[0]
			break
		}
		for i := range loc {
			if loc[i] >= 0 {
				loc[i] += pos
			}
		}
		s.hit(s.rule)
		switch s.rule.Action {
		case "block":
			s.block = true
			s.buf = nil
			return ErrBlocked
		case "replace":
			outb = append(outb, s.buf[pos:loc[0]]...)
			outb = s.rule.expand(outb, s.buf, loc)
		default:
			outb = append(outb, s.buf[pos:loc[1]]...)
		}
		pos = loc[1]
	}
	if pos < limit {
		outb = append(outb, s.buf[pos:limit]...)
		pos = limit
	}
	s.buf = append(s.buf[:0], s.buf[pos:]...)
	if over || eof {
		s.done = true
		outb = append(outb, s.buf...)
		s.buf = nil
	}
	if len(outb) == 0 {
		return nil
	}
	return s.out(outb)
}

// chain runs a stream through the stages of several rules, in order.
type chain struct {
	first func(p []byte, eof bool) error
}

// newChain builds the stages for rules; sink receives the result.
func newChain(rules []*Rule, hit func(*Rule), sink func([]byte) error) *chain {
	// Built from the last stage to the first: each one's output is the
	// next one's input. eof is passed on by flush.
	stages := make([]*stage, len(rules))
	for i := len(rules) - 1; i >= 0; i-- {
		st := &stage{rule: rules[i], hit: hit}
		if i == len(rules)-1 {
			st.out = sink
		} else {
			next := stages[i+1]
			st.out = func(p []byte) error { return next.write(p, false) }
		}
		stages[i] = st
	}
	return &chain{first: func(p []byte, eof bool) error {
		if len(stages) == 0 {
			if len(p) == 0 {
				return nil
			}
			return sink(p)
		}
		if err := stages[0].write(p, eof); err != nil {
			return err
		}
		if eof {
			for _, st := range stages[1:] {
				if err := st.write(nil, true); err != nil {
					return err
				}
			}
		}
		return nil
	}}
}

func (c *chain) write(p []byte) error { return c.first(p, false) }
func (c *chain) close() error         { return c.first(nil, true) }

// find returns the next match at or after pos, relative to pos.
func (s *stage) find(pos int) []int {
	if s.rule.plain == nil {
		return s.rule.re.FindSubmatchIndex(s.buf[pos:])
	}
	i := bytes.Index(s.low[pos:], s.rule.plain)
	if i < 0 {
		return nil
	}
	return []int{i, i + len(s.rule.plain)}
}

// lowerASCII appends src to dst with the letters A-Z in lower case.
func lowerASCII(dst, src []byte) []byte {
	dst = append(dst, src...)
	for i, c := range dst {
		if c >= 'A' && c <= 'Z' {
			dst[i] = c + 'a' - 'A'
		}
	}
	return dst
}
