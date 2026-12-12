package inspect

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// textLike reports whether a Content-Type is text a rule can sensibly
// match: text, JSON, XML, scripts and forms. Media and archives are not.
func textLike(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		mt = strings.ToLower(strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0]))
	}
	switch {
	case mt == "":
		return false
	case strings.HasPrefix(mt, "text/"):
		return true
	case strings.HasSuffix(mt, "+json"), strings.HasSuffix(mt, "+xml"):
		return true
	}
	switch mt {
	case "application/json", "application/xml", "application/javascript", "application/x-javascript",
		"application/ecmascript", "application/x-www-form-urlencoded", "application/graphql",
		"application/x-ndjson", "application/manifest+json", "image/svg+xml":
		return true
	}
	return false
}

// decoder returns a reader of the decompressed body for a
// Content-Encoding value; ok is false for an encoding that is not known
// (or several at once), which is then not matched.
func decoder(encoding string, r io.Reader) (rc io.ReadCloser, ok bool) {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "", "identity":
		return io.NopCloser(r), true
	case "gzip", "x-gzip":
		return &lazyReader{open: func() (io.ReadCloser, error) { return gzip.NewReader(r) }}, true
	case "deflate":
		// "deflate" is the zlib format by the standard; some servers
		// send the raw stream. The first byte tells them apart.
		return &lazyReader{open: func() (io.ReadCloser, error) {
			br := &peekReader{r: r}
			b, err := br.peek()
			if err != nil {
				return nil, err
			}
			if b&0x0f == 8 { // zlib header: compression method 8
				return zlib.NewReader(br)
			}
			return flate.NewReader(br), nil
		}}, true
	case "br":
		return io.NopCloser(brotli.NewReader(r)), true
	case "zstd":
		return &lazyReader{open: func() (io.ReadCloser, error) {
			d, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(64<<20))
			if err != nil {
				return nil, err
			}
			return d.IOReadCloser(), nil
		}}, true
	}
	return nil, false
}

// lazyReader opens a decoder at the first Read (decoders read their
// header when created).
type lazyReader struct {
	open func() (io.ReadCloser, error)
	rc   io.ReadCloser
	err  error
}

func (l *lazyReader) Read(p []byte) (int, error) {
	if l.rc == nil && l.err == nil {
		l.rc, l.err = l.open()
	}
	if l.err != nil {
		return 0, l.err
	}
	return l.rc.Read(p)
}

func (l *lazyReader) Close() error {
	if l.rc != nil {
		return l.rc.Close()
	}
	return nil
}

type peekReader struct {
	r    io.Reader
	b    [1]byte
	have bool
}

func (p *peekReader) peek() (byte, error) {
	if _, err := io.ReadFull(p.r, p.b[:]); err != nil {
		return 0, err
	}
	p.have = true
	return p.b[0], nil
}

func (p *peekReader) Read(b []byte) (int, error) {
	if p.have && len(b) > 0 {
		p.have = false
		b[0] = p.b[0]
		return 1, nil
	}
	return p.r.Read(b)
}

// captureLimit is how much of a body the live viewer keeps.
const captureLimit = 64 << 10

// bodyPlan is what to do with one body.
type bodyPlan struct {
	rules   []*Rule
	edit    bool // a replace rule: the body is rewritten (sent on decompressed)
	capture *bytes.Buffer
	hit     func(*Rule)
}

// plan decides how a body is handled; nil: it passes untouched.
func plan(rules []*Rule, h http.Header, capture bool, hit func(*Rule)) *bodyPlan {
	if (len(rules) == 0 && !capture) || !textLike(h.Get("Content-Type")) {
		return nil
	}
	if _, ok := decoder(h.Get("Content-Encoding"), nil); !ok {
		return nil
	}
	p := &bodyPlan{rules: rules, hit: hit}
	for _, r := range rules {
		p.edit = p.edit || r.Action == "replace"
	}
	if capture {
		p.capture = &bytes.Buffer{}
	}
	return p
}

func (p *bodyPlan) keep(b []byte) {
	if p.capture != nil && p.capture.Len() < captureLimit {
		p.capture.Write(b[:min(len(b), captureLimit-p.capture.Len())])
	}
}

// wrap returns the body to send on in place of body. With an edit plan
// that is the decompressed, rewritten stream (the caller drops the
// Content-Encoding and Content-Length headers); otherwise the original
// bytes, matched on their way through.
func (p *bodyPlan) wrap(body io.ReadCloser, encoding string, done func()) io.ReadCloser {
	if p.edit {
		dec, _ := decoder(encoding, body)
		e := &editBody{src: body, dec: dec, done: done}
		e.chain = newChain(p.rules, p.hit, func(b []byte) error {
			p.keep(b)
			e.out.Write(b)
			return nil
		})
		return e
	}
	pr, pw := io.Pipe()
	t := &tapBody{src: body, pw: pw, finished: make(chan struct{}), done: done}
	go func() {
		defer close(t.finished)
		dec, _ := decoder(encoding, pr)
		defer dec.Close()
		ch := newChain(p.rules, p.hit, func(b []byte) error { p.keep(b); return nil })
		buf := make([]byte, 16<<10)
		total := 0
		for {
			n, err := dec.Read(buf)
			if n > 0 {
				if werr := ch.write(buf[:n]); werr != nil {
					t.blocked.Store(true)
					pr.CloseWithError(werr)
					return
				}
				if total += n; total >= ScanLimit && err == nil {
					// Enough matched: the rest is not even decompressed.
					_ = ch.close()
					_, _ = io.Copy(io.Discard, pr)
					return
				}
			}
			if err != nil {
				if err == io.EOF {
					_ = ch.close()
				}
				// The rest is passed without being matched.
				_, _ = io.Copy(io.Discard, pr)
				return
			}
		}
	}()
	return t
}

// editBody reads the decompressed body through the rules' stages.
type editBody struct {
	src   io.ReadCloser
	dec   io.ReadCloser
	chain *chain
	out   bytes.Buffer
	err   error
	done  func()
	ended bool
}

func (e *editBody) Read(p []byte) (int, error) {
	buf := make([]byte, 16<<10)
	for e.out.Len() == 0 && e.err == nil {
		n, err := e.dec.Read(buf)
		if n > 0 {
			if werr := e.chain.write(buf[:n]); werr != nil {
				e.err = werr
				break
			}
		}
		if err != nil {
			if err == io.EOF {
				if cerr := e.chain.close(); cerr != nil {
					err = cerr
				}
			}
			e.err = err
		}
	}
	if e.out.Len() > 0 {
		return e.out.Read(p)
	}
	e.end()
	return 0, e.err
}

func (e *editBody) end() {
	if !e.ended {
		e.ended = true
		if e.done != nil {
			e.done()
		}
	}
}

func (e *editBody) Close() error {
	_ = e.dec.Close()
	err := e.src.Close()
	e.end()
	return err
}

// tapBody passes the original bytes and feeds a copy to the matcher.
type tapBody struct {
	src      io.ReadCloser
	pw       *io.PipeWriter
	finished chan struct{}
	done     func()
	ended    bool
	blocked  atomic.Bool
}

func (t *tapBody) Read(p []byte) (int, error) {
	n, err := t.src.Read(p)
	if n > 0 {
		if _, werr := t.pw.Write(p[:n]); werr == ErrBlocked {
			t.end()
			return 0, ErrBlocked
		}
	}
	if err != nil {
		// The matcher may be a chunk behind: its verdict on the last
		// bytes decides whether they are passed on.
		t.end()
		if t.blocked.Load() {
			return 0, ErrBlocked
		}
	}
	return n, err
}

func (t *tapBody) end() {
	if t.ended {
		return
	}
	t.ended = true
	_ = t.pw.Close()
	<-t.finished
	if t.done != nil {
		t.done()
	}
}

func (t *tapBody) Close() error {
	err := t.src.Close()
	t.end()
	return err
}
