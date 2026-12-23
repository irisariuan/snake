package mitm

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/net/dns/dnsmessage"
)

// DNS is how to reach a resolver: Dial opens the connection (through a
// policy's tunnel when the connection being intercepted is routed there),
// Server is its host:port.
type DNS struct {
	Dial   func(ctx context.Context, network, addr string) (net.Conn, error)
	Server string
}

const (
	echLookupTimeout = 2 * time.Second
	echMinTTL        = time.Minute
	echMaxTTL        = time.Hour
	echNegativeTTL   = 5 * time.Minute
	echRejectedTTL   = time.Hour
	echCacheMax      = 2048
)

type echEntry struct {
	cfg []byte // ECHConfigList; nil: the site publishes none
	exp time.Time
}

type echCache struct {
	mu sync.Mutex
	m  map[string]echEntry
}

func (c *echCache) get(name string, now time.Time) (echEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[name]
	if !ok || !now.Before(e.exp) {
		return echEntry{}, false
	}
	return e, true
}

func (c *echCache) put(name string, cfg []byte, ttl time.Duration, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]echEntry{}
	}
	if len(c.m) >= echCacheMax {
		for k, e := range c.m {
			if !now.Before(e.exp) {
				delete(c.m, k)
			}
		}
		if len(c.m) >= echCacheMax {
			c.m = map[string]echEntry{}
		}
	}
	c.m[name] = echEntry{cfg: cfg, exp: now.Add(ttl)}
}

// lookupECH asks the resolver for name's HTTPS record (RFC 9460) and
// returns the ECHConfigList of its "ech" parameter (nil if there is none)
// with the record's TTL. Alias records (priority 0) are followed once.
func lookupECH(ctx context.Context, d DNS, name string) ([]byte, time.Duration, error) {
	target := name
	for hop := 0; hop < 2; hop++ {
		msg, err := queryHTTPS(ctx, d, target)
		if err != nil {
			return nil, 0, err
		}
		cfg, ttl, alias, err := echFromAnswer(msg)
		if err != nil {
			return nil, 0, err
		}
		if alias == "" || cfg != nil {
			return cfg, ttl, nil
		}
		target = alias
	}
	return nil, echNegativeTTL, nil
}

func queryHTTPS(ctx context.Context, d DNS, name string) ([]byte, error) {
	qn, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil {
		return nil, err
	}
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return nil, err
	}
	id := binary.BigEndian.Uint16(idb[:])
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{Name: qn, Type: dnsmessage.TypeHTTPS, Class: dnsmessage.ClassINET}); err != nil {
		return nil, err
	}
	if err := b.StartAdditionals(); err != nil {
		return nil, err
	}
	var opt dnsmessage.ResourceHeader
	if err := opt.SetEDNS0(1232, dnsmessage.RCodeSuccess, false); err != nil {
		return nil, err
	}
	if err := b.OPTResource(opt, dnsmessage.OPTResource{}); err != nil {
		return nil, err
	}
	q, err := b.Finish()
	if err != nil {
		return nil, err
	}
	resp, tc, err := exchange(ctx, d, "udp", q, id)
	if err == nil && !tc {
		return resp, nil
	}
	// Truncated, or UDP failed: once more over TCP.
	resp, _, terr := exchange(ctx, d, "tcp", q, id)
	if terr != nil {
		if err != nil {
			return nil, err
		}
		return nil, terr
	}
	return resp, nil
}

func exchange(ctx context.Context, d DNS, network string, q []byte, id uint16) (resp []byte, truncated bool, err error) {
	c, err := d.Dial(ctx, network, d.Server)
	if err != nil {
		return nil, false, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if network == "tcp" {
		out := make([]byte, 2+len(q))
		binary.BigEndian.PutUint16(out, uint16(len(q)))
		copy(out[2:], q)
		if _, err := c.Write(out); err != nil {
			return nil, false, err
		}
		var l [2]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return nil, false, err
		}
		resp = make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(c, resp); err != nil {
			return nil, false, err
		}
	} else {
		if _, err := c.Write(q); err != nil {
			return nil, false, err
		}
		buf := make([]byte, 4096)
		n, err := c.Read(buf)
		if err != nil {
			return nil, false, err
		}
		resp = buf[:n]
	}
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil {
		return nil, false, err
	}
	if h.ID != id || !h.Response {
		return nil, false, errors.New("mitm: DNS answer does not match the question")
	}
	return resp, h.Truncated, nil
}

// echFromAnswer reads the HTTPS records of a DNS answer.
func echFromAnswer(msg []byte) (cfg []byte, ttl time.Duration, alias string, err error) {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		return nil, 0, "", err
	}
	if h.RCode != dnsmessage.RCodeSuccess && h.RCode != dnsmessage.RCodeNameError {
		return nil, 0, "", fmt.Errorf("mitm: DNS answer %v", h.RCode)
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, 0, "", err
	}
	ttl = echNegativeTTL
	for {
		rh, err := p.AnswerHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil {
			return nil, 0, "", err
		}
		if rh.Type != dnsmessage.TypeHTTPS {
			if err := p.SkipAnswer(); err != nil {
				return nil, 0, "", err
			}
			continue
		}
		r, err := p.HTTPSResource()
		if err != nil {
			return nil, 0, "", err
		}
		if r.Priority == 0 { // AliasMode
			if alias == "" {
				alias = strings.TrimSuffix(r.Target.String(), ".")
			}
			continue
		}
		if port, ok := r.GetParam(dnsmessage.SVCParamPort); ok && !(len(port) == 2 && binary.BigEndian.Uint16(port) == 443) {
			continue // a service on another port: not what port 443 connections reach
		}
		if v, ok := r.GetParam(dnsmessage.SVCParamECH); ok && len(v) > 0 && cfg == nil {
			cfg = append([]byte(nil), v...)
			ttl = time.Duration(rh.TTL) * time.Second
		}
	}
	if cfg != nil {
		if ttl < echMinTTL {
			ttl = echMinTTL
		} else if ttl > echMaxTTL {
			ttl = echMaxTTL
		}
	}
	return cfg, ttl, alias, nil
}

// HidesName tells what the encrypted_client_hello extension of a device's
// connection to a site is worth: whether the name next to it may stand for
// another, hidden one. Browsers send a made-up extension ("GREASE ECH",
// RFC 9849 section 6.2) with every name they have no ECH configuration
// for, and nothing in the ClientHello tells it from a real one. The site
// does: with a real one, the visible name is the public_name of one of its
// configurations, and a server that has configurations must send them to a
// client whose extension it cannot decrypt (section 7.1). So the site is
// asked, with an extension made for a random key:
//   - it sends no configuration, or none with this public name, or does
//     not speak TLS 1.3: it cannot have been given a hidden name behind
//     this one, so the name is the real one;
//   - it sends one with this public name: the name may stand for others.
//
// Only an answer from a server with a valid certificate for the name
// counts; otherwise an error is returned. dial opens a connection to the
// site and is called at most twice. roots: see Proxy.Roots.
func HidesName(ctx context.Context, dial func(context.Context) (net.Conn, error), name string, roots *x509.CertPool) (bool, error) {
	if strings.Contains(name, "_") {
		return false, nil // not a host name: clients ignore configurations with such a public_name
	}
	list, err := madeUpECH(name)
	if err != nil {
		return true, err
	}
	try := func(c *tls.Config) (version uint16, err error) {
		raw, err := dial(ctx)
		if err != nil {
			return 0, err
		}
		defer raw.Close()
		c.ServerName, c.RootCAs = name, roots
		tc := tls.Client(raw, c)
		if err := tc.HandshakeContext(ctx); err != nil {
			return 0, err
		}
		return tc.ConnectionState().Version, nil
	}
	_, err = try(&tls.Config{MinVersion: tls.VersionTLS13, EncryptedClientHelloConfigList: list})
	var rej *tls.ECHRejectionError
	if errors.As(err, &rej) {
		return hasPublicName(rej.RetryConfigList, name)
	}
	if err == nil { // nobody has the key
		return true, errors.New("mitm: a made-up ECH extension was accepted")
	}
	// Perhaps a site without TLS 1.3, which ECH needs: one that chooses
	// an older version although offered 1.3.
	if v, verr := try(&tls.Config{MinVersion: tls.VersionTLS12}); verr != nil || v >= tls.VersionTLS13 {
		return true, err
	}
	return false, nil
}

const (
	echVersion  = 0xfe0d
	echX25519   = 0x0020 // DHKEM(X25519, HKDF-SHA256)
	echHKDF     = 0x0001 // HKDF-SHA256
	echAES128   = 0x0001 // AES-128-GCM
	echNamePad  = 0      // maximum_name_length: no padding hint
	echConfigID = 0
)

// madeUpECH returns an ECHConfigList with the public name name and a key
// nobody has.
func madeUpECH(name string) ([]byte, error) {
	if name == "" || len(name) > 255 {
		return nil, errors.New("mitm: no usable server name")
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pub := key.PublicKey().Bytes()
	b := []byte{echConfigID}
	b = binary.BigEndian.AppendUint16(b, echX25519)
	b = binary.BigEndian.AppendUint16(b, uint16(len(pub)))
	b = append(b, pub...)
	b = binary.BigEndian.AppendUint16(b, 4) // one cipher suite
	b = binary.BigEndian.AppendUint16(b, echHKDF)
	b = binary.BigEndian.AppendUint16(b, echAES128)
	b = append(b, echNamePad, byte(len(name)))
	b = append(b, name...)
	b = binary.BigEndian.AppendUint16(b, 0) // no extensions
	out := binary.BigEndian.AppendUint16(nil, uint16(4+len(b)))
	out = binary.BigEndian.AppendUint16(out, echVersion)
	out = binary.BigEndian.AppendUint16(out, uint16(len(b)))
	return append(out, b...), nil
}

// hasPublicName reports whether one of the configurations of an
// ECHConfigList has the public name name. An empty list has none, and those
// of another version belong to another extension than echVersion.
func hasPublicName(list []byte, name string) (bool, error) {
	if len(list) == 0 {
		return false, nil
	}
	bad := errors.New("mitm: malformed ECH configuration")
	s := cryptobyte.String(list)
	var configs cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&configs) || !s.Empty() {
		return true, bad
	}
	for !configs.Empty() {
		var version uint16
		var c, key, suites, public cryptobyte.String
		if !configs.ReadUint16(&version) || !configs.ReadUint16LengthPrefixed(&c) {
			return true, bad
		}
		if version != echVersion {
			continue
		}
		if !c.Skip(3) || !c.ReadUint16LengthPrefixed(&key) || !c.ReadUint16LengthPrefixed(&suites) ||
			!c.Skip(1) || !c.ReadUint8LengthPrefixed(&public) {
			return true, bad
		}
		if strings.EqualFold(string(public), name) {
			return true, nil
		}
	}
	return false, nil
}
