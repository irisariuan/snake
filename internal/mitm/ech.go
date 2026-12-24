package mitm

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/net/dns/dnsmessage"

	shared "github.com/irisariuan/snake-core/shared/mitm"

	"github.com/irisariuan/snake/internal/logx"
)

// DNS is how to reach a resolver: Dial opens the connection (through a
// policy's tunnel when the connection being intercepted is routed there),
// Server is its host:port.
type DNS struct {
	Dial   func(ctx context.Context, network, addr string) (net.Conn, error)
	Server string
}

// ask sends a question over UDP, and once more over TCP when that fails: "no
// answer" would send the site's name in clear. nil: no answer.
func (d DNS) ask(ctx context.Context, network string, q []byte) []byte {
	resp, err := exchange(ctx, d, network, q)
	if err != nil && network == "udp" {
		var terr error
		if resp, terr = exchange(ctx, d, "tcp", q); terr == nil {
			return resp
		}
	}
	if err != nil {
		logx.Debugf("mitm: asking %s: %v", d.Server, err)
		return nil
	}
	return resp
}

// exchange sends a query and returns the answer to it, nil with an error.
func exchange(ctx context.Context, d DNS, network string, q []byte) ([]byte, error) {
	c, err := d.Dial(ctx, network, d.Server)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	var resp []byte
	if network == "tcp" {
		out := make([]byte, 2+len(q))
		binary.BigEndian.PutUint16(out, uint16(len(q)))
		copy(out[2:], q)
		if _, err := c.Write(out); err != nil {
			return nil, err
		}
		var l [2]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return nil, err
		}
		resp = make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(c, resp); err != nil {
			return nil, err
		}
	} else {
		if _, err := c.Write(q); err != nil {
			return nil, err
		}
		buf := make([]byte, 4096)
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		resp = buf[:n]
	}
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil {
		return nil, err
	}
	if h.ID != binary.BigEndian.Uint16(q) || !h.Response {
		return nil, errors.New("mitm: DNS answer does not match the question")
	}
	return resp, nil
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
// site and is called at most four times. roots: see New.
//
// Asking shows the name. Where the router's own connection to the site will
// hide it, list is the site's ECHConfigList from its DNS record: if that hides
// the name behind another one and the site takes it, the name is the site's
// own, and was not shown. nil: the name is to be seen anyway.
func HidesName(ctx context.Context, dial func(context.Context) (net.Conn, error), name string, list []byte, roots *x509.CertPool) (bool, error) {
	if strings.Contains(name, "_") {
		return false, nil // not a host name: clients ignore configurations with such a public_name
	}
	if own, err := shared.OwnName(ctx, dial, name, list, roots); own || err != nil {
		return !own, err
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
