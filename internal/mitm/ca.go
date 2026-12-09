package mitm

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// File names of the authority inside the proxy's directory.
const (
	caKeyFile  = "mitm-ca.key"
	caCertFile = "mitm-ca.crt"
)

const (
	caLifetime   = 10 * 365 * 24 * time.Hour
	leafLifetime = 14 * 24 * time.Hour // well under the 825 days Apple accepts for user-installed roots
	leafRenew    = 2 * 24 * time.Hour
	leafBackdate = 24 * time.Hour // devices whose clock is a little behind
	maxLeaves    = 1024
)

// minClock is the earliest plausible current time. A router that has not
// synchronised its clock yet (no battery: it boots in the past) must not
// issue certificates, they would not be valid yet for any device.
var minClock = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

// CA is the router's certificate authority and the leaf certificates it
// has issued (kept in memory only).
type CA struct {
	Cert *x509.Certificate
	DER  []byte
	key  *ecdsa.PrivateKey

	mu      sync.Mutex
	leafKey *ecdsa.PrivateKey // one key for every leaf: generating keys per site buys nothing here
	leaves  map[string]*tls.Certificate
	now     func() time.Time
}

// Info describes the authority for the UI.
type Info struct {
	Subject     string    `json:"subject"`
	Fingerprint string    `json:"fingerprint"` // SHA-256 of the certificate, colon-separated hex
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
}

// Info returns the authority's public details.
func (c *CA) Info() Info {
	sum := sha256.Sum256(c.DER)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	var parts []string
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return Info{Subject: c.Cert.Subject.CommonName, Fingerprint: strings.Join(parts, ":"), NotBefore: c.Cert.NotBefore, NotAfter: c.Cert.NotAfter}
}

// PEM returns the certificate in PEM form.
func (c *CA) PEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.DER})
}

// MobileConfig returns an Apple configuration profile that installs the
// certificate as a root (payload type com.apple.security.root).
func (c *CA) MobileConfig() []byte {
	sum := sha256.Sum256(c.DER)
	id := hex.EncodeToString(sum[:8])
	uuid := func(b []byte) string {
		h := strings.ToUpper(hex.EncodeToString(b[:16]))
		return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
	}
	u1 := sha256.Sum256(append([]byte("payload"), c.DER...))
	u2 := sha256.Sum256(append([]byte("profile"), c.DER...))
	name := xmlEscape(c.Cert.Subject.CommonName)
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>PayloadCertificateFileName</key>
			<string>snake-ca.cer</string>
			<key>PayloadContent</key>
			<data>` + base64.StdEncoding.EncodeToString(c.DER) + `</data>
			<key>PayloadDescription</key>
			<string>Adds the router's certificate authority</string>
			<key>PayloadDisplayName</key>
			<string>` + name + `</string>
			<key>PayloadIdentifier</key>
			<string>com.github.irisariuan.snake.ca.` + id + `.root</string>
			<key>PayloadType</key>
			<string>com.apple.security.root</string>
			<key>PayloadUUID</key>
			<string>` + uuid(u1[:]) + `</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
		</dict>
	</array>
	<key>PayloadDisplayName</key>
	<string>` + name + `</string>
	<key>PayloadDescription</key>
	<string>Lets this device accept certificates issued by your router (snake TLS interception experiment).</string>
	<key>PayloadIdentifier</key>
	<string>com.github.irisariuan.snake.ca.` + id + `</string>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadUUID</key>
	<string>` + uuid(u2[:]) + `</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
</dict>
</plist>
`)
}

func xmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// LoadCA reads the authority from dir. os.ErrNotExist: none created yet.
func LoadCA(dir string) (*CA, error) {
	kb, err := os.ReadFile(filepath.Join(dir, caKeyFile))
	if err != nil {
		return nil, err
	}
	cb, err := os.ReadFile(filepath.Join(dir, caCertFile))
	if err != nil {
		return nil, err
	}
	return ParseCA(cb, kb)
}

// ReadCAFiles returns the authority's certificate and key as stored in
// dir (PEM), for the helper that intercepts on the router's behalf.
func ReadCAFiles(dir string) (cert, key []byte, err error) {
	if key, err = os.ReadFile(filepath.Join(dir, caKeyFile)); err != nil {
		return nil, nil, err
	}
	if cert, err = os.ReadFile(filepath.Join(dir, caCertFile)); err != nil {
		return nil, nil, err
	}
	return cert, key, nil
}

// ParseCA builds an authority from its PEM certificate and key.
func ParseCA(cb, kb []byte) (*CA, error) {
	kblk, _ := pem.Decode(kb)
	cblk, _ := pem.Decode(cb)
	if kblk == nil || cblk == nil {
		return nil, errors.New("mitm: certificate authority files are not PEM")
	}
	key, err := x509.ParseECPrivateKey(kblk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("mitm: authority key: %w", err)
	}
	cert, err := x509.ParseCertificate(cblk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("mitm: authority certificate: %w", err)
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return nil, errors.New("mitm: authority key does not match its certificate")
	}
	return newCA(cert, key)
}

// CreateCA generates a new authority in dir, replacing any existing one.
// The key is written with mode 0600 before the certificate, so a crash
// in between leaves no usable half.
func CreateCA(dir string, now time.Time) (*CA, error) {
	ca, certPEM, keyPEM, err := generateCA(now)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	_ = os.Remove(filepath.Join(dir, caCertFile))
	if err := writeFile(filepath.Join(dir, caKeyFile), keyPEM, 0o600); err != nil {
		return nil, err
	}
	if err := writeFile(filepath.Join(dir, caCertFile), certPEM, 0o644); err != nil {
		return nil, err
	}
	return ca, nil
}

// generateCA makes a new authority in memory.
func generateCA(now time.Time) (ca *CA, certPEM, keyPEM []byte, err error) {
	if now.Before(minClock) {
		return nil, nil, nil, fmt.Errorf("mitm: the router's clock (%s) is not set yet; not creating a certificate authority", now.Format("2006-01-02"))
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	serial, err := randSerial()
	if err != nil {
		return nil, nil, nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, nil, nil, err
	}
	ski := sha256.Sum256(pubDER)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "snake router CA " + hex.EncodeToString(ski[:4]), Organization: []string{"snake"}},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(caLifetime),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          ski[:20],
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, err
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	ca, err = newCA(cert, key)
	return ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), err
}

func writeFile(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func newCA(cert *x509.Certificate, key *ecdsa.PrivateKey) (*CA, error) {
	lk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: cert, DER: cert.Raw, key: key, leafKey: lk, leaves: map[string]*tls.Certificate{}, now: time.Now}, nil
}

func randSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

// Usable reports whether certificates issued now would be valid: the
// clock is set and inside the authority's lifetime.
func (c *CA) Usable() error {
	now := c.now()
	switch {
	case now.Before(minClock):
		return errors.New("the router's clock is not set yet")
	case now.Before(c.Cert.NotBefore):
		return errors.New("the router's clock is before the certificate authority was created")
	case now.After(c.Cert.NotAfter.Add(-leafLifetime)):
		return errors.New("the certificate authority has expired; create a new one")
	}
	return nil
}

// Leaf returns a certificate for one host name, issuing it if needed.
func (c *CA) Leaf(name string) (*tls.Certificate, error) {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if l, ok := c.leaves[name]; ok && now.Before(l.Leaf.NotAfter.Add(-leafRenew)) && now.After(l.Leaf.NotBefore) {
		return l, nil
	}
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-leafBackdate),
		NotAfter:              now.Add(leafLifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		AuthorityKeyId:        c.Cert.SubjectKeyId,
	}
	// An address (the join page's trust check is reached by the
	// network's gateway address) goes into the IP names.
	if ip := net.ParseIP(name); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.Cert, &c.leafKey.PublicKey, c.key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	if len(c.leaves) >= maxLeaves {
		for k := range c.leaves { // drop an arbitrary quarter
			delete(c.leaves, k)
			if len(c.leaves) < maxLeaves*3/4 {
				break
			}
		}
	}
	tc := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: c.leafKey, Leaf: leaf}
	c.leaves[name] = tc
	return tc, nil
}
