package mitm

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	shared "github.com/irisariuan/snake-core/shared/mitm"
)

// File names of the authority inside the proxy's directory.
const (
	caKeyFile  = "mitm-ca.key"
	caCertFile = "mitm-ca.crt"
)

// CA is the router's certificate authority and the leaf certificates it
// has issued (kept in memory only).
type CA = shared.CA

// Info describes the authority for the UI.
type Info = shared.Info

// The page translates these texts: they are also in web/i18n/daemon.txt.
var (
	wording = &shared.Wording{
		Name: "snake router CA", Organization: "snake",
		ProfileID:   "com.github.irisariuan.snake.ca.",
		Certificate: "Adds the router's certificate authority",
		Profile:     "Lets this device accept certificates issued by your router (snake TLS interception experiment).",
		NoClock:     errors.New("the router's clock is not set yet"),
		TooEarly:    errors.New("the router's clock is before the certificate authority was created"),
		Expired:     errors.New("the certificate authority has expired; create a new one"),
	}
	errDamaged  = errors.New("mitm: certificate authority files are not PEM")
	errMismatch = errors.New("mitm: authority key does not match its certificate")
)

// LoadCA reads the authority from dir. os.ErrNotExist: none created yet.
func LoadCA(dir string) (*CA, error) {
	cb, kb, err := ReadCAFiles(dir)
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
	ca, err := shared.Parse(wording, cb, kb)
	switch {
	case errors.Is(err, shared.ErrDamaged):
		err = errDamaged
	case errors.Is(err, shared.ErrMismatch):
		err = errMismatch
	}
	return ca, err
}

// CreateCA generates a new authority in dir, replacing any existing one.
// The key is written with mode 0600 before the certificate, so a crash
// in between leaves no usable half.
func CreateCA(dir string, now time.Time) (*CA, error) {
	ca, certPEM, keyPEM, err := shared.Generate(wording, now)
	if errors.Is(err, wording.NoClock) {
		return nil, fmt.Errorf("mitm: the router's clock (%s) is not set yet; not creating a certificate authority", now.Format("2006-01-02"))
	}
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
