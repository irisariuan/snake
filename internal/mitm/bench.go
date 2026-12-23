package mitm

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"time"

	shared "github.com/irisariuan/snake-core/shared/mitm"
)

// Bench measures what one processor core of this machine can intercept:
// megabytes per second of a download that is decrypted from a "site" and
// encrypted again for a "device", as an intercepted connection is (two
// TLS 1.3 connections over the loopback interface, relayed in between).
// The site and the device run on other cores, so machines with fewer than
// three cores read low. It runs for about d.
func Bench(d time.Duration) (float64, error) {
	ca, err := newBenchCA()
	if err != nil {
		return 0, err
	}
	leaf, err := ca.Leaf("bench.snake.invalid")
	if err != nil {
		return 0, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	scfg := &tls.Config{Certificates: []tls.Certificate{*leaf}, MinVersion: tls.VersionTLS13}
	ccfg := &tls.Config{RootCAs: pool, ServerName: "bench.snake.invalid", MinVersion: tls.VersionTLS13}

	site, err := tls.Listen("tcp", "127.0.0.1:0", scfg)
	if err != nil {
		return 0, err
	}
	defer site.Close()
	mid, err := tls.Listen("tcp", "127.0.0.1:0", scfg)
	if err != nil {
		return 0, err
	}
	defer mid.Close()
	stop := time.Now().Add(d)
	// The site sends until the time is up.
	go func() {
		c, err := site.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 64<<10)
		for time.Now().Before(stop) {
			if _, err := c.Write(buf); err != nil {
				return
			}
		}
	}()
	// The relay: what an intercepted connection costs.
	go func() {
		dev, err := mid.Accept()
		if err != nil {
			return
		}
		defer dev.Close()
		up, err := tls.Dial("tcp", site.Addr().String(), ccfg)
		if err != nil {
			return
		}
		defer up.Close()
		_, _ = io.Copy(dev, up)
	}()
	dev, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", mid.Addr().String(), ccfg)
	if err != nil {
		return 0, err
	}
	defer dev.Close()
	start := time.Now()
	n, _ := io.Copy(io.Discard, dev)
	el := time.Since(start).Seconds()
	if n == 0 || el <= 0 {
		return 0, errors.New("mitm: benchmark moved no data")
	}
	return float64(n) / (1 << 20) / el, nil
}

// newBenchCA makes a throwaway authority, in memory only: the helper's
// image has no directory to write to.
func newBenchCA() (*CA, error) {
	ca, _, _, err := shared.Generate(wording, time.Now())
	return ca, err
}
