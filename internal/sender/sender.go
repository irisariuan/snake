// Package sender answers for the sites that redirect[mode=browser]: rules
// send browsers away from: their lookups lead the devices to sendon.Addr, the
// firewall hands the connections to it over to this server, and each request
// is told that the page is at the other site. Nothing is asked or opened
// outside for it.
package sender

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake-core/shared/sendon"
	"github.com/irisariuan/snake-core/shared/sni"
	"github.com/irisariuan/snake/internal/logx"
)

// Browsers open connections that they do not use at once; each costs a file
// descriptor and a goroutine.
const (
	maxConns  = 256
	maxDevice = 32
)

// Server is the server. Set the functions before Listen.
type Server struct {
	// Dst is where a connection was meant to go before the firewall handed it
	// over.
	Dst func(*net.TCPConn) (netip.AddrPort, error)
	// To is the site that a device's browser is sent on to from the site
	// name, asked for at the address dst. ok: a rule does.
	To func(device netip.Addr, name string, dst netip.Addr) (to string, ok bool)
	// Certificate is what the server shows the device as the site name.
	Certificate func(device netip.Addr, name string) (*tls.Certificate, error)

	mu    sync.Mutex
	ln    net.Listener
	port  int
	conns map[net.Conn]netip.Addr
	count map[netip.Addr]int
}

// Listen makes it accept connections on port (IPv4: the lookups lead to an
// IPv4 address). Calling it again with the same port changes nothing.
func (s *Server) Listen(port int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln != nil && s.port == port {
		return nil
	}
	s.closeLocked()
	ln, err := net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		return fmt.Errorf("redirect[mode=browser]: %w", err)
	}
	s.ln, s.port, s.conns, s.count = ln, port, map[net.Conn]netip.Addr{}, map[netip.Addr]int{}
	go s.serve(ln)
	return nil
}

// Addr is where it listens ("" when it does not).
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

// Stop closes the listener and every connection.
func (s *Server) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeLocked()
}

func (s *Server) closeLocked() {
	if s.ln != nil {
		s.ln.Close()
	}
	for c := range s.conns {
		c.Close()
	}
	s.ln, s.conns, s.count = nil, nil, nil
}

func (s *Server) serve(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil { // out of file descriptors and the like
			logx.Warnf("redirect[mode=browser]: accept: %v", err)
			time.Sleep(time.Second)
			continue
		}
		device := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
		s.mu.Lock()
		ok := s.ln == ln && len(s.conns) < maxConns && s.count[device] < maxDevice
		if ok {
			s.conns[c] = device
			s.count[device]++
		}
		s.mu.Unlock()
		if !ok {
			c.Close()
			continue
		}
		go func() {
			defer s.done(c, device)
			if err := s.handle(c, device); err != nil {
				logx.Debugf("redirect[mode=browser]: %s: %v", device, err)
			}
		}()
	}
}

func (s *Server) done(c net.Conn, device netip.Addr) {
	c.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.conns[c]; !ok {
		return // stopped since
	}
	delete(s.conns, c)
	if s.count[device]--; s.count[device] <= 0 {
		delete(s.count, device)
	}
}

func (s *Server) handle(c net.Conn, device netip.Addr) error {
	at, err := s.Dst(c.(*net.TCPConn))
	if err != nil {
		return err // it was not handed over
	}
	dst := at.Addr().Unmap()
	hello, secure, c := sni.TCPHello(c)
	scheme, name, to := "http", "", ""
	if secure {
		scheme, name = "https", match.Normalize(hello.ServerName)
		var ok bool
		if to, ok = s.To(device, name, dst); !ok {
			return fmt.Errorf("no rule sends browsers on from %q", name)
		}
		cert, err := s.Certificate(device, name)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		t := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{*cert}, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12})
		c.SetDeadline(time.Now().Add(sendon.Wait))
		if err := t.Handshake(); err != nil {
			return fmt.Errorf("%s: the device did not take the certificate: %w", name, err)
		}
		c.SetDeadline(time.Time{})
		c = t
	}
	req, ok, c := sni.HTTP(c, sendon.Wait)
	if !ok {
		return nil // opened in advance and not needed, or no web page
	}
	if !secure {
		name = match.Normalize(req.Host)
		if to, ok = s.To(device, name, dst); !ok {
			return fmt.Errorf("no rule sends browsers on from %q", name)
		}
	}
	sendon.Answer(c, scheme, to, req.Target)
	return nil
}
