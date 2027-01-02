package sniproxy

import (
	"maps"
	"net"
	"net/netip"
	"sync"
)

// Connections that the proxy has open, so that a rule can end them: the kernel
// takes them for the router's own, and its rules for what is forwarded do not see
// them.

// openConn is one of them.
type openConn struct {
	client netip.AddrPort
	dst    netip.Addr
	mu     sync.Mutex
	name   string   // the server name, "" when it is not known to be the site's
	up     net.Conn // to the site, once there is one
	over   bool
}

// opened notes a connection until done.
func (p *Proxy) opened(c *net.TCPConn, client, dst netip.Addr, name string) (o *openConn, done func()) {
	o = &openConn{client: netip.AddrPortFrom(client, 0), dst: dst.Unmap(), name: name}
	if a, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		o.client = netip.AddrPortFrom(client, uint16(a.Port))
	}
	p.openMu.Lock()
	defer p.openMu.Unlock()
	if p.opens == nil {
		p.opens = map[*net.TCPConn]*openConn{}
	}
	p.opens[c] = o
	return o, func() {
		p.openMu.Lock()
		delete(p.opens, c)
		p.openMu.Unlock()
	}
}

// to says which connection to the site it has. false: it was ended meanwhile.
func (o *openConn) to(up net.Conn) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.up = up
	return !o.over
}

// called says the site's name, which came later.
func (o *openConn) called(name string) {
	o.mu.Lock()
	o.name = name
	o.mu.Unlock()
}

func (o *openConn) end(c *net.TCPConn) {
	o.mu.Lock()
	o.over = true
	up := o.up
	o.mu.Unlock()
	reset(c)
	if up != nil {
		_ = up.Close()
	}
}

// End resets the open connections that fits says yes to, and returns how many.
// name is the server name, "" if none is known.
func (p *Proxy) End(fits func(client netip.AddrPort, dst netip.Addr, name string) bool) (n int) {
	p.openMu.Lock()
	open := maps.Clone(p.opens)
	p.openMu.Unlock()
	for c, o := range open {
		o.mu.Lock()
		name := o.name
		o.mu.Unlock()
		if fits(o.client, o.dst, name) {
			o.end(c)
			n++
		}
	}
	return n
}

// Drops reports whether a drop: rule of a policy refuses a client's connection to
// name at dst, and of which.
func (p *Proxy) Drops(client, dst netip.Addr, name string) (policy int, drops bool) {
	pol, res, ok := p.match(name, client, dst)
	return pol.ID, ok && res.Drop && !res.Route
}
