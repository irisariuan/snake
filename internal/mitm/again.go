package mitm

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/intercept"

	"github.com/irisariuan/snake/internal/inspect"
)

// Route is how a device's connection to a site goes.
type Route struct {
	Policy int // the policy that takes it (0: none)
	Dial   func(ctx context.Context) (net.Conn, error)
	DNS    DNS
	Done   func() // the connection has ended
}

var (
	errOff       = errors.New("TLS interception is off")
	errOtherSite = errors.New("a request can only be sent again to the site it was made for")
	errHelper    = errors.New("the helper made this request, and only it knows the way: requests of a device on its network cannot be sent again")
	errOtherWay  = errors.New("your policies lead this site another way now: send the request again")
	errMoved     = errors.New("a redirect: rule led this request elsewhere, so it cannot be sent again")
	errNoAddress = errors.New("the address of the site is not known")
)

// open opens a connection that goes this way. It counts for the policy until
// it is closed.
func (r Route) open(ctx context.Context) (net.Conn, error) {
	c, err := r.Dial(ctx)
	if err != nil {
		r.Done()
		return nil, err
	}
	return &counted{Conn: c, done: sync.OnceFunc(r.Done)}, nil
}

type counted struct {
	net.Conn
	done func()
}

func (c *counted) Close() error {
	defer c.done()
	return c.Conn.Close()
}

// later opens another connection to the site for a request that was held
// until the first one had ended. Meanwhile the policies may have changed.
// The site is asked about on the way of the new connection.
func (r Request) later(ctx context.Context) (net.Conn, intercept.Ask, error) {
	way, err := r.Later()
	if err != nil {
		return nil, nil, err
	}
	if way.Policy != r.Taker {
		way.Done()
		return nil, nil, errOtherWay
	}
	c, err := way.open(ctx)
	if way.DNS.Dial == nil {
		return c, nil, err // those that it asked before
	}
	return c, way.DNS.ask, err
}

// went is the Origin.Way of a device's own request.
type went struct {
	// policy whose list of sites counted for the connection (0: none's).
	policy int
	// content: the policy whose content rules act on it (0: no policy's).
	content int
	// elsewhere: a redirect: rule led it. It is not sent again there, also
	// when the rule is gone: the device itself would go to the site.
	elsewhere bool
	other     otherWay // Request.Other
}

// wentOther is the Origin.Way of a request that was sent again to another
// site, to.
type wentOther struct {
	other otherWay
	to    string
}

// Other is how requests of a device reach another site, to which a rewrite:
// line leads them.
type Other struct {
	Dial func(ctx context.Context) (net.Conn, error)
	// DNS is the resolver that is asked about the site.
	DNS func() (DNS, error)
}

// otherWay is Request.Other as an intercept.Way.
type otherWay func(site string) Other

func (w otherWay) Dial(ctx context.Context, _ config.App, name string, port uint16) (net.Conn, intercept.Led, error) {
	if port != 443 {
		return nil, intercept.Led{}, errOtherSite
	}
	c, err := w(name).Dial(ctx)
	return c, intercept.Led{}, err
}

func (w otherWay) Asker(_ config.App, name string) intercept.Ask {
	return func(ctx context.Context, network string, q []byte) []byte {
		dns, err := w(name).DNS()
		if err != nil {
			return nil
		}
		return dns.ask(ctx, network, q)
	}
}

// Took returns the policy whose list of sites counted for a request that is
// still kept (0: the list for no policy), and the one whose content rules did
// (0: no policy's). ok: they are known, which they are not for one that a
// person sent. contentFor says whose content rules act on a client's requests
// to a site: a helper, which handles some of them, does not.
func (m *Proxy) Took(id uint64, contentFor func(client netip.Addr, name string) int) (policy, content int, ok bool) {
	d, err := m.Hub().Draft(id)
	if err != nil {
		return 0, 0, false
	}
	from, err := m.Hub().Origin(d)
	if err != nil {
		return 0, 0, false
	}
	if from.Remote {
		client, _ := netip.ParseAddr(from.Client)
		return 0, contentFor(client, from.Host), true // a helper has no other list of sites
	}
	w, ok := from.Way.(went)
	return w.policy, w.content, ok
}

// Send sends a request in the name of the device that made the one it was
// edited from, to the same site at the same address. route says how a
// connection of the device goes there now; an error, why it does not.
func (m *Proxy) Send(d inspect.Draft, route func(client netip.Addr, mac string, dst netip.AddrPort, name string) (Route, error)) (id uint64, err error) {
	if c := m.cfg.Load(); c == nil || !c.Enabled {
		return 0, errOff
	}
	from, err := m.Hub().Origin(d)
	if err != nil {
		return 0, err
	}
	if from.Remote {
		return 0, errHelper
	}
	w, _ := from.Way.(went)
	sent, _ := from.Way.(wentOther)
	if w.other != nil && from.To != "" {
		sent = wentOther{w.other, from.To}
	}
	u, err := d.Address()
	if err != nil {
		return 0, err
	}
	if sent.other != nil && strings.Trim(u.Hostname(), "[]") == sent.to {
		// It went there because of a rewrite: line, and goes the same way.
		return m.engine.Send(d, sent.other, func(o *inspect.Options) {
			client, _ := netip.ParseAddr(from.Client)
			mac, _ := from.App.(string)
			(*inspect.Set)(nil).Describe(o, client, mac, netip.Addr{})
			o.Way = sent
		})
	}
	if w.elsewhere {
		return 0, errMoved
	}
	name := strings.ToLower(strings.TrimSuffix(from.Host, "."))
	port := uint16(443)
	if u.Scheme == "http" {
		port = 80
	}
	if u.Hostname() != name || u.Port() != "" && u.Port() != strconv.Itoa(int(port)) {
		return 0, errOtherSite
	}
	client, cerr := netip.ParseAddr(from.Client)
	dst, derr := netip.ParseAddr(from.Dst)
	if cerr != nil || derr != nil {
		return 0, errNoAddress
	}
	mac, _ := from.App.(string)
	way := &again{route: func() (Route, error) { return route(client, mac, netip.AddrPortFrom(dst, port), name) }}
	return m.engine.Send(d, way, func(o *inspect.Options) { (*inspect.Set)(nil).Describe(o, client, mac, dst) })
}

// again is the way of one request that is sent again: that of the device's
// own connections to the site. The engine dials before it asks.
type again struct {
	route func() (Route, error)
	dns   DNS
}

func (a *again) Dial(ctx context.Context, _ config.App, _ string, _ uint16) (net.Conn, intercept.Led, error) {
	r, err := a.route()
	if err != nil {
		return nil, intercept.Led{}, err
	}
	a.dns = r.DNS
	c, err := r.open(ctx)
	return c, intercept.Led{Policy: r.Policy}, err
}

func (a *again) Asker(config.App, string) intercept.Ask { return a.dns.ask }
