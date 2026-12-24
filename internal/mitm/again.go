package mitm

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	shared "github.com/irisariuan/snake-core/shared/mitm"

	"github.com/irisariuan/snake/internal/inspect"
)

// site opens connections to a site whose devices' connections are
// intercepted: its certificate is checked and its name hidden as for those.
// dial goes the way of the device's connection.
func (m *Proxy) site(name string, alpn []string, dns DNS, dial func(context.Context) (net.Conn, error)) shared.Site {
	c := m.cfg.Load()
	return shared.Site{Name: name, ALPN: alpn, Roots: m.Roots, Dial: dial, ECHOnly: c == nil || !c.Plain,
		Lookup: func(ctx context.Context) []byte { return m.ECH(ctx, dns, name) },
		Told:   func(cfg []byte, ttl time.Duration) { m.ech.Put(name, cfg, ttl, m.clock()) }}
}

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
	errNoAddress = errors.New("the address of the site is not known")
)

// reopen opens another connection to the site for a request that was held
// until the first one had ended. Meanwhile the policies may have changed.
func (m *Proxy) reopen(ctx context.Context, r Request, alpn []string) (*tls.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*handshakeTimeout)
	defer cancel()
	way, err := r.Later()
	if err != nil {
		return nil, err
	}
	defer way.Done() // the first connection still counts for its policy
	if way.Policy != r.Policy {
		return nil, errOtherWay
	}
	return m.site(r.Name, alpn, way.DNS, way.Dial).Open(ctx)
}

// Send sends a request in the name of the device that made the one it was
// edited from (Hub.Send), to the same site at the same address. route says how
// a connection of the device goes there now; an error, why it does not.
func (m *Proxy) Send(d inspect.Draft, route func(client netip.Addr, mac string, dst netip.AddrPort, name string) (Route, error)) (id uint64, err error) {
	if c := m.cfg.Load(); c == nil || !c.Enabled {
		return 0, errOff
	}
	from, err := m.Hub.Origin(d)
	if err != nil {
		return 0, err
	}
	if from.Remote {
		return 0, errHelper
	}
	d.URL = strings.TrimSpace(d.URL)
	// One that cannot be read is refused below.
	if u, err := url.Parse(d.URL); err == nil && u.Host != "" && (!strings.EqualFold(u.Hostname(), from.Host) || u.Port() != "" && u.Port() != "443") {
		return 0, errOtherSite
	}
	client, cerr := netip.ParseAddr(from.Client)
	dst, derr := netip.ParseAddr(from.Dst)
	if cerr != nil || derr != nil {
		return 0, errNoAddress
	}
	mac, _ := from.App.(string)
	return m.Hub.Send(d, inspect.Options{App: mac, Client: from.Client, Dst: from.Dst, Decoder: inspect.Decoder, AllEncodings: true}, func(req *http.Request) (*http.Response, error) {
		way, err := route(client, mac, netip.AddrPortFrom(dst, 443), from.Host)
		if err != nil {
			return nil, err
		}
		context.AfterFunc(req.Context(), way.Done) // Hub.Send ends it with the answer
		ctx, cancel := context.WithTimeout(req.Context(), 2*handshakeTimeout)
		defer cancel()
		c, err := m.site(from.Host, []string{"h2", "http/1.1"}, way.DNS, way.Dial).Open(ctx)
		if err != nil {
			return nil, err
		}
		return shared.Once(c).RoundTrip(req)
	})
}
