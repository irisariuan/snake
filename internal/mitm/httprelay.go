package mitm

import (
	"crypto/tls"
	"net/netip"

	shared "github.com/irisariuan/snake-core/shared/mitm"

	"github.com/irisariuan/snake/internal/inspect"
)

// blockedText is what the device gets for a blocked message.
const blockedText = "Blocked by a content rule of this network's router (snake).\n"

// useHTTP reports whether a connection is relayed as HTTP.
func useHTTP(proto string, set *inspect.Set, hub *inspect.Hub) bool {
	if proto != "h2" && proto != "http/1.1" {
		return false
	}
	return set != nil || hub.Watching()
}

// relayHTTP serves the device's connection as HTTP until it ends and returns
// how many requests the device sent, and whether it was the device that ended
// it. The TLS of site runs on a
// shared.Watched.
func relayHTTP(dev shared.AppConn, site *tls.Conn, proto, host string, client, dst netip.Addr, set *inspect.Set, hub *inspect.Hub) (sent int64, left bool) {
	return (&shared.HTTP{App: dev, Site: site, Proto: proto, Host: host, Blocked: blockedText,
		Exchange: func() shared.Exchange { return inspect.Begin(set, hub, client, dst, host, proto) }}).Relay()
}
