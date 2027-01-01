package engine

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/dnsfwd"
	"github.com/irisariuan/snake/internal/netfilter"
)

// ProbeResult is one TCP connection attempt of the routing test.
type ProbeResult struct {
	IP     string  `json:"ip"`
	Port   int     `json:"port"`
	Path   string  `json:"path"`             // "tunnel <id>", "wan" or "" when not tried
	Result string  `json:"result"`           // connected, refused, timeout, unreachable, error, skipped
	Detail string  `json:"detail,omitempty"` // error text or why it was skipped
	TookMS float64 `json:"took_ms,omitempty"`
}

// probeTimeout bounds each connection attempt; probeMax caps the addresses tried.
const (
	probeTimeout = 4 * time.Second
	probeMax     = 4
)

// ParseTestIP returns the address when target is an IP address (IPv6 may
// be in brackets), otherwise false.
func ParseTestIP(target string) (netip.Addr, bool) {
	t := strings.TrimSpace(target)
	t = strings.TrimSuffix(strings.TrimPrefix(t, "["), "]")
	a, err := netip.ParseAddr(t)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

// TestTarget reports how traffic to a domain or an IP address would be
// routed. With port > 0 the router also tries a TCP connection to each
// address (up to probeMax) over the path that traffic takes.
func (e *Engine) TestTarget(target string, port int) DomainTest {
	var res DomainTest
	if a, ok := ParseTestIP(target); ok {
		res = e.testIP(a)
	} else {
		res = e.TestDomain(target)
	}
	if port > 0 && port < 65536 {
		res.Probes = e.probe(e.runtime(), res, cmp.Or(res.port, port))
	}
	return res
}

// testIP reports how a connection to one address would be routed: the
// first enabled policy (in list order, as the mangle chains are built)
// whose destination sets hold it takes it.
func (e *Engine) testIP(a netip.Addr) DomainTest {
	cfg := e.runtime()
	res := DomainTest{Domain: a.String(), IP: true}
	res.Addrs = e.addrResults(cfg, []net.IP{net.IP(a.AsSlice())}, &res, true)
	res.Others = nil
	ips := e.ipset()
	v6 := a.Is6()
	var whole []string // whole-device policies earlier in the list
	var p config.Policy
	set, kind := "", ""
	for _, pol := range cfg.Policies {
		if !pol.Enabled {
			continue
		}
		if !pol.HasDestinations() {
			if len(pol.Devices) > 0 && !pol.TagOnly() {
				whole = append(whole, pol.Name)
			}
			continue
		}
		for _, k := range []string{netfilter.KindDomain, netfilter.KindNet} {
			if n := netfilter.SetName(pol.ID, k, v6); ips.Test(n, a.String()) {
				p, set, kind = pol, n, k
				break
			}
		}
		if set != "" {
			break
		}
	}
	if len(whole) > 0 {
		res.Notes = append(res.Notes, "these policies route every address for their devices and come first for those devices: "+strings.Join(whole, ", "))
	}
	for _, ar := range res.Addrs {
		if ar.Blocked != "" {
			res.Notes = append(res.Notes, ar.IP+" is in "+ar.Blocked+": connections to it are rejected for that policy's devices (drop rule)")
		}
	}
	if set == "" {
		res.Notes = append(res.Notes, sessionNote(e, cfg, a.String())...)
		res.Notes = append(res.Notes, e.reverseNotes(cfg)...)
		res.Notes = append(res.Notes, "no policy's addresses hold it: traffic goes via WAN (a domain rule adds an address only after a device looks the name up through the router)")
		return res
	}
	res.Policy, res.PolicyID, res.Matched = p.Name, p.ID, set
	if note, to := e.leadNote(p, a); note != "" {
		res.Notes = append(res.Notes, note)
		res.Addrs = []AddrResult{} // what is tried is where it leads
		if to.IsValid() {
			if r, ok := e.domainSet(p).Redirect("", a); ok {
				res.port = p.Ports[r.To]
			}
			res.Addrs = e.addrResults(cfg, []net.IP{to.AsSlice()}, &res, true)
			res.Others = nil
		}
	}
	if kind == netfilter.KindNet {
		res.Notes = append(res.Notes, "in the policy's address list (its IP ranges, ASNs and rule lists)")
	} else {
		res.Notes = append(res.Notes, "learned from a DNS answer for one of the policy's domain rules")
	}
	e.tunnelNotes(p, &res)
	return res
}

// sessionNote lists policies whose per-device sessions hold the address.
func sessionNote(e *Engine, cfg *config.Config, addr string) []string {
	var out []string
	for _, pol := range cfg.Policies {
		if !pol.Enabled {
			continue
		}
		n := 0
		for _, s := range e.Sessions(pol.ID) {
			if s.Addr == addr {
				n++
			}
		}
		if n > 0 {
			out = append(out, fmt.Sprintf("policy %s routes it for %d device(s) through a session (Activity → Learnings → Policy addresses)", pol.Name, n))
		}
	}
	return out
}

// tunnelNotes fills the tunnel the policy uses now, or why there is none.
func (e *Engine) tunnelNotes(p config.Policy, res *DomainTest) {
	e.mu.Lock()
	res.Tunnel = e.active[p.ID]
	e.mu.Unlock()
	switch {
	case res.Tunnel != "":
		if st, ok := e.mon.Get(res.Tunnel); ok {
			res.Country = st.Country
		}
	case p.KillSwitch:
		res.Notes = append(res.Notes, "no healthy tunnel: kill switch is blocking this traffic")
	default:
		res.Notes = append(res.Notes, "no healthy tunnel: traffic currently goes via WAN")
	}
	if len(p.Devices) > 0 {
		res.Notes = append(res.Notes, "policy is limited to selected devices")
	}
	if n := len(p.ExcludeDevices); n > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("%d excluded device(s) or group(s) are never routed by this policy", n))
	}
}

// probe tries a TCP connection to each address over the path a LAN
// device's traffic takes: the policy's active tunnel (with the tunnel's
// probe mark, bound to its interface, so it cannot leave by WAN) or WAN.
// Addresses a drop rule blocks, and traffic a kill switch holds, are not
// tried: from the router those connections would succeed where a device's
// would not.
func (e *Engine) probe(cfg *config.Config, res DomainTest, port int) []ProbeResult {
	addrs := res.Addrs
	if len(addrs) > probeMax {
		addrs = addrs[:probeMax]
	}
	out := make([]ProbeResult, len(addrs))
	var wg sync.WaitGroup
	for i, a := range addrs {
		pr := ProbeResult{IP: a.IP, Port: port}
		switch {
		case a.Blocked != "":
			pr.Result, pr.Detail = "skipped", "blocked by a drop rule ("+a.Blocked+"): devices of that policy cannot connect"
		case res.Policy != "" && res.Tunnel == "" && !res.Blocked && killSwitch(cfg, res.PolicyID):
			pr.Result, pr.Detail = "skipped", "the kill switch blocks it: the policy has no healthy tunnel"
		}
		if pr.Result != "" {
			out[i] = pr
			continue
		}
		d := &net.Dialer{Timeout: probeTimeout}
		pr.Path = "wan"
		if res.Tunnel != "" {
			d = dnsfwd.Dialer(cfg.Settings.ProbeMark(res.Tunnel), config.TunnelInterface(res.Tunnel), probeTimeout)
			pr.Path = "tunnel " + res.Tunnel
		}
		wg.Add(1)
		go func(i int, pr ProbeResult, d *net.Dialer) {
			defer wg.Done()
			out[i] = dialProbe(d, pr)
		}(i, pr, d)
	}
	wg.Wait()
	return out
}

func killSwitch(cfg *config.Config, id int) bool {
	for _, p := range cfg.Policies {
		if p.ID == id {
			return p.KillSwitch
		}
	}
	return false
}

func dialProbe(d *net.Dialer, pr ProbeResult) ProbeResult {
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	start := time.Now()
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(pr.IP, strconv.Itoa(pr.Port)))
	pr.TookMS = float64(time.Since(start).Microseconds()) / 1000
	if err == nil {
		c.Close()
		pr.Result = "connected"
		return pr
	}
	pr.Result, pr.Detail = classifyDial(err)
	return pr
}

// classifyDial names the reason a connection attempt failed.
func classifyDial(err error) (string, string) {
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused", "the address answered with a TCP reset: nothing listens on that port, or a firewall on the way rejects it"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return "unreachable", err.Error()
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "timeout", "no answer within " + probeTimeout.String()
	}
	return "error", err.Error()
}
