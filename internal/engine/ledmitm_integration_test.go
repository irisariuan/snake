//go:build integration

package engine

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/mitm"
	"github.com/irisariuan/snake/internal/netfilter"
)

// siteCert writes a certificate for name, with its key, and returns what trusts
// it.
func siteCert(t *testing.T, file, name string) *x509.CertPool {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalPKCS8PrivateKey(key)
	b := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})...)
	if err := os.WriteFile(file, b, 0o600); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	c, _ = x509.ParseCertificate(der)
	pool.AddCert(c)
	return pool
}

// tunnelSite is a device behind the router (network namespace snakea) and a site
// that only answers through the tunnel wgc1: new.example.org, whose certificate
// is in pemFile, on TCP and UDP port 443 of 203.0.113.80.
func tunnelSite(t *testing.T) (dir, pemFile string, roots *x509.CertPool) {
	t.Helper()
	if os.Getuid() != 0 || os.Getenv("SNAKE_INTEGRATION") == "" {
		t.Skip("set SNAKE_INTEGRATION=1 and run as root inside `unshare -n`")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 needed for the test clients/server")
	}
	was := Version
	Version = "v2.0.0-exp.1"
	t.Cleanup(func() {
		Version = was
		_ = exec.Command("sh", "-c", "ip netns del snakea; ip netns del snakevpn; ip link del lanva; ip link del br0; ip link del wgc1; ip link del wan0; "+
			"for s in $(ipset list -n | grep ^SNK_); do ipset flush $s; done").Run()
	})
	for _, ns := range []string{"snakea", "snakevpn"} {
		if exec.Command("ip", "netns", "add", ns).Run() != nil {
			t.Skip("cannot create network namespaces")
		}
	}
	sh(t, "ip link set lo up; sysctl -qw net.ipv4.ip_forward=1; ip link del br0 2>/dev/null; ip link del wgc1 2>/dev/null; ip link del wan0 2>/dev/null; true")
	sh(t, "ip link add br0 type bridge; ip link set br0 up; ip addr add 192.168.77.1/24 dev br0")
	sh(t, "ip link add wan0 type veth peer name wan1; ip link set wan0 up; ip link set wan1 up; ip route add default dev wan0")
	sh(t, "ip link add lanva type veth peer name lanc; ip link set lanc netns snakea; ip link set lanva master br0; ip link set lanva up")
	sh(t, "ip netns exec snakea sh -c 'ip link set lo up; ip addr add 192.168.77.2/24 dev lanc; ip link set lanc up; ip route add default via 192.168.77.1'")
	sh(t, "ip link add wgc1 type veth peer name vpn1; ip link set vpn1 netns snakevpn; ip addr add 10.9.1.2/24 dev wgc1; ip link set wgc1 up; sysctl -qw net.ipv4.conf.wgc1.rp_filter=0 net.ipv4.conf.all.rp_filter=0")
	sh(t, "ip netns exec snakevpn sh -c 'ip link set lo up; ip addr add 10.9.1.1/24 dev vpn1; ip link set vpn1 up; ip addr add 203.0.113.80/32 dev lo; sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.vpn1.rp_filter=0; sysctl -qw net.ipv4.conf.vpn1.proxy_arp=1'")

	dir = t.TempDir()
	pemFile = filepath.Join(dir, "site.pem")
	roots = siteCert(t, pemFile, "new.example.org")
	srv := exec.Command("ip", "netns", "exec", "snakevpn", "python3", "-c", `
import http.server, socket, ssl, sys, threading
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        b = ("tunnel " + self.headers["Host"] + (self.path if len(self.path) > 1 else "")).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("203.0.113.80", 443))
def udp():
    while True:
        _, a = u.recvfrom(2000); u.sendto(b"udp", a)
threading.Thread(target=udp, daemon=True).start()
h = http.server.ThreadingHTTPServer(("203.0.113.80", 80), H)
threading.Thread(target=h.serve_forever, daemon=True).start()
s = http.server.ThreadingHTTPServer(("203.0.113.80", 443), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(sys.argv[1])
s.socket = c.wrap_socket(s.socket, server_side=True, do_handshake_on_connect=False)
s.serve_forever()
`, pemFile)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Process.Kill() })
	return dir, pemFile, roots
}

// openSite has the device open name at the site's address, trusting one
// certificate.
func openSite(name, trust string) string {
	out, _ := exec.Command("ip", "netns", "exec", "snakea", "python3", "-c", `
import socket, ssl, sys
try:
    c = ssl.create_default_context(cafile=sys.argv[2])
    s = c.wrap_socket(socket.create_connection(("203.0.113.80", 443), timeout=5), server_hostname=sys.argv[1])
    s.sendall(("GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % sys.argv[1]).encode())
    b = b""
    while True:
        d = s.recv(4096)
        if not d: break
        b += d
    print(b.split(b"\r\n\r\n", 1)[1].decode())
except ssl.SSLCertVerificationError: print("bad certificate")
except Exception as x: print(type(x).__name__)
`, name, trust).CombinedOutput()
	return strings.TrimSpace(string(out))
}

// openPlain is openSite for http://.
func openPlain(name, path string) string {
	out, _ := exec.Command("ip", "netns", "exec", "snakea", "python3", "-c", `
import http.client, sys
try:
    c = http.client.HTTPConnection("203.0.113.80", timeout=5)
    c.request("GET", sys.argv[2], headers={"Host": sys.argv[1]})
    print(c.getresponse().read().decode())
except Exception as x: print(type(x).__name__)
`, name, path).CombinedOutput()
	return strings.TrimSpace(string(out))
}

// askUDP has it send a packet to the site's UDP port 443.
func askUDP() string {
	out, _ := exec.Command("ip", "netns", "exec", "snakea", "python3", "-c", `
import socket
c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.settimeout(1.5); c.connect(("203.0.113.80", 443)); c.send(b"x")
try: print(c.recv(100).decode())
except ConnectionRefusedError: print("refused")
except socket.timeout: print("no answer")
`).CombinedOutput()
	return strings.TrimSpace(string(out))
}

// TestIntegrationRedirectMITM: with real packets, a site that a redirect: rule
// leads elsewhere and that is intercepted opens with the router's certificate,
// from the other site, through the policy's tunnel, although that site has no
// certificate for the old name. Everything else at its address stays as it is.
func TestIntegrationRedirectMITM(t *testing.T) {
	dir, pemFile, roots := tunnelSite(t)

	// The router's resolver: a question about the old name fails the test.
	for _, a := range []string{"192.168.77.1:53", "127.0.0.1:53"} {
		pc, err := net.ListenPacket("udp", a)
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		go func() {
			buf := make([]byte, 2000)
			for {
				n, from, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				var m dnsmessage.Message
				if m.Unpack(buf[:n]) != nil || len(m.Questions) == 0 {
					continue
				}
				q := m.Questions[0]
				if strings.HasPrefix(q.Name.String(), "old.") {
					t.Errorf("the resolver was asked for %s", q.Name)
				}
				m.Response, m.Additionals = true, nil
				if q.Name.String() == "new.example.org." && q.Type == dnsmessage.TypeA {
					m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 300}, Body: &dnsmessage.AResource{A: [4]byte{203, 0, 113, 80}}}}
				}
				b, _ := m.Pack()
				pc.WriteTo(b, from)
			}
		}()
	}

	c := config.Default()
	c.Policies = []config.Policy{{ID: 1, Name: "moved", Enabled: true, Tunnels: []string{"wgc1"}, Devices: []string{"192.168.77.2"}, KillSwitch: true,
		Domains: []string{"redirect:old.example.org;to:new.example.org"}, Leak: config.Leak{IPv6: "off", WebRTC: "off"}}}
	c.Settings.PreResolve = false
	c.Settings.LANInterfaces = "br0"
	c.Policies[0].MITM = []string{"old.example.org"}
	c.Experiments = map[string]config.FlagScope{config.FlagMITM: {Policies: []int{1}}}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := config.Save(filepath.Join(dir, "config.json"), c); err != nil {
		t.Fatal(err)
	}
	e := New(DefaultPaths(dir), fakeMerlin{})
	e.mitm = mitm.New(dir, roots)
	e.sni.MITM = e.mitm
	e.daemon = true
	if err := e.Load(); err != nil {
		t.Fatal(err)
	}
	e.DetectCaps()
	if !e.caps.NFQueue || !e.caps.Raw {
		t.Skip("kernel without NFQUEUE or the raw table")
	}
	e.SeedHealth()
	e.decide()
	apply := func(why string) {
		t.Helper()
		if err := e.Apply(why); err != nil {
			t.Fatal(err)
		}
	}
	apply("redirect mitm test")
	defer e.stopSNI()
	defer e.dns.Stop()
	defer e.dnsBlock.Stop()
	time.Sleep(300 * time.Millisecond)
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.mitm.CA().Cert.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	lookup := func(name string) string {
		t.Helper()
		out, err := exec.Command("ip", "netns", "exec", "snakea", "python3", "-c", addrPy, "192.168.77.1", name).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v", out, err)
		}
		return strings.TrimSpace(string(out))
	}
	get, udp := openSite, askUDP
	check := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s: got %q, want %q", what, got, want)
		}
	}
	check("the lookup", lookup("old.example.org"), "203.0.113.80")
	check("the old name", get("old.example.org", caFile), "tunnel new.example.org")
	check("the old name again", get("old.example.org", caFile), "tunnel new.example.org")
	check("the new site itself, which is not on the list", get("new.example.org", pemFile), "tunnel new.example.org")
	check("QUIC", udp(), "refused")
	if s := e.mitm.Stats(); s.Intercepted != 2 {
		t.Errorf("intercepted: %+v", s)
	}
	check("http, the old name", openPlain("old.example.org", "/a"), "tunnel new.example.org/a")
	check("http, the new site itself", openPlain("new.example.org", "/a"), "tunnel new.example.org/a")
	check("http, any other", openPlain("other.example.org", "/a"), "tunnel other.example.org/a")

	// A new daemon does not know the pairs of the one before it: they are gone,
	// and come back with the next lookup. (The policy has the address, so its list
	// counts meanwhile.)
	e.led.flushed, e.led.pols, e.led.m = false, nil, nil
	apply("a new daemon")
	check("before the next lookup", get("old.example.org", caFile), "tunnel new.example.org")
	check("the next lookup", lookup("old.example.org"), "203.0.113.80")
	check("after it", get("old.example.org", caFile), "tunnel new.example.org")

	// A drop session on the other site blocks it here too.
	set := func(why string, f func(c *config.Config)) {
		t.Helper()
		if _, err := e.UpdateConfig(func(c *config.Config) error { f(c); return nil }); err != nil {
			t.Fatal(err)
		}
		apply(why)
	}
	domains := c.Policies[0].Domains
	set("drop session", func(c *config.Config) {
		c.Policies[0].Domains = append([]string{"drop[ttl=10m]:new.example.org"}, domains...)
	})
	lookup("old.example.org")
	check("a drop session on the new site", get("old.example.org", caFile), "ConnectionRefusedError")
	check("the same, http", openPlain("old.example.org", "/"), "ConnectionRefusedError")
	e.clearSessions(1)
	set("no drop session", func(c *config.Config) { c.Policies[0].Domains = domains })
	lookup("old.example.org")
	check("without it", get("old.example.org", caFile), "tunnel new.example.org")
	// The device is not the policy's any more: its connections are not either.
	set("another device", func(c *config.Config) { c.Policies[0].Devices = []string{"192.168.77.9"} })
	if got := get("old.example.org", caFile); strings.HasPrefix(got, "tunnel") {
		t.Errorf("a device that was taken out: %q", got)
	}
	set("the device again", func(c *config.Config) { c.Policies[0].Devices = []string{"192.168.77.2"} })
	lookup("old.example.org")
	check("the device again", get("old.example.org", caFile), "tunnel new.example.org")

	// Off the list: as without interception.
	if _, err := e.UpdateConfig(func(c *config.Config) error { c.Policies[0].MITM = []string{"other.example.org"}; return nil }); err != nil {
		t.Fatal(err)
	}
	apply("off the list")
	check("off the list", get("old.example.org", caFile), "bad certificate")
	check("off the list, http", openPlain("old.example.org", "/"), "tunnel old.example.org")
	check("off the list, the new site", get("new.example.org", pemFile), "tunnel new.example.org")

	// Not on the list, but the policy opens what its rules lead elsewhere.
	if _, err := e.UpdateConfig(func(c *config.Config) error { c.Policies[0].MITM, c.Policies[0].MITMAuto = nil, true; return nil }); err != nil {
		t.Fatal(err)
	}
	apply("by itself")
	lookup("old.example.org")
	check("by itself", get("old.example.org", caFile), "tunnel new.example.org")
	check("by itself, the new site", get("new.example.org", pemFile), "tunnel new.example.org")
	check("by itself, QUIC", udp(), "refused")
	check("by itself, http", openPlain("old.example.org", "/"), "tunnel new.example.org")
	if _, err := e.UpdateConfig(func(c *config.Config) error { c.Policies[0].MITM = []string{"!old.example.org"}; return nil }); err != nil {
		t.Fatal(err)
	}
	apply("left out")
	check("left out", get("old.example.org", caFile), "bad certificate")

	// The tunnel is down: the kill switch holds these connections too.
	if _, err := e.UpdateConfig(func(c *config.Config) error { c.Policies[0].MITM = []string{"old.example.org"}; return nil }); err != nil {
		t.Fatal(err)
	}
	apply("on the list again")
	sh(t, "ip link set wgc1 down")
	if got := get("old.example.org", caFile); strings.HasPrefix(got, "tunnel") || got == "bad certificate" {
		t.Errorf("without the tunnel: %q", got)
	}
	if got := openPlain("old.example.org", "/"); strings.HasPrefix(got, "tunnel") {
		t.Errorf("without the tunnel, http: %q", got)
	}
	if t.Failed() {
		t.Log(sh(t, "iptables-save -c | grep -v '^#'; ipset list; ip rule; ip route show table 1001"))
		t.Logf("%+v\n%+v", e.sni.Stats(), e.mitm.Stats())
	}
	netfilter.Applier{R: e.R}.Teardown(false, c.Settings.LANInterfaces)
}
