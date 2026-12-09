//go:build integration

package engine

import (
	"context"
	"crypto/tls"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/netfilter"
)

// openTun creates the tun interface name and returns its packet stream.
func openTun(t *testing.T, name string) *os.File {
	t.Helper()
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR, 0)
	if err != nil {
		t.Skipf("no /dev/net/tun: %v", err)
	}
	var req [unix.IFNAMSIZ + 64]byte
	copy(req[:unix.IFNAMSIZ-1], name)
	*(*uint16)(unsafe.Pointer(&req[unix.IFNAMSIZ])) = unix.IFF_TUN | unix.IFF_NO_PI
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TUNSETIFF, uintptr(unsafe.Pointer(&req[0]))); errno != 0 {
		unix.Close(fd)
		t.Skipf("cannot create tun %s: %v", name, errno)
	}
	return os.NewFile(uintptr(fd), name)
}

// clientHello returns the bytes of a TLS ClientHello for name.
func clientHello(t *testing.T, name string) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() { _ = tls.Client(a, &tls.Config{ServerName: name}).Handshake() }()
	buf := make([]byte, 16384)
	_ = b.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := b.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

// TestIntegrationVPNServerClient: with real packets, a client of the
// router's OpenVPN server (a routed tun21 interface behind the firmware's
// "Internet only" INPUT rules) reaches HTTPS sites through the SNI proxy like a LAN client does:
// unmatched names via WAN, the policy's names through its tunnel. And
// when the proxy dies with its redirect in place, HTTPS goes on without
// it once the heartbeat sets have emptied.
func TestIntegrationVPNServerClient(t *testing.T) {
	if os.Getuid() != 0 || os.Getenv("SNAKE_INTEGRATION") == "" {
		t.Skip("set SNAKE_INTEGRATION=1 and run as root inside `unshare -n`")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 needed for the test clients/server")
	}
	t.Cleanup(func() {
		_ = exec.Command("sh", "-c", "ip netns del snakevpn; ip netns del snakelan; ip netns del snakesrv; ip link del lanv; ip link del wanv; ip link del br0; ip link del wgc1; "+
			"iptables -t nat -D POSTROUTING -o wanv -j MASQUERADE; iptables -t mangle -D PREROUTING -i tun21 -j MARK --set-mark 0x1/0x7").Run()
	})
	for _, ns := range []string{"snakevpn", "snakelan", "snakesrv"} {
		if exec.Command("ip", "netns", "add", ns).Run() != nil {
			t.Skip("cannot create network namespaces")
		}
	}
	sh(t, "ip link set lo up; sysctl -qw net.ipv4.ip_forward=1")
	sh(t, "ip link add br0 type bridge; ip link set br0 up; ip addr add 192.168.77.1/24 dev br0")
	sh(t, "ip tuntap add mode tun dev wgc1; ip link set wgc1 up") // the tunnel swallows everything
	// LAN client.
	sh(t, "ip link add lanv type veth peer name lanc; ip link set lanc netns snakelan; ip link set lanv master br0; ip link set lanv up")
	sh(t, "ip netns exec snakelan sh -c 'ip link set lo up; ip addr add 192.168.77.2/24 dev lanc; ip link set lanc up; ip route add default via 192.168.77.1'")
	// VPN server client: two tun interfaces joined by a packet relay.
	srvTun, cliTun := openTun(t, "tun21"), openTun(t, "tunc")
	defer srvTun.Close()
	defer cliTun.Close()
	relay := func(dst, src *os.File) {
		buf := make([]byte, 65536)
		for {
			n, err := src.Read(buf)
			if err != nil {
				return
			}
			_, _ = dst.Write(buf[:n])
		}
	}
	go relay(srvTun, cliTun)
	go relay(cliTun, srvTun)
	sh(t, "ip addr add 10.8.0.1/24 dev tun21; ip link set tun21 up; ip link set tunc netns snakevpn")
	sh(t, "ip netns exec snakevpn sh -c 'ip link set lo up; ip addr add 10.8.0.2/24 dev tunc; ip link set tunc up; ip route add default dev tunc'")
	// As the firmware does for its OpenVPN servers.
	sh(t, "iptables -t mangle -I PREROUTING -i tun21 -j MARK --set-mark 0x1/0x7")
	// The firmware's INPUT chain with an OpenVPN server set to "Internet
	// only": the LAN may reach the router, VPN clients may be forwarded
	// (FORWARD is open here) but reach nothing on the router itself.
	sh(t, "iptables -N OVPNSI; iptables -A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT; iptables -A INPUT -i br0 -m state --state NEW -j ACCEPT; "+
		"iptables -A INPUT -i lo -j ACCEPT; iptables -A INPUT -j OVPNSI; iptables -A INPUT -j DROP")
	// Internet.
	sh(t, "ip link add wanv type veth peer name wans; ip link set wans netns snakesrv; ip addr add 198.18.0.1/30 dev wanv; ip link set wanv up")
	sh(t, "ip netns exec snakesrv sh -c 'ip link set lo up; ip addr add 198.18.0.2/30 dev wans; ip addr add 203.0.113.80/32 dev lo; ip addr add 203.0.113.81/32 dev lo; ip link set wans up; ip route add default via 198.18.0.1'")
	sh(t, "ip route add 203.0.113.80 via 198.18.0.2; ip route add 203.0.113.81 via 198.18.0.2; iptables -t nat -A POSTROUTING -o wanv -j MASQUERADE")
	srv := exec.Command("ip", "netns", "exec", "snakesrv", "python3", "-c", `
import socket, threading
def serve(port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", port)); s.listen()
    while True:
        c, _ = s.accept()
        if port == 443: c.recv(65536)
        c.sendall(b"hi"); c.close()
threading.Thread(target=serve, args=(80,), daemon=True).start()
serve(443)
`)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Process.Kill()

	dir := t.TempDir()
	for _, n := range []string{"plain.example", "tv.example"} {
		if err := os.WriteFile(filepath.Join(dir, n), clientHello(t, "www."+n), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	c := config.Default()
	c.Policies = []config.Policy{{Name: "tv", Enabled: true, Tunnels: []string{"wgc1"}, KillSwitch: true,
		Domains: []string{"tv.example"}, Leak: config.Leak{IPv6: "off", WebRTC: "off", SniffSNI: true}}}
	c.Settings.PreResolve = false
	c.Normalize()
	if got := strings.Join(c.Settings.ClientInterfaces(), " "); got != "br+ wgs+ tun2+" {
		t.Fatalf("client interfaces %q", got)
	}
	if err := config.Save(filepath.Join(dir, "config.json"), c); err != nil {
		t.Fatal(err)
	}
	e := New(DefaultPaths(dir), fakeMerlin{})
	e.daemon = true
	if err := e.Load(); err != nil {
		t.Fatal(err)
	}
	e.DetectCaps()
	e.SeedHealth()
	e.decide()
	defer e.stopSNI()
	defer e.dns.Stop()
	if err := e.Apply("vpn server test"); err != nil {
		t.Fatal(err)
	}
	if !e.sni.Running() {
		t.Fatal("SNI proxy not running")
	}
	time.Sleep(300 * time.Millisecond)
	// get reports "ok", "refused" or "timeout" (swallowed by the tunnel).
	get := func(ns, ip, port, hello string) string {
		send := ""
		if hello != "" {
			send = `c.sendall(open("` + filepath.Join(dir, hello) + `","rb").read())`
		}
		out, _ := exec.Command("ip", "netns", "exec", ns, "python3", "-c", `
import socket
try:
    c = socket.create_connection(("`+ip+`", `+port+`), timeout=2)
    `+send+`
    d = c.recv(2)
    print("ok" if d == b"hi" else "closed")
except (ConnectionRefusedError, ConnectionResetError):
    print("refused")
except Exception as e:
    print("timeout")`).Output()
		return strings.TrimSpace(string(out))
	}
	for _, ns := range []string{"snakelan", "snakevpn"} {
		if g := get(ns, "203.0.113.80", "80", ""); g != "ok" {
			t.Errorf("%s: plain HTTP: %s", ns, g)
		}
		if g := get(ns, "203.0.113.80", "443", "plain.example"); g != "ok" {
			t.Errorf("%s: HTTPS to a site outside the policy: %s, want it relayed via WAN", ns, g)
		}
		if g := get(ns, "203.0.113.81", "443", "tv.example"); g != "timeout" {
			t.Errorf("%s: HTTPS to the policy's site: %s, want the tunnel", ns, g)
		}
	}
	// Without snake's INPUT rule the firmware drops what snake redirects
	// from the VPN client: this is what "Internet only" did to HTTPS.
	sh(t, "iptables -F "+netfilter.ChainIn)
	if g := get("snakevpn", "203.0.113.80", "443", "plain.example"); g != "timeout" {
		t.Errorf("VPN client without the INPUT rule: %s, want the firmware to drop it (the test no longer shows the fault)", g)
	}
	if err := e.Apply("vpn server test (again)"); err != nil {
		t.Fatal(err)
	}
	if g := get("snakevpn", "203.0.113.80", "443", "plain.example"); g != "ok" {
		t.Errorf("VPN client after the rules were applied again: %s", g)
	}
	// The redirect lasts as long as the daemon refreshes the heartbeat
	// sets: past their timeout with the daemon running, HTTPS still goes
	// through the proxy.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.sniHeartbeatLoop(ctx)
	time.Sleep((netfilter.SNIAliveTimeout + 2) * time.Second)
	before := e.sni.Stats().Conns
	if g := get("snakelan", "203.0.113.80", "443", "plain.example"); g != "ok" || e.sni.Stats().Conns != before+1 {
		t.Errorf("after the heartbeat timeout with the daemon alive: %s, %d connections through the proxy (want 1)", g, e.sni.Stats().Conns-before)
	}
	// The proxy dies with its rules in place (a crashed daemon): HTTPS is
	// refused only until the heartbeat sets empty, then goes on directly.
	e.sni.Stop()
	if g := get("snakevpn", "203.0.113.80", "443", "plain.example"); g != "refused" {
		t.Logf("right after the proxy died: %s", g)
	}
	deadline := time.Now().Add((netfilter.SNIAliveTimeout + 5) * time.Second)
	for _, ns := range []string{"snakelan", "snakevpn"} {
		g := ""
		for g != "ok" && time.Now().Before(deadline) {
			if g = get(ns, "203.0.113.80", "443", "plain.example"); g != "ok" {
				time.Sleep(time.Second)
			}
		}
		if g != "ok" {
			t.Errorf("%s: HTTPS with the proxy dead: %s, want it to go on without the proxy", ns, g)
		}
	}
	if t.Failed() {
		st := e.sni.Stats()
		t.Logf("sni proxy: %+v", st)
		t.Logf("state:\n%s", sh(t, "iptables -vnL INPUT; iptables -vnL SNAKE_IN; iptables -t nat -vnL SNAKE_DNS; iptables -t nat -vnL SNAKE_SNI; ipset list SNK_UP4; conntrack -L 2>&1 | head -20"))
	}
}
