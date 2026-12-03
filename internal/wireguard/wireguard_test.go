package wireguard

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/irisariuan/snake/internal/system"
)

func key(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }

func sample() string {
	return "# Mullvad Tokyo\n[Interface]\nPrivateKey = " + key(1) + "\nAddress = 10.64.1.2/32, fc00:bbbb::2/128\nDNS = 10.64.0.1\nPostUp = iptables -I ...\nTable = off\n\n" +
		"[Peer]\nPublicKey = " + key(2) + "\nPresharedKey = " + key(3) + "\nEndpoint = jp-tyo.example.net:51820\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n"
}

func TestParse(t *testing.T) {
	c, err := Parse(strings.ReplaceAll(sample(), "\n", "\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Addresses) != 2 || c.Addresses[0].String() != "10.64.1.2/32" || c.Mtu() != DefaultMTU || len(c.Peers) != 1 || c.Peers[0].Keepalive != 25 {
		t.Fatalf("parsed %+v", c)
	}
	sc := c.Setconf()
	for _, s := range []string{"PrivateKey = " + key(1), "PresharedKey = " + key(3), "Endpoint = jp-tyo.example.net:51820", "AllowedIPs = 0.0.0.0/0, ::/0", "PersistentKeepalive = 25"} {
		if !strings.Contains(sc, s) {
			t.Errorf("setconf missing %q:\n%s", s, sc)
		}
	}
	// wg setconf rejects wg-quick's keys.
	for _, s := range []string{"Address", "DNS", "PostUp", "Table"} {
		if strings.Contains(sc, s) {
			t.Errorf("setconf has %s:\n%s", s, sc)
		}
	}
}

func TestDefaultKeepalive(t *testing.T) {
	c, err := Parse(strings.Replace(sample(), "PersistentKeepalive = 25", "PersistentKeepalive = off", 1))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(c.Setconf(), "PersistentKeepalive = 25") {
		t.Fatalf("no keepalive:\n%s", c.Setconf())
	}
}

func TestParseErrors(t *testing.T) {
	ok := sample()
	for want, text := range map[string]string{
		"PrivateKey":       strings.Replace(ok, "PrivateKey = "+key(1), "", 1),
		"not a WireGuard":  strings.Replace(ok, key(2), "short", 1),
		"needs an Address": strings.Replace(ok, "Address = 10.64.1.2/32, fc00:bbbb::2/128", "", 1),
		"Endpoint":         strings.Replace(ok, "jp-tyo.example.net:51820", "jp-tyo.example.net", 1),
		"needs a [Peer]":   ok[:strings.Index(ok, "[Peer]")],
		"unknown [Peer]":   ok + "Foo = 1\n",
		"MTU":              strings.Replace(ok, "DNS =", "MTU = 100\nDNS =", 1),
		"":                 "",
	} {
		_, err := Parse(text)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want error with %q, got %v", want, err)
		}
	}
}

func TestSync(t *testing.T) {
	c, err := Parse(sample())
	if err != nil {
		t.Fatal(err)
	}
	rec := &system.Recorder{
		Responses: map[string]string{
			"ip -o link show": "1: lo: <LOOPBACK,UP> mtu 65536\n7: wgc1: <POINTOPOINT,UP> mtu 1420\n9: wgx3: <POINTOPOINT> mtu 1420\n",
			"ip -o addr show dev wgx1": "8: wgx1    inet 10.9.9.9/32 scope global wgx1\\       valid_lft forever\n" +
				"8: wgx1    inet6 fe80::1/64 scope link\\       valid_lft forever\n",
		},
		Fail: map[string]bool{"ip link show dev wgx1": true},
	}
	dir := t.TempDir()
	m := &Manager{R: rec, Dir: dir, Owned: func(n string) bool { return strings.HasPrefix(n, "wgx") }}
	if err := m.Sync([]Tunnel{{Name: "wgx1", Conf: c}}); err != nil {
		t.Fatal(err)
	}
	out := rec.Joined()
	for _, s := range []string{
		"ip link add dev wgx1 type wireguard",
		"wg setconf wgx1 " + filepath.Join(dir, "wgx1.conf"),
		"ip addr add 10.64.1.2/32 dev wgx1",
		"ip addr add fc00:bbbb::2/128 dev wgx1",
		"ip addr del 10.9.9.9/32 dev wgx1",
		"ip link set dev wgx1 mtu 1420 up",
		"ip link del dev wgx3", // no longer configured
	} {
		if !strings.Contains(out, s) {
			t.Errorf("missing %q in\n%s", s, out)
		}
	}
	for _, s := range []string{"fe80::1", "del dev wgc1", "wg syncconf", "/dev/stdin"} {
		if strings.Contains(out, s) {
			t.Errorf("unexpected %q in\n%s", s, out)
		}
	}

	// Unchanged: no reconfiguration (it would interrupt the session).
	rec.Commands, rec.Fail = nil, nil
	if err := m.Sync([]Tunnel{{Name: "wgx1", Conf: c}}); err != nil {
		t.Fatal(err)
	}
	if out := rec.Joined(); strings.Contains(out, "conf wgx1") || strings.Contains(out, "link add") {
		t.Errorf("reconfigured unchanged tunnel:\n%s", out)
	}
	// Changed peer: syncconf, which keeps the session when possible.
	c.Peers[0].Endpoint = "jp-osa.example.net:51820"
	rec.Commands = nil
	if err := m.Sync([]Tunnel{{Name: "wgx1", Conf: c}}); err != nil {
		t.Fatal(err)
	}
	if out := rec.Joined(); !strings.Contains(out, "wg syncconf wgx1 "+filepath.Join(dir, "wgx1.conf")) || strings.Contains(out, "wg setconf") {
		t.Errorf("expected syncconf only:\n%s", out)
	}
}

func TestSyncReportsMissingWireGuard(t *testing.T) {
	c, _ := Parse(sample())
	rec := &system.Recorder{Fail: map[string]bool{"ip link show dev": true, "ip link add": true}}
	m := &Manager{R: rec, Dir: t.TempDir()}
	err := m.Sync([]Tunnel{{Name: "wgx1", Conf: c}})
	if err == nil || !strings.Contains(err.Error(), "does this firmware have WireGuard") {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(rec.Joined(), "modprobe wireguard") {
		t.Error("module not loaded on demand")
	}
}

func TestRedact(t *testing.T) {
	c, _ := Parse(sample())
	if s := redact(errString("bad line PrivateKey = "+key(1)), c); strings.Contains(s, key(1)) {
		t.Fatal(s)
	}
}

type errString string

func (e errString) Error() string { return string(e) }

// readingRunner records what `wg` reads from its configuration file.
type readingRunner struct {
	system.Recorder
	read map[string]string
}

func (r *readingRunner) Run(name string, args ...string) (string, error) {
	if name == "wg" && len(args) == 3 {
		b, err := os.ReadFile(args[2])
		if err != nil {
			return "", err
		}
		if st, _ := os.Stat(args[2]); st.Mode().Perm() != 0o600 {
			return "", os.ErrPermission
		}
		r.read[args[1]] = string(b)
	}
	return r.Recorder.Run(name, args...)
}

// wg reads its configuration from a private file, which is removed after:
// the firmware has no /dev/stdin.
func TestSyncConfigFile(t *testing.T) {
	c, _ := Parse(sample())
	r := &readingRunner{Recorder: system.Recorder{Fail: map[string]bool{"ip link show dev wgx1": true}}, read: map[string]string{}}
	dir := filepath.Join(t.TempDir(), "wg")
	m := &Manager{R: r, Dir: dir}
	if err := m.Sync([]Tunnel{{Name: "wgx1", Conf: c}}); err != nil {
		t.Fatal(err)
	}
	if r.read["wgx1"] != c.Setconf() {
		t.Errorf("wg read %q, want %q", r.read["wgx1"], c.Setconf())
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("configuration left behind: %v", left)
	}
	if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("directory: %v %v", st, err)
	}
}

// Two interfaces with the same key and server take the connection from
// each other at every keepalive: a saved tunnel is not started beside the
// firmware's client or another saved tunnel with the same pair.
func TestSyncSameKeySameServer(t *testing.T) {
	c, _ := Parse(sample())
	otherServer, _ := Parse(strings.Replace(sample(), "PublicKey = "+key(2), "PublicKey = "+key(9), 1))
	otherKey, _ := Parse(strings.Replace(sample(), "PrivateKey = "+key(1), "PrivateKey = "+key(8), 1))
	dump := "wgc1\t" + key(1) + "\t" + key(7) + "\t0\toff\n" +
		"wgc1\t" + key(2) + "\t(none)\t203.0.113.5:51820\t0.0.0.0/0\t1700000000\t10\t20\t25\n" +
		"wgs1\t" + key(5) + "\t" + key(6) + "\t51820\toff\n" +
		"wgs1\t" + key(4) + "\t(none)\t(none)\t10.6.0.2/32\t0\t0\t0\toff\n"
	for _, tc := range []struct {
		name     string
		dump     string
		want     []Tunnel
		started  []string
		conflict string // "wgxN: ... X connects"
	}{
		{"firmware client", dump, []Tunnel{{"wgx1", c}}, nil, "wgx1: not started: wgc1 connects"},
		{"same key, other server", dump, []Tunnel{{"wgx1", otherServer}}, []string{"wgx1"}, ""},
		{"other key, same server", dump, []Tunnel{{"wgx1", otherKey}}, []string{"wgx1"}, ""},
		{"two saved tunnels", "", []Tunnel{{"wgx1", c}, {"wgx2", c}}, []string{"wgx1"}, "wgx2: not started: wgx1 connects"},
		{"no wg dump", "-", []Tunnel{{"wgx1", c}}, []string{"wgx1"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &system.Recorder{
				Responses: map[string]string{"wg show all dump": tc.dump,
					"ip -o link show": "7: wgc1: <POINTOPOINT,UP> mtu 1420\n9: wgx2: <POINTOPOINT,UP> mtu 1420\n"},
				Fail: map[string]bool{"ip link show dev": true},
			}
			if tc.dump == "-" {
				rec.Fail["wg show all dump"] = true
			}
			m := &Manager{R: rec, Dir: t.TempDir(), Owned: func(n string) bool { return strings.HasPrefix(n, "wgx") }}
			err := m.Sync(tc.want)
			if tc.conflict == "" && err != nil {
				t.Fatal(err)
			}
			if tc.conflict != "" && (err == nil || !strings.Contains(err.Error(), tc.conflict)) {
				t.Fatalf("err = %v, want %q", err, tc.conflict)
			}
			if err != nil && strings.Contains(err.Error(), key(1)) {
				t.Fatalf("key in error: %v", err)
			}
			out := rec.Joined()
			for _, w := range tc.want {
				started := strings.Contains(out, "ip link add dev "+w.Name+" ")
				want := false
				for _, s := range tc.started {
					want = want || s == w.Name
				}
				if started != want {
					t.Errorf("%s started=%v, want %v:\n%s", w.Name, started, want, out)
				}
			}
			// The duplicate that was running is removed; the firmware's
			// client is left alone.
			if tc.name == "two saved tunnels" && !strings.Contains(out, "ip link del dev wgx2") {
				t.Errorf("running duplicate not removed:\n%s", out)
			}
			if strings.Contains(out, "del dev wgc1") {
				t.Errorf("touched the firmware's client:\n%s", out)
			}
		})
	}
}

// A name endpoint is looked up again (the server's address may have
// changed); an address endpoint and a tunnel not running are left alone.
func TestReresolve(t *testing.T) {
	c, _ := Parse(sample())
	ip, _ := Parse(strings.Replace(strings.Replace(sample(), "jp-tyo.example.net:51820", "[2001:db8::1]:51820", 1), "PublicKey = "+key(2), "PublicKey = "+key(9), 1))
	rec := &system.Recorder{Fail: map[string]bool{"ip link show dev": true}}
	m := &Manager{R: rec, Dir: t.TempDir()}
	m.Reresolve(Tunnel{"wgx1", c})
	if strings.Contains(rec.Joined(), "wg set") {
		t.Fatalf("re-resolved a tunnel that is not running:\n%s", rec.Joined())
	}
	if err := m.Sync([]Tunnel{{"wgx1", c}, {"wgx2", ip}}); err != nil {
		t.Fatal(err)
	}
	rec.Commands = nil
	m.Reresolve(Tunnel{"wgx1", c})
	m.Reresolve(Tunnel{"wgx2", ip})
	if got, want := rec.Joined(), "wg set wgx1 peer "+key(2)+" endpoint jp-tyo.example.net:51820"; got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}
