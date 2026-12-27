//go:build integration

package engine

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/mitm"
)

// TestIntegrationTakenMITM: with real packets, connections that the kernel gave
// to a policy (here by the device) are intercepted for the sites on the policy's
// list, through its tunnel. The others are relayed as they are.
func TestIntegrationTakenMITM(t *testing.T) {
	dir, pemFile, roots := tunnelSite(t)
	const name, router, site = "new.example.org", "ca.pem", "tunnel new.example.org"
	c := config.Default()
	leak := config.Leak{IPv6: "off", WebRTC: "off"}
	c.Policies = []config.Policy{{ID: 1, Name: "all", Enabled: true, Tunnels: []string{"wgc1"}, Devices: []string{"192.168.77.2"}, KillSwitch: true, MITM: []string{name}, Leak: leak},
		{ID: 2, Name: "other", Enabled: true, Tunnels: []string{"wgc1"}, Devices: []string{"192.168.77.9"}, Leak: leak}}
	c.Settings.PreResolve = false
	c.Settings.LANInterfaces = "br0"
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
	e.SeedHealth()
	e.decide()
	if err := e.Apply("taken mitm test"); err != nil {
		t.Fatal(err)
	}
	defer e.stopSNI()
	defer e.dns.Stop()
	defer e.dnsBlock.Stop()
	time.Sleep(100 * time.Millisecond)
	caFile := filepath.Join(dir, router)
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.mitm.CA().Cert.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	set := func(why string, f func(c *config.Config)) {
		t.Helper()
		if _, err := e.UpdateConfig(func(c *config.Config) error { f(c); return nil }); err != nil {
			t.Fatal(err)
		}
		if err := e.Apply(why); err != nil {
			t.Fatal(err)
		}
	}
	// The certificate the device gets tells whether the router opened it.
	opened := func(what string, want bool) {
		t.Helper()
		trust, quic := pemFile, "udp"
		if want {
			trust, quic = caFile, "refused"
		}
		if got := openSite(name, trust); got != site {
			t.Errorf("%s: opened %v expected, got %q", what, want, got)
		}
		if got := askUDP(); got != quic {
			t.Errorf("%s: QUIC: got %q, want %q", what, got, quic)
		}
	}
	opened("on the list", true)
	if s := e.mitm.Stats(); s.Intercepted != 1 {
		t.Errorf("intercepted: %+v", s)
	}
	set("rewrite", func(c *config.Config) { c.Policies[0].MITM = []string{"rewrite:" + name + "/v1;to:/v2"} })
	if got := openPlain(name, "/v1/x"); got != "tunnel "+name+"/v2/x" {
		t.Errorf("http, rewrite: %q", got)
	}
	if got := openPlain("other.example", "/v1/x"); got != "tunnel other.example/v1/x" {
		t.Errorf("http, another site: %q", got)
	}
	set("another site", func(c *config.Config) { c.Policies[0].MITM = []string{"other.example"} })
	if got := openSite(name, pemFile); got != site {
		t.Errorf("not on the list: %q", got)
	}
	set("no list", func(c *config.Config) { c.Policies[0].MITM, c.MITM.Domains = nil, []string{name} })
	opened("the list for no policy", false)
	set("another policy", func(c *config.Config) {
		c.Policies[0].MITM, c.MITM.Domains = []string{name}, nil
		c.Experiments = map[string]config.FlagScope{config.FlagMITM: {Policies: []int{2}}}
	})
	opened("on for another policy", false)
	set("back", func(c *config.Config) {
		c.Experiments = map[string]config.FlagScope{config.FlagMITM: {Router: true}}
	})
	opened("the whole router", true)

	// By address, and what another rule blocks stays blocked.
	set("by address", func(c *config.Config) {
		c.Policies[0].CIDRs = []string{"203.0.113.80/32"}
	})
	opened("by address", true)
	set("blocked", func(c *config.Config) { c.Policies[0].Domains = []string{"drop:cidr:203.0.113.80"} })
	if got := openSite(name, caFile); got != "ConnectionRefusedError" {
		t.Errorf("a blocked address: %q", got)
	}
	if got := openPlain(name, "/"); got != "ConnectionRefusedError" {
		t.Errorf("a blocked address, http: %q", got)
	}
	set("not blocked", func(c *config.Config) { c.Policies[0].Domains = nil })
	opened("not blocked", true)

	// A drop session blocks as before, and the kernel counts what it blocks.
	block := func(policy int, client string) {
		t.Helper()
		e.clearSessions(1)
		e.clearSessions(2)
		if err := e.AddSessions(policy, client, []string{"203.0.113.80"}, SessionDrop, "drop[ttl=10m]:x.example", "x.example", match.Opts{Share: []string{"global"}}); err != nil {
			t.Fatal(err)
		}
	}
	set("drop sessions", func(c *config.Config) {
		for i := range c.Policies {
			c.Policies[i].Domains = []string{"drop[ttl=10m;share=global]:x.example"}
		}
		c.Policies[0].CIDRs = nil
	})
	block(1, "192.168.77.2")
	e.dropAttempts()
	if got := openSite(name, caFile); got != "ConnectionRefusedError" {
		t.Errorf("a drop session: %q", got)
	}
	if n := len(e.dropAttempts()); n == 0 {
		t.Error("the blocked attempt was not counted")
	}
	block(2, "192.168.77.9")
	opened("a drop session of another policy's devices", true)
	e.clearSessions(2)
	set("no drop sessions", func(c *config.Config) { c.Policies[0].Domains, c.Policies[1].Domains = nil, nil })

	// The list for no policy sends http:// pages that no policy claimed to the
	// proxy too: not what a drop session blocks, whichever was there first.
	set("the list for no policy", func(c *config.Config) {
		c.MITM.Domains = []string{"free.example"}
		c.Policies[0].MITM, c.Policies[0].Devices = nil, []string{"192.168.77.9"}
		c.Policies[1].Domains, c.Policies[1].Devices = []string{"y.example", "drop[ttl=10m;share=global]:x.example"}, nil
		c.Policies[1].Leak.SniffSNI = true
	})
	sh(t, "ip route add 203.0.113.80 via 10.9.1.1 dev wgc1") // WAN, for this
	check := func(what, host, path, want string) {
		t.Helper()
		if got := openPlain(host, path); got != want {
			t.Errorf("%s: got %q, want %q", what, got, want)
		}
	}
	was := e.mitm.Stats().Intercepted
	check("no policy, http", "free.example", "/", "tunnel free.example")
	check("no policy, another site", "other.example", "/", "tunnel other.example")
	if n := e.mitm.Stats().Intercepted - was; n != 1 {
		t.Errorf("no policy, http: %d intercepted", n)
	}
	block(2, "192.168.77.2")
	check("no policy, a drop session", "free.example", "/", "ConnectionRefusedError")
	if err := e.Apply("again"); err != nil {
		t.Fatal(err)
	}
	check("no policy, a drop session from before", "free.example", "/", "ConnectionRefusedError")
	e.clearSessions(2)
	sh(t, "ip route del 203.0.113.80")
	set("as before", func(c *config.Config) {
		c.MITM.Domains, c.Policies[0].MITM, c.Policies[0].Devices = nil, []string{name}, []string{"192.168.77.2"}
		c.Policies[1].Domains, c.Policies[1].Devices, c.Policies[1].Leak.SniffSNI = nil, []string{"192.168.77.9"}, false
	})

	// The daemon is gone: the kernel's way, not opened.
	e.stopSNI()
	opened("without the daemon", false)
	if got := openPlain(name, "/v1/x"); got != "tunnel "+name+"/v1/x" {
		t.Errorf("without the daemon, http: %q", got)
	}
	if err := e.Apply("the daemon again"); err != nil {
		t.Fatal(err)
	}
	opened("the daemon again", true)

	// The kill switch holds.
	sh(t, "ip link set wgc1 down")
	for _, got := range []string{openSite(name, caFile), openPlain(name, "/")} {
		if strings.HasPrefix(got, "tunnel") {
			t.Errorf("without the tunnel: %q", got)
		}
	}
	if t.Failed() {
		t.Log(sh(t, "iptables-save -c | grep -v '^#'; ip rule"))
		t.Logf("%+v\n%+v", e.sni.Stats(), e.mitm.Stats())
	}
}
