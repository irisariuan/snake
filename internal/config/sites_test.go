package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The list for what no policy takes is never copied into a policy, and older
// versions are told so.
func TestListForTheRestStays(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(path, []byte(`{"mitm":{"domains":["*","!bank.test"]},"policies":[{"id":1,"domains":["www.bank.test"],"leak":{"sniff_sni":true}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	c.Normalize()
	if c.Policies[0].MITM != nil || strings.Join(c.MITM.Domains, " ") != "* !bank.test" || !c.MITM.PerPolicy {
		t.Errorf("%+v %+v", c.Policies[0].MITM, c.MITM)
	}
	if c = Default(); c.MITM.PerPolicy {
		t.Error("set without a list")
	}
}

func TestPolicySites(t *testing.T) {
	c := Default()
	c.Policies = []Policy{{Name: "p", Enabled: true, Tunnels: []string{"wgc1"}, Domains: []string{"a.example"}, MITM: []string{" a.example ", "", "# why", "!~bank"}}}
	c.Normalize()
	c.Policies[0].Leak.IPv6, c.Policies[0].Leak.WebRTC = IPv6Tunnel, WebRTCOff
	if err := c.Validate(); err != nil || strings.Join(c.Policies[0].MITM, "|") != "a.example|# why|!~bank" || !c.Intercepts() {
		t.Fatalf("%v %q", err, c.Policies[0].MITM)
	}
	c.Policies[0].Enabled = false
	if c.Intercepts() {
		t.Error("a policy that is off opens sites")
	}
	for line, want := range map[string]string{"!*": "every site", `drop[app="name:x"]:a.example`: ErrSiteApp.Error(), "session:a.example": "policy p: interception rules",
		"extension:a.example": "run:", "!Extension[in=": "policy p"} {
		c.Policies[0].MITM = []string{line}
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", line, err)
		}
	}
	// Names that rules do not take keep their meaning.
	if got := (MITM{Domains: []string{"*", "!192.0.2.1", "b.example"}}).SiteLines(); strings.Join(got, " ") != `* !re:(^|\.)192\.0\.2\.1$ b.example` {
		t.Errorf("%q", got)
	}
}
