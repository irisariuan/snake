package snakey

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/snakeyconf"
	"github.com/irisariuan/snakey-protocol/snakey/pass"
)

// A router keeps its tunnel up to date with the invite its server sends:
// the same invite changes nothing; a new host, port or protocol is taken;
// its own keys and choices stay; a protocol the server dropped goes.
func TestApplyInvite(t *testing.T) {
	sc := testServer(t)
	sc.MambaPort, sc.CobraPort = 7443, 7443
	var err error
	if sc.MambaKey, err = NewMambaKey(); err != nil {
		t.Fatal(err)
	}
	line, err := sc.Invite("old.example.net")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Import(line, "r1")
	if err != nil {
		t.Fatal(err)
	}
	c.Transports = []string{"mamba", "quic"}
	key, pin := c.Mamba.Key, c.Pin
	apply := func(c *Conf, line string) bool {
		t.Helper()
		changed, err := c.ApplyInvite(line)
		if err != nil {
			t.Fatal(err)
		}
		return changed
	}
	if apply(c, line) {
		t.Fatal("the same invite changed the configuration")
	}

	// The server moved and stopped offering Viper.
	sc.NoViper, sc.MambaPort = true, 7444
	line, err = sc.Invite("new.example.net")
	if err != nil {
		t.Fatal(err)
	}
	if !apply(c, line) {
		t.Fatal("a new invite changed nothing")
	}
	if c.QUIC != nil || c.Mamba == nil || c.Mamba.Addr != "new.example.net:7444" || c.Cobra == nil || c.Cobra.Addr != "new.example.net:7443" {
		t.Fatalf("after the move: quic %+v mamba %+v cobra %+v", c.QUIC, c.Mamba, c.Cobra)
	}
	if c.Mamba.Key != key || c.Pin != pin {
		t.Fatal("the router's own keys changed")
	}
	if got := strings.Join(c.Transports, ","); got != "mamba" {
		t.Fatalf("transports: %s", got)
	}
	if _, err := Parse(c.Text()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Dialer(); err != nil {
		t.Fatal(err)
	}

	// Viper comes back: it is taken, and the router's choice still holds.
	sc.NoViper = false
	line, _ = sc.Invite("new.example.net")
	if !apply(c, line) || c.QUIC == nil || c.QUIC.Addr != "new.example.net:4443" {
		t.Fatalf("Viper back: %+v", c.QUIC)
	}

	// A router without a Mamba key cannot use Mamba or Cobra.
	plain, _ := Import(line, "r2")
	plain.Mamba, plain.Cobra = nil, nil
	apply(plain, line)
	if plain.Mamba != nil || plain.Cobra != nil || plain.QUIC == nil || plain.WS == nil {
		t.Fatalf("no Mamba key: %+v", plain)
	}
}

// The conf text keeps the spelling of older routers, and reads theirs and
// that of the apps. Krait comes with an invite and stays when the server
// names only some of its protocols.
func TestConfText(t *testing.T) {
	sc := testServer(t)
	sc.MambaPort, sc.CobraPort = 7443, 7443
	var err error
	if sc.MambaKey, err = NewMambaKey(); err != nil {
		t.Fatal(err)
	}
	line, err := sc.Invite("home.example.net")
	if err != nil {
		t.Fatal(err)
	}
	inv, err := snakeyconf.ParseInvite(line)
	if err != nil {
		t.Fatal(err)
	}
	full := inv
	full.Endpoints.KraitMeet, full.Endpoints.KraitRoom = "https://meet.example.net/x", strings.Repeat("ab", 32)
	full.Endpoints.Order = []string{"mamba", "krait", "cobra", "quic", "ws"}
	c, err := Import(full.String(), "r1")
	if err != nil {
		t.Fatal(err)
	}
	text := c.Text()
	if strings.Contains(text, `"pub"`) || !strings.Contains(text, `"public": "`+c.MambaPub()) || !strings.HasSuffix(text, "}\n") || strings.Contains(text, "transports") {
		t.Fatal(text)
	}
	for _, in := range []string{text, c.Conf.Text(), strings.ReplaceAll(text, `"public"`, `"pub"`)} {
		if again, err := Parse(in); err != nil || again.Text() != text {
			t.Fatalf("%v\n%s", err, in)
		}
	}
	if _, targets, err := c.Dialer(); err != nil || len(targets) != 5 || targets[1].Name() != "krait" {
		t.Fatal(targets, err)
	}
	part := snakeyconf.Invite{Version: 1, ServerPin: inv.ServerPin, MambaKey: inv.MambaKey,
		Endpoints: snakeyconf.Endpoints{KraitMeet: "https://other.example.net/x", KraitRoom: full.Endpoints.KraitRoom, Partial: true, Order: []string{"krait"}}}
	if changed, err := c.ApplyInvite(part.String()); err != nil || !changed || len(c.Offered()) != 5 || c.Krait.Meet != "https://other.example.net/x" {
		t.Fatal(changed, err, c.Offered())
	}

	// Krait alone works; a pass cannot name it.
	only, err := Import(part.String(), "r2")
	if err != nil || only.Server() != "https://other.example.net/x" || only.MambaPub() == "" {
		t.Fatal(only, err)
	}
	only.Transports = []string{"krait"} // a choice, though there is nothing else yet
	if again, err := Parse(only.Text()); err != nil || len(again.Transports) != 1 {
		t.Fatal(again, err)
	}
	if tokenCanSay(only) || !tokenCanSay(c) {
		t.Fatal("tokenCanSay")
	}
	for _, n := range tokenFor(c, pass.Issued{}).Order {
		if n == KraitUDP {
			t.Fatal("krait in a token")
		}
	}
}

// A server that starts to offer Krait does not put it into a saved order,
// which an older snake would refuse.
func TestKraitJoinsNoSavedOrder(t *testing.T) {
	sc := testServer(t)
	sc.MambaPort = 7443
	var err error
	if sc.MambaKey, err = NewMambaKey(); err != nil {
		t.Fatal(err)
	}
	line, err := sc.Invite("home.example.net")
	if err != nil {
		t.Fatal(err)
	}
	inv, _ := snakeyconf.ParseInvite(line)
	inv.Endpoints.KraitMeet, inv.Endpoints.KraitRoom = "https://meet.example.net/x", strings.Repeat("ab", 32)
	inv.Endpoints.Order = []string{"mamba", "krait", "quic", "ws"}
	for _, tc := range []struct{ had, want string }{
		{"mamba,quic,ws", ""}, {"quic,mamba,ws", "quic,mamba,ws"}, {"mamba", "mamba"}, {"", ""},
	} {
		c, err := Import(line, "r1")
		if err != nil {
			t.Fatal(err)
		}
		c.Transports = nil
		if tc.had != "" {
			c.Transports = strings.Split(tc.had, ",")
		}
		if changed, err := c.ApplyInvite(inv.String()); err != nil || !changed || c.Krait == nil {
			t.Fatal(changed, err)
		}
		if got := strings.Join(c.Transports, ","); got != tc.want {
			t.Errorf("order %q became %q, want %q", tc.had, got, tc.want)
		}
		if changed, _ := c.ApplyInvite(inv.String()); changed {
			t.Error("the same invite changed it again")
		}
		// Held to Krait, no pass may name the other protocols.
		c.Transports = []string{"krait"}
		if tokenCanSay(c) {
			t.Error("a token for a tunnel held to Krait")
		}
	}
}

// Nor does the order of a new tunnel's server.
func TestImportLeavesKraitOut(t *testing.T) {
	sc := testServer(t)
	sc.MambaPort = 7443
	var err error
	if sc.MambaKey, err = NewMambaKey(); err != nil {
		t.Fatal(err)
	}
	line, err := sc.Invite("home.example.net")
	if err != nil {
		t.Fatal(err)
	}
	inv, _ := snakeyconf.ParseInvite(line)
	inv.Endpoints.KraitMeet, inv.Endpoints.KraitRoom = "https://meet.example.net/x", strings.Repeat("ab", 32)
	for order, want := range map[string]string{"mamba,krait,quic,ws": "", "quic,mamba,krait,ws": "quic,mamba,ws", "quic,krait": "", "krait": "", "mamba,quic,ws": "mamba,quic,ws"} {
		inv.Endpoints.Order = strings.Split(order, ",")
		c, err := Import(inv.String(), "r1")
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(c.Transports, ","); got != want || c.Krait == nil {
			t.Errorf("order %s became %q, want %q", order, got, want)
		}
	}
	// A server that goes on with less leaves no single protocol behind.
	c, err := Import(line, "r1")
	if err != nil {
		t.Fatal(err)
	}
	c.Transports = []string{"quic", "mamba"}
	inv.Endpoints.QUICAddr, inv.Endpoints.WSURL, inv.Endpoints.Order = "", "", []string{"mamba", "krait"}
	if _, err := c.ApplyInvite(inv.String()); err != nil || len(c.Transports) != 0 {
		t.Error(c.Transports, err)
	}
}

func TestRouterWords(t *testing.T) {
	bad := snakeyconf.InvitePrefix + base64.RawURLEncoding.EncodeToString([]byte(`{"v":3}`))
	if _, err := Parse(bad); err == nil || err.Error() != "this invite is version 3; snake understands version 1" {
		t.Fatal(err)
	}
	err := said(fmt.Errorf("the server sent a bad invite: %w", snakeyconf.VersionError{Version: 3}))
	if err.Error() != "the server sent a bad invite: this invite is version 3; snake understands version 1" {
		t.Fatal(err)
	}
}
