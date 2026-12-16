package snakey

import (
	"strings"
	"testing"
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
	inv, _ := ParseInvite(line)
	if c.ApplyInvite(inv) {
		t.Fatal("the same invite changed the configuration")
	}

	// The server moved and stopped offering Viper.
	sc.NoViper, sc.MambaPort = true, 7444
	line, err = sc.Invite("new.example.net")
	if err != nil {
		t.Fatal(err)
	}
	inv, _ = ParseInvite(line)
	if !c.ApplyInvite(inv) {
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
	if _, _, err := c.build(); err != nil {
		t.Fatal(err)
	}

	// Viper comes back: it is taken, and the router's choice still holds.
	sc.NoViper = false
	line, _ = sc.Invite("new.example.net")
	inv, _ = ParseInvite(line)
	if !c.ApplyInvite(inv) || c.QUIC == nil || c.QUIC.Addr != "new.example.net:4443" {
		t.Fatalf("Viper back: %+v", c.QUIC)
	}

	// A router without a Mamba key cannot use Mamba or Cobra.
	plain, _ := Import(line, "r2")
	plain.Mamba, plain.Cobra = nil, nil
	plain.ApplyInvite(inv)
	if plain.Mamba != nil || plain.Cobra != nil || plain.QUIC == nil || plain.WS == nil {
		t.Fatalf("no Mamba key: %+v", plain)
	}
}
