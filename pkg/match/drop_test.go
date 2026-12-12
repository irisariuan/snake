package match

import (
	"strings"
	"testing"
)

func TestDropRules(t *testing.T) {
	for in, want := range map[string]string{
		"DROP:Ads.Example.com":      "drop:ads.example.com",
		"drop: https://x.example/a": "drop:x.example",
		"drop:ASN:AS1234":           "drop:asn:1234",
		"drop:CIDR: 10.0.0.0/8":     "drop:cidr:10.0.0.0/8",
		"drop:/^AD-\\d+\\.x$/":      "drop:/^AD-\\d+\\.x$/",
		"drop:ads.example.com # c":  "drop:ads.example.com",
	} {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
	for _, bad := range []string{"drop:", "!drop:ads.example.com", "drop:!ads.example.com", "drop:drop:a.example", "drop:asn:x", "drop:cidr:1.2.3", "drop:com"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	p, err := Parse("drop:asn:AS1234")
	if err != nil || p.Kind != ASN || p.Value != "1234" || !p.Drop {
		t.Fatalf("asn: %+v %v", p, err)
	}
	p, err = Parse("drop:ip:192.0.2.9")
	if err != nil || p.Kind != CIDR || p.Value != "192.0.2.9" {
		t.Fatalf("ip: %+v %v", p, err)
	}

	s := MustCompile([]string{
		"example.com", "**.cdn.example", "drop:ads.example.com", "drop:**.tracker.example", "drop:~doubleclk",
		"!=ok.ads.example.com", "drop:asn:1234", "drop:cidr:198.51.100.0/24", "drop:cidr:203.0.113.7",
	})
	if len(s.Include) != 2 || len(s.Drop) != 3 || len(s.Exclude) != 1 || len(s.DropASNs) != 1 || len(s.DropCIDRs) != 2 || !s.HasDrops() {
		t.Fatalf("compiled %+v", s)
	}
	cases := []struct {
		names         []string
		matched, drop bool
		rule          string
	}{
		{[]string{"www.example.com"}, true, false, "example.com"},
		{[]string{"ads.example.com"}, true, true, "drop:ads.example.com"},   // drop beats the include
		{[]string{"x.ads.example.com"}, true, true, "drop:ads.example.com"}, // subdomain
		{[]string{"ok.ads.example.com"}, false, false, ""},                  // ! exempts from drop
		{[]string{"a.b.tracker.example"}, true, true, "drop:**.tracker.example"},
		{[]string{"www.example.com", "ad.doubleclk.net"}, true, true, "drop:~doubleclk"}, // via CNAME
		{[]string{"unrelated.test"}, false, false, ""},
	}
	for _, c := range cases {
		r := s.MatchAny(c.names...)
		if r.Matched != c.matched || r.Drop != c.drop || r.Rule != c.rule {
			t.Errorf("%v: %+v", c.names, r)
		}
	}
	if got := s.DropSuffixes(false, false, false); got != nil {
		t.Errorf("with exclusions dnsmasq must not drop by itself: %v", got)
	}
	if got := s.DropSuffixes(true, false, false); len(got) != 1 || got[0] != "ads.example.com" {
		t.Errorf("degraded drop suffixes %v", got)
	}
	if !s.NeedsInspector() {
		t.Error("drop wildcards need the inspector")
	}
	plain := MustCompile([]string{"drop:ads.example.com"})
	if plain.NeedsInspector() || len(plain.DropSuffixes(false, false, false)) != 1 || len(plain.NativeSuffixes()) != 0 {
		t.Errorf("plain drop: inspector=%v drop=%v native=%v", plain.NeedsInspector(), plain.DropSuffixes(false, false, false), plain.NativeSuffixes())
	}
}

// type= chooses, per rule, what the device sees of the blocked connection;
// alone it leaves the rule a plain drop (not a drop session).
func TestDropType(t *testing.T) {
	s, errs := Compile([]string{
		"drop[type=pretend]:ads.example.com",
		"drop[type=reject]:trackers.example",
		"drop:plain.example",
		"drop[type=pretend]:*.wild.example",
		"drop[type=pretend]:cidr:203.0.113.0/24",
		"drop[type=reject]:asn:64500",
		"drop:asn:64501",
		"drop[ttl=60;type=pretend]:sess.example",
	})
	if len(errs) != 0 {
		t.Fatalf("errors: %+v", errs)
	}
	for name, want := range map[string]string{"x.ads.example.com": TypePretend, "trackers.example": TypeReject, "plain.example": "", "a.wild.example": TypePretend} {
		if r := s.MatchAny(name); !r.Drop || r.Route || r.DropType != want {
			t.Errorf("%s: %+v, want a plain drop of type %q", name, r, want)
		}
	}
	// With session options it is a drop session, which carries the type.
	if r := s.MatchAny("sess.example"); !r.Route || r.Drop {
		t.Errorf("sess.example: %+v, want a drop session", r)
	}
	if len(s.Steps) != 1 || s.Steps[0].Drop.Opts.Type != TypePretend {
		t.Errorf("steps %+v", s.Steps)
	}
	// dnsmasq fills each kind's set; the untyped rule follows the policy.
	join := func(v []string) string { return strings.Join(v, ",") }
	if got := join(s.DropSuffixes(false, true, false)); got != "ads.example.com" {
		t.Errorf("pretend suffixes (policy refuses) = %q", got)
	}
	if got := join(s.DropSuffixes(false, false, false)); got != "trackers.example,plain.example" {
		t.Errorf("reject suffixes (policy refuses) = %q", got)
	}
	if got := join(s.DropSuffixes(false, true, true)); got != "ads.example.com,plain.example" {
		t.Errorf("pretend suffixes (policy pretends) = %q", got)
	}
	asns, cidrs := s.DropNets(true, false)
	if len(asns) != 0 || join(cidrs) != "203.0.113.0/24" {
		t.Errorf("pretend ranges = %v %v", asns, cidrs)
	}
	asns, cidrs = s.DropNets(false, false)
	if len(asns) != 2 || len(cidrs) != 0 {
		t.Errorf("reject ranges = %v %v", asns, cidrs)
	}
	if asns, _ = s.DropNets(true, true); len(asns) != 1 || asns[0] != 64501 {
		t.Errorf("pretend ranges (policy pretends) = %v", asns)
	}
	if rej, pre := s.DropKinds(false); !rej || !pre {
		t.Errorf("DropKinds = %v %v", rej, pre)
	}
	if rej, pre := MustCompile([]string{"drop:a.example"}).DropKinds(true); rej || !pre {
		t.Errorf("DropKinds of an untyped rule in a pretending policy = %v %v", rej, pre)
	}
	if rej, pre := MustCompile([]string{"drop[ttl=60]:a.example"}).DropKinds(true); rej || pre {
		t.Errorf("a drop session counted as a plain drop: %v %v", rej, pre)
	}
	if !s.SessionsPretend(false) || MustCompile([]string{"drop[ttl=60]:a.example"}).SessionsPretend(false) || !MustCompile([]string{"drop[ttl=60]:a.example"}).SessionsPretend(true) {
		t.Error("SessionsPretend")
	}
	if rt := MustCompile([]string{"if:a.example;then:route:b.example;else:drop[type=pretend]:b.example"}); !rt.SessionsPretend(false) {
		t.Error("a drop action's type is not seen")
	}

	// Written back in canonical form.
	for in, want := range map[string]string{
		"DROP[Type=Pretend]:Ads.Example.com":   "drop[type=pretend]:ads.example.com",
		"drop[type=pretend;ttl=10m]:x.example": "drop[ttl=10m;type=pretend]:x.example",
		"drop[type=reject]:CIDR:203.0.113.7":   "drop[type=reject]:cidr:203.0.113.7",
	} {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
		if _, err := Parse(Normalize(in)); err != nil {
			t.Errorf("Parse(%q): %v", Normalize(in), err)
		}
	}
	for _, bad := range []string{
		"drop[type=tarpit]:x.example",            // unknown type
		"drop[type]:x.example",                   // no value
		"session[type=pretend]:x.example",        // not a drop
		"route[type=pretend]:x.example",          // not a drop
		"drop[ttl=60;type=pretend]:cidr:1.2.3.4", // session options need a domain rule
		"!drop[type=pretend]:x.example",
	} {
		if _, errs := Compile([]string{bad}); len(errs) == 0 {
			t.Errorf("%q accepted", bad)
		}
	}
}
