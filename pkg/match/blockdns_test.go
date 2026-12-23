package match

import (
	"strings"
	"testing"
)

func TestBlockDNSOption(t *testing.T) {
	for in, want := range map[string]string{
		"drop[blockDNS=true]:Ads.example.com":            "drop[blockdns=1]:ads.example.com",
		"drop[type=pretend;blockdns=1]:~adserver":        "drop[type=pretend;blockdns=1]:~adserver",
		"drop[blockdns=1,type=reject]:**.tracker.net":    "drop[type=reject;blockdns=1]:**.tracker.net",
		"drop[blockdns=0]:ads.example.com":               "drop:ads.example.com",
		"drop[blockdns=false;type=pretend]:cidr:1.2.3.4": "drop[type=pretend]:cidr:1.2.3.4",
	} {
		p, err := Parse(in)
		if err != nil || p.Raw != want || !p.Drop || !p.Opts.Plain() {
			t.Errorf("%s: %+v %v, want %s", in, p, err, want)
		}
		if again, err := Parse(p.Raw); err != nil || again.Raw != p.Raw {
			t.Errorf("%s: again %q %v", in, again.Raw, err)
		}
	}
	for in, want := range map[string]string{
		"drop[blockdns=maybe]:a.example.com":                     "0 or 1",
		"drop[blockdns=1]:cidr:198.51.100.0/24":                  "needs a domain rule",
		"drop[blockdns=1]:asn:1234":                              "needs a domain rule",
		"drop[blockdns=1;ttl=10m]:a.example.com":                 "does not go with",
		"drop[blockdns=1;share=global]:a.example.com":            "does not go with",
		"session[blockdns=1]:a.example.com":                      "drop rules",
		"route[blockdns=1]:a.example.com":                        "drop rules",
		"if:a.example.com;then:route[blockdns=1]:b.example.com":  "drop actions",
		"if:a.example.com;then:drop[blockdns=1;set=0]:b.example": "ttl",
	} {
		_, errs := Compile([]string{in})
		if len(errs) != 1 || !strings.Contains(errs[0].Error, want) {
			t.Errorf("%s: %v, want %q", in, errs, want)
		}
	}
}

func TestBlocksLookup(t *testing.T) {
	const cond = "if:game.example.com;then:drop[blockdns=1]:video.example.com;else:route:video.example.com"
	for _, tc := range []struct {
		rules string
		name  string
		holds bool
		want  bool
	}{
		{"drop[blockdns=1]:ads.example.com", "x.ads.example.com", false, true},
		{"drop[blockdns=1]:ads.example.com", "example.com", false, false},
		{"drop:ads.example.com", "ads.example.com", false, false},
		{"drop:example.com\ndrop[blockdns=1]:ads.example.com", "ads.example.com", false, true},
		{"drop[blockdns=1]:ads.example.com\n!=ok.ads.example.com", "ok.ads.example.com", false, false},
		{"drop[blockdns=1]:ads.example.com\nads.example.com", "ads.example.com", false, true},
		{"drop[blockdns=1]:/^ad[0-9]+\\./", "ad7.example.com", false, true},
		{cond, "video.example.com", true, true},
		{cond, "video.example.com", false, false},
		{cond, "game.example.com", true, false},
		{cond + "\nroute:video.example.com", "video.example.com", true, false},
		{"route:video.example.com\n" + cond, "video.example.com", true, true},
	} {
		s, errs := Compile(strings.Split(tc.rules, "\n"))
		if len(errs) > 0 {
			t.Fatal(errs)
		}
		if rule, got := s.BlocksLookup(tc.name, func(*Route) bool { return tc.holds }); got != tc.want || got != (rule != "") {
			t.Errorf("%q %s (holds %v): %q %v", tc.rules, tc.name, tc.holds, rule, got)
		}
		if s.BlocksDNS() != strings.Contains(tc.rules, "blockdns") {
			t.Errorf("%q: BlocksDNS", tc.rules)
		}
	}
}
