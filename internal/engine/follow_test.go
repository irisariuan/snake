package engine

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/follow"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/system"
)

const (
	followMAC   = "aa:bb:cc:00:00:01"
	followOther = "aa:bb:cc:00:00:02"
)

var followIP = netip.MustParseAddr("192.168.50.23")

func followConfig() *config.Config {
	c := config.Default()
	c.Groups = []config.Group{{Name: "kids", MACs: []string{followMAC}}}
	c.RuleLists = []config.RuleList{{Name: "Video", Domains: []string{"video.example"}}, {Name: "Unused", Domains: []string{"unused.example"}}}
	leak := config.Leak{IPv6: config.IPv6Tunnel, WebRTC: config.WebRTCTrack, BlockDoT: true}
	c.Policies = []config.Policy{
		{ID: 1, Name: "All", Enabled: true, Tunnels: []string{"wgc1"}, Domains: []string{"site.example"}, Lists: []string{"Video"}, KillSwitch: true, Leak: leak},
		{ID: 2, Name: "Others", Enabled: true, Tunnels: []string{"wgc1"}, Domains: []string{"secret.example"}, Devices: []string{followOther}, Leak: leak},
		{ID: 3, Name: "Mine", Enabled: true, Tunnels: []string{"wgc2"}, Devices: []string{followMAC}, Leak: leak},
		{ID: 4, Name: "Not me", Enabled: true, Tunnels: []string{"wgc1"}, Domains: []string{"hidden.example"}, ExcludeDevices: []string{"192.168.50.0/24"}, Leak: leak},
	}
	return c
}

func names(p follow.Policies) (out []string) {
	for _, x := range p.Policies {
		out = append(out, x.Name)
	}
	return out
}

// A device learns only of the policies for it, and of the lists they use.
func TestFollowPolicies(t *testing.T) {
	c := followConfig()
	got := followPolicies(c, followMAC, followIP, true)
	if n := names(got); !slices.Equal(n, []string{"All", "Mine"}) || got.Others != 2 {
		t.Fatalf("policies %q, %d others", n, got.Others)
	}
	if len(got.Lists) != 1 || got.Lists[0].Name != "Video" {
		t.Errorf("lists %+v", got.Lists)
	}
	all, mine := got.Policies[0], got.Policies[1]
	if all.Whole || !all.KillSwitch || !all.Leak.BlockDoT || !all.Leak.WebRTC || all.Leak.BlockIPv6 || len(all.Tunnels) != 1 || all.Tunnels[0].ID != "wgc1" {
		t.Errorf("All: %+v", all)
	}
	if !mine.Whole || mine.Offered {
		t.Errorf("Mine: %+v", mine)
	}
	// By address where the MAC address is not known, never by a MAC that
	// is not known either.
	if n := names(followPolicies(c, "", netip.MustParseAddr("10.0.0.9"), true)); !slices.Equal(n, []string{"All", "Not me"}) {
		t.Errorf("unknown device: %q", n)
	}
	c.Policies[1].Devices = []string{"10.0.0.9"}
	if n := names(followPolicies(c, "", netip.MustParseAddr("::ffff:10.0.0.9"), true)); !slices.Equal(n, []string{"All", "Others", "Not me"}) {
		t.Errorf("by address: %q", n)
	}
	// The group a policy names is the device's.
	c.Policies[1].Devices = []string{"group:kids"}
	if n := names(followPolicies(c, followMAC, followIP, true)); !slices.Contains(n, "Others") {
		t.Errorf("by group: %q", n)
	}
}

func followEngine(t *testing.T) *Engine {
	t.Helper()
	e := overrideEngine(t)
	c := followConfig()
	c.Settings = e.Config().Settings
	if err := e.SetConfig(c); err != nil {
		t.Fatal(err)
	}
	return e
}

// A change of a device touches only what it changed, and never which
// traffic of whom the policy takes.
func TestEditFollowed(t *testing.T) {
	e := followEngine(t)
	get := func(id int) follow.Policy {
		for _, p := range e.FollowPolicies(followMAC, followIP).Policies {
			if p.ID == id {
				return p
			}
		}
		t.Fatalf("no policy %d", id)
		return follow.Policy{}
	}
	ok := func(config.Policy) error { return nil }
	edit := func(base follow.Policy, change func(*follow.Policy)) error {
		n := base
		change(&n)
		return e.EditFollowed(follow.Edit{Base: base, New: n}, followMAC, followIP, "Phone", ok)
	}
	refused := func(what string, err error, says string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("%s: %v, want %q", what, err, says)
		}
	}
	base := get(1)
	before := e.Config().Policies[0]
	if err := edit(base, func(p *follow.Policy) {
		p.Domains = []string{"site.example", "new.example"}
		p.Leak.DNSServer = "1.1.1.1"
		p.Leak.DNSProtocol = "doh"
		p.Enabled = false // the device's own choice
		p.Tunnels = nil
	}); err != nil {
		t.Fatal(err)
	}
	now := e.Config().Policies[0]
	if !slices.Equal(now.Domains, []string{"site.example", "new.example"}) || !now.Leak.DNSViaTunnel || now.Leak.DNSServer != "1.1.1.1" || now.Leak.DNSTLSName == "" || now.Leak.DNSDoHPath != "/dns-query" {
		t.Errorf("not changed: %+v", now)
	}
	if !now.Enabled || !slices.Equal(now.Tunnels, before.Tunnels) || now.KillSwitch != before.KillSwitch || now.Leak.HijackDNS != before.Leak.HijackDNS {
		t.Errorf("changed more: %+v", now)
	}
	refused("made from an old version", edit(base, func(p *follow.Policy) { p.KillSwitch = false }), "meanwhile")
	base = get(1)
	refused("another device", edit(follow.Policy{ID: 2, Name: "Others"}, func(p *follow.Policy) { p.Name = "x" }), "does not have this policy")
	refused("unknown list", edit(base, func(p *follow.Policy) { p.Lists = []string{"None"} }), "unknown rule list \"None\"")
	refused("a list it does not see", edit(base, func(p *follow.Policy) { p.Lists = []string{"Unused"} }), "unknown rule list \"Unused\"")
	// From version 2.2 on the rules name it.
	text := []string{"@rules 2.2", "site.example", `use list "Unused"`}
	refused("a list it does not see, by the rules", edit(base, func(p *follow.Policy) { p.Domains = text }), "unknown rule list \"Unused\"")
	refused("lists beside such rules", edit(base, func(p *follow.Policy) { p.Domains, p.Lists = text, []string{"None"} }), "use list")
	refused("a rule for a whole device's policy", edit(get(3), func(p *follow.Policy) { p.Domains = []string{"a.example"} }), "all traffic of its devices")
	if err := edit(get(3), func(p *follow.Policy) { p.Domains = []string{"drop:a.example"} }); err != nil {
		t.Errorf("drop rule: %v", err)
	}
	c := e.Config()
	c.Policies[0].Devices = []string{followMAC}
	c.Settings.BlockDoT = config.BlockAlways
	if err := e.SetConfig(c); err != nil {
		t.Fatal(err)
	}
	refused("the last rules", edit(get(1), func(p *follow.Policy) { p.Domains, p.Lists = nil, nil }), "at least one site")
	refused("a setting for all", edit(get(1), func(p *follow.Policy) { p.Leak.BlockDoT = false }), "encrypted DNS for all")
	refused("the check", e.EditFollowed(follow.Edit{Base: get(1), New: get(1)}, followMAC, followIP, "Phone", func(config.Policy) error { return errors.New("wrong rule") }), "wrong rule")
	if got := get(1); len(got.Domains) != 2 {
		t.Errorf("a refused change was made: %+v", got)
	}
}

// A change that was saved is told as such, without the router's own words,
// and the owner sees who made it.
// A device cannot have a site opened on the router: when it changes rules, no policy
// with a redirect: rule opens sites by itself any more.
func TestEditFollowedRedirect(t *testing.T) {
	e := followEngine(t)
	lead := "redirect:a.example;to:b.example"
	for what, x := range map[string]struct {
		first []string // the policy's rules
		other []string // those of a policy that the device does not see
		edit  func(*follow.Policy)
		auto  [2]bool
	}{
		"a new one":            {nil, nil, func(p *follow.Policy) { p.Domains = append(p.Domains, lead) }, [2]bool{false, true}},
		"behind a comment":     {nil, nil, func(p *follow.Policy) { p.Domains = append(p.Domains, "# x\n"+lead) }, [2]bool{false, true}},
		"another policy's":     {nil, []string{lead}, func(p *follow.Policy) { p.Domains = append(p.Domains, "!a.example") }, [2]bool{true, false}},
		"what kept it closed":  {[]string{"!a.example", lead}, nil, func(p *follow.Policy) { p.Domains = p.Domains[1:] }, [2]bool{false, true}},
		"an address":           {[]string{lead}, nil, func(p *follow.Policy) { p.CIDRs = []string{"203.0.113.0/24"} }, [2]bool{false, true}},
		"no rule":              {[]string{lead}, []string{lead}, func(p *follow.Policy) { p.Name = "New" }, [2]bool{true, true}},
		"none leads elsewhere": {nil, nil, func(p *follow.Policy) { p.Domains = append(p.Domains, "new.example") }, [2]bool{true, true}},
	} {
		c := e.Config()
		other := len(c.Policies) - 1
		c.Policies[0].Domains, c.Policies[0].CIDRs, c.Policies[0].MITMAuto = append([]string{"site.example"}, x.first...), nil, true
		if x.first != nil {
			c.Policies[0].Domains = x.first
		}
		c.Policies[other].Domains, c.Policies[other].MITMAuto = append([]string{"far.example"}, x.other...), true
		if err := e.SetConfig(c); err != nil {
			t.Fatal(err)
		}
		base := e.FollowPolicies(followMAC, followIP).Policies[0]
		n := base
		n.Domains = slices.Clone(base.Domains)
		x.edit(&n)
		if err := e.EditFollowed(follow.Edit{Base: base, New: n}, followMAC, followIP, "Phone", func(config.Policy) error { return nil }); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		c = e.Config()
		if got := [2]bool{c.Policies[0].MITMAuto, c.Policies[other].MITMAuto}; got != x.auto {
			t.Errorf("%s: %v", what, got)
		}
	}
}

func TestEditFollowedNotApplied(t *testing.T) {
	e := followEngine(t)
	e.R.(*system.Recorder).Fail = map[string]bool{"ip": true} // iptables, ipset, ip
	base := e.FollowPolicies(followMAC, followIP).Policies[0]
	n := base
	n.KillSwitch = false
	err := e.EditFollowed(follow.Edit{Base: base, New: n}, followMAC, followIP, "Phone", func(config.Policy) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "is saved") {
		t.Fatalf("got %v", err)
	}
	if e.Config().Policies[0].KillSwitch || e.FollowPolicies(followMAC, followIP).Policies[0].KillSwitch {
		t.Error("not saved")
	}
	if ev := e.Status().Events; !slices.ContainsFunc(ev, func(x Event) bool { return strings.Contains(x.Msg, "changed the policy") }) {
		t.Errorf("events: %+v", ev)
	}
}

// A page that was open while a device changed a policy may not save over it.
func TestSetConfigFrom(t *testing.T) {
	e := followEngine(t)
	page := e.Config()
	rev := PoliciesRevision(page)
	if _, err := e.SetConfigFrom(page, rev); err != nil {
		t.Fatalf("nothing changed: %v", err)
	}
	c := e.Config()
	c.Policies[0].Name = "Renamed"
	if err := e.SetConfig(c); err != nil {
		t.Fatal(err)
	}
	if _, err := e.SetConfigFrom(page, rev); !errors.Is(err, ErrPoliciesChanged) {
		t.Errorf("an old page: %v", err)
	}
	if e.Config().Policies[0].Name != "Renamed" {
		t.Error("the change was undone")
	}
	// The same save once more: its answer was lost.
	again := e.Config()
	again.Policies[0].Name = "Twice"
	old := PoliciesRevision(e.Config())
	for range 2 {
		if _, err := e.SetConfigFrom(cloneConfig(again), old); err != nil {
			t.Errorf("the same save: %v", err)
		}
	}
	if _, err := e.SetConfigFrom(page, ""); err != nil {
		t.Errorf("a page that does not say: %v", err)
	}
	// An exit that no policy has counts too.
	c = e.Config()
	c.Exits = []config.Exit{{ID: "e1", Name: "Spare", Tunnels: []string{"wgc1"}}}
	if err := e.SetConfig(c); err != nil {
		t.Fatal(err)
	}
	page = e.Config()
	rev = PoliciesRevision(page)
	c = e.Config()
	c.Exits[0].KillSwitch = true
	if err := e.SetConfig(c); err != nil {
		t.Fatal(err)
	}
	if _, err := e.SetConfigFrom(page, rev); !errors.Is(err, ErrPoliciesChanged) || !e.Config().Exits[0].KillSwitch {
		t.Errorf("an old page and an exit: %v", err)
	}
}

// Devices get the code that the rules of their policies name. An older one sees
// the policies without these rules, and keeps them when it changes a policy.
func TestFollowExtensions(t *testing.T) {
	c := config.Default()
	c.Extensions = []config.Extension{{Name: "X", Code: "1"}, {Name: "other", Code: "2"}}
	c.Policies = []config.Policy{
		{ID: 1, Name: "a", Enabled: true, Domains: []string{"a.example", "extension:x"}},
		{ID: 2, Name: "b", Enabled: true, Domains: []string{"Extension[onfail=block]:x"}},
		{ID: 3, Name: "c", Enabled: true, Devices: []string{"192.168.1.9"}, Domains: []string{"extension:other"}},
	}
	got := followPolicies(c, "", netip.MustParseAddr("192.168.1.2"), true)
	if off := followPolicies(c, "", netip.MustParseAddr("192.168.1.2"), false); len(off.Extensions) != 0 || len(off.Whole().Policies) != 1 || !slices.Equal(off.Policies[0].Domains, []string{"a.example"}) {
		t.Errorf("this router asks none: %+v", off)
	}
	// What a device reads that does not know of them.
	if len(got.Policies) != 1 || !slices.Equal(got.Policies[0].Domains, []string{"a.example"}) {
		t.Fatalf("%+v", got.Policies)
	}
	whole := got.Whole()
	if len(whole.Policies) != 2 || !slices.Equal(whole.Policies[0].Domains, c.Policies[0].Domains) || len(got.Extensions) != 1 || got.Extensions[0].Code != "1" {
		t.Errorf("%+v", whole)
	}
	for _, x := range []struct {
		what        string
		base        follow.Policy
		sites, want []string
	}{
		{"an older device", got.Policies[0], []string{"b.example"}, []string{"b.example", "extension:x"}},
		{"an older device, nothing of the rules", got.Policies[0], []string{"a.example"}, []string{"a.example", "extension:x"}},
		{"a newer one", whole.Policies[0], []string{"extension:x", "b.example"}, []string{"extension:x", "b.example"}},
		{"a newer one, without the script", whole.Policies[0], []string{"b.example"}, []string{"b.example"}},
	} {
		p, next := c.Policies[0], x.base
		next.Domains = x.sites
		editPolicy(&p, follow.Edit{Base: x.base, New: next})
		if !slices.Equal(p.Domains, x.want) {
			t.Errorf("%s: %q, want %q", x.what, p.Domains, x.want)
		}
	}
}

// A device that changes a policy names only extensions that it has.
func TestEditFollowedExtensions(t *testing.T) {
	defer func(v string) { Version = v }(Version)
	Version = "v2.2.0"
	e := followEngine(t)
	c := e.Config()
	c.Extensions = []config.Extension{{Name: "X", Code: "function connection() { return true; }"}, {Name: "Secret", Code: "function connection() { return true; }"}}
	c.Policies[0].Domains = append(c.Policies[0].Domains, "extension:x")
	c.Policies[1].Domains = append(c.Policies[1].Domains, "extension:secret")
	c.Experiments = map[string]config.FlagScope{config.FlagDecide: {Router: true}}
	if err := e.SetConfig(c); err != nil {
		t.Fatal(err)
	}
	seen := e.FollowPolicies(followMAC, followIP)
	if len(seen.Extensions) != 1 || seen.Extensions[0].Name != "X" {
		t.Fatalf("extensions: %+v", seen.Extensions)
	}
	for _, x := range []struct {
		what  string
		old   bool // the device does not know of extensions
		sites []string
		says  string // "": it is done
	}{
		{"another's", false, []string{"site.example", "extension:Secret"}, "unknown extension"},
		{"another's, in several lines", false, []string{"site.example", "# c\nextension:Secret"}, "unknown extension"},
		{"another's, broken within", false, []string{"extension:\nSecret"}, "unknown extension"},
		{"another's, broken before the colon", false, []string{"extension\n:Secret"}, "unknown extension"},
		{"with a carriage return", false, []string{"extension:\rSecret"}, "unknown extension"},
		{"several lines", false, []string{"site.example", "if:(a.example);\nthen:drop:b.example", "extension:x"}, ""},
		{"none there is", false, []string{"extension:none"}, "unknown extension"},
		{"one it has, as another rule", false, []string{"site.example", "extension:X;is:video"}, ""},
		{"an older device", true, []string{"new.example"}, ""},
		{"version 2 without what it did not see", true, []string{"@rules 2", "new.example"}, "does not know"},
		{"another's, in version 2", false, []string{"@rules 2", "site.example", `const n = "Sec${m}"`, `const m = "ret"`, `extension("$n") == "yes" -> route`}, "unknown extension"},
		{"what a router cannot do", false, []string{"@rules 2", "site.example and port == 443 -> drop"}, "line 2: a router takes"},
		{"version 2", false, []string{"@rules 2", "", "site.example # ours", `extension("X") == "yes" -> route`}, ""},
	} {
		base := followPolicy(e.Config(), e.Config().Policies[0])
		if x.old {
			base = base.WithoutExtensions()
		}
		n := base
		n.Domains = x.sites
		err := e.EditFollowed(follow.Edit{Base: base, New: n}, followMAC, followIP, "Phone", func(config.Policy) error { return nil })
		if x.says == "" && err != nil || x.says != "" && (err == nil || !strings.Contains(err.Error(), x.says)) {
			t.Errorf("%s: %v, want %q", x.what, err, x.says)
		}
	}
	if d := e.Config().Policies[0].Domains; !slices.Equal(d, []string{"@rules 2", "", "site.example # ours", `extension("X") == "yes" -> route`}) {
		t.Errorf("%q", d)
	}
	if now := e.FollowPolicies(followMAC, followIP); len(now.Extensions) != 1 || now.Extensions[0].Name != "X" {
		t.Errorf("the extensions of rules in version 2: %+v", now.Extensions)
	}
	c = e.Config()
	c.Experiments = nil
	if err := e.SetConfig(c); err != nil {
		t.Fatal(err)
	}
	if off := e.FollowPolicies(followMAC, followIP); len(off.Extensions) != 0 || off.Order != nil {
		t.Errorf("without the experiment: %+v", off)
	}
}

// MITM rules that stand among a policy's rules are for the router alone: a device is not
// told them, and can neither change them nor bring some in.
func TestFollowWithoutMITM(t *testing.T) {
	c := followConfig()
	mitm := "@place mitm {\n  const example = 's3cret' # s3cret\n  site.example -> replace('a', 's3cret')\n}"
	c.RuleLists[0].Domains = strings.Split("@rules 2.1\nvideo.example\n"+strings.Replace(mitm, "site", "video", 1), "\n")
	c.Policies[0].Domains = strings.Split("@rules 2.1\nsite.example\n"+mitm, "\n")
	c.Policies[2].Domains = []string{"@rules 2.1", "mine.example"}
	e := overrideEngine(t)
	c.Settings = e.Config().Settings
	if err := e.SetConfig(c); err != nil {
		t.Fatal(err)
	}
	got := e.FollowPolicies(followMAC, followIP)
	if b, _ := json.Marshal(got); strings.Contains(string(b), "s3cret") || !strings.Contains(string(b), "site.example") || !strings.Contains(string(b), "video.example") {
		t.Errorf("%s", b)
	}
	if !got.Policies[0].Content || got.Policies[1].Content {
		t.Error("not told that there are MITM rules", got.Policies)
	}
	edit := func(i int, change func(*follow.Policy)) error {
		base := e.FollowPolicies(followMAC, followIP).Policies[i]
		n := base
		change(&n)
		return e.EditFollowed(follow.Edit{Base: base, New: n}, followMAC, followIP, "Phone", func(config.Policy) error { return nil })
	}
	for i, rules := range []string{"@rules 2.1\nother.example", "@rules 2.1\nmine.example\n@place mitm {\n  ** -> record\n}"} {
		if err := edit(i, func(p *follow.Policy) { p.Domains = strings.Split(rules, "\n") }); err == nil || !strings.Contains(err.Error(), "only the router's page") {
			t.Errorf("%q: %v", rules, err)
		}
	}
	// In version 2.1 the rules of a MITM tab would have to move among the others.
	set := func(rules, tab []string) {
		t.Helper()
		if _, err := e.UpdateConfig(func(c *config.Config) error { c.Policies[2].Domains, c.Policies[2].MITM = rules, tab; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	set([]string{"@rules 2", "mine.example"}, []string{"@rules 2", "mine.example/x -> drop"})
	if err := edit(1, func(p *follow.Policy) { p.Domains = []string{"@rules 2.1", "mine.example", "b.example"} }); err == nil || !strings.Contains(err.Error(), "only the router's page") {
		t.Errorf("with a tab: %v", err)
	}
	set([]string{"@rules 2.1", "mine.example"}, nil)
	// What makes a line of its own only when it is saved.
	for _, rules := range [][]string{
		{"@rules 2.1", "mine.example # x\r@place mitm {\r  ** -> record\r}"},
		{"@rules 2.1\rmine.example\r@place mitm {\r  ** -> record\r}"},
		{"@rules 2.1", "mine.example", "@pl\ufefface mi\ufefftm {", "** -> record", "}"},
		{"@rules 2.1", "mine.example", "@place mitm {", "** -> record"},
	} {
		if err := edit(1, func(p *follow.Policy) { p.Domains = rules }); err == nil || !strings.Contains(err.Error(), "only the router's page") {
			t.Errorf("%q: %v", rules, err)
		}
	}
	if err := edit(0, func(p *follow.Policy) { p.Name = "New" }); err != nil {
		t.Error(err)
	}
	if err := edit(1, func(p *follow.Policy) { p.Lists = []string{"Video"} }); err != nil {
		t.Error(err)
	}
	now := e.Config()
	if p := now.Policies[0]; p.Name != "New" || !strings.Contains(strings.Join(p.Domains, "\n"), "s3cret") {
		t.Errorf("%+v", p)
	}
	if w := now.WaitingFor("Video"); len(w) != 2 {
		t.Error("a device brought the MITM rules of a list in", w)
	}
}

// Where a change of a device makes MITM rules clash, it is not told which.
func TestFollowClash(t *testing.T) {
	c := followConfig()
	block := func(v string) string {
		return "\n@place mitm {\n  video.example/x -> fake('" + v + "')\n}"
	}
	c.RuleLists[0].Domains = strings.Split("@rules 2.1\nvideo.example"+block("s3cret1"), "\n")
	c.Policies[0].Domains = []string{"@rules 2.1", "site.example"}
	c.Policies[2].Domains = strings.Split("@rules 2.1\nmine.example"+block("s3cret2"), "\n")
	c.Policies[2].ListMarks = []string{"x"}
	e := overrideEngine(t)
	c.Settings = e.Config().Settings
	if err := e.SetConfig(c); err != nil {
		t.Fatal(err)
	}
	// The yes stays in the settings only with the list, so it is put in as the list comes.
	mark := e.Config().WaitingFor("Video")[0].Mark
	base := e.FollowPolicies(followMAC, followIP).Policies[1]
	n := base
	n.Lists = []string{"Video"}
	edit := func() error {
		return e.EditFollowed(follow.Edit{Base: base, New: n}, followMAC, followIP, "Phone", func(config.Policy) error { return nil })
	}
	if err := edit(); err != nil {
		t.Fatal(err) // they wait, so there is no clash
	}
	_, err := e.UpdateConfig(func(c *config.Config) error { return c.TakeListMITM("Video", mark, 3) })
	if clash := (*config.Clash)(nil); !errors.As(err, &clash) {
		t.Error(err)
	}
}
