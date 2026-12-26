// Package settings writes the router's settings in the format of the Snake
// Apps (package config of snake-core/shared), and reads them back.
//
// The router's own settings (config.json) count. The file in the other format
// is kept beside them, to find out on real settings that nothing gets lost, and
// is read in an experiment while it holds the same.
//
// What both sides know goes where the apps have it: policies, tunnels, rule
// lists, names and groups of devices. All else is kept as the router writes
// it, in the platform parts of the other format: so is a new setting of the
// router or of a policy that is not named here. A new field of a tunnel, rule
// list, device or group needs a place of its own (TestEverySetting finds it).
package settings

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	shared "github.com/irisariuan/snake-core/shared/config"

	"github.com/irisariuan/snake/internal/config"
)

// ErrLost: the file does not hold the same settings as the router's own.
var ErrLost = errors.New("not the same settings")

const (
	devicePrefix = "device:"
	groupPrefix  = "group:"
)

// fields are the fields of a JSON object.
type fields map[string]json.RawMessage

// rest are the fields of v without those named: these have a place of their
// own in the other format.
func rest(v any, but ...string) (fields, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	f := fields{}
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	for _, k := range but {
		delete(f, k)
	}
	return f, nil
}

// put sets the field k to v.
func (f fields) put(k string, v fields) error {
	b, err := json.Marshal(v)
	f[k] = b
	return err
}

// raw is f as JSON, nil when it is empty.
func (f fields) raw() (json.RawMessage, error) {
	if len(f) == 0 {
		return nil, nil
	}
	return json.Marshal(f)
}

// To returns c, which is normalized and valid, in the apps' format.
func To(c *config.Config) (*shared.Config, error) {
	out := shared.Default()
	n := &shared.Network{}
	out.Network = n
	for _, d := range c.Devices {
		n.Devices = append(n.Devices, shared.NetworkDevice{Name: d.Name, ID: d.MAC})
	}
	n.Groups = groupsOf(c)
	for _, t := range c.WireGuard {
		out.Tunnels = append(out.Tunnels, shared.Tunnel{ID: t.ID, Name: t.Name, Type: shared.TypeWireGuard, Enabled: t.Enabled, Conf: t.Conf})
	}
	for _, t := range c.OpenVPN {
		out.Tunnels = append(out.Tunnels, shared.Tunnel{ID: t.ID, Name: t.Name, Type: shared.TypeOpenVPN, Enabled: t.Enabled, Conf: t.Conf,
			Username: t.Username, Password: t.Password})
	}
	for _, t := range c.Snakey {
		out.Tunnels = append(out.Tunnels, shared.Tunnel{ID: t.ID, Name: t.Name, Type: shared.TypeSnakey, Enabled: t.Enabled, Conf: t.Conf})
	}
	for _, l := range c.RuleLists {
		out.RuleLists = append(out.RuleLists, shared.RuleList{Name: l.Name, Description: l.Description, Source: l.Source,
			Domains: l.Domains, ASNs: l.ASNs, CIDRs: l.CIDRs})
	}
	out.Extensions, out.MITMLists = c.Extensions, c.MITMLists
	system := map[string]bool{}
	for _, p := range c.Policies {
		sp, err := toPolicy(p)
		if err != nil {
			return nil, fmt.Errorf("policy %q: %w", p.Name, err)
		}
		out.Policies = append(out.Policies, sp)
		for _, t := range p.Tunnels {
			if !config.SnakeTunnel(t) {
				system[t] = true
			}
		}
	}
	n.Tunnels = slices.Sorted(maps.Keys(system))

	out.BlockDoT, out.BlockDoH, out.DoHCanary = c.Settings.BlockDoT, c.Settings.BlockDoH, shared.Ptr(c.Settings.DoHCanary)
	out.MITM = shared.MITM{Domains: c.MITM.Domains, SiteRules: c.MITM.SiteRules,
		ECHAsSent: c.MITM.ECHAsSent, ECHOnly: c.MITM.ECHOnly, BlockRefused: c.MITM.BlockRefused}

	platform, err := rest(c, "extensions", "mitm_lists", "devices", "groups", "rule_lists", "policies", "exits", "wireguard", "openvpn", "snakey", "settings", "mitm")
	if err != nil {
		return nil, err
	}
	set, err := rest(c.Settings, "block_dot", "block_doh", "doh_canary")
	if err != nil {
		return nil, err
	}
	mitm, err := rest(c.MITM, "domains", "site_rules", "ech_as_sent", "ech_only", "block_refused")
	if err != nil {
		return nil, err
	}
	if err := errors.Join(platform.put("settings", set), platform.put("mitm", mitm)); err != nil {
		return nil, err
	}
	if len(c.Exits) > 0 {
		exits := make([]exit, len(c.Exits))
		for i, x := range c.Exits {
			if exits[i], err = toExit(x); err != nil {
				return nil, fmt.Errorf("exit %q: %w", x.Name, err)
			}
		}
		if platform["exits"], err = json.Marshal(exits); err != nil {
			return nil, err
		}
	}
	if n.Platform, err = platform.raw(); err != nil {
		return nil, err
	}
	return out, nil
}

// exit is a config.Exit, written as the same settings of a policy are. It is
// among what only a router has: in the apps an exit can be more than this.
type exit struct {
	ID         string          `json:"id"`
	Name       string          `json:"name"`
	Tunnels    []string        `json:"tunnels"`
	Selection  string          `json:"selection,omitempty"`
	KillSwitch *bool           `json:"kill_switch"`
	Country    string          `json:"expected_country,omitempty"`
	Leak       shared.Leak     `json:"leak"`
	Platform   json.RawMessage `json:"platform,omitempty"`
}

func toExit(x config.Exit) (exit, error) {
	p, err := toPolicy(x.AsPolicy())
	if err != nil {
		return exit{}, err
	}
	// Of the policy's own part, what an exit has too.
	f, way := fields{}, fields{}
	if err := json.Unmarshal(p.Platform, &f); err != nil {
		return exit{}, err
	}
	for _, k := range []string{"stop_idle", "leak"} {
		way[k] = f[k]
	}
	out := exit{ID: x.ID, Name: x.Name, Tunnels: p.Tunnels, Selection: p.Selection, KillSwitch: p.KillSwitch, Country: p.Country, Leak: p.Leak}
	out.Platform, err = way.raw()
	return out, err
}

func fromExit(x exit) (config.Exit, error) {
	p, err := fromPolicy(shared.Policy{Tunnels: x.Tunnels, Selection: x.Selection, KillSwitch: x.KillSwitch, Country: x.Country, Leak: x.Leak, Platform: x.Platform})
	return config.ExitFrom(x.ID, x.Name, p), err
}

func toPolicy(p config.Policy) (shared.Policy, error) {
	l := p.Leak
	out := shared.Policy{
		ID: p.ID, Name: p.Name, Enabled: p.Enabled, Tunnels: p.Tunnels, Selection: p.Selection,
		KillSwitch: shared.Ptr(p.KillSwitch), DropMode: p.DropMode, Country: p.ExpectedCountry,
		Domains: p.Domains, ASNs: p.ASNs, CIDRs: p.CIDRs, Lists: p.Lists, MITM: p.MITM, MITMLists: p.MITMLists, MITMAuto: p.MITMAuto,
		Apps: toApps(p.Devices), ExcludeApps: toApps(p.ExcludeDevices),
		Leak: shared.Leak{
			BlockDoT: shared.Ptr(l.BlockDoT), BlockDoH: shared.Ptr(l.BlockDoH), BlockQUIC: shared.Ptr(l.BlockQUIC),
			WebRTC: shared.Ptr(l.WebRTC == config.WebRTCTrack),
		},
	}
	if out.Selection == config.SelectPriority {
		out.Selection = ""
	}
	if l.IPv6 != config.IPv6Off {
		out.Leak.IPv6 = l.IPv6
	}
	leak, err := rest(l, "block_dot", "block_doh", "block_quic", "webrtc", "ipv6", "dns_via_tunnel")
	if err != nil {
		return out, err
	}
	// A DNS server that is set but not in use stays with the router: in the
	// other format it would be used.
	if l.DNSViaTunnel {
		out.Leak.DNSServer, out.Leak.DNSProtocol, out.Leak.DNSTLSName, out.Leak.DNSDoHPath = l.DNSServer, l.DNSProtocol, l.DNSTLSName, l.DNSDoHPath
		for _, k := range []string{"dns_server", "dns_protocol", "dns_tls_name", "dns_doh_path"} {
			delete(leak, k)
		}
	}
	platform, err := rest(p, "id", "name", "enabled", "tunnels", "selection", "kill_switch", "drop_mode", "expected_country",
		"domains", "asns", "cidrs", "lists", "mitm", "mitm_lists", "mitm_auto", "devices", "exclude_devices", "leak")
	if err != nil {
		return out, err
	}
	if err := platform.put("leak", leak); err != nil {
		return out, err
	}
	out.Platform, err = platform.raw()
	return out, err
}

func toApps(devices []string) (apps []string) {
	for _, d := range devices {
		if !strings.HasPrefix(d, groupPrefix) {
			d = devicePrefix + d
		}
		apps = append(apps, d)
	}
	return apps
}

// From returns the router's settings that To made s from. They are not
// normalized.
func From(s *shared.Config) (*config.Config, error) {
	if s.Network == nil {
		return nil, errors.New("not the settings of a router")
	}
	c := &config.Config{}
	platform := fields{}
	if len(s.Network.Platform) > 0 {
		if err := json.Unmarshal(s.Network.Platform, &platform); err != nil {
			return nil, err
		}
	}
	var exits []exit
	if raw, ok := platform["exits"]; ok {
		if err := json.Unmarshal(raw, &exits); err != nil {
			return nil, err
		}
		delete(platform, "exits")
	}
	for _, x := range exits {
		rx, err := fromExit(x)
		if err != nil {
			return nil, fmt.Errorf("exit %q: %w", x.Name, err)
		}
		c.Exits = append(c.Exits, rx)
	}
	own, err := json.Marshal(platform)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(own, c); err != nil {
		return nil, err
	}
	for _, d := range s.Network.Devices {
		c.Devices = append(c.Devices, config.Device{Name: d.Name, MAC: d.ID})
	}
	for _, g := range s.Network.Groups {
		c.Groups = append(c.Groups, config.Group{Name: g.Name, MACs: g.Devices})
	}
	for _, t := range s.Tunnels {
		switch t.Type {
		case shared.TypeWireGuard:
			c.WireGuard = append(c.WireGuard, config.WireGuard{ID: t.ID, Name: t.Name, Enabled: t.Enabled, Conf: t.Conf})
		case shared.TypeOpenVPN:
			c.OpenVPN = append(c.OpenVPN, config.OpenVPN{ID: t.ID, Name: t.Name, Enabled: t.Enabled, Conf: t.Conf, Username: t.Username, Password: t.Password})
		case shared.TypeSnakey:
			c.Snakey = append(c.Snakey, config.Snakey{ID: t.ID, Name: t.Name, Enabled: t.Enabled, Conf: t.Conf})
		default:
			return nil, fmt.Errorf("tunnel %s: type %q", t.ID, t.Type)
		}
	}
	for _, l := range s.RuleLists {
		c.RuleLists = append(c.RuleLists, config.RuleList{Name: l.Name, Description: l.Description, Source: l.Source,
			Domains: l.Domains, ASNs: l.ASNs, CIDRs: l.CIDRs})
	}
	c.Extensions, c.MITMLists = s.Extensions, s.MITMLists
	for _, p := range s.Policies {
		rp, err := fromPolicy(p)
		if err != nil {
			return nil, fmt.Errorf("policy %q: %w", p.Name, err)
		}
		c.Policies = append(c.Policies, rp)
	}
	c.Settings.BlockDoT, c.Settings.BlockDoH, c.Settings.DoHCanary = s.BlockDoT, s.BlockDoH, s.CanaryOn()
	m := &c.MITM
	m.Domains, m.SiteRules = s.MITM.Domains, s.MITM.SiteRules
	m.ECHAsSent, m.ECHOnly, m.BlockRefused = s.MITM.ECHAsSent, s.MITM.ECHOnly, s.MITM.BlockRefused
	return c, nil
}

func fromPolicy(s shared.Policy) (p config.Policy, err error) {
	if len(s.Platform) > 0 { // a new policy may have none
		if err := json.Unmarshal(s.Platform, &p); err != nil {
			return p, err
		}
	}
	p.ID, p.Name, p.Enabled, p.Tunnels, p.Selection = s.ID, s.Name, s.Enabled, s.Tunnels, s.Selection
	if p.Selection == "" {
		p.Selection = config.SelectPriority
	}
	p.KillSwitch, p.DropMode, p.ExpectedCountry = shared.On(s.KillSwitch), s.DropMode, s.Country
	p.Domains, p.ASNs, p.CIDRs, p.Lists, p.MITM, p.MITMLists, p.MITMAuto = s.Domains, s.ASNs, s.CIDRs, s.Lists, s.MITM, s.MITMLists, s.MITMAuto
	if p.Devices, err = fromApps(s.Apps); err != nil {
		return p, err
	}
	if p.ExcludeDevices, err = fromApps(s.ExcludeApps); err != nil {
		return p, err
	}
	l := &p.Leak
	l.BlockDoT, l.BlockDoH, l.BlockQUIC = shared.On(s.Leak.BlockDoT), shared.On(s.Leak.BlockDoH), shared.On(s.Leak.BlockQUIC)
	l.WebRTC, l.IPv6 = config.WebRTCOff, s.Leak.IPv6
	if shared.On(s.Leak.WebRTC) {
		l.WebRTC = config.WebRTCTrack
	}
	if l.IPv6 == "" {
		l.IPv6 = config.IPv6Off
	}
	if s.Leak.DNSServer != "" {
		l.DNSViaTunnel = true
		l.DNSServer, l.DNSProtocol, l.DNSTLSName, l.DNSDoHPath = s.Leak.DNSServer, s.Leak.DNSProtocol, s.Leak.DNSTLSName, s.Leak.DNSDoHPath
	}
	return p, nil
}

func fromApps(apps []string) (devices []string, err error) {
	for _, a := range apps {
		d, ok := strings.CutPrefix(a, devicePrefix)
		if !ok && !strings.HasPrefix(a, groupPrefix) {
			return nil, fmt.Errorf("%q is no device", a)
		}
		devices = append(devices, d)
	}
	return devices, nil
}

// Encode is the file for c in the apps' format. It has read the file back and
// compared it with c: ErrLost when they differ.
func Encode(c *config.Config) ([]byte, error) {
	s, err := To(c)
	if err != nil {
		return nil, err
	}
	if err := s.ValidateNetwork(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	if _, err := DecodeSame(b, c); err != nil {
		return nil, err
	}
	return b, nil
}

// DecodeSame is Decode for a file that must hold the same settings as c:
// ErrLost when it does not.
func DecodeSame(b []byte, c *config.Config) (*config.Config, error) {
	back, err := Decode(b)
	if err != nil {
		return nil, err
	}
	if where, err := differ(c, back); err != nil || where != "" {
		return nil, errors.Join(err, fmt.Errorf("%w: %s", ErrLost, where))
	}
	return back, nil
}

// Decode reads the file of Encode.
func Decode(b []byte) (*config.Config, error) {
	s := shared.Default()
	if err := json.Unmarshal(b, s); err != nil {
		return nil, err
	}
	if err := s.ValidateNetwork(); err != nil {
		return nil, err
	}
	c, err := From(s)
	if err != nil {
		return nil, err
	}
	c.ApplyDefaults()
	c.Normalize()
	return c, nil
}

// Show is c in the apps' format for the router's page, which shows and changes
// it. Unlike Encode it takes every setting the router takes. ErrLost when c
// would not come back as it is.
func Show(c *config.Config) (*shared.Config, error) {
	s, err := To(c)
	if err != nil {
		return nil, err
	}
	back, err := From(s)
	if err != nil {
		return nil, err
	}
	if where, err := differ(c, back); err != nil || where != "" {
		return nil, errors.Join(err, fmt.Errorf("%w: %s", ErrLost, where))
	}
	return s, nil
}

// ErrUnknown: what is sent has a setting that a router does not have.
var ErrUnknown = errors.New("this version of Snake does not have this setting: reload the page and try again")

// Take reads settings that Show made and the page changed. They are neither
// normalized nor checked: the router does that with all settings it is sent.
// The top-level fields named in but are none.
func Take(b []byte, but ...string) (*config.Config, error) {
	s := &shared.Config{}
	if err := json.Unmarshal(b, s); err != nil {
		return nil, err
	}
	for _, p := range s.Policies {
		// Left out they would be off: that is for the person to say.
		if p.KillSwitch == nil || partial(p.Leak) {
			return nil, fmt.Errorf("the settings of the policy \"%s\" are not complete: reload the page and try again", p.Name)
		}
	}
	if s.Network != nil && len(s.Network.Platform) > 0 {
		var own struct {
			Exits []exit `json:"exits"`
		}
		if err := json.Unmarshal(s.Network.Platform, &own); err != nil {
			return nil, err
		}
		for _, x := range own.Exits {
			if x.KillSwitch == nil || partial(x.Leak) {
				return nil, fmt.Errorf("the settings of the exit \"%s\" are not complete: reload the page and try again", x.Name)
			}
		}
	}
	c, err := From(s)
	if err != nil {
		return nil, err
	}
	// What only the apps have would be dropped without a word.
	kept, err := To(c)
	if err != nil {
		return nil, err
	}
	sent, err := parsed(json.RawMessage(b))
	if err != nil {
		return nil, err
	}
	have, err := parsed(kept)
	if err != nil {
		return nil, err
	}
	if m, ok := sent.(map[string]any); ok {
		for _, k := range but {
			delete(m, k)
		}
		if n, ok := m["network"].(map[string]any); ok {
			delete(n, "tunnels") // To takes them from the policies
		}
		if t, ok := m["tunnels"].([]any); ok { // the router keeps them by type
			slices.SortStableFunc(t, func(a, b any) int { return typeRank(a) - typeRank(b) })
		}
	}
	if where := firstLost("", sent, have); where != "" {
		return nil, fmt.Errorf("%w: %s", ErrUnknown, where)
	}
	return c, nil
}

// partial reports whether a switch of l is not said.
func partial(l shared.Leak) bool {
	return l.BlockDoT == nil || l.BlockDoH == nil || l.BlockQUIC == nil || l.WebRTC == nil
}

// typeRank is where To puts a tunnel, parsed from JSON, by its type.
func typeRank(tunnel any) int {
	t, _ := tunnel.(map[string]any)
	kind, _ := t["type"].(string)
	return slices.Index([]string{shared.TypeWireGuard, shared.TypeOpenVPN, shared.TypeSnakey}, kind)
}

// firstLost names the first setting of sent that says something and is not the
// same in kept.
func firstLost(at string, sent, kept any) string {
	switch x := sent.(type) {
	case map[string]any:
		y, _ := kept.(map[string]any)
		for _, k := range slices.Sorted(maps.Keys(x)) {
			if d := firstLost(strings.TrimPrefix(at+"."+k, "."), x[k], y[k]); d != "" {
				return d
			}
		}
		return ""
	case []any:
		y, _ := kept.([]any)
		if len(x) != len(y) {
			return at
		}
		for i := range x {
			if d := firstLost(fmt.Sprintf("%s[%d]", at, i), x[i], y[i]); d != "" {
				return d
			}
		}
		return ""
	}
	if sent == kept || kept == nil && (sent == false || sent == "" || sent == json.Number("0")) {
		return ""
	}
	return at
}

// parsed is v as JSON has it.
func parsed(v any) (out any, err error) {
	j, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	d := json.NewDecoder(bytes.NewReader(j))
	d.UseNumber()
	err = d.Decode(&out)
	return out, err
}

// differ names the first setting that a and b do not have in common, without
// its value: "" when there is none. An empty list or object and none are the
// same.
func differ(a, b *config.Config) (string, error) {
	x, err := parsed(a)
	if err != nil {
		return "", err
	}
	y, err := parsed(b)
	if err != nil {
		return "", err
	}
	return firstDifference("", x, y), nil
}

func firstDifference(at string, a, b any) string {
	switch x := a.(type) {
	case map[string]any:
		y, _ := b.(map[string]any)
		keys := maps.Clone(x)
		maps.Copy(keys, y)
		for _, k := range slices.Sorted(maps.Keys(keys)) {
			if d := firstDifference(strings.TrimPrefix(at+"."+k, "."), x[k], y[k]); d != "" {
				return d
			}
		}
		return ""
	case []any:
		y, _ := b.([]any)
		if len(x) != len(y) {
			return at
		}
		for i := range x {
			if d := firstDifference(fmt.Sprintf("%s[%d]", at, i), x[i], y[i]); d != "" {
				return d
			}
		}
		return ""
	case nil:
		switch y := b.(type) {
		case []any:
			if len(y) == 0 {
				return ""
			}
		case map[string]any:
			if len(y) == 0 {
				return ""
			}
		}
	}
	if a != b {
		return at
	}
	return ""
}
