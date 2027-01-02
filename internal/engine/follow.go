package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"

	shared "github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/follow"
	"github.com/irisariuan/snake-hiss/match"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/logx"
)

// The policies as a device's app follows them (package follow; the app is
// allowed on the router's page, see internal/api/follow.go).

// FollowPolicies are the policies that apply to the device with this MAC
// address ("" when it is not known) and address, in order. Of a tunnel only
// its name is told, and of the device lists nothing: a policy for other
// devices is left out and counted. The code of the extensions that their rules
// name goes along; it is as follow.Policies.Sent makes it for all devices.
//
// The devices ask often: the answer is kept, and shared, until the
// configuration changes. It must not be changed.
func (e *Engine) FollowPolicies(mac string, ip netip.Addr) *follow.Policies {
	f := &e.followed
	f.mu.Lock()
	defer f.mu.Unlock()
	e.mu.Lock()
	now := e.cfg
	e.mu.Unlock()
	if f.of != now || len(f.made) >= followedMax {
		f.of, f.cfg, f.made = now, cloneConfig(now), map[string]*follow.Policies{}
	}
	k := mac + " " + ip.String()
	if f.made[k] == nil {
		p := followPolicies(f.cfg, mac, ip, f.cfg.Experiment(config.FlagDecide, Experimental()).Router)
		f.made[k] = &p
	}
	return f.made[k]
}

// followed keeps what FollowPolicies made of a configuration.
type followed struct {
	mu   sync.Mutex
	of   *config.Config // the engine's own
	cfg  *config.Config // a copy of it
	made map[string]*follow.Policies
}

const followedMax = 64

// followPolicies with scripts false: this router asks no extensions, so neither
// are the devices to. They get what one gets that does not know of them.
func followPolicies(cfg *config.Config, mac string, ip netip.Addr, scripts bool) follow.Policies {
	out := follow.Policies{Policies: []follow.Policy{}}
	used, asked := map[string]bool{}, map[string]bool{}
	for _, p := range cfg.Policies {
		if cfg.Expand(p).TagOnly() {
			continue // matches nothing by itself
		}
		if !appliesTo(cfg, p, mac, ip) {
			out.Others++
			continue
		}
		out.Policies = append(out.Policies, followPolicy(cfg, p))
		for _, n := range p.Lists {
			used[n] = true
		}
	}
	for _, l := range cfg.RuleLists {
		if used[l.Name] {
			out.Lists = append(out.Lists, follow.List{Name: l.Name, Description: l.Description, Domains: config.WithoutMITM(l.Domains), ASNs: l.ASNs, CIDRs: l.CIDRs})
		}
	}
	for _, p := range out.Policies {
		for _, n := range config.ExtensionsIn(p.Domains) {
			asked[match.ExtensionKey(n)] = true
		}
	}
	for _, x := range cfg.Extensions {
		if asked[match.ExtensionKey(x.Name)] {
			out.Extensions = append(out.Extensions, follow.Extension{Name: x.Name, Code: x.Code})
		}
	}
	out = out.Sent()
	if !scripts {
		out.Extensions, out.Scripted, out.Order = nil, nil, nil
	}
	return out
}

// appliesTo reports whether the policy handles traffic of the device.
func appliesTo(cfg *config.Config, p config.Policy, mac string, ip netip.Addr) bool {
	if namesDevice(cfg.ResolveExcluded(p), mac, ip) {
		return false
	}
	return len(p.Devices) == 0 || namesDevice(cfg.ResolveDevices(p), mac, ip)
}

// namesDevice reports whether a list of MAC addresses, addresses and
// subnets has the device.
func namesDevice(list []string, mac string, ip netip.Addr) bool {
	return slices.ContainsFunc(list, func(d string) bool {
		if m, err := config.NormalizeMAC(d); err == nil {
			return m == mac
		}
		if a, err := netip.ParseAddr(d); err == nil {
			return a.Unmap() == ip.Unmap()
		}
		n, err := netip.ParsePrefix(d)
		return err == nil && n.Contains(ip.Unmap())
	})
}

// toldRules are the policy's rules as a device gets them. It is told that there are MITM
// rules (follow.Policy.Content) but not which: they can hold a key for a site.
func toldRules(cfg *config.Config, p config.Policy) []string {
	if !config.HasMITM(p.Domains) {
		return p.Domains
	}
	if mistake, _ := cfg.Mistake(p); mistake != "" { // it could be in what is not told
		return config.BlockRules
	}
	return config.WithoutMITM(p.Domains)
}

func followPolicy(cfg *config.Config, p config.Policy) follow.Policy {
	f := follow.Policy{
		ID: p.ID, Name: p.Name, Enabled: p.Enabled, Tunnels: []follow.Tunnel{},
		Selection: p.Selection, KillSwitch: p.KillSwitch, DropMode: p.DropMode, Country: p.ExpectedCountry,
		Domains: toldRules(cfg, p), ASNs: p.ASNs, CIDRs: p.CIDRs, Lists: p.Lists,
		Leak: follow.Leak{
			BlockDoT: cfg.Settings.DoTBlocked(p), BlockDoH: cfg.Settings.DoHBlocked(p), BlockQUIC: p.Leak.BlockQUIC,
			WebRTC: p.Leak.WebRTC != config.WebRTCOff, BlockIPv6: p.Leak.IPv6 == config.IPv6Block,
		},
		Whole:   len(p.Devices) > 0 && !cfg.Expand(p).HasDestinations(),
		Offered: p.Enabled && p.Offered() && len(p.Devices) == 0, IgnoreCNAME: p.IgnoreCNAME, Content: p.HasContent() || len(p.MITM)+len(p.MITMLists)+len(cfg.TabTexts(p)) > 0 || cfg.LedLines(p) != nil,
	}
	for _, id := range p.Tunnels {
		f.Tunnels = append(f.Tunnels, follow.Tunnel{ID: id, Name: shownTunnel(cfg, id)})
	}
	if l := p.Leak; l.DNSViaTunnel {
		f.Leak.DNSServer = l.DNSServer
		if l.Encrypted() {
			f.Leak.DNSProtocol, f.Leak.DNSTLSName, f.Leak.DNSDoHPath = l.DNSProtocol, l.DNSTLSName, l.DNSDoHPath
		}
	}
	return f
}

// EditFollowed makes a device's change of a policy that applies to it and
// saves and applies the configuration. name is the device's, for the log;
// check is asked about the new rules.
func (e *Engine) EditFollowed(ed follow.Edit, mac string, ip netip.Addr, name string, check func(config.Policy) error) error {
	policy := ""
	seen := e.FollowPolicies(mac, ip)
	_, err := e.UpdateConfig(func(c *config.Config) error {
		i := slices.IndexFunc(c.Policies, func(p config.Policy) bool { return p.ID == ed.Base.ID })
		if i < 0 || !appliesTo(c, c.Policies[i], mac, ip) {
			return errors.New("the router does not have this policy any more")
		}
		p := &c.Policies[i]
		if !slices.Equal(ed.New.Domains, ed.Base.Domains) {
			ed.New.Domains = config.AsSaved(ed.New.Domains) // what is looked at below is what is saved
		}
		// A device that is older than extensions does not know of these rules.
		if is := followPolicy(c, *p); !is.Same(ed.Base) && !is.WithoutExtensions().Same(ed.Base) {
			return errors.New("the policy was changed on the router meanwhile: look at it again and redo the change")
		}
		policy = p.Name
		// From version 2.2 on the rules name the lists.
		if named := (config.Policy{Domains: ed.New.Domains, Lists: ed.New.Lists}).Named().Lists; !slices.Equal(named, ed.New.Lists) {
			if !slices.Equal(ed.New.Lists, ed.Base.Lists) {
				return errors.New("the rules of this policy name its rule lists: change the lines with use list there")
			}
			ed.New.Lists = named
		}
		// It must not learn of lists that only other devices' policies use.
		for _, n := range ed.New.Lists {
			if !slices.ContainsFunc(seen.Lists, func(l follow.List) bool { return l.Name == n }) {
				return fmt.Errorf("unknown rule list %q", n)
			}
		}
		// In version 2.1 those of a MITM tab would have to move there too.
		tab := len(p.MITM) > 0 && config.IsNewer(ed.New.Domains)
		if !slices.Equal(ed.New.Domains, ed.Base.Domains) && (tab || config.HasMITM(p.Domains) || config.HasMITM(ed.New.Domains)) {
			return errors.New("this policy has MITM rules among its rules, and only the router's page can change those: change the rules there")
		}
		// Nor of extensions: also not when a rule of several lines is taken
		// apart later, in the page's editor. A line break may also stand
		// within one that names an extension, so both ways count.
		ed.New.Domains = slices.Clone(ed.New.Domains)
		lines := []string{}
		if config.IsHiss(ed.New.Domains) { // where a name can be put together from parts
			lines = ed.New.Domains
		}
		for i, r := range ed.New.Domains {
			r = strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(r)
			ed.New.Domains[i] = r
			if !config.IsHiss(ed.New.Domains) {
				lines = append(append(lines, r), strings.Split(r, "\n")...)
			}
		}
		for _, n := range config.ExtensionsIn(lines) {
			same := func(o string) bool { return match.ExtensionKey(o) == match.ExtensionKey(n) }
			if !slices.ContainsFunc(config.ExtensionsIn(ed.Base.Domains), same) && !slices.ContainsFunc(seen.Extensions, func(x follow.Extension) bool { return same(x.Name) }) {
				return fmt.Errorf("unknown extension %q", n)
			}
		}
		if config.IsHiss(ed.New.Domains) && len(config.ExtensionsIn(p.Domains)) > len(config.ExtensionsIn(ed.Base.Domains)) {
			return errors.New("the policy has rules that this device does not know, so they would be lost: change it to version 2 on the router's page")
		}
		was := *p
		editPolicy(p, ed)
		if !slices.Equal(was.Domains, p.Domains) || !slices.Equal(was.Lists, p.Lists) || !slices.Equal(was.ASNs, p.ASNs) || !slices.Equal(was.CIDRs, p.CIDRs) {
			keepClosed(c, name)
		}
		if err := check(*p); err != nil {
			return err
		}
		now := followPolicy(c, *p)
		// What the policy covers beyond its rules is decided by its
		// devices, which the app does not see: with its last destination a
		// policy for some devices would begin to take all their traffic, or
		// stop with its first.
		if now.Whole && !ed.Base.Whole || c.Expand(*p).TagOnly() {
			return errors.New("the policy needs at least one site or address: without any it takes all traffic of its devices, or none")
		}
		if ed.Base.Whole && !now.Whole {
			return errors.New("this policy takes all traffic of its devices, so it can only have drop: rules")
		}
		if now.Leak.BlockDoT != ed.New.Leak.BlockDoT || now.Leak.BlockDoH != ed.New.Leak.BlockDoH {
			return errors.New("the router's settings decide about encrypted DNS for all policies: change it on the router's page")
		}
		return nil
	})
	if clash := (*config.Clash)(nil); errors.As(err, &clash) { // it tells the rules, which can be MITM rules
		return errors.New("rules of the policy and of its rule lists can be for the same connection and say different things: make this change on the router's page, which names them")
	}
	var apply *ApplyError
	if err == nil || errors.As(err, &apply) {
		e.event(policy, "client", "device %q changed the policy", name)
	}
	if apply != nil { // its text tells of tunnels and other policies
		return errors.New("the change is saved, but the router could not apply everything: look at its page")
	}
	return err
}

// keepClosed has no policy open sites by itself any more (Policy.MITMAuto) that has
// something like a redirect: rule: which sites are opened is for the person at the
// router to say. After a change of rules it is not looked at what the change does:
// the rules before a redirect: rule, those after it, and those of other policies all
// say whether it leads a site elsewhere.
func keepClosed(c *config.Config, device string) {
	for i := range c.Policies {
		p := &c.Policies[i]
		if p.MITMAuto && slices.ContainsFunc(p.Domains, func(r string) bool { return strings.Contains(strings.ToLower(r), "redirect") }) {
			p.MITMAuto = false
			logx.Infof("policy %s: opens no sites by itself any more, because %s changed rules", p.Name, device)
		}
	}
}

// editPolicy sets what differs between the two versions, so what the app
// was told in another form (a setting for all policies, the default of a
// field) stays as it is.
func editPolicy(p *config.Policy, ed follow.Edit) {
	old, want := ed.Base, ed.New
	set(&p.Name, old.Name, want.Name)
	set(&p.Selection, old.Selection, want.Selection)
	set(&p.KillSwitch, old.KillSwitch, want.KillSwitch)
	set(&p.DropMode, old.DropMode, want.DropMode)
	set(&p.ExpectedCountry, old.Country, want.Country)
	scripts := slices.DeleteFunc(slices.Clone(p.Domains), func(r string) bool { return !match.IsExtension(r) })
	setList(&p.Domains, old.Domains, want.Domains)
	if !config.IsHiss(p.Domains) && !slices.ContainsFunc(old.Domains, match.IsExtension) && !slices.Equal(old.Domains, want.Domains) {
		p.Domains = append(p.Domains, scripts...) // the device did not see them
	}
	setList(&p.ASNs, old.ASNs, want.ASNs)
	setList(&p.CIDRs, old.CIDRs, want.CIDRs)
	setList(&p.Lists, old.Lists, want.Lists)
	l, a, b := &p.Leak, old.Leak, want.Leak
	set(&l.BlockDoT, a.BlockDoT, b.BlockDoT)
	set(&l.BlockDoH, a.BlockDoH, b.BlockDoH)
	set(&l.BlockQUIC, a.BlockQUIC, b.BlockQUIC)
	if a.WebRTC != b.WebRTC {
		l.WebRTC = config.WebRTCOff
		if b.WebRTC {
			l.WebRTC = config.WebRTCTrack
		}
	}
	if a.BlockIPv6 != b.BlockIPv6 {
		l.IPv6 = config.IPv6Tunnel
		if b.BlockIPv6 {
			l.IPv6 = config.IPv6Block
		}
	}
	if a.DNSServer != b.DNSServer || a.DNSProtocol != b.DNSProtocol || a.DNSTLSName != b.DNSTLSName || a.DNSDoHPath != b.DNSDoHPath {
		// One choice: they are set together.
		if l.DNSViaTunnel = b.DNSServer != ""; l.DNSViaTunnel {
			l.DNSServer, l.DNSProtocol, l.DNSTLSName, l.DNSDoHPath = b.DNSServer, b.DNSProtocol, b.DNSTLSName, b.DNSDoHPath
			if l.DNSTLSName == "" {
				l.DNSTLSName = shared.ResolverNames[l.DNSServer]
			}
			if l.DNSProtocol == "" {
				l.DNSProtocol = config.DNSUDP
			}
			if l.DNSProtocol == config.DNSDoH && l.DNSDoHPath == "" {
				l.DNSDoHPath = shared.DNSPath
			}
		}
	}
}

func set[T comparable](at *T, old, want T) {
	if old != want {
		*at = want
	}
}

func setList[T comparable](at *[]T, old, want []T) {
	if !slices.Equal(old, want) {
		*at = append([]T{}, want...)
	}
}

// PoliciesRevision names the policies, exits, lists and extensions of c as they are. The
// router's page sends back the one it read, so that saving a page that was
// open for a while does not undo what a device changed meanwhile. The versions
// of MITM lists that wait are no part of it: the router finds them by itself
// (keepWaiting).
func PoliciesRevision(c *config.Config) string {
	all := []any{c.Policies, c.RuleLists, c.Extensions, inUse(c.MITMLists)}
	if len(c.Exits) > 0 { // without any, as before there were exits: open pages stay valid
		all = append(all, c.Exits)
	}
	b, _ := json.Marshal(all)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// ErrPoliciesChanged: a page tried to save policies made from older ones.
var ErrPoliciesChanged = errors.New("the policies changed meanwhile, on a device or another page: reload this page and make your change again")

// SetConfigFrom is SetConfig for a configuration made from the given
// PoliciesRevision ("": it does not say). One with the policies of now is
// taken in any case: a save whose answer was lost, or that could not be
// applied, is made again.
// The configuration it returns is the current one, also with an ApplyError.
func (e *Engine) SetConfigFrom(c *config.Config, revision string) (*config.Config, error) {
	e.cfgMu.Lock()
	defer e.cfgMu.Unlock()
	cur := e.Config()
	keepWaiting(c, cur)
	c.KeepYes(cur)
	if revision != "" && revision != PoliciesRevision(cur) {
		same := cloneConfig(c)
		same.ApplyDefaults()
		same.NormalizeAfter(cur)
		if PoliciesRevision(same) != PoliciesRevision(cur) {
			return nil, ErrPoliciesChanged
		}
	}
	err := e.setConfig(c)
	return e.Config(), err
}
