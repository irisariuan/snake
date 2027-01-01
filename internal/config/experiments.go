package config

import (
	"errors"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-hiss/content"
	"github.com/irisariuan/snake-hiss/sitelist"
)

// Experiments are features switched by a flag in Config.Experiments, each
// off until it is turned on. A new one exists only in experimental builds
// (versions like v2.1.0-exp.1, published as GitHub pre-releases from the
// experiment branch and installed by hand): a release keeps its flag in
// the configuration but ignores it, so rolling back from an experimental
// build is safe. Once an experiment has been released (Flag.Stable), a
// release runs it too, still only where its flag turns it on.

// Flag describes one experiment.
type Flag struct {
	Name        string `json:"name"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Risk        string `json:"risk"` // what can go wrong, shown before it is turned on
	// Stable is the release the experiment became part of ("2.0.0");
	// empty while only experimental builds run it.
	Stable string `json:"stable,omitempty"`
	// RouterOnly: it is on for the whole router or off.
	RouterOnly bool `json:"router_only,omitempty"`
	// Hidden: the page does not offer it yet, as other parts of it are missing.
	Hidden bool `json:"-"`
}

// Flag names.
const (
	FlagMITM = "mitm"
	// FlagCompare compares the router's decisions with snake-core's
	// (package compare).
	FlagCompare = "compare"
	// FlagDecide lets snake-core choose the policy of new connections
	// (package decide).
	FlagDecide = "decide"
	// FlagManage lets paired devices manage the router (engine/manage.go).
	FlagManage = "manage"
	// FlagSettings reads the settings from the file in the apps' format
	// (engine/newsettings.go).
	FlagSettings = "settings"
	// FlagSync lets devices sync their policies through the router
	// (engine/synchome.go).
	FlagSync = "sync"
)

// Flags is the registry of experiments this build knows.
var Flags = []Flag{
	{
		Name:   FlagMITM,
		Stable: "2.0.0",
		Title:  "TLS interception with Encrypted Client Hello upstream",
		Description: "For the listed sites, the router answers the device's HTTPS connection with a certificate from its own authority " +
			"and opens its own connection to the site, using Encrypted Client Hello (ECH) where the site offers it and this is not turned off, so the site name is hidden from the network between the router and the site. " +
			"Sites that are not listed pass through untouched.",
		Risk: "The router decrypts and re-encrypts this traffic: anyone with access to the router can read it. " +
			"Devices must trust the router's certificate authority. Apps that pin certificates stop working for listed domains until the router notices and lets them through.",
	},
	{
		Name:   FlagCompare,
		Stable: "2.2.0",
		Title:  "Compare decisions with the apps' engine",
		Description: "For each new connection, the router also asks the engine of the Snake Apps what your rules say, and counts where the two disagree. " +
			"The connection always goes the router's way. This prepares one engine for the router and the apps.",
		Risk: "It uses more memory and a little processor time, most with long rule lists. " +
			"The list of differences names visited sites, not devices. It is only kept in memory and is gone when you turn this off or the router restarts.",
		RouterOnly: true,
	},
	{
		Name:   FlagDecide,
		Stable: "2.2.0",
		Title:  "Let the apps' engine choose the tunnel",
		Description: "For each new connection, the engine of the Snake Apps goes through your rules and picks the policy. " +
			"The router still carries the traffic. What the engine routes nowhere goes by the router's own rules, and so does everything when Snake is not running. " +
			"Blocking and rules that remember (session:, if:, route:, drop[...]:) stay with the router.",
		Risk: "It has not been tried on many routers. A mistake can send a site into the wrong tunnel. " +
			"Each new connection waits a moment for the answer, longer with long rule lists.",
		RouterOnly: true,
	},
	{
		Name:   FlagManage,
		Stable: "2.2.0",
		Title:  "Manage the router from the Snake Apps",
		Description: "Devices you pair here find the router on the Computers page of the Snake App: they see its policies and tunnels and turn policies on and off. " +
			"It works on the main home network only. Everything else is still set on this page.",
		Risk: "Every paired device can turn policies off, also those that block, for the whole home. " +
			"The router listens on TCP port 7446 of the main network while this is on.",
		RouterOnly: true,
	},
	{
		Name:   FlagSettings,
		Stable: "2.2.0",
		Title:  "Use the settings file of the Snake Apps",
		Description: "The router keeps its settings twice: in its own format and in the format of the Snake Apps. " +
			"With this on, it starts from the second file, as long as both hold the same settings. " +
			"This prepares one kind of settings for the router and the apps.",
		Risk: "It has not been tried on many routers. The router's own file is always kept up to date: it is used again as soon as you turn this off, " +
			"and also when the two files do not match, for example after you edited one or went back to an older version.",
		RouterOnly: true,
	},
	{
		Name:   FlagSync,
		Hidden: true, // the apps' part is hidden too
		Title:  "Sync Windows and Android devices through the router",
		Description: "The policies of your Windows and Android devices stay the same: each device you pair here leaves its changes on the router, and the others get them. " +
			"They are encrypted with a key that only the devices have. The router's own policies are not part of it. Devices are paired on the main home network; away from home they sync through the router's snakey or WireGuard server.",
		Risk: "Every paired device can change the policies of the others. " +
			"The router listens on TCP port 7447 of the main network, and for the devices of its snakey and WireGuard servers, while this is on. If the power fails, the changes of the last minutes come back only from the devices that have them.",
		RouterOnly: true,
	},
}

// FlagByName finds a flag in the registry.
func FlagByName(name string) (Flag, bool) {
	for _, f := range Flags {
		if f.Name == name {
			return f, true
		}
	}
	return Flag{}, false
}

// FlagScope is where one experiment is on: the whole router, the clients
// of some policies, the clients of some networks (bridge interfaces such
// as br52, see package fwnet), or any mix of them.
type FlagScope struct {
	Router   bool     `json:"router,omitempty"`
	Policies []int    `json:"policies,omitempty"`
	Networks []string `json:"networks,omitempty"`
}

// Any reports whether the flag is on anywhere.
func (f FlagScope) Any() bool { return f.Router || len(f.Policies) > 0 || len(f.Networks) > 0 }

// ForPolicy reports whether the flag is on for a policy's clients.
func (f FlagScope) ForPolicy(id int) bool {
	if f.Router {
		return true
	}
	for _, p := range f.Policies {
		if p == id {
			return true
		}
	}
	return false
}

// ForNetwork reports whether the flag is on for a network's clients.
func (f FlagScope) ForNetwork(ifname string) bool {
	if f.Router {
		return true
	}
	for _, n := range f.Networks {
		if n == ifname {
			return true
		}
	}
	return false
}

// ExperimentalVersion reports whether a version is an experimental build:
// a release from the experiment branch (vX.Y.Z-exp.N, also with a git
// describe suffix), or a development build that is no release at all.
func ExperimentalVersion(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" || v == "dev" || !strings.HasPrefix(v, "v") {
		return true
	}
	return strings.Contains(v, "-exp.")
}

// Experiment returns a flag's scope if this build runs the experiment
// (FlagAvailable; experimental: ExperimentalVersion of the running
// version); otherwise the zero scope (off everywhere).
func (c *Config) Experiment(name string, experimental bool) FlagScope {
	if c == nil || !FlagAvailable(name, experimental) {
		return FlagScope{}
	}
	return c.Experiments[name]
}

// FlagAvailable reports whether a build runs an experiment: it knows the
// flag, and it is an experimental build or the experiment was released.
func FlagAvailable(name string, experimental bool) bool {
	f, ok := FlagByName(name)
	return ok && (experimental || f.Stable != "")
}

// MITM are the settings of the mitm experiment.
type MITM struct {
	// Domains are intercepted of the connections that no policy takes (for
	// the others see Policy.MITM): each entry covers the name and its
	// subdomains ("example.com" covers www.example.com). "*" covers
	// every site; "!example.com" excludes a name and its subdomains and
	// wins over every other entry.
	Domains []string `json:"domains,omitempty"`
	// SiteRules are the intercepted sites when the list needs more than
	// Domains can say: lines of the rule format, as package
	// sitelist of snake-hiss reads them. Normalize moves the whole list to the one
	// of the two that it fits, so that an older version intercepts nothing
	// rather than a part of a list it cannot read.
	SiteRules []string `json:"site_rules,omitempty"`
	// QuotedSites is true once the values in the lines of SiteRules have
	// quotation marks where they need them. A file without it is from
	// before: Load writes its lines the new way.
	QuotedSites bool `json:"quoted_sites,omitempty"`
	// NamedStars is true when a line has "*" or "**" with the meaning they have
	// since they differ. A file without it is from before: see upgradeStars.
	NamedStars bool `json:"named_stars,omitempty"`
	// PerPolicy is true once the policies have lists of their own
	// (Policy.MITM). A file without it is from when Domains and SiteRules
	// were for every connection: see shareSites.
	PerPolicy bool `json:"per_policy,omitempty"`
	// MaxConns caps the connections intercepted at once; further ones
	// pass through untouched. 0 = DefaultMITMMaxConns.
	MaxConns int `json:"max_conns,omitempty"`
	// ECHAsSent leaves the name of an intercepted site readable upstream,
	// as the device sent it. By default the router hides it (Encrypted
	// Client Hello) where the site publishes a configuration for that. It
	// says nothing about which sites are on the lists.
	ECHAsSent bool `json:"ech_as_sent,omitempty"`
	// ECHOnly limits interception to sites that publish such a
	// configuration, and always hides their names: a choice from before
	// ECHAsSent, which the page only takes back.
	ECHOnly bool `json:"ech_only,omitempty"`
	// PortalOff turns the join page off. By default, on the networks the
	// experiment is on for, a device that does not trust the authority
	// yet gets its system's "sign in to network" window, offering the
	// certificate.
	PortalOff bool `json:"portal_off,omitempty"`
	// StrictNetworks are networks (bridge interfaces, a subset of the
	// experiment's networks) that require the certificate: a device there
	// reaches nothing beyond the router and local addresses, apart from
	// DNS, until it has passed the join page's trust check. "Not now" is
	// not offered there.
	StrictNetworks []string `json:"strict_networks,omitempty"`
	// BlockRefused drops the connections of a device to a site for which
	// it refused the router's certificate (an app that pins, or does not
	// use the installed authority), for the 24 hours they would otherwise
	// pass through untouched.
	BlockRefused bool `json:"block_refused,omitempty"`
	// KeepPrivateRelay leaves iCloud Private Relay alone. By default,
	// while the experiment is in use, the router's DNS refuses the
	// relay's names, so Apple devices turn it off on this router's
	// networks: Safari's traffic inside the relay cannot be intercepted.
	KeepPrivateRelay bool `json:"keep_private_relay,omitempty"`
	// Helper is a second machine on the LAN that intercepts for the
	// networks of the experiment in the router's place (package helper).
	Helper MITMHelper `json:"helper,omitzero"`
}

// MITMHelper is where the helper is and how the router talks to it.
type MITMHelper struct {
	// Addr is the helper's IPv4 address on the LAN ("" = no helper).
	Addr string `json:"addr,omitempty"`
	// Port takes the forwarded connections; the helper's control port is
	// the next one. 0 = DefaultHelperPort.
	Port int `json:"port,omitempty"`
	// Token is the pairing secret both sides seal their messages with.
	Token string `json:"token,omitempty"`
}

// DefaultHelperPort is the helper's default port.
const DefaultHelperPort = 5350

// On reports whether a helper is configured.
func (h MITMHelper) On() bool { return h.Addr != "" && h.Token != "" }

// ListenPort returns the effective port.
func (h MITMHelper) ListenPort() int {
	if h.Port > 0 {
		return h.Port
	}
	return DefaultHelperPort
}

// Strict reports whether a network requires the certificate.
func (m MITM) Strict(ifname string) bool {
	for _, n := range m.StrictNetworks {
		if n == ifname {
			return true
		}
	}
	return false
}

// DefaultMITMMaxConns is the default cap on intercepted connections.
const DefaultMITMMaxConns = 256

// Max returns the effective connection cap.
func (m MITM) Max() int {
	if m.MaxConns > 0 {
		return m.MaxConns
	}
	return DefaultMITMMaxConns
}

func (c *Config) normalizeExperiments() {
	for name, sc := range c.Experiments {
		sort.Ints(sc.Policies)
		sc.Policies = dedupInt(sc.Policies)
		sc.Networks = dedup(mapStr(sc.Networks, strings.TrimSpace))
		if !sc.Any() {
			delete(c.Experiments, name)
			continue
		}
		c.Experiments[name] = sc
	}
	if len(c.Experiments) == 0 {
		c.Experiments = nil
	}
	c.MITM.Domains = dedup(mapStr(c.MITM.Domains, normalizeMITMDomain))
	if len(c.MITM.SiteRules) > 0 {
		if d, r, err := c.MITM.foldSites(); err == nil { // else see validateExperiments
			c.MITM.Domains, c.MITM.SiteRules = d, r
		}
	}
	c.MITM.QuotedSites = len(c.MITM.SiteRules) > 0
	c.shareSites()
	for i := range c.Policies {
		if p := &c.Policies[i]; IsHiss(p.MITM) {
			p.MITM = normalizeLines(p.MITM)
		} else {
			p.MITM = trimLines(p.MITM)
		}
	}
	c.MITM.NamedStars = c.hasNewStars()
	c.MITM.StrictNetworks = dedup(mapStr(c.MITM.StrictNetworks, strings.TrimSpace))
	c.MITM.Helper.Addr = strings.TrimSpace(c.MITM.Helper.Addr)
	c.MITM.Helper.Token = strings.TrimSpace(c.MITM.Helper.Token)
	sort.Strings(c.MITM.StrictNetworks)
	if len(c.MITM.StrictNetworks) == 0 {
		c.MITM.StrictNetworks = nil
	}
	c.normalizeContent()
}

// MITMAll is the domain list entry that covers every site.
const MITMAll = "*"

// normalizeMITMDomain normalizes one entry of mitm.domains: "*" (every
// site), a domain, or "!domain" (never intercepted; wins over the rest).
func normalizeMITMDomain(s string) string {
	s = strings.TrimSpace(s)
	if s == MITMAll {
		return s
	}
	not := strings.HasPrefix(s, "!")
	d := NormalizeDomain(strings.TrimPrefix(strings.TrimSpace(strings.TrimPrefix(s, "!")), "*."))
	if not {
		return "!" + d
	}
	return d
}

// ErrSiteApp is the error for a line of MITM.SiteRules that is for one app.
var ErrSiteApp = errors.New("the router does not know which app a connection is from: app= works only in the Snake apps")

// CheckSiteAction refuses what the router cannot do for a site.
func CheckSiteAction(a sitelist.Action) error {
	if len(a.Apps) > 0 {
		return ErrSiteApp
	}
	return nil
}

// ReadSite reads the next line of a list of intercepted sites and refuses what
// the router cannot do.
func ReadSite(n *sitelist.Limits, line string) (sitelist.Line, error) {
	l, err := n.Read(line)
	if err == nil && l.Action != nil {
		err = CheckSiteAction(*l.Action)
	}
	return l, err
}

// foldSites returns Domains and SiteRules as they are saved.
func (m MITM) foldSites() (domains, rules []string, err error) {
	domains, rules, err = sitelist.Fold(slices.Concat(m.Domains, m.SiteRules))
	if err == nil {
		for _, a := range sitelist.Compile(nil, rules).Actions {
			if err = CheckSiteAction(a); err != nil {
				break
			}
		}
	}
	return domains, rules, err
}

// UpgradeSites writes lines from before values had quotation marks the way they
// are written now, with the meaning they had.
func UpgradeSites(lines []string) []string {
	lines = slices.Clone(lines)
	for i, l := range lines {
		lines[i] = sitelist.Upgrade(l)
	}
	return lines
}

// upgradeStars writes the lines of a file from before "*" was the sites in the
// policy's rules and "**" every site: then both were every site, and behind a
// command neither opened one.
func (c *Config) upgradeStars() {
	if c.MITM.NamedStars {
		return
	}
	for _, lines := range c.starLines() {
		for i, l := range lines {
			lines[i] = sitelist.UpgradeStars(l)
		}
	}
}

func (c *Config) hasNewStars() bool {
	return slices.ContainsFunc(c.starLines(), func(lines []string) bool { return slices.ContainsFunc(lines, sitelist.NewStars) })
}

// starLines are all lists of intercepted sites in version 1. Domains has no command, and its
// "*" is every site still.
func (c *Config) starLines() [][]string {
	out := [][]string{c.MITM.SiteRules}
	for _, p := range c.Policies {
		if !IsHiss(p.MITM) {
			out = append(out, p.MITM)
		}
	}
	for _, l := range c.MITMLists {
		out = append(out, l.Lines)
	}
	return out
}

// NamedSites are the rules for sites of a policy, saved or not, with those of
// its lists: "*" in its MITM list stands for them.
func (c *Config) NamedSites(p Policy) []string {
	return (&config.Config{}).NamedSites(config.Policy{Domains: c.Expand(p).Domains})
}

// ErrOldSites is the error for a list from before values had quotation marks or
// "**" behind a command was every site, sent by a page that was open during the update.
var ErrOldSites = errors.New("the list of intercepted sites comes from an older version of this page: reload the page, then change and save it again")

// CheckQuoted refuses lines that mean something else now, when nothing says
// that they were written the new way. A lone "*" is every site here, as before.
func (m MITM) CheckQuoted() error {
	if !m.QuotedSites && !slices.Equal(UpgradeSites(m.SiteRules), m.SiteRules) {
		return ErrOldSites
	}
	if !m.NamedStars && slices.ContainsFunc(sitelist.Everywhere(m.SiteRules), sitelist.NewStars) {
		return ErrOldSites
	}
	return nil
}

// Sites is the list of intercepted sites, ready for use.
func (m MITM) Sites() *sitelist.List {
	return sitelist.Compile(m.Domains, sitelist.Everywhere(m.SiteRules))
}

// Intercepts reports whether some list has any site, not only some to leave
// out, or a policy opens some by itself. It does not compile the lists.
func (c *Config) Intercepts() bool {
	return c.HasSites() ||
		slices.ContainsFunc(c.Policies, func(p Policy) bool { return p.Enabled && c.LedLines(p) != nil })
}

// HasSites reports whether some list has any site. What a policy opens by itself
// alone needs no network's HTTPS: its rules send it to the proxy.
func (c *Config) HasSites() bool {
	return c.MITM.Intercepts() || slices.ContainsFunc(c.Policies, c.InterceptsFor)
}

// InterceptsFor reports whether the policy is on and has any site, of its own
// or in a list it uses.
func (c *Config) InterceptsFor(p Policy) bool {
	return p.Enabled && (slices.ContainsFunc(c.tabTexts(p), func(t string) bool { return opensSites(strings.Split(t, "\n")) }) ||
		!IsHiss(p.MITM) && opensSites(p.MITM) || slices.ContainsFunc(p.MITMLists, func(n string) bool {
		l, _ := c.MITMList(n)
		return opensSites(l.Lines)
	}))
}

// Intercepts reports whether the list for connections that no policy takes has
// any site.
func (m MITM) Intercepts() bool { return opensSites(m.Domains) || opensSites(m.SiteRules) }

// AsksExtensions reports whether the list for connections that no policy takes
// has an extension: line.
func (m MITM) AsksExtensions() bool {
	return slices.ContainsFunc(m.SiteRules, func(l string) bool {
		a, err := sitelist.Read(l)
		return err == nil && a.Action != nil && a.Action.Rules[0].Action == content.Extension
	})
}

// opensSites reports whether a list says more than what to leave out. In Hiss
// it can be only a definition: then nothing is opened.
func opensSites(lines []string) bool {
	inHiss := IsHiss(lines)
	return slices.ContainsFunc(lines, func(l string) bool {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '!' || l[0] == '#' || inHiss && strings.HasPrefix(l, "@") {
			return false
		}
		if inHiss {
			return true
		}
		p, _, _ := sitelist.Cut(l)
		return !p.Global
	})
}

// validateExperiments checks what a build of any channel can check: the
// shapes. Unknown flag names are kept (another build may know them).
func (c *Config) validateExperiments(add func(string, ...any), had func(k textKind, text string) bool) {
	ids := map[int]bool{}
	for _, p := range c.Policies {
		ids[p.ID] = true
	}
	for name, sc := range c.Experiments {
		for _, id := range sc.Policies {
			if !ids[id] {
				add("experiments.%s: no policy with id %d", name, id)
			}
		}
		for _, n := range sc.Networks {
			if !validIfname(n) {
				add("experiments.%s: %q is not a network interface name", name, n)
			}
		}
	}
	for _, d := range c.MITM.Domains {
		if d != MITMAll && !validDomain(strings.TrimPrefix(d, "!")) {
			add("mitm.domains: %q is not a domain name (use a name like example.com, !example.com to exclude one, or * for every site)", d)
		}
	}
	if len(c.MITM.SiteRules) > 0 {
		if _, _, err := c.MITM.foldSites(); err != nil {
			add("mitm.site_rules: %v", err)
		}
	}
	for _, p := range c.Policies {
		if err := c.checkTabAfter(p, had); err != nil {
			add("policy %s: interception rules: %v", p.Name, err)
		}
	}
	if err := c.checkMITMLists(); err != nil {
		add("%v", err)
	}
	for _, n := range c.MITM.StrictNetworks {
		if !validIfname(n) {
			add("mitm.strict_networks: %q is not a network interface name", n)
			continue
		}
		on := false
		for _, m := range c.Experiments[FlagMITM].Networks {
			on = on || m == n
		}
		if !on {
			add("mitm.strict_networks: %q is not one of the networks the mitm experiment is on for (experiments.mitm.networks)", n)
		}
	}
	if len(c.MITM.StrictNetworks) > 0 && c.MITM.PortalOff {
		add("mitm.strict_networks needs the join page: a device could never pass with mitm.portal_off")
	}
	if h := c.MITM.Helper; h.Addr != "" || h.Token != "" || h.Port != 0 {
		if a, err := netip.ParseAddr(h.Addr); h.Addr != "" && (err != nil || !a.Is4() || !a.IsPrivate()) {
			add("mitm.helper.addr: %q is not a private IPv4 address on the LAN", h.Addr)
		}
		if h.Addr != "" && len(h.Token) < 32 {
			add("mitm.helper.token: the pairing token must have at least 32 characters")
		}
		if h.Port != 0 && (h.Port < 1024 || h.Port > 65534) {
			add("mitm.helper.port must be between 1024 and 65534")
		}
	}
	c.validateContent(add)
	if c.MITM.MaxConns < 0 || c.MITM.MaxConns > 4096 {
		add("mitm.max_conns must be between 0 and 4096")
	}
}

// ValidIfname reports whether s can stand in a firewall rule as the name
// of one interface.
func ValidIfname(s string) bool { return validIfname(s) }

func validIfname(s string) bool {
	if s == "" || len(s) > 15 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

func validDomain(s string) bool {
	if s == "" || len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if l == "" || len(l) > 63 {
			return false
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return false
			}
		}
	}
	return true
}
