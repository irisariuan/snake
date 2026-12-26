// Package compare asks snake-core's decision code (shared/ruleset) about the
// connections the router has already decided, and counts where the two
// disagree. It is a step towards one place that decides for the router and the
// apps: nothing here changes where a connection goes.
//
// What the router did is read afterwards, from the marks in the kernel's
// connection table and from the SNI proxy. Connections the router blocks are
// in neither, or no longer recognisable, so they are not compared.
package compare

import (
	"bufio"
	"cmp"
	"hash/maphash"
	"io"
	"iter"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-core/shared/ruleset"
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/dnsinspect"
)

// Policy is one policy as both sides look at it.
type Policy struct {
	ID      int
	Name    string
	Devices dnsinspect.Devices
	// Covers is what snake-core says of Devices.Covers; nil: not compared.
	Covers func(client netip.Addr, mac string) bool
	// Rules decide for snake-core; nil: the policy only takes connections
	// that apps send to it.
	Rules *ruleset.Rules
	// Whole: a policy for devices. It takes all they do when its rules
	// route nothing by themselves.
	Whole bool
	// QuestionOnly: rules go by the queried name, not by its CNAMEs.
	QuestionOnly bool
	// NoIPv6: the policy routes no IPv6 (its drop: rules hold).
	NoIPv6 bool
	// Sniffs: the SNI proxy reads server names for the policy.
	Sniffs bool
	// Names: some rules go by names, so without one the policy cannot be
	// judged unless an address decides.
	Names bool
	// DropNames: some rules refuse names, also of what others route.
	DropNames bool
	// Remembers: some rules go by what happened before (session:, if:,
	// route:, drop[...]:), which is not compared yet.
	Remembers bool
	// ECH: the policy decides about connections with Encrypted Client Hello
	// by more than its rules.
	ECH bool
	// Calls: UDP of the policy's devices is also routed by what their
	// calls do, which rules do not tell.
	Calls bool
	// Apps may send connections to the policy past its rules.
	Apps bool
	// Tunnel: one of its tunnels is up.
	Tunnel bool
}

// Config is what the router goes by now.
type Config struct {
	Policies []Policy // in order, enabled ones only
	// Candidates are the policies for a device by snake-core, in its order;
	// nil: not compared.
	Candidates func(client netip.Addr, mac string) []decide.Candidate
	// Clients are the networks of the devices, Own the router's addresses,
	// WAN those of them connections leave from without a tunnel.
	Clients  []netip.Prefix
	Own, WAN []netip.Addr
	// Mask and Shift give the policy's id in a connection's mark.
	Mask  uint32
	Shift uint
	// MAC tells a device by its address ("" if unknown).
	MAC func(netip.Addr) string
}

const (
	maxFlows   = 65536 // connections known from one scan to the next
	maxNamed   = 16384 // addresses with names, of all devices
	maxPending = 4096  // answers between two scans
	maxProxied = 1024  // the SNI proxy's connections between two scans
	maxDiffs   = 200
	maxDevices = 4096 // addresses whose policies were compared
	// maxTime is how long one scan may compare: rules with patterns take
	// long on a router. The rest is counted as skipped.
	maxTime   = 250 * time.Millisecond
	perAnswer = 32 // addresses kept of one answer
	perAddr   = 4  // names kept for a device's address
	nameLife  = 24 * time.Hour
)

// way is what happens to a connection: Policy 0 is directly.
type way struct {
	policy int
	drop   bool
}

// named is a lookup that led a device to an address: the queried name, then
// its CNAMEs.
type named struct {
	names []string
	at    time.Time
}

type devAddr struct {
	device string // its MAC address, or its address when that is unknown
	addr   netip.Addr
}

// proxied is a connection the SNI proxy decided.
type proxied struct {
	client, dst netip.Addr
	name        string
	way         way
}

type answer struct {
	client netip.Addr
	named
	addrs []netip.Addr
}

type diffKey struct {
	site         string
	router, core way
	rule         string
	shared       bool
}

type tally struct {
	count uint64
	last  time.Time
}

// Diff is one kind of disagreement about a site. It does not say which
// device it was.
type Diff struct {
	Site string `json:"site"`
	// Router and Core are policies' names, "" is directly.
	Router     string `json:"router"`
	RouterDrop bool   `json:"router_drop,omitempty"`
	Core       string `json:"core"`
	CoreDrop   bool   `json:"core_drop,omitempty"`
	// Rule is the one snake-core went by, if any.
	Rule string `json:"rule,omitempty"`
	// Shared: the address was looked up under other names too, and the
	// router went by one of those: its sets hold addresses, not names.
	Shared bool      `json:"shared,omitempty"`
	Count  uint64    `json:"count"`
	Last   time.Time `json:"last"`
}

// Stats are the counts since the comparison was turned on.
type Stats struct {
	Since  time.Time `json:"since"`
	Same   uint64    `json:"same"`
	Differ uint64    `json:"differ"`
	// NoName: the device's lookup was not seen, so the rules cannot be
	// asked. The others are different, but maybe not because of the rules
	// compared: Sessions: one that remembers may have decided; Calls: it
	// may belong to a call; Apps: an app may have chosen the policy; ECH: its
	// server name may be hidden.
	NoName   uint64 `json:"no_name"`
	Sessions uint64 `json:"sessions"`
	Calls    uint64 `json:"calls"`
	Apps     uint64 `json:"apps"`
	ECH      uint64 `json:"ech"`
	// Skipped: too many at once.
	Skipped uint64 `json:"skipped"`
	// Devices is how many devices were compared: whether each policy is for
	// them. DevicesDiffer are the names of the policies where the two
	// disagreed.
	Devices       int      `json:"devices"`
	DevicesDiffer []string `json:"devices_differ,omitempty"`
	// Order is for how many connections (those of Same and the different ones)
	// snake-core also chose among the policies: which count for the device, in
	// which order. OrderDiffer is how many of them it would treat otherwise.
	Order       uint64 `json:"order"`
	OrderDiffer uint64 `json:"order_differ"`
	Diffs       []Diff `json:"diffs"`
}

// Comparer compares. The zero Comparer is off.
type Comparer struct {
	// in is what lookups and the proxy hand in. They wait for its lock, so
	// nothing slow happens under it: the scans do the work.
	in struct {
		mu      sync.Mutex
		on      bool // answers are taken
		judge   bool // connections too: the rules are in force
		answers []answer
		proxied []proxied
		lost    bool // some answers were too many: the names may be old
	}

	mu  sync.Mutex // before in.mu
	cfg *Config    // nil: off
	// gen counts the changes of cfg and paused, for a scan that was reading
	// meanwhile.
	gen    uint64
	paused bool
	// fresh: the settings changed, so the next scan only learns which
	// connections there are: they may have been decided before.
	fresh bool
	seed  maphash.Seed
	seen  map[uint64]struct{}
	names map[devAddr][]named
	stats Stats
	diffs map[diffKey]*tally
	// asked are the devices compared, covers the policies (by id) that are
	// for a device by one of the two only.
	asked  map[device]struct{}
	covers map[int]bool
}

type device struct {
	addr netip.Addr
	mac  string
}

// Configure takes the settings now in force and ends a Pause; nil turns the
// comparison off and forgets everything.
func (c *Comparer) Configure(cfg *Config) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	c.take(cfg != nil, cfg != nil)
	if cfg == nil {
		c.cfg, c.seen, c.names, c.diffs, c.asked, c.covers, c.stats = nil, nil, nil, nil, nil, nil, Stats{}
		return
	}
	if c.cfg == nil {
		c.seed = maphash.MakeSeed()
		c.names = map[devAddr][]named{}
	}
	if c.cfg == nil || !sameRules(c.cfg.Policies, cfg.Policies) {
		// What was counted by other rules says nothing about these.
		c.diffs, c.stats = map[diffKey]*tally{}, Stats{Since: time.Now()}
		c.asked, c.covers = map[device]struct{}{}, map[int]bool{}
	}
	c.cfg, c.paused, c.fresh = cfg, false, true
}

// Pause stops comparing until Configure: the rules in force are about to
// change.
func (c *Comparer) Pause() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	c.paused = true
	c.take(c.cfg != nil, false)
}

// take says what is handed in from now on. Connections waiting were decided
// by the rules before. c.mu is held.
func (c *Comparer) take(answers, proxied bool) {
	c.in.mu.Lock()
	defer c.in.mu.Unlock()
	c.in.on, c.in.judge, c.in.proxied = answers, proxied, nil
	if !answers {
		c.in.answers, c.in.lost = nil, false
	}
}

// sameRules: the policies decide the same (their names, tunnels and IPv6 may
// have changed).
func sameRules(a, b []Policy) bool {
	return slices.EqualFunc(a, b, func(x, y Policy) bool {
		return x.ID == y.ID && x.Rules == y.Rules && x.Whole == y.Whole && x.QuestionOnly == y.QuestionOnly && x.Sniffs == y.Sniffs &&
			(x.Covers == nil) == (y.Covers == nil) && reflect.DeepEqual(x.Devices, y.Devices)
	})
}

// On reports whether there is something for Scan to do.
func (c *Comparer) On() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cfg != nil && !c.paused
}

// Answer notes that a device was answered addrs for names: the queried name,
// then its CNAMEs. It returns at once.
func (c *Comparer) Answer(client netip.Addr, names []string, addrs []net.IP) {
	a := answer{client: client.Unmap(), named: named{names, time.Now()}}
	for _, ip := range addrs[:min(len(addrs), perAnswer)] {
		if x, ok := netip.AddrFromSlice(ip); ok {
			a.addrs = append(a.addrs, x.Unmap())
		}
	}
	c.in.mu.Lock()
	defer c.in.mu.Unlock()
	switch {
	case !c.in.on:
	case len(c.in.answers) < maxPending:
		c.in.answers = append(c.in.answers, a)
	default:
		c.in.lost = true
	}
}

// Proxied hands in a connection the SNI proxy decided by its server name:
// policy's tunnel or, with drop, its refusal; 0: directly. It returns at once.
func (c *Comparer) Proxied(client, dst netip.Addr, name string, policy int, drop bool) {
	c.in.mu.Lock()
	defer c.in.mu.Unlock()
	if c.in.judge && name != "" && len(c.in.proxied) < maxProxied {
		c.in.proxied = append(c.in.proxied, proxied{client.Unmap(), dst.Unmap(), name, way{policy, drop}})
	}
}

// file puts answers where they are looked for. c.mu is held.
func (c *Comparer) file(answers []answer, macs map[netip.Addr]string) {
	for _, a := range answers {
		dev := c.device(a.client, macs)
		for _, x := range a.addrs {
			k := devAddr{dev, x}
			// The same name again replaces its older answer.
			l := slices.DeleteFunc(c.names[k], func(n named) bool { return n.names[0] == a.names[0] })
			if l = append(l, a.named); len(l) > perAddr {
				l = slices.Delete(l, 0, 1)
			}
			c.names[k] = l
		}
	}
	if len(c.names) <= maxNamed {
		return
	}
	// The quarter not looked up for longest goes.
	at := make([]time.Time, 0, len(c.names))
	for _, l := range c.names {
		at = append(at, l[len(l)-1].at)
	}
	slices.SortFunc(at, time.Time.Compare)
	until := at[len(at)-maxNamed*3/4]
	for k, l := range c.names {
		if l[len(l)-1].at.Before(until) {
			delete(c.names, k)
		}
	}
}

// device is the key a device's names are kept under: it asks over IPv4 and
// connects over IPv6. macs are those found before in the same go.
func (c *Comparer) device(client netip.Addr, macs map[netip.Addr]string) string {
	if m := c.mac(client, macs); m != "" {
		return m
	}
	return client.String()
}

func (c *Comparer) mac(client netip.Addr, macs map[netip.Addr]string) string {
	m, ok := macs[client]
	if !ok {
		m = c.cfg.MAC(client)
		macs[client] = m
	}
	return m
}

// Scan compares what was handed in, and the connections of a connection table
// (the format of /proc/net/nf_conntrack) that the last one did not have.
func (c *Comparer) Scan(table io.Reader) {
	c.mu.Lock()
	on, gen, fresh, seed, old := c.cfg != nil && !c.paused, c.gen, c.fresh, c.seed, c.seen // seen is replaced, never written to
	c.mu.Unlock()
	if !on {
		return
	}
	now, lines, skipped, full := make(map[uint64]struct{}, len(old)), []string(nil), 0, false
	sc := bufio.NewScanner(table)
	sc.Buffer(make([]byte, 64*1024), 64*1024)
	for sc.Scan() {
		k, ok := flowKey(seed, sc.Bytes())
		if !ok {
			continue
		}
		if len(now) >= maxFlows {
			// Which ones are new is not certain any more: a connection
			// may have been past the end the last time.
			skipped, lines, full = len(lines), nil, true
			break
		}
		now[k] = struct{}{}
		if _, had := old[k]; !had && !fresh {
			lines = append(lines, sc.Text())
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gen != gen {
		return // the settings changed meanwhile
	}
	c.seen, c.fresh = now, full
	c.in.mu.Lock()
	answers, handed := c.in.answers, c.in.proxied
	lost := c.in.lost
	if lost {
		skipped, lines, handed = skipped+len(lines)+len(handed), nil, nil
	}
	c.in.answers, c.in.proxied, c.in.lost = nil, nil, false
	c.in.mu.Unlock()
	if lost {
		clear(c.names) // and the answers kept are the older ones
		answers = nil
	}
	macs := map[netip.Addr]string{}
	c.file(answers, macs)
	c.stats.Skipped += uint64(skipped)
	until := time.Now().Add(maxTime)
	for i, p := range handed {
		if time.Now().After(until) {
			c.stats.Skipped += uint64(len(handed) - i + len(lines))
			return
		}
		c.compare(p.client, p.dst, p.name, p.way, flow{}, macs, until)
	}
	for i, l := range lines {
		if time.Now().After(until) {
			c.stats.Skipped += uint64(len(lines) - i)
			return
		}
		f, ok := parseFlow(l)
		if !ok || !c.wanted(f, macs) {
			continue
		}
		w := way{policy: int((f.mark & c.cfg.Mask) >> c.cfg.Shift)}
		// Firmware also writes marks: what left by WAN while the tunnel is
		// up was not the policy's.
		if at := c.index(w.policy); at < 0 || c.cfg.Policies[at].Tunnel && slices.Contains(c.cfg.WAN, f.back) {
			w.policy = 0
		}
		c.compare(f.src, f.dst, "", w, f, macs, until)
	}
}

// wanted: a connection of a device to the internet that nothing redirected.
func (c *Comparer) wanted(f flow, macs map[netip.Addr]string) bool {
	within := func(l []netip.Prefix, a netip.Addr) bool {
		return slices.ContainsFunc(l, func(p netip.Prefix) bool { return p.Contains(a) })
	}
	switch {
	case f.dst != f.from: // address translation: the proxy, a sink, port forwards
		return false
	case !within(c.cfg.Clients, f.src) || slices.Contains(c.cfg.Own, f.src):
		return false
	case within(c.cfg.Clients, f.dst) || within(config.PrivateNets, f.dst) || slices.Contains(c.cfg.Own, f.dst):
		return false
	}
	// Its own IPv6 addresses are not in Own: they have no MAC address.
	return f.src.Is4() || c.mac(f.src, macs) != ""
}

// index is a policy's place in the list, -1 for none.
func (c *Comparer) index(id int) int {
	return slices.IndexFunc(c.cfg.Policies, func(p Policy) bool { return p.ID == id })
}

// compare counts one connection. sni is its server name when the proxy read
// it, else f tells more of it. After until it looks for no more reasons.
// c.mu is held.
func (c *Comparer) compare(client, dst netip.Addr, sni string, router way, f flow, macs map[netip.Addr]string, until time.Time) {
	now := time.Now()
	known := slices.DeleteFunc(slices.Clone(c.names[devAddr{c.device(client, macs), dst}]), func(n named) bool { return now.Sub(n.at) > nameLife })
	var names []string // the latest lookup counts
	if len(known) > 0 {
		names = known[len(known)-1].names
	}
	mac := c.mac(client, macs)
	c.compareDevice(client, mac)
	core, rule, blind := c.decide(client, mac, dst, names, sni)
	if c.cfg.Candidates != nil && !blind {
		c.stats.Order++
		if w, _, b := c.decideInOrder(client, mac, dst, names, sni); w != core || b != blind {
			c.stats.OrderDiffer++
		}
	}
	// before: a policy of the device up to the one that decided is so. With
	// none (or none of the list) that is all of them.
	before := func(w way, is func(p *Policy) bool) bool {
		for i := range c.cfg.Policies {
			p := &c.cfg.Policies[i]
			if p.Rules != nil && p.Devices.Covers(client, mac) && is(p) {
				return true
			}
			if p.ID == w.policy {
				break
			}
		}
		return false
	}
	either := func(is func(p *Policy) bool) bool {
		for _, w := range []way{router, core} {
			if i := c.index(w.policy); i >= 0 && is(&c.cfg.Policies[i]) {
				return true
			}
		}
		return false
	}
	remembers := func(p *Policy) bool { return p.Remembers }
	switch {
	case blind:
		c.stats.NoName++
		return
	case core == router:
		c.stats.Same++
		return
	case either(func(p *Policy) bool { return p.Apps && p.ID == router.policy }):
		c.stats.Apps++
		return
	case before(router, remembers) || before(core, remembers):
		c.stats.Sessions++
		return
	case f.udp && f.port == 443 && either(func(p *Policy) bool { return p.ECH }):
		c.stats.ECH++
		return
	case f.udp && either(func(p *Policy) bool { return p.Calls }):
		c.stats.Calls++
		return
	}
	c.stats.Differ++
	k := diffKey{site: sni, router: router, core: core, rule: rule}
	if sni == "" {
		k.site = dst.String()
		if len(names) > 0 {
			k.site = names[0]
		}
		k.shared = c.shared(client, mac, dst, router, until)
	}
	d := c.diffs[k]
	if d == nil {
		if len(c.diffs) >= maxDiffs {
			c.dropOldest()
		}
		d = &tally{}
		c.diffs[k] = d
	}
	d.count++
	d.last = now
}

// compareDevice compares once for which policies a device counts. c.mu is held.
func (c *Comparer) compareDevice(client netip.Addr, mac string) {
	d := device{client, mac}
	if _, done := c.asked[d]; done || len(c.asked) >= maxDevices ||
		!slices.ContainsFunc(c.cfg.Policies, func(p Policy) bool { return p.Covers != nil }) {
		return
	}
	c.asked[d] = struct{}{}
	for i := range c.cfg.Policies {
		if p := &c.cfg.Policies[i]; p.Covers != nil && p.Covers(client, mac) != p.Devices.Covers(client, mac) {
			c.covers[p.ID] = true
		}
	}
}

// shared: by one of the other names that led a device to dst, the rules say
// what the router did.
func (c *Comparer) shared(client netip.Addr, mac string, dst netip.Addr, router way, until time.Time) bool {
	tried := map[string]bool{} // by the queried name: most devices ask for the same
	for k, l := range c.names {
		if k.addr != dst {
			continue
		}
		for _, n := range l {
			if tried[n.names[0]] {
				continue
			}
			tried[n.names[0]] = true
			if time.Now().After(until) {
				return false
			}
			if w, _, _ := c.decide(client, mac, dst, n.names, ""); w == router {
				return true
			}
		}
	}
	return false
}

func (c *Comparer) dropOldest() {
	var oldest diffKey
	var at time.Time
	for k, d := range c.diffs {
		if at.IsZero() || d.last.Before(at) {
			oldest, at = k, d.last
		}
	}
	delete(c.diffs, oldest)
}

// decide is what snake-core's code says, over the router's policies in their
// order: the first that refuses or routes. (The router's firewall refuses what
// a drop: rule of any of the device's policies names, also after a policy that
// routes. Such connections are not seen here.) blind: a rule for a name could
// have decided otherwise, but no name is known. (Excludes also tells of
// excluded addresses, so a little less is compared than could be.)
func (c *Comparer) decide(client netip.Addr, mac string, dst netip.Addr, looked []string, sni string) (w way, rule string, blind bool) {
	return walk(func(yield func(*Policy, func(decide.Flow) ruleset.Answer) bool) {
		for i := range c.cfg.Policies {
			p := &c.cfg.Policies[i]
			if p.Rules == nil || !p.Devices.Covers(client, mac) {
				continue
			}
			if !yield(p, func(f decide.Flow) ruleset.Answer {
				a := ruleset.Match(p.ID, []*ruleset.Rules{p.Rules}, ruleset.Flow{Names: f.Names, Dst: f.Dst, NoSteps: f.NoSteps})
				if a.What == ruleset.None && p.Whole && !p.Rules.Routes() {
					a.What = ruleset.Route
				}
				return a
			}) {
				return
			}
		}
	}, dst, looked, sni)
}

// decideInOrder is decide, with snake-core's word for which policies count and
// which is first.
func (c *Comparer) decideInOrder(client netip.Addr, mac string, dst netip.Addr, looked []string, sni string) (w way, rule string, blind bool) {
	return walk(func(yield func(*Policy, func(decide.Flow) ruleset.Answer) bool) {
		for _, x := range c.cfg.Candidates(client, mac) {
			if i := c.index(x.ID); i >= 0 && !yield(&c.cfg.Policies[i], x.Takes) {
				return
			}
		}
	}, dst, looked, sni)
}

// walk asks the policies of a device one after another what they do with a
// connection.
func walk(policies iter.Seq2[*Policy, func(decide.Flow) ruleset.Answer], dst netip.Addr, looked []string, sni string) (w way, rule string, blind bool) {
	for p, takes := range policies {
		names := looked
		if sni != "" && p.Sniffs {
			names = []string{sni}
		}
		if p.QuestionOnly && len(names) > 1 {
			names = names[:1]
		}
		a := takes(decide.Flow{Names: names, Dst: dst, NoSteps: true})
		switch {
		case a.What == ruleset.Drop:
			return way{p.ID, true}, a.Rule, blind || len(names) == 0 && p.Rules.Excludes()
		case a.What == ruleset.Route:
			if !dst.Is6() || !p.NoIPv6 {
				return way{policy: p.ID}, a.Rule, blind || len(names) == 0 && (p.DropNames || p.Rules.Excludes())
			}
		}
		blind = blind || len(names) == 0 && p.Names
	}
	return way{}, "", blind
}

// Stats returns the counts, nil when off. The differences come latest first.
func (c *Comparer) Stats() *Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cfg == nil {
		return nil
	}
	s := c.stats
	s.Diffs = make([]Diff, 0, len(c.diffs))
	s.Devices = len(c.asked)
	for i := range c.cfg.Policies {
		if p := &c.cfg.Policies[i]; c.covers[p.ID] {
			s.DevicesDiffer = append(s.DevicesDiffer, p.Name)
		}
	}
	name := func(id int) string {
		if i := c.index(id); i >= 0 {
			return c.cfg.Policies[i].Name
		}
		return ""
	}
	for k, d := range c.diffs {
		s.Diffs = append(s.Diffs, Diff{Site: k.site, Router: name(k.router.policy), RouterDrop: k.router.drop,
			Core: name(k.core.policy), CoreDrop: k.core.drop, Rule: k.rule, Shared: k.shared, Count: d.count, Last: d.last})
	}
	slices.SortFunc(s.Diffs, func(a, b Diff) int {
		return cmp.Or(b.Last.Compare(a.Last), strings.Compare(a.Site, b.Site), strings.Compare(a.Rule, b.Rule))
	})
	return &s
}
