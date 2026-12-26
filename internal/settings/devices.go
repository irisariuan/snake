package settings

import (
	"net/netip"
	"sync/atomic"

	shared "github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-core/shared/ruleset"

	"github.com/irisariuan/snake/internal/config"
)

// Covers returns, for each policy, what the apps' engine says of the devices it
// is for: nil for one whose device groups are all empty, as it is for nobody
// there and still for everyone on the router (config.Config.EmptyGroups). mac
// is "" when it is unknown. The functions may be called at the same time.
func Covers(c *config.Config, policies []config.Policy) []func(client netip.Addr, mac string) bool {
	groups := groupsOf(c)
	devices := shared.NewDevices(&shared.Network{Groups: groups})
	// All policies are asked about one device in a row: it is read once.
	type device struct {
		addr netip.Addr
		mac  string
		app  shared.App
	}
	var last atomic.Pointer[device]
	app := func(client netip.Addr, mac string) shared.App {
		d := last.Load()
		if d == nil || d.addr != client || d.mac != mac {
			d = &device{client, mac, devices.App(client, mac)}
			last.Store(d)
		}
		return d.app
	}
	out := make([]func(netip.Addr, string) bool, len(policies))
	for i, p := range policies {
		if c.EmptyGroups(p) {
			continue
		}
		// Only its devices: each decides for itself, whatever is before it.
		e := decide.New(&shared.Config{Network: &shared.Network{Groups: groups}, Policies: []shared.Policy{{
			ID: p.ID, Enabled: true, AllTraffic: true, Apps: toApps(p.Devices), ExcludeApps: toApps(p.ExcludeDevices)}}}, nil)
		out[i] = func(client netip.Addr, mac string) bool {
			return e.Decide(decide.Flow{App: app(client, mac), Lookup: true}).Matched
		}
	}
	return out
}

func groupsOf(c *config.Config) (out []shared.DeviceGroup) {
	for _, g := range c.Groups {
		out = append(out, shared.DeviceGroup{Name: g.Name, Devices: g.MACs})
	}
	return out
}

// Candidates returns what lists, for a device, the policies that count for it in
// their order, by the apps' engine. rules are the compiled rules of a policy;
// one without any is left out: it only takes what apps send to it. The function
// may be called at the same time.
func Candidates(c *config.Config, policies []config.Policy, rules func(id int) *ruleset.Rules) func(client netip.Addr, mac string) []decide.Candidate {
	s := &shared.Config{Network: &shared.Network{Groups: groupsOf(c)}}
	for _, p := range policies {
		if rules(p.ID) == nil {
			continue
		}
		sp := shared.Policy{ID: p.ID, Enabled: true, Apps: toApps(p.Devices), ExcludeApps: toApps(p.ExcludeDevices)}
		if c.EmptyGroups(p) {
			sp.Apps = nil // for everyone on the router, see Covers
		}
		s.Policies = append(s.Policies, sp)
	}
	e, devices := decide.NewCompiled(s, nil, rules), shared.NewDevices(s.Network)
	type device struct {
		addr netip.Addr
		mac  string
		list []decide.Candidate
	}
	var last atomic.Pointer[device]
	return func(client netip.Addr, mac string) []decide.Candidate {
		d := last.Load()
		if d == nil || d.addr != client || d.mac != mac {
			d = &device{client, mac, e.Candidates(devices.App(client, mac), "")}
			last.Store(d)
		}
		return d.list
	}
}
