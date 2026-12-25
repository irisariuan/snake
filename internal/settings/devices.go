package settings

import (
	"net/netip"

	shared "github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"

	"github.com/irisariuan/snake/internal/config"
)

// Covers returns, for each policy, what the apps' engine says of the devices it
// is for: nil for one whose device groups are all empty, as it is for nobody
// there and still for everyone on the router (config.Config.EmptyGroups). mac
// is "" when it is unknown. The functions may be called at the same time.
func Covers(c *config.Config, policies []config.Policy) []func(client netip.Addr, mac string) bool {
	groups := groupsOf(c)
	devices := shared.NewDevices(&shared.Network{Groups: groups})
	out := make([]func(netip.Addr, string) bool, len(policies))
	for i, p := range policies {
		if c.EmptyGroups(p) {
			continue
		}
		// Only its devices: each decides for itself, whatever is before it.
		e := decide.New(&shared.Config{Network: &shared.Network{Groups: groups}, Policies: []shared.Policy{{
			ID: p.ID, Enabled: true, AllTraffic: true, Apps: toApps(p.Devices), ExcludeApps: toApps(p.ExcludeDevices)}}}, nil)
		out[i] = func(client netip.Addr, mac string) bool {
			return e.Decide(decide.Flow{App: devices.App(client, mac), Lookup: true}).Matched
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
