package engine

import (
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/fwnet"
	"github.com/irisariuan/snake/internal/mitm"
	"github.com/irisariuan/snake/internal/system"
)

// Experimental reports whether this build runs experiments (a build from
// the experiment branch, or a development build).
func Experimental() bool { return config.ExperimentalVersion(Version) }

// ExperimentsInfo is what the UI needs to show the Experiments section.
type ExperimentsInfo struct {
	// Available: this build runs experiments. A stable build lists the
	// flags it knows but ignores how they are set.
	Available bool            `json:"available"`
	Version   string          `json:"version"`
	Flags     []config.Flag   `json:"flags"`
	Networks  []fwnet.Network `json:"networks"`
	MITM      *mitm.Stats     `json:"mitm,omitempty"`
}

// Networks lists the router's client networks.
func (e *Engine) Networks() []fwnet.Network {
	nv := system.NVRAM{R: e.R}
	return fwnet.List(nv.Get, e.liveIfaces())
}

// Experiments returns the experiments' state.
func (e *Engine) Experiments() ExperimentsInfo {
	in := ExperimentsInfo{Available: Experimental(), Version: Version, Flags: config.Flags, Networks: e.Networks()}
	if in.Available {
		e.mitm.LoadExisting()
		st := e.mitm.Stats()
		in.MITM = &st
	}
	return in
}

// MITM returns the mitm experiment's proxy.
func (e *Engine) MITM() *mitm.Proxy { return e.mitm }

// mitmScope returns the mitm experiment's flag if it is in use: on
// somewhere, with domains to intercept.
func mitmScope(cfg *config.Config) (config.FlagScope, bool) {
	sc := cfg.Experiment(config.FlagMITM, Experimental())
	return sc, sc.Any() && config.MITMIncludes(cfg.MITM.Domains)
}

// mitmIfaces are the networks whose HTTPS must reach the SNI proxy for
// the mitm experiment although no policy sniffs there: the networks the
// flag names (every client network when it is on for the whole router
// is NOT implied: "whole router" means every client the proxy already
// sees). Only bridges that are up are returned.
func mitmIfaces(cfg *config.Config, live []fwnet.Iface) []string {
	sc, on := mitmScope(cfg)
	if !on {
		return nil
	}
	var out []string
	for _, n := range sc.Networks {
		for _, i := range live {
			if i.Name == n {
				out = append(out, n)
				break
			}
		}
	}
	return out
}

// configureMITM applies the mitm experiment's flag and settings. It runs
// with every apply, before the SNI proxy is configured, and reports
// whether the experiment can intercept (it is on and has its authority).
func (e *Engine) configureMITM(cfg *config.Config, live []fwnet.Iface) bool {
	sc, on := mitmScope(cfg)
	c := mitm.Config{Enabled: on}
	if c.Enabled {
		c.Domains = append([]string(nil), cfg.MITM.Domains...)
		c.MaxConns = cfg.MITM.Max()
		c.Router = sc.Router
		c.Policies = map[int]bool{}
		for _, id := range sc.Policies {
			c.Policies[id] = true
		}
		c.Nets = fwnet.Prefixes(sc.Networks, live)
	}
	// An error (no authority could be created) is kept in the proxy's
	// stats; nothing is intercepted then.
	return e.mitm.Configure(c) == nil && on
}

// liveIfaces returns the system's interfaces (a test hook replaces it).
func (e *Engine) liveIfaces() []fwnet.Iface {
	if e.ifaces != nil {
		return e.ifaces()
	}
	return fwnet.Live()
}
