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
	return fwnet.List(nv.Get, fwnet.Live())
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

// configureMITM applies the mitm experiment's flag and settings. It runs
// with every apply, before the SNI proxy is configured.
func (e *Engine) configureMITM(cfg *config.Config) {
	sc := cfg.Experiment(config.FlagMITM, Experimental())
	c := mitm.Config{Enabled: sc.Any() && len(cfg.MITM.Domains) > 0}
	if c.Enabled {
		c.Domains = append([]string(nil), cfg.MITM.Domains...)
		c.MaxConns = cfg.MITM.Max()
		c.Router = sc.Router
		c.Policies = map[int]bool{}
		for _, id := range sc.Policies {
			c.Policies[id] = true
		}
		c.Nets = fwnet.Prefixes(sc.Networks, fwnet.Live())
	}
	// An error (no authority could be created) is kept in the proxy's
	// stats; nothing is intercepted then.
	_ = e.mitm.Configure(c)
}
