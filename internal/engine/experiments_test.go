package engine

import (
	"testing"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/system"
)

// The mitm experiment runs in experimental builds only: with the same
// configuration a release leaves it off and creates no authority.
func TestMITMOnlyInExperimentalBuilds(t *testing.T) {
	old := Version
	defer func() { Version = old }()
	cfg := config.Default()
	cfg.Policies = []config.Policy{{ID: 3, Name: "p", Enabled: true}}
	cfg.Experiments = map[string]config.FlagScope{config.FlagMITM: {Policies: []int{3}}}
	cfg.MITM.Domains = []string{"example.com"}

	Version = "v1.3.25"
	e := New(DefaultPaths(t.TempDir()), &system.Recorder{})
	e.configureMITM(cfg)
	if st := e.MITM().Stats(); st.Enabled || st.CA != nil {
		t.Fatalf("a release ran the experiment: %+v", st)
	}
	if in := e.Experiments(); in.Available || in.MITM != nil || len(in.Flags) == 0 {
		t.Fatalf("release: %+v", in)
	}

	Version = "v1.3.25-exp.1"
	e.configureMITM(cfg)
	st := e.MITM().Stats()
	if !st.Enabled || st.CA == nil {
		t.Fatalf("experimental build: %+v", st)
	}
	if in := e.Experiments(); !in.Available || in.MITM == nil || in.MITM.CA == nil {
		t.Fatalf("experimental build: %+v", in)
	}
	// No domains listed, or the flag off: nothing is intercepted.
	cfg.MITM.Domains = nil
	e.configureMITM(cfg)
	if e.MITM().Stats().Enabled {
		t.Fatal("enabled without domains")
	}
	cfg.MITM.Domains = []string{"example.com"}
	cfg.Experiments = nil
	e.configureMITM(cfg)
	if e.MITM().Stats().Enabled {
		t.Fatal("enabled without the flag")
	}
}
