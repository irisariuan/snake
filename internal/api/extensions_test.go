package api

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/extension/keep"
	"github.com/irisariuan/snake-core/shared/extension/worker"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/engine"
	"github.com/irisariuan/snake/internal/inspect"
	"github.com/irisariuan/snake/internal/system"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == worker.Arg {
		os.Exit(worker.Main(os.Args[2:]))
	}
	os.Exit(m.Run())
}

func TestExtensions(t *testing.T) {
	e := engine.New(engine.DefaultPaths(t.TempDir()), &system.Recorder{})
	if err := e.Load(); err != nil {
		t.Fatal(err)
	}
	h := (&Server{E: e}).Handler()
	call := func(method, path string, body any, to any) (int, string) {
		t.Helper()
		b, _ := json.Marshal(body)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, path, bytes.NewReader(b)))
		if to != nil {
			if err := json.Unmarshal(w.Body.Bytes(), to); err != nil {
				t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
			}
		}
		return w.Code, w.Body.String()
	}
	type m = map[string]any
	var got struct {
		Config savedConfig
		Before string
	}
	const code = "function connection(c) { return c.names[0] === 'a.example' }"
	if n, b := call("PUT", "/api/extensions/Guard?new=1", m{"name": "Guard", "code": code}, &got); n != 200 || len(got.Config.Extensions) != 1 || got.Before == got.Config.Revision {
		t.Fatalf("%d %s", n, b)
	}
	defer e.Extensions().Close()
	var views []keep.View
	call("GET", "/api/extensions", nil, &views)
	if len(views) != 1 || views[0].Allowed || views[0].Code != code {
		t.Fatalf("%+v", views)
	}
	if n, b := call("POST", "/api/extensions/guard/allow", m{"code": "other"}, nil); n != 409 {
		t.Errorf("allowed code that nobody saw: %d %s", n, b)
	}
	if n, b := call("POST", "/api/extensions/guard/allow", m{"code": code}, &views); n != 200 || !views[0].Allowed {
		t.Errorf("%d %s", n, b)
	}
	var trial keep.Trial
	call("POST", "/api/extensions/try", m{"code": code, "connection": m{"names": []string{"a.example"}, "address": "203.0.113.1", "port": 443, "protocol": "tcp"}}, &trial)
	if trial.Error != nil || trial.Verdict == nil || !trial.Verdict.Yes {
		t.Errorf("%+v %+v", trial, trial.Error)
	}

	// A page from before extensions leaves them alone, a new one can remove them.
	c := e.Config()
	c.Policies = []config.Policy{{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"wgc1"}, Domains: []string{"extension:guard"}}}
	c.Extensions = nil
	if n, b := call("PUT", "/api/config", c, nil); n != 200 || len(e.Config().Extensions) != 1 {
		t.Errorf("%d %s", n, b)
	}

	for what, q := range map[string]struct {
		path string
		body m
		says string
	}{
		"used by its name": {"Guard", m{"name": "x", "code": code}, `the policy "p" uses this extension`},
		"changed":          {"Guard", m{"name": "Guard", "code": "1", "before": "0"}, "changed meanwhile"},
		"gone":             {"y", m{"name": "y", "code": "1"}, "no such extension"},
		"a second one":     {"guard?new=1", m{"name": "guard", "code": "1"}, "two extensions"},
		"a bad name":       {"x?new=1", m{"name": "a b", "code": "1"}, "name"},
	} {
		if n, b := call("PUT", "/api/extensions/"+q.path, q.body, nil); n != 400 || !strings.Contains(strings.ReplaceAll(b, `\"`, `"`), q.says) {
			t.Errorf("%s: %d %s", what, n, b)
		}
	}
	if n, b := call("PUT", "/api/extensions/guard", m{"name": "GUARD", "code": code + " ", "before": code}, nil); n != 200 {
		t.Errorf("%d %s", n, b)
	}
	call("GET", "/api/extensions", nil, &views)
	if len(views) != 1 || views[0].Allowed || views[0].Before == nil || *views[0].Before != code {
		t.Errorf("changed code runs: %+v", views)
	}
	if n, b := call("DELETE", "/api/extensions/Guard", nil, nil); n != 200 || len(e.Config().Extensions) != 0 {
		t.Errorf("%d %s", n, b)
	}
}

// The editor of a MITM tab knows the names that extensions add to the rules.
func TestExtensionNamesInTab(t *testing.T) {
	e := engine.New(engine.DefaultPaths(t.TempDir()), &system.Recorder{})
	if err := e.Load(); err != nil {
		t.Fatal(err)
	}
	h := (&Server{E: e}).Handler()
	call := func(method, path string, body any) string {
		b, _ := json.Marshal(body)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, path, bytes.NewReader(b)))
		return w.Body.String()
	}
	type m = map[string]any
	const code = "// @function late(hour: number): boolean\nfunction late(c, hour) { return hour === 22 && c.names[0] === 'games.example' && c.port === 443 }"
	call("PUT", "/api/extensions/Kids?new=1", m{"name": "Kids", "code": code})
	defer e.Extensions().Close()
	tab := func(use string) string {
		return "@rules 2.1\n@place mitm\nuse " + use + "\ngames.example\ngames.example and late(22) -> drop"
	}
	for use, want := range map[string]string{
		`late from extension "Kids"`:          `"errors":[]`,
		`late from extension "Gone"`:          "there is no extension",
		`early as late from extension "Kids"`: "declares no early",
	} {
		if got := call("POST", "/api/rulefile/parse", m{"text": tab(use), "sites": true, "of": m{"domains": []string{"@rules 2.1", "games.example"}}}); !strings.Contains(got, want) {
			t.Errorf("%s: %s", use, got)
		}
	}
	// A rule with a function opens its site too.
	only := "@rules 2.1\n@place mitm\nuse late from extension \"Kids\"\ngames.example and late(22) -> drop"
	if got := call("POST", "/api/rulefile/parse", m{"text": only, "sites": true, "name": "games.example", "of": m{"domains": []string{}}}); !strings.Contains(got, `"matched":true`) {
		t.Error(got)
	}
	e.Hub().SetContent(true)
	sub := e.Hub().Subscribe()
	defer sub.Close()
	e.Hub().Remote(inspect.Event{ID: 5, Client: "192.168.50.9", Host: "games.example", Method: "GET", Path: "/", HasContent: true, Done: true})
	try := m{"id": e.Hub().Has(nil)[0], "lines": strings.Split(tab(`late from extension "Kids"`), "\n")}
	if got := call("POST", "/api/mitm/try", try); strings.Contains(got, `"state":"matched"`) || !strings.Contains(got, `"lines"`) {
		t.Errorf("not allowed yet: %s", got)
	}
	call("POST", "/api/extensions/kids/allow", m{"code": code})
	if got := call("POST", "/api/mitm/try", try); !strings.Contains(got, `"state":"matched"`) {
		t.Errorf("%s", got)
	}

	// It is in use, so its name stays; and what is saved stays when it goes.
	c := e.Config()
	one := strings.Replace(tab(`late from extension "Kids"`), "@place mitm", "games.example\n@place mitm {", 1) + "\n}"
	c.Policies = []config.Policy{{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"wgc1"}, Domains: strings.Split(one, "\n")}}
	if got := call("PUT", "/api/config", c); len(e.Config().Policies) != 1 {
		t.Fatal(got)
	}
	if got := call("PUT", "/api/extensions/Kids", m{"name": "x", "code": code}); !strings.Contains(got, "uses this extension") {
		t.Error(got)
	}
}
