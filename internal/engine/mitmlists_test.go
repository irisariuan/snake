package engine

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/system"
)

func TestLookAtMITMLists(t *testing.T) {
	defer func(v string) { Version = v }(Version)
	Version = "9.9.9-exp.1"
	text, asked := "a.example\n", 0
	src := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		if text == "" {
			http.Redirect(w, r, "http://"+r.Host, http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, text)
	}))
	defer src.Close()
	dir := t.TempDir()
	e := New(Paths{Base: dir, Config: filepath.Join(dir, "config.json"), DNSMasq: filepath.Join(dir, "dnsmasq")}, &system.Recorder{})
	e.listRT = src.Client().Transport
	c := config.Default()
	c.MITMLists = []config.MITMList{{Name: "L", Source: src.URL, Lines: []string{"a.example"}}, {Name: "Same", Source: src.URL, Lines: []string{"a.example"}}, {Name: "Own", Lines: []string{"b.example"}}}
	if err := config.Save(e.P.Config, c); err != nil {
		t.Fatal(err)
	}
	if err := e.Load(); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	list := func() config.MITMList { l, _ := e.Config().MITMList("L"); return l }

	e.lookAtMITMLists(now)
	if asked != 0 {
		t.Error("asked while the experiment is off")
	}
	c = e.Config()
	c.Experiments = map[string]config.FlagScope{config.FlagMITM: {Router: true}}
	if err := e.SetConfig(c); err != nil {
		t.Fatal(err)
	}
	e.lookAtMITMLists(now)
	if asked != 2 || list().Waiting != nil { // two lists of one address

		t.Errorf("asked %d, %+v", asked, list())
	}
	text = "a.example\nnew.example\n"
	e.lookAtMITMLists(now.Add(time.Hour))
	if asked != 2 {
		t.Error("asked again within the day")
	}
	e.lookAtMITMLists(now.Add(24 * time.Hour))
	if l := list(); asked != 4 || l.Waiting == nil || !slices.Equal(l.Lines, []string{"a.example"}) {
		t.Fatalf("asked %d, %+v", asked, l)
	}

	// A failure changes nothing, and is tried again soon, then less often.
	text = ""
	for i, h := range []int{48, 49, 50, 51} {
		e.lookAtMITMLists(now.Add(time.Duration(h) * time.Hour))
		if want := []int{6, 8, 8, 10}[i]; asked != want {
			t.Errorf("%d h: asked %d times, want %d", h, asked, want)
		}
	}
	if _, err := e.LookAtMITMList(context.Background(), "L"); err == nil || !strings.Contains(err.Error(), "https://") {
		t.Errorf("a redirect to http: %v", err)
	}
	if list().Waiting == nil {
		t.Error("what waited is gone")
	}
	text = "<html>"
	if _, err := e.LookAtMITMList(context.Background(), "L"); err == nil {
		t.Error("a web page was taken")
	}
}
