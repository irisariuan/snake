package api

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	shared "github.com/irisariuan/snake-core/shared/config"

	"github.com/irisariuan/snake/internal/config"
)

func TestMITMNeeds(t *testing.T) {
	r := newFollowRouter(t)
	c := r.s.E.Config()
	c.MITMLists = append(c.MITMLists, config.MITMList{Name: "Not", Lines: []string{"!b.example"}})
	if err := r.s.E.SetConfig(c); err != nil {
		t.Fatal(err)
	}
	for body, want := range map[string]string{
		`{"on":true,"policy":{"domains":["x.example","redirect:a.example;to:new.example","redirect:b.example;to:new.example"],"mitm_lists":["Not"],"mitm_auto":true}}`: "a.example auto, b.example left_out, ",
		`{"policy":{"domains":["redirect:a.example;to:new.example"],"mitm_auto":true}}`:                                                                                "a.example off, ",
		`{"on":true,"policy":{"domains":["redirect:a.example;to:new.example","redirect:c.example;to:new.example"],"mitm":["c.example"]}}`:                              "a.example needed, c.example listed, ",
		`{"on":true,"policy":{}}`: "",
		`{"on":true,"policy":{"domains":["@rules 2","a.example -> redirect(new.example)"],"mitm":["@rules 2","!a.example"],"mitm_auto":true}}`: "a.example left_out, ",
		`{"on":true,"policy":{"mitm":["bad line"]}}`: "400",
	} {
		rr := r.send(r.page, "POST", "/api/mitm/needs", body, "192.168.50.2")
		var out []shared.NeedSite
		got := ""
		if rr.Code != 200 {
			got = fmt.Sprint(rr.Code)
		} else if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil || out == nil {
			t.Errorf("%s: %s", body, rr.Body)
		}
		for _, s := range out {
			got += s.Site + " " + s.State + ", "
		}
		if got != want {
			t.Errorf("%s: %q, want %q", body, got, want)
		}
	}
}

func TestMITMLists(t *testing.T) {
	r := newFollowRouter(t)
	call := func(want int, method, path, body string) map[string]any {
		t.Helper()
		rr := r.send(r.page, method, path+"?format=apps", body, "192.168.50.2")
		if strings.Contains(path, "?") {
			rr = r.send(r.page, method, path, body, "192.168.50.2")
		}
		var out map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil || rr.Code != want {
			t.Fatalf("%s %s: %d %s", method, path, rr.Code, rr.Body)
		}
		return out
	}
	got := call(200, "POST", "/api/mitm/lists/read", `{"text":"@name Näme/1\nsite.example\nbad line\n"}`)
	if got["left_out_count"] != 1.0 || got["file"].(map[string]any)["name"] != "Näme/1" {
		t.Errorf("read %v", got)
	}
	call(400, "POST", "/api/mitm/lists/read", `{"url":"http://x.example/list"}`)
	call(400, "PUT", "/api/mitm/lists", `{"name":" ","text":"a.example"}`)
	call(400, "PUT", "/api/mitm/lists", `{"name":"L","source":"http://x.example/l","text":"a.example"}`)
	call(400, "PUT", "/api/mitm/lists", `{"name":"L","text":"a.example\nbad line"}`)
	got = call(200, "PUT", "/api/mitm/lists", `{"name":"L/1","source":"https://x.example/l","text":"a.example\n\n # why\n"}`)
	if got["config"].(map[string]any)["mitm_lists"] == nil || got["before"] == "" {
		t.Errorf("saved %v", got)
	}
	call(400, "PUT", "/api/mitm/lists", `{"name":"L/1","text":"a.example"}`)

	// A page that was open while a new version was found saves without losing
	// it, and one from before the lists does not take them away.
	page := call(200, "GET", "/api/settings", "")
	c := r.s.E.Config()
	c.MITMLists[0].Offer([]string{"new.example"})
	if err := r.s.E.SetConfig(c); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(page)
	call(200, "PUT", "/api/settings", string(b))
	delete(page, "mitm_lists")
	b, _ = json.Marshal(page)
	call(200, "PUT", "/api/settings", string(b))
	l, _ := r.s.E.Config().MITMList("L/1")
	if l.Waiting == nil {
		t.Fatalf("%+v", l)
	}
	call(400, "POST", "/api/mitm/lists/answer", `{"name":"L/1","mark":"x","yes":true}`)
	call(200, "POST", "/api/mitm/lists/answer", `{"name":"L/1","mark":"`+shared.LinesMark([]string{"new.example"})+`","yes":true}`)
	if l, _ = r.s.E.Config().MITMList("L/1"); !slices.Equal(l.Lines, []string{"new.example"}) || l.Waiting != nil {
		t.Errorf("%+v", l)
	}
	call(200, "DELETE", "/api/mitm/lists?name=L%2F1&format=apps", "")
	if n := len(r.s.E.Config().MITMLists); n != 0 {
		t.Errorf("%d lists", n)
	}
}
