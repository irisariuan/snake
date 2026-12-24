package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/irisariuan/snake/internal/system"
)

// The page may ask for the configuration in the format of the Snake Apps, and
// then gets and sends it so everywhere.
func TestAppsFormat(t *testing.T) {
	r := newFollowRouter(t)
	call := func(method, path, body string) (int, string) {
		rr := r.send(r.page, method, path, body, "192.168.50.2")
		return rr.Code, rr.Body.String()
	}
	_, old := call("GET", "/api/config", "")
	_, page := call("GET", "/api/config?format=apps", "")
	if !strings.Contains(page, `"network":{`) || !strings.Contains(page, `"revision":"`) || strings.Contains(old, `"network":{`) {
		t.Fatalf("%s", page)
	}
	// Sent back as it is, nothing changes.
	if n, b := call("PUT", "/api/config?format=apps", page); n != 200 || b != page {
		t.Fatalf("%d %s\nwant %s", n, b, page)
	}
	if _, b := call("GET", "/api/config", ""); b != old {
		t.Errorf("changed to %s\nfrom %s", b, old)
	}
	if n, b := call("PUT", "/api/config?format=apps", strings.Replace(page, "site.example", "a.example", 1)); n != 200 || !strings.Contains(b, "a.example") {
		t.Fatalf("%d %s", n, b)
	}
	if n, b := call("PUT", "/api/config?format=apps", page); n != 409 {
		t.Errorf("old page: %d %s", n, b)
	}
	// The other format is refused, never read as an empty configuration.
	if n, b := call("PUT", "/api/config?format=apps", old); n != 400 {
		t.Errorf("the other format: %d %s", n, b)
	}
	// Every answer with a configuration, also of a change that was not applied.
	var got struct{ Config struct{ Network *struct{} } }
	n, b := call("PUT", "/api/lists/new?new=1&format=apps", `{"text":"@name Other\nother.example\n"}`)
	if err := json.Unmarshal([]byte(b), &got); err != nil || n != 200 || got.Config.Network == nil {
		t.Errorf("list: %d %s", n, b)
	}
	r.s.E.R.(*system.Recorder).Fail = map[string]bool{"ip": true}
	got.Config.Network = nil
	_, page = call("GET", "/api/config?format=apps", "")
	n, b = call("PUT", "/api/config?format=apps", strings.Replace(page, "a.example", "b.example", 1))
	if err := json.Unmarshal([]byte(b), &got); err != nil || n != 400 || got.Config.Network == nil || !strings.Contains(b, "b.example") {
		t.Errorf("not applied: %d %s", n, b)
	}
}
