package api

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/follow"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/engine"
	"github.com/irisariuan/snake/internal/system"
)

const phoneMAC = "aa:bb:cc:00:00:01"

// followRouter is a router with one policy for everybody and one for the
// phone.
type followRouter struct {
	*testing.T
	s    *Server
	open http.Handler // without a token
	page http.Handler
	pub  string
}

func newFollowRouter(t *testing.T) *followRouter {
	t.Helper()
	was := neighborMAC
	neighborMAC = func(a netip.Addr) string {
		if a.String() == "192.168.50.23" {
			return phoneMAC
		}
		return ""
	}
	t.Cleanup(func() { neighborMAC = was })
	dir := t.TempDir()
	c := config.Default()
	leak := config.Leak{IPv6: "off", WebRTC: "off"}
	c.Policies = []config.Policy{
		{Name: "All", Enabled: true, Tunnels: []string{"wgc1"}, Domains: []string{"site.example"}, Leak: leak},
		{Name: "Phone", Enabled: true, Tunnels: []string{"wgc1"}, Devices: []string{phoneMAC}, Leak: leak},
	}
	c.Normalize()
	if err := config.Save(filepath.Join(dir, "config.json"), c); err != nil {
		t.Fatal(err)
	}
	e := engine.New(engine.DefaultPaths(dir), &system.Recorder{})
	e.DryRun = true
	if err := e.Load(); err != nil {
		t.Fatal(err)
	}
	e.DetectCaps()
	_, key, _ := ed25519.GenerateKey(nil)
	s := &Server{E: e, Token: strings.Repeat("t", 48), ClientKey: key, FollowersPath: filepath.Join(dir, "followers.json")}
	return &followRouter{t, s, s.routes(true), s.routes(false), base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
}

func (r *followRouter) send(h http.Handler, method, path, body, from string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = from + ":51000"
	req.Host = "192.168.50.1:8444"
	req.Header.Set("X-Snake-Client", "1")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

// owner does what the owner does on the router's page.
func (r *followRouter) owner(do, device string) followersView {
	r.Helper()
	b, _ := json.Marshal(map[string]string{"device": device, "do": do})
	rr := r.send(r.page, "POST", "/api/followers", string(b), "192.168.50.2")
	if rr.Code != 200 {
		r.Fatalf("%s: %d %s", do, rr.Code, rr.Body)
	}
	return r.view()
}

func (r *followRouter) view() (v followersView) {
	r.Helper()
	rr := r.send(r.page, "GET", "/api/followers", "", "192.168.50.2")
	if err := json.Unmarshal(rr.Body.Bytes(), &v); err != nil || rr.Code != 200 {
		r.Fatalf("followers: %d %v", rr.Code, err)
	}
	return v
}

type phone struct {
	r    *followRouter
	key  ed25519.PrivateKey
	name string
	from string
	last string // the last request
	mem  follow.Memory
}

func (r *followRouter) phone(name, from string) *phone {
	_, key, _ := ed25519.GenerateKey(nil)
	return &phone{r: r, key: key, name: name, from: from}
}

func (p *phone) id() string {
	return base64.StdEncoding.EncodeToString(p.key.Public().(ed25519.PublicKey))
}

// ask asks, and once more when the router says so.
func (p *phone) ask(rev, turn string, ed *follow.Edit) (string, *follow.Answer) {
	p.r.Helper()
	st, a := p.once(rev, turn, ed)
	if st == follow.Again {
		st, a = p.once(rev, turn, ed)
	}
	return st, a
}

func (p *phone) once(rev, turn string, ed *follow.Edit) (string, *follow.Answer) {
	p.r.Helper()
	q, open, err := follow.Ask(p.key, p.r.pub, p.name, p.mem, rev, turn, ed)
	if err != nil {
		p.r.Fatal(err)
	}
	p.mem = q.Memory()
	b, _ := json.Marshal(q)
	p.last = string(b)
	rep := p.r.post(p.last, p.from)
	a, err := open(rep)
	if err != nil {
		p.r.Fatal(err)
	}
	if rep.State == follow.Again {
		p.mem = rep.Memory
	}
	return rep.State, a
}

func (r *followRouter) post(body, from string) (rep follow.Reply) {
	r.Helper()
	rr := r.send(r.open, "POST", follow.Path, body, from)
	if rr.Code != 200 {
		r.Fatalf("ask: %d %s", rr.Code, rr.Body)
	}
	if strings.Contains(rr.Body.String(), "site.example") {
		r.Error("the answer can be read on the way")
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &rep); err != nil {
		r.Fatal(err)
	}
	return rep
}

// A device waits until the owner allows it, then gets the policies for it,
// at home and away, until it is taken off the list.
func TestFollowFlow(t *testing.T) {
	r := newFollowRouter(t)
	p := r.phone("My phone", "192.168.50.23")
	if st, _ := p.ask("", "", nil); st != follow.Waiting {
		t.Fatalf("first: %s", st)
	}
	p.ask("", "", nil)
	waiting := p.last
	v := r.view()
	if len(v.Waiting) != 1 || len(v.Followers) != 0 || v.Waiting[0].Name != "My phone" || v.Waiting[0].Code != follow.Code(p.id()) {
		t.Fatalf("view: %+v", v)
	}
	if v = r.owner("allow", p.id()); len(v.Waiting) != 0 || len(v.Followers) != 1 || v.Followers[0].MayEdit {
		t.Fatalf("allowed: %+v", v)
	}
	// What was recorded, while it waited or later, is not taken again, from
	// wherever it comes.
	again := func(when, body string) {
		t.Helper()
		if rep := r.post(body, "192.168.50.66"); rep.State != follow.Again {
			t.Errorf("sent again %s: %s", when, rep.State)
		}
		r.s.followers.mu.Lock()
		defer r.s.followers.mu.Unlock()
		if f := r.s.followers.list; len(f) != 1 || f[0].MAC != phoneMAC {
			t.Errorf("sent again %s: %+v", when, f)
		}
	}
	again("once allowed", waiting)
	st, a := p.ask("", "", nil)
	if st != follow.OK || a.Policies == nil || len(a.Policies.Policies) != 2 || a.Policies.MayEdit || a.Turn != "" {
		t.Fatalf("allowed: %s %+v", st, a)
	}
	if _, b := p.ask(a.Rev, "", nil); b.Policies != nil || b.Rev != a.Rev {
		t.Errorf("nothing new: %+v", b)
	}
	// It keeps the name it was allowed by, and its address is not written
	// each time it changes.
	file, _ := os.ReadFile(r.s.FollowersPath)
	p.name = "Work laptop"
	p.ask(a.Rev, "", nil)
	p.from = "10.6.0.9"
	p.ask(a.Rev, "", nil)
	if now, _ := os.ReadFile(r.s.FollowersPath); string(now) != string(file) || r.view().Followers[0].Name != "My phone" {
		t.Errorf("file: %s", now)
	}
	// From outside, where its MAC address is not seen, it is the same device.
	p.from = "10.6.0.2"
	if _, b := p.ask(a.Rev, "", nil); b.Rev != a.Rev {
		t.Errorf("away: other policies: %+v", b.Policies)
	}
	again("at once", p.last)
	// Allowed over a restart; the file is for the daemon alone.
	next := &Server{E: r.s.E, Token: r.s.Token, ClientKey: r.s.ClientKey, FollowersPath: r.s.FollowersPath}
	if fi, err := os.Stat(r.s.FollowersPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("file: %v %v", fi, err)
	}
	r.s, r.open, r.page = next, next.routes(true), next.routes(false)
	r.view() // reads the file
	again("after a restart", p.last)
	// A device that forgot everything but its key is told.
	p.mem = follow.Memory{}
	if st, _ := p.ask("", "", nil); st != follow.OK {
		t.Errorf("after a restart: %s", st)
	}
	r.owner("remove", p.id())
	if st, a := p.ask("", "", nil); st != follow.Refused || a != nil {
		t.Errorf("removed: %s %+v", st, a)
	}
	if v := r.view(); len(v.Waiting)+len(v.Followers) != 0 {
		t.Errorf("a removed device shows up again: %+v", v)
	}
}

// Only a device the owner ticked changes a policy, once for each turn.
func TestFollowEdit(t *testing.T) {
	r := newFollowRouter(t)
	p := r.phone("My phone", "192.168.50.23")
	p.ask("", "", nil)
	r.owner("allow", p.id())
	r.owner("edit", p.id())
	_, a := p.ask("", "", nil)
	if a.Turn == "" || !a.Policies.MayEdit {
		t.Fatalf("no turn: %+v", a)
	}
	base := a.Policies.Policies[0]
	change := func(site string) *follow.Edit {
		n := base
		n.Domains = []string{site}
		return &follow.Edit{Base: base, New: n}
	}
	site := func() string { return r.s.E.Config().Policies[0].Domains[0] }
	_, b := p.ask(a.Rev, a.Turn, change("new.example"))
	if b.Problem != "" || b.Rev == a.Rev || b.Policies == nil || b.Policies.Policies[0].Domains[0] != "new.example" || site() != "new.example" {
		t.Fatalf("change: %+v, router has %s", b, site())
	}
	if b.Turn == a.Turn {
		t.Error("the turn can be used twice")
	}
	base = b.Policies.Policies[0]
	if _, c := p.ask(b.Rev, a.Turn, change("old.example")); c.Problem == "" || site() != "new.example" {
		t.Errorf("a used turn: %+v, router has %s", c, site())
	}
	_, b = p.ask("", "", nil)
	r.owner("read", p.id())
	if _, c := p.ask("", b.Turn, change("not.example")); !strings.Contains(c.Problem, "may not change") || c.Turn != "" || c.Policies.MayEdit || site() != "new.example" {
		t.Errorf("not allowed any more: %+v, router has %s", c, site())
	}
}

// Nobody fills the owner's page or the router's memory.
func TestFollowLimits(t *testing.T) {
	r := newFollowRouter(t)
	stay := r.phone("First", "192.168.50.90")
	stay.ask("", "", nil)
	first, session := stay.last, r.s.followers.session
	for i := range 3 {
		r.phone("Phone "+string(rune('A'+i)), "192.168.50.23").ask("", "", nil)
	}
	if v := r.view(); len(v.Waiting) != 2 || v.Waiting[1].Name != "Phone C" {
		t.Errorf("one address: %+v", v.Waiting)
	}
	// Many addresses of one network card are one device.
	for i := range 2 * askersMax {
		r.phone("Phone", fmt.Sprintf("[2001:db8::%x]", i+1)).ask("", "", nil)
	}
	if v := r.view(); len(v.Waiting) != 3 {
		t.Errorf("one network: %d wait", len(v.Waiting))
	}
	for i := range askersMax - 3 {
		r.phone("Phone", fmt.Sprint("192.168.50.", 100+i)).ask("", "", nil)
	}
	// Full: a new one does not take another's place.
	late := r.phone("Late", "192.168.50.200")
	late.mem.Session = r.s.followers.session
	q, _, _ := follow.Ask(late.key, r.pub, "Late", late.mem, "", "", nil)
	b, _ := json.Marshal(q)
	if rr := r.send(r.open, "POST", follow.Path, string(b), late.from); rr.Code != 503 || !strings.Contains(rr.Body.String(), "too many devices ask") {
		t.Errorf("full: %d %s", rr.Code, rr.Body)
	}
	if v := r.view(); len(v.Waiting) != askersMax || v.Waiting[0].Name != "First" {
		t.Errorf("full: %+v", v.Waiting)
	}
	if v, _ := r.s.followers.view(r.s.FollowersPath, time.Now().Add(askerKeep+time.Minute)); len(v.Waiting) != 0 {
		t.Errorf("gone devices are shown: %+v", v.Waiting)
	}
	// Those that come and go do not disturb the others, and what a device
	// sent before it left the list does not count again.
	other := r.phone("Other", "192.168.50.90")
	other.ask("", "", nil)
	if rep := r.post(first, "192.168.50.91"); rep.State != follow.Again || r.s.followers.session != session {
		t.Errorf("a device that left: %+v", rep)
	}
	if rr := r.send(r.open, "POST", follow.Path, `{"name":"`+strings.Repeat("x", followSmall)+`"}`, "192.168.50.23"); rr.Code != 400 || !strings.Contains(rr.Body.String(), "too large") {
		t.Errorf("large: %d %s", rr.Code, rr.Body)
	}
	if rr := r.send(r.open, "GET", "/api/followers", "", "192.168.50.23"); rr.Code != 401 {
		t.Errorf("the list without a token: %d", rr.Code)
	}
	req := httptest.NewRequest("POST", follow.Path, strings.NewReader("{}"))
	req.Host = "evil.example"
	req.Header.Set("X-Snake-Client", "1")
	rr := httptest.NewRecorder()
	if r.open.ServeHTTP(rr, req); rr.Code != 403 {
		t.Errorf("by a name: %d", rr.Code)
	}
	r.owner("refuse", r.view().Waiting[0].Device)
	if v := r.view(); len(v.Waiting) != askersMax-1 {
		t.Errorf("refused: %d wait", len(v.Waiting))
	}
}

// A file that cannot be read for a moment is not written over.
func TestFollowersKeepUnreadableFile(t *testing.T) {
	r := newFollowRouter(t)
	saved := `[{"device":"abc","name":"Kept"}]`
	if err := os.WriteFile(r.s.FollowersPath, []byte(saved), 0o600); err != nil {
		t.Fatal(err)
	}
	was := readFollowers
	t.Cleanup(func() { readFollowers = was })
	readFollowers = func(string) ([]byte, error) { return nil, errors.New("input/output error") }
	if err := r.s.followers.decide(r.s.FollowersPath, "abc", "remove", time.Now()); err == nil {
		t.Error("removed from an unread list")
	}
	if b, _ := os.ReadFile(r.s.FollowersPath); string(b) != saved {
		t.Errorf("file: %s", b)
	}
	readFollowers = was
	r.s.followers.tried = time.Time{}
	if v := r.view(); len(v.Followers) != 1 || v.Followers[0].Name != "Kept" {
		t.Errorf("read later: %+v", v)
	}
}

// The page's save says which policies it was made from.
func TestPutConfigRevision(t *testing.T) {
	r := newFollowRouter(t)
	get := func() string {
		return r.send(r.page, "GET", "/api/config", "", "192.168.50.2").Body.String()
	}
	page := get()
	if !strings.Contains(page, `"revision"`) {
		t.Fatal("no revision")
	}
	if rr := r.send(r.page, "PUT", "/api/config", strings.Replace(page, "site.example", "a.example", 1), "192.168.50.2"); rr.Code != 200 || !strings.Contains(rr.Body.String(), `"revision"`) {
		t.Fatalf("save: %d %s", rr.Code, rr.Body)
	}
	old := strings.Replace(page, "{", `{"mitm":{"site_rules":["drop:a.example;text:a b"]},`, 1)
	if rr := r.send(r.page, "PUT", "/api/config", old, "192.168.50.2"); rr.Code != 400 || !strings.Contains(rr.Body.String(), "older version of this page") {
		t.Fatalf("lines of an older page: %d %s", rr.Code, rr.Body)
	}
	if rr := r.send(r.page, "PUT", "/api/config", page, "192.168.50.2"); rr.Code != 409 {
		t.Errorf("old page: %d %s", rr.Code, rr.Body)
	}
	// Saved but not applied: the page gets what is saved, and goes on.
	rec := r.s.E.R.(*system.Recorder)
	rec.Fail = map[string]bool{"ip": true}
	rr := r.send(r.page, "PUT", "/api/config", strings.Replace(get(), "a.example", "b.example", 1), "192.168.50.2")
	var failed struct {
		Error  string
		Config json.RawMessage
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &failed); err != nil || rr.Code != 400 || failed.Error == "" || !strings.Contains(string(failed.Config), "b.example") {
		t.Fatalf("not applied: %d %s", rr.Code, rr.Body)
	}
	rr = r.send(r.page, "PUT", "/api/lists/new?new=1", `{"text":"@name Other\nother.example\n"}`, "192.168.50.2")
	if b := rr.Body.String(); rr.Code != 400 || !strings.Contains(b, `"list":"Other"`) || !strings.Contains(b, `"before"`) {
		t.Errorf("list not applied: %d %s", rr.Code, b)
	}
	rec.Fail = nil
	if rr := r.send(r.page, "PUT", "/api/config", get(), "192.168.50.2"); rr.Code != 200 {
		t.Errorf("after that: %d %s", rr.Code, rr.Body)
	}
	// A new rule list alone does not make the page old.
	var before struct{ Revision string }
	_ = json.Unmarshal([]byte(get()), &before)
	rr = r.send(r.page, "PUT", "/api/lists/new?new=1", `{"text":"@name Video\nvideo.example\n"}`, "192.168.50.2")
	var list struct {
		Before string
		Config struct{ Revision string }
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &list); err != nil || rr.Code != 200 || list.Before != before.Revision || list.Config.Revision == list.Before || list.Config.Revision == "" {
		t.Errorf("list: %d %+v %v", rr.Code, list, err)
	}
}
