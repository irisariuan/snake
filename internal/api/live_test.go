package api

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/engine"
	"github.com/irisariuan/snake/internal/inspect"
	"github.com/irisariuan/snake/internal/system"
)

// The live viewer's stream: the kept requests, then each change, until the
// page closes.
func TestLiveStream(t *testing.T) {
	if !engine.Available(config.FlagMITM) {
		t.Skip("a version without interception")
	}
	e := engine.New(engine.DefaultPaths(t.TempDir()), &system.Recorder{})
	tok := strings.Repeat("t", 48)
	srv := httptest.NewServer((&Server{E: e, Token: tok}).routes(true))
	defer srv.Close()
	e.Hub().Remote(inspect.Event{ID: 1, Client: "192.168.50.9", Path: "/before"})

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+"/api/mitm/live", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if ct := res.Header.Get("Content-Type"); res.StatusCode != 200 || ct != "text/event-stream" {
		t.Fatalf("%s, %q", res.Status, ct)
	}
	lines := bufio.NewScanner(res.Body)
	next := func() (ev inspect.Event) {
		t.Helper()
		for lines.Scan() {
			if b, ok := strings.CutPrefix(lines.Text(), "data: "); ok {
				if err := json.Unmarshal([]byte(b), &ev); err != nil {
					t.Fatal(err)
				}
				return ev
			}
		}
		t.Fatalf("the stream ended: %v", lines.Err())
		return
	}
	first := next()
	if first.Path != "/before" || first.Client != "192.168.50.9" || first.Done || !e.Hub().Watching() {
		t.Errorf("%+v", first)
	}
	e.Hub().Remote(inspect.Event{ID: 1, Path: "/before", Done: true})
	if ev := next(); ev.ID != first.ID || !ev.Done {
		t.Errorf("%+v", ev)
	}
	// Protobuf comes as a text.
	e.Hub().SetContent(true)
	e.Hub().Remote(inspect.Event{ID: 2, Path: "/buf", HasContent: true, ReqHeaders: []string{"content-type: application/protobuf"}, ReqData: []byte("\x08\x01"),
		RespHeaders: []string{"content-type: application/grpc"}, RespData: []byte("\x00\x00\x00\x00\x04\x0a\x02hi")})
	if ev := next(); ev.ReqBody != "1: 1" || ev.RespBody != `1: "hi"` || ev.ReqData != nil || ev.RespData != nil {
		t.Errorf("%+v", ev)
	}
	cancel()
	for end := time.Now().Add(5 * time.Second); e.Hub().Viewers() != 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the viewer stays after the page closed")
		}
	}
}

// What the page does with requests: only with the token, and what cannot be
// done says why.
func TestAgainRoutes(t *testing.T) {
	if !engine.Available(config.FlagMITM) {
		t.Skip("a version without interception")
	}
	e := engine.New(engine.DefaultPaths(t.TempDir()), &system.Recorder{})
	h := (&Server{E: e, Token: strings.Repeat("t", 48)}).routes(true)
	do := func(method, path, body string, token bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if token {
			r.Header.Set("Authorization", "Bearer "+strings.Repeat("t", 48))
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	want := func(method, path, body string, code int, text string) {
		t.Helper()
		if w := do(method, path, body, false); w.Code != 401 {
			t.Errorf("%s %s without the token: %d", method, path, w.Code)
		}
		if w := do(method, path, body, true); w.Code != code || !strings.Contains(w.Body.String(), text) {
			t.Errorf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
	}
	want("PUT", "/api/mitm/live/hold", `{"sites":["example.com"]}`, 400, "first") // no contents are kept
	want("GET", "/api/mitm/har", "", 404, "no longer kept")
	e.Hub().SetContent(true)
	sub := e.Hub().Subscribe()
	defer sub.Close()
	want("PUT", "/api/mitm/live/hold", `{"sites":["example.com"]}`, 200, `{"hold":["example.com"],"hold_what":""}`)
	want("PUT", "/api/mitm/live/hold", `{"sites":["example.com"],"what":"both"}`, 200, `"hold_what":"both"`)
	want("PUT", "/api/mitm/live/hold", `{"sites":["example.com"],"what":"x"}`, 400, "can be paused")
	want("PUT", "/api/mitm/live/hold", `{"sites":["drop:example.com"]}`, 400, "is a rule")
	want("PUT", "/api/mitm/live/hold", `{"sites":[]}`, 200, `{"hold":[],`)
	want("POST", "/api/mitm/live/5/go", `{}`, 400, "no longer waiting")
	want("POST", "/api/mitm/live/5/answer", `{}`, 400, "this answer is no longer waiting")
	want("GET", "/api/mitm/live/5/answer", "", 400, "this answer is no longer waiting")
	want("GET", "/api/mitm/live/5/request", "", 404, "no longer kept")
	e.Hub().Remote(inspect.Event{ID: 5, Client: "192.168.50.9", Host: "example.com", Method: "GET", Path: "/a", Proto: "h2", HasContent: true, ReqHeaders: []string{"cookie: a=b"}, Done: true})
	id := strconv.FormatUint(e.Hub().Has(nil)[0], 10)
	want("GET", "/api/mitm/live/"+id+"/request", "", 200, `"url":"https://example.com/a"`)
	want("GET", "/api/mitm/live/"+id+"/curl", "", 200, "curl ")
	want("POST", "/api/mitm/rule", `{"id":5000,"make":{"do":"block"}}`, 404, "no longer kept")
	want("POST", "/api/mitm/rule", `{"id":`+id+`,"make":{"do":"block","method":"GET"}}`, 200, `{"line":"drop[method=GET]:example.com/a"}`)
	want("GET", "/api/mitm/live/"+id+"/took", "", 200, `{"content":0,"policy":0}`) // a helper's: it has no other list
	want("GET", "/api/mitm/live/5000/took", "", 200, `{}`)
	want("POST", "/api/mitm/rule", `{"id":`+id+`,"make":{"do":"change","what":"text","in":"download","remove":true}}`, 200, `"error":"write the text to look for"`)
	want("POST", "/api/mitm/rule", `{"id":`+id+`,"make":{"do":"fake"}}`, 200, `"fake":{"site":"example.com/a"`)
	want("POST", "/api/mitm/fake", `{"site":"example.com/a","status":404,"body":"no \"x\""}`, 200, `{"line":"fake[status=404]:example.com/a;body:`)
	want("POST", "/api/mitm/fake", `{"site":"example.com/a","status":200,"headers":[{"name":"a b","value":"c"}]}`, 200, `{"error":`)
	want("POST", "/api/mitm/try", `{"id":`+id+`,"lines":["header:example.com;set:\"x-a: 1\"","drop:example.org","drop["],"content":[{"direction":"upload","where":"headers","pattern":"a=b","action":"route"},{"disabled":true,"direction":"upload","where":"url","pattern":"a","action":"block"}]}`,
		200, `"lines":[{"state":"matched","count":1},{"state":"other"},{"state":"wrong"`)
	// All rules of a policy in version 2.1: each line has its place in the answer.
	want("POST", "/api/mitm/try", `{"id":`+id+`,"lines":["@rules 2.1","example.com","@place mitm {","  example.com/a -> drop","}"],"of":{"domains":["@rules 2.1","example.com","@place mitm {","  example.com/a -> drop","}"]}}`,
		200, `"lines":[{"state":"blank"},{"state":"other"},{"state":"other"},{"state":"matched","count":1}`)
	want("POST", "/api/mitm/try", `{"id":`+id+`,"content":[`+strings.Repeat(`{},`, 64)+`{}]}`, 400, "too many rules")
	want("POST", "/api/mitm/try", `{"id":`+id+`,"lines":[`+strings.Repeat(`"drop:a.example",`, 64)+`"drop:b.example"]}`, 200, `"limit":"more than 64 rules that do something`)
	want("GET", "/api/mitm/live/"+id+"/changes", "", 200, `{"changes":[]}`)
	want("GET", "/api/mitm/live/5000/changes", "", 404, "no longer kept")
	want("POST", "/api/mitm/send", `{"method":"GET","url":"https://example.com/a","from":`+id+`}`, 400, "")
	want("GET", "/api/mitm/har?id=x", "", 400, "number")
	want("GET", "/api/mitm/har?id="+id, "", 200, `"creator"`)
	if a, b := do("GET", "/api/mitm/har", "", true).Body.String(), do("GET", "/api/mitm/har?logins=1", "", true).Body.String(); strings.Contains(a, "a=b") || !strings.Contains(b, "a=b") {
		t.Errorf("logins:\n%s\n%s", a, b)
	}
}
