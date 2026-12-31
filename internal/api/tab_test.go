package api

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseTab(t *testing.T) {
	r := newFollowRouter(t)
	for _, x := range [][2]string{
		{`{"sites":true,"text":"@rules 2\na.example -> record,drop\n!b.a.example","of":{},"name":"x.a.example"}`, `"rule":"a.example -> record,drop"`},
		{`{"sites":true,"text":"@rules 2\na.example\n!b.a.example","of":{},"name":"b.a.example"}`, `"excluded":"!b.a.example"`},
		{`{"sites":true,"text":"@rules 2\n* -> record","of":{"domains":["@rules 2","c.example"]},"name":"c.example"}`, `"rule":"* -> record"`},
		{`{"sites":true,"text":"@rules 2\na.example -> run('None')","of":{}}`, `"line":2,"text":"a.example -> run('None')","message":"there is no extension`},
		{`{"sites":true,"text":"@rules 2\na.example\napp('x') -> drop","of":{}}`, `"line":3,`},
		{`{"sites":true,"text":"@rules 2\na.example"}`, "take @rules 2 out"},
	} {
		rr := r.send(r.page, "POST", "/api/rulefile/parse", x[0], "192.168.50.2")
		if !json.Valid(rr.Body.Bytes()) || !strings.Contains(strings.ReplaceAll(rr.Body.String(), `\u003e`, ">"), x[1]) {
			t.Errorf("%s: %s", x[0], rr.Body)
		}
	}
}

func TestWrongDropFinds(t *testing.T) {
	for text, want := range map[string]bool{"dropdown->x": false, "a -> drop(": true, "a -> set($x, 1), drop b": true, "a -> route": false} {
		if hissDrop.MatchString(text) != want {
			t.Errorf("%s: want %v", text, want)
		}
	}
}
