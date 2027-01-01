package api

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCodeColours(t *testing.T) {
	for _, c := range []struct {
		body string
		code int
		want string
	}{
		{`{"text":"let é = 1","type":"text/javascript"}`, 200, `{"start":8,"len":1,"kind":"number"}`},
		{`{"text":"words","type":"text/plain"}`, 200, `"format":""`},
		{`{"text":`, 400, "error"},
		{`{"text":"` + strings.Repeat("a", maxExtension) + `"}`, 400, "error"},
	} {
		w := httptest.NewRecorder()
		codeColours(w, httptest.NewRequest("POST", "/api/colours", strings.NewReader(c.body)))
		if w.Code != c.code || !strings.Contains(w.Body.String(), c.want) {
			t.Errorf("%.40s: %d %s", c.body, w.Code, w.Body)
		}
	}
}
