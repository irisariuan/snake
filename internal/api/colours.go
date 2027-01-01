package api

import (
	"encoding/json"
	"net/http"

	"github.com/irisariuan/snake-core/shared/paint"
)

// codeColours says which letters of a code the page colours, and how:
//
//	POST /api/colours {"text","type"} -> {"format","parts":[{"start","len","kind"}]}
//
// The type is as in a Content-Type header. Nothing of the text is kept.
func codeColours(w http.ResponseWriter, r *http.Request) {
	var req struct{ Text, Type string }
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxExtension)).Decode(&req); err != nil {
		writeErr(w, 400, err)
		return
	}
	writeJSON(w, paint.Text(req.Type, req.Text))
}
