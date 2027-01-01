package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/extension/ask"
	"github.com/irisariuan/snake-core/shared/parsed"
	"github.com/irisariuan/snake-core/shared/tryrule"
	"github.com/irisariuan/snake-hiss/sitelist"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/inspect"
)

// tryBody is how much of a body rules are tried on: a router has little memory.
const tryBody = 256 << 10

// tryRoutes make rules from requests that the live viewer kept, try rules on
// them and say what rules changed. Nothing is sent, saved or counted.
func (s *Server) tryRoutes(mux *http.ServeMux) {
	read := func(w http.ResponseWriter, r *http.Request, into any) bool {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, againMax)).Decode(into); err != nil {
			writeErr(w, 400, err)
			return false
		}
		return true
	}
	// policy: the one whose list of sites counted for the request (0: the
	// list for no policy), content: the one whose content rules did (0: no
	// policy's). Neither is there when it is not known.
	mux.HandleFunc("GET /api/mitm/live/{id}/took", func(w http.ResponseWriter, r *http.Request) {
		if policy, content, ok := s.E.TookRequest(pathID(r)); ok {
			writeJSON(w, map[string]int{"policy": policy, "content": content})
			return
		}
		writeJSON(w, struct{}{})
	})
	mux.HandleFunc("POST /api/mitm/rule", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			ID   uint64        `json:"id"`
			Make sitelist.Make `json:"make"`
		}
		if !read(w, r, &q) {
			return
		}
		m, err := tryrule.Make(s.E.Hub(), q.ID, q.Make)
		if err != nil {
			badRequest(w, err)
			return
		}
		writeJSON(w, m)
	})
	// The line of a fake answer that a person wrote.
	mux.HandleFunc("POST /api/mitm/fake", func(w http.ResponseWriter, r *http.Request) {
		var f sitelist.Fake
		if !read(w, r, &f) {
			return
		}
		line, err := f.Line()
		if err != nil {
			writeJSON(w, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, map[string]string{"line": line})
	})
	var one sync.Mutex // each takes the memory of several bodies
	mux.HandleFunc("POST /api/mitm/try", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			ID      uint64               `json:"id"`
			Lines   []string             `json:"lines"`
			Content []config.ContentRule `json:"content"`
			// Of are the rules and rule lists of the policy they are of: "*"
			// stands for its sites. Without it "*" is every site.
			Of *struct {
				Domains []string `json:"domains"`
				Lists   []string `json:"lists"`
			} `json:"of"`
		}
		if !read(w, r, &q) {
			return
		}
		if config.IsHiss(q.Lines) { // each has its place in the answer
			q.Lines = strings.Split(strings.Join(q.Lines, "\n"), "\n")
		}
		if len(q.Lines) > sitelist.Max || len(q.Content) > config.MaxContentRules {
			writeErr(w, 400, errors.New("these are too many rules"))
			return
		}
		o := tryrule.Options{Lines: q.Lines, Count: len(q.Content), Most: tryBody}
		if config.IsHiss(q.Lines) {
			o.Extensions = ask.Names(s.E.ExtensionCodes())
			if errs := config.CheckTab(q.Lines, o.Extensions); len(errs) > 0 {
				writeErr(w, 400, errs[0])
				return
			}
			if ev, ok := s.E.Hub().Event(q.ID); ok {
				o.Call = s.E.WouldTell(ev.Client, ev.Host)
			}
		} else if q.Of != nil && sitelist.HasNamed(q.Lines) {
			o.Sites = append([]string{}, s.E.Config().NamedSites(config.Policy{Domains: q.Of.Domains, Lists: q.Of.Lists})...)
		}
		if set := inspect.Compile(0, "", q.Content); set != nil {
			o.Content = set.Rules
		}
		one.Lock()
		res, err := func() (tryrule.Result, error) {
			defer one.Unlock()
			if err := r.Context().Err(); err != nil {
				return tryrule.Result{}, err // the page asked for another meanwhile
			}
			if q.Of != nil && config.IsHiss(q.Lines) {
				var err error
				if o.Rules, err = s.E.Config().HissSet(config.Policy{Domains: q.Of.Domains, Lists: q.Of.Lists}); err != nil {
					return tryrule.Result{}, err
				}
			}
			return tryrule.Try(s.E.Hub(), q.ID, o)
		}()
		if err != nil {
			badRequest(w, err)
			return
		}
		// limit: why the list cannot be saved, though each line can be read.
		out := struct {
			tryrule.Result
			Limit string `json:"limit,omitempty"`
		}{Result: res}
		var n sitelist.Limits
		for i, l := range q.Lines {
			if config.IsHiss(q.Lines) {
				break // checked above
			}
			if _, err := n.Read(l); err != nil && res.Lines[i].State != tryrule.Wrong {
				out.Limit = err.Error()
				break
			}
		}
		writeJSON(w, out)
	})
	mux.HandleFunc("GET /api/mitm/live/{id}/changes", func(w http.ResponseWriter, r *http.Request) {
		h := s.E.Hub()
		h.Flush(time.Second)
		ev, ok := h.Event(pathID(r))
		if !ok {
			badRequest(w, inspect.ErrGone)
			return
		}
		writeJSON(w, map[string]any{"changes": append([]parsed.Change{}, parsed.Changes(ev)...)})
	})
}
