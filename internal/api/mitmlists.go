package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/engine"
)

// The lists of MITM lines that policies share. They are named in the body or
// the query, not in the path: a name can have any character.
func (s *Server) mitmListRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/mitm/lists/read", s.readMITMList)
	mux.HandleFunc("PUT /api/mitm/lists", s.putMITMList)
	mux.HandleFunc("DELETE /api/mitm/lists", s.deleteMITMList)
	mux.HandleFunc("POST /api/mitm/lists/look", s.lookAtMITMList)
	mux.HandleFunc("POST /api/mitm/lists/answer", s.answerMITMList)
	mux.HandleFunc("POST /api/mitm/needs", s.mitmNeeds)
}

func readBody(w http.ResponseWriter, r *http.Request, to any) bool {
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRuleFile)).Decode(to)
	if err != nil {
		writeErr(w, 400, err)
	}
	return err == nil
}

// mitmNeeds says which sites of a policy, maybe one that is not saved, need
// interception, and whether they are intercepted: [{rule, site, state}]. The
// lists that it names are the saved ones.
func (s *Server) mitmNeeds(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Policy struct {
			Domains   []string `json:"domains"`
			MITM      []string `json:"mitm"`
			MITMLists []string `json:"mitm_lists"`
			MITMAuto  bool     `json:"mitm_auto"`
			// Lists are its rule lists, and Agreed what of their MITM rules counts.
			Lists  []string `json:"lists"`
			Agreed []string `json:"mitm_agreed"`
		} `json:"policy"`
		On bool `json:"on"` // the experiment is, for this policy
	}
	if !readBody(w, r, &req) {
		return
	}
	s.needs.Lock() // its patterns are compiled
	defer s.needs.Unlock()
	if r.Context().Err() != nil {
		return // nobody waits for it any more
	}
	p := req.Policy
	sites, err := s.E.Config().MITMNeeds(config.Policy{Domains: p.Domains, MITM: p.MITM, MITMLists: p.MITMLists, MITMAuto: p.MITMAuto, Lists: p.Lists, ListMarks: p.Agreed}, req.On)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	writeJSON(w, sites)
}

// readMITMList reads a list from an address or a file's text. Nothing is saved:
// the person sees it first.
func (s *Server) readMITMList(w http.ResponseWriter, r *http.Request) {
	var req struct{ URL, Text string }
	if !readBody(w, r, &req) {
		return
	}
	if req.URL != "" {
		var err error
		if req.Text, err = s.E.FetchMITMList(r.Context(), req.URL); err != nil {
			writeErr(w, 400, err)
			return
		}
	}
	got, err := config.ReadMITMList(req.Text)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	writeJSON(w, map[string]any{"file": got.List, "left_out": got.LeftOut, "left_out_count": got.LeftOutCount})
}

// putMITMList saves a list that the page shows: old is the name it had, "" for a
// new one.
func (s *Server) putMITMList(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Old, Name, Description, Source, Text string
	}
	if !readBody(w, r, &req) {
		return
	}
	l := config.MITMList{Name: strings.TrimSpace(req.Name), Description: strings.TrimSpace(req.Description), Source: strings.TrimSpace(req.Source)}
	if l.Name == "" {
		writeErr(w, 400, errors.New("the list needs a name"))
		return
	}
	if l.Source != "" && !strings.HasPrefix(strings.ToLower(l.Source), "https://") {
		writeErr(w, 400, engine.ErrNotHTTPS)
		return
	}
	for line := range strings.SplitSeq(req.Text, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			l.Lines = append(l.Lines, line)
		}
	}
	s.changeMITMLists(w, r, func(c *config.Config) error { return errors.Join(c.SaveMITMList(l, req.Old), c.CheckMITMSize()) })
}

func (s *Server) deleteMITMList(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	s.changeMITMLists(w, r, func(c *config.Config) error { return c.DeleteMITMList(name) })
}

func (s *Server) answerMITMList(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name, Mark string
		Yes        bool
	}
	if !readBody(w, r, &req) {
		return
	}
	s.changeMITMLists(w, r, func(c *config.Config) error { return c.AnswerMITMList(req.Name, req.Mark, req.Yes) })
}

func (s *Server) lookAtMITMList(w http.ResponseWriter, r *http.Request) {
	var req struct{ Name string }
	if !readBody(w, r, &req) {
		return
	}
	got, err := s.E.LookAtMITMList(r.Context(), req.Name)
	more := map[string]any{"before": got.Before, "left_out_count": got.LeftOut}
	if err != nil {
		changeErr(w, r, err, got.Config, more)
		return
	}
	writeChanged(w, r, got.Config, more)
}

// changeMITMLists saves a change and answers like the other lists' calls.
func (s *Server) changeMITMLists(w http.ResponseWriter, r *http.Request, fn func(*config.Config) error) {
	more := map[string]any{}
	c, err := s.E.UpdateConfig(func(c *config.Config) error {
		more["before"] = engine.PoliciesRevision(c)
		return fn(c)
	})
	if err != nil {
		changeErr(w, r, err, c, more)
		return
	}
	writeChanged(w, r, c, more)
}
