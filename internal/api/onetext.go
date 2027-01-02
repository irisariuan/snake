package api

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/shared/extension/ask"
	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/interception"
	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake-hiss/rulefile"
	"github.com/irisariuan/snake-hiss/ruleset"
	"github.com/irisariuan/snake/internal/config"
)

// oneText is what the editor shows of a text in version 2.1, which has the rules for
// connections and the MITM rules.
type oneText struct {
	newer    bool
	mitm     int // how many of its MITM rules open sites
	errs     []config.RuleError
	warnings []rulefile.Issue
	notes    []rulefile.Issue
	test     *match.Result // what the MITM rules say of the name to test
}

// OfferNewer has the page offer version 2.1 of the rules. It is off until every Snake App
// has it too. Rules that are in version 2.1 are shown and used in any case.
var OfferNewer = false

// rulesState is what the page asks for besides the settings: whether version 2.1 is
// offered, and for which policies the MITM rules of a rule list wait for the person's yes.
func (s *Server) rulesState(w http.ResponseWriter, r *http.Request) {
	c := s.E.Config()
	type waits struct {
		List string `json:"list"`
		config.PolicyMITM
	}
	waiting := []waits{}
	for _, p := range c.Policies {
		for _, l := range c.ListsWithMITM(p) {
			if !l.Yes {
				waiting = append(waiting, waits{l.List, config.PolicyMITM{Policy: p.ID, Name: p.Name, Mark: l.Mark}})
			}
		}
	}
	writeJSON(w, map[string]any{"offer": OfferNewer, "waiting": waiting})
}

// showListMITM is a rule list as the person sees it before they say yes to its MITM rules.
// rules is how the marks of these begin (ListMITM.Mark).
func (s *Server) showListMITM(w http.ResponseWriter, r *http.Request) {
	l, ok := s.E.Config().List(r.PathValue("name"))
	rules := ""
	if ok {
		rules = config.ListMITMRules(l)
	}
	if rules == "" {
		writeErr(w, 404, errors.New("there is no such rule list with MITM rules any more"))
		return
	}
	text := strings.Join(l.Domains, "\n")
	writeJSON(w, map[string]any{"rules": rules, "lines": l.Domains, "colours": colours(text, false)})
}

// oneText tells of req.Text. errs is what is known to be wrong with it.
func (s *Server) oneText(req parseReq, errs []config.RuleError) oneText {
	out := oneText{newer: true, errs: errs, notes: []rulefile.Issue{}}
	have := ask.Names(s.E.ExtensionCodes())
	for _, e := range config.CheckTab(strings.Split(req.Text, "\n"), have) {
		if !slices.Contains(out.errs, e) {
			out.errs = append(out.errs, e)
		}
	}
	if len(out.errs) > 0 {
		return out
	}
	rules, _ := ruleset.CompileHiss(req.Text, nil)
	tab, _ := interception.CompileWith([]string{req.Text}, nil, have)
	if req.Name != "" {
		taken := rules.Set() // the sites that "*" stands for
		if !req.List {
			if set, err := s.E.Config().HissSet(config.Policy{Domains: strings.Split(req.Text, "\n"), Lists: req.Lists}); err == nil {
				taken = set
			}
		}
		named, _ := interception.CompileWith([]string{req.Text}, taken, have)
		res := testSite(req.Text, named, req.Name)
		out.test = &res
	}
	line := func(pos int) int { return 1 + strings.Count(req.Text[:pos], "\n") }
	names := s.E.ExtensionNames()
	for _, r := range tab.Set().Rules {
		if !r.Out { // one with ! opens nothing
			out.mitm++
		}
		for _, do := range r.Do {
			if do.Name != "run" {
				continue
			}
			if w := noExtension(do.Arg("extension").Text, names); w != "" {
				out.warnings = append(out.warnings, rulefile.Issue{Line: line(r.Pos), Text: oneLine(req.Text, r), Message: w})
			}
		}
	}
	for _, set := range []*hiss.Set{rules.Set(), tab.Set()} {
		for _, n := range set.Notes(req.Text) {
			i := rulefile.Issue{Line: line(n.Pos), Text: strings.Join(strings.Fields(req.Text[n.Pos:min(n.End, len(req.Text))]), " "), Message: n.Text}
			if !slices.Contains(out.notes, i) {
				out.notes = append(out.notes, i)
			}
		}
	}
	slices.SortStableFunc(out.notes, func(a, b rulefile.Issue) int { return a.Line - b.Line })
	return out
}
