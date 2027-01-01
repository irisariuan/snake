package api

import (
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/shared/extension/ask"
	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/interception"
	"github.com/irisariuan/snake-hiss/rulefile"
	"github.com/irisariuan/snake-hiss/ruleset"
	"github.com/irisariuan/snake/internal/config"
)

// oneText is what the editor shows of a text in version 2.1, which has the rules for
// connections and the MITM rules.
type oneText struct {
	newer    bool
	mitm     int // how many MITM rules it has
	errs     []config.RuleError
	warnings []rulefile.Issue
	notes    []rulefile.Issue
	lists    []config.ListMITM // the policy's rule lists that have MITM rules too
}

// oneText tells of req.Text. errs is what is known to be wrong with it.
func (s *Server) oneText(req parseReq, errs []config.RuleError) oneText {
	out := oneText{newer: true, errs: errs, notes: []rulefile.Issue{}, lists: []config.ListMITM{}}
	have := ask.Names(s.E.ExtensionCodes())
	for _, e := range config.CheckTab(strings.Split(req.Text, "\n"), have) {
		if !slices.Contains(out.errs, e) {
			out.errs = append(out.errs, e)
		}
	}
	if !req.List {
		out.lists = append(out.lists, s.E.Config().ListsWithMITM(config.Policy{Domains: strings.Split(req.Text, "\n"), Lists: req.Lists})...)
	}
	if len(out.errs) > 0 {
		return out
	}
	rules, _ := ruleset.CompileHiss(req.Text, nil)
	tab, _ := interception.CompileWith([]string{req.Text}, nil, have)
	line := func(pos int) int { return 1 + strings.Count(req.Text[:pos], "\n") }
	names := s.E.ExtensionNames()
	for _, r := range tab.Set().Rules {
		out.mitm++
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
