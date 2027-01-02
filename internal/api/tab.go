package api

import (
	"strings"

	"github.com/irisariuan/snake-core/shared/extension/ask"
	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/interception"
	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake-hiss/rulefile"
	"github.com/irisariuan/snake/internal/config"
)

// parseTab is parseSites for a policy's MITM tab in Hiss, with the test of a name.
func (s *Server) parseTab(req parseReq) map[string]any {
	kinds, warns := map[string]int{}, []rulefile.Issue{}
	out := map[string]any{"version": 2, "kinds": kinds, "warnings": warns, "colours": colours(req.Text, true)}
	if req.Old {
		out["errors"] = []rulefile.Issue{{Line: 1, Text: config.HissHead, Message: "lists of MITM rules are in version 1 of the rules: take @rules 2 out"}}
		return out
	}
	if req.Of == nil {
		out["errors"] = []rulefile.Issue{{Line: 1, Text: config.HissHead, Message: "the list for connections that no policy takes is in version 1 of the rules: take @rules 2 out"}}
		return out
	}
	have := ask.Names(s.E.ExtensionCodes())
	errs := config.CheckTab(strings.Split(req.Text, "\n"), have)
	out["errors"] = hissIssues(req.Text, errs)
	if len(errs) > 0 {
		return out
	}
	out["formatted"] = hiss.Format(req.Text)
	of := config.Policy{Domains: req.Of.Domains, Lists: req.Of.Lists}
	var taken *hiss.Set
	if req.Name != "" && strings.Contains(req.Text, "*") {
		taken, _ = s.E.Config().HissSet(of) // what is wrong with them is told where they are
	}
	d, _ := interception.CompileWith([]string{req.Text}, taken, have)
	names := s.E.ExtensionNames()
	for _, r := range d.Set().Rules {
		line := 1 + strings.Count(req.Text[:r.Pos], "\n")
		if r.Out {
			kinds["!"]++
		}
		for _, do := range r.Do {
			kinds[do.Name]++
			if do.Name != "run" {
				continue
			}
			if w := noExtension(do.Arg("extension").Text, names); w != "" {
				warns = append(warns, rulefile.Issue{Line: line, Text: oneLine(req.Text, r), Message: w})
			}
		}
	}
	out["warnings"] = warns
	if req.Name == "" {
		return out
	}
	out["result"] = testSite(req.Text, d, req.Name)
	return out
}

// testSite says which MITM rule of a text opens a site, or leaves it alone.
func testSite(text string, d *interception.Rules, name string) match.Result {
	at := interception.Conn{Site: match.Normalize(name)}
	first := func(leaves bool) string {
		for _, r := range d.Set().Rules {
			if r.Out == leaves && r.Covers(at.Site) {
				return oneLine(text, r)
			}
		}
		return ""
	}
	switch {
	case d.Excludes(at):
		return match.Result{Excluded: first(true)}
	case d.Opens(at):
		return match.Result{Matched: true, Name: at.Site, Rule: first(false)}
	}
	return match.Result{}
}

// oneLine is a rule as it was written, on one line.
func oneLine(text string, r *hiss.Rule) string {
	return strings.Join(strings.Fields(text[r.Pos:min(r.End, len(text))]), " ")
}
