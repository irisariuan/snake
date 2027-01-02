package api

import (
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	shared "github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/extension/ask"
	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/convert"
	"github.com/irisariuan/snake-hiss/rulefile"
	"github.com/irisariuan/snake-hiss/suggest"
	"github.com/irisariuan/snake/internal/config"
)

// What the page's editors get for rules in version 2 (Hiss). It all comes from
// snake-hiss, as in the Snake Apps: the page knows no rule by itself.

// maxColoured is the longest text that gets colours. A longer one stays plain.
const maxColoured = 1 << 18

func placeOf(sites bool) *hiss.Place {
	if sites {
		return hiss.Interception
	}
	return hiss.Connections
}

// colour is a part of a line: where it begins and how long it is, in UTF-16 code
// units as JavaScript counts, and what it is (hiss.Span).
type colour [3]any

// colours are the coloured parts of each line of a text in Hiss.
func colours(text string, sites bool) [][]colour {
	if len(text) > maxColoured {
		return nil
	}
	lines := strings.Split(text, "\n")
	out := make([][]colour, len(lines))
	n, start := 0, 0         // the line, and where it begins
	seen, units := 0, 0      // how much of it is counted
	to := func(at int) int { // at is in the line
		units += suggest.Units(lines[n][seen:at])
		seen = at
		return units
	}
	for i := range out {
		out[i] = []colour{}
	}
	for _, s := range hiss.Spans(text, placeOf(sites)) {
		for at := s.Start; at < s.End; {
			for at > start+len(lines[n]) {
				start += len(lines[n]) + 1
				n++
				seen, units = 0, 0
			}
			end := min(s.End, start+len(lines[n]))
			if end > at {
				from := to(at - start)
				out[n] = append(out[n], colour{from, to(end-start) - from, s.Kind})
			}
			at = end + 1 // behind the line's end
		}
	}
	return out
}

var firstWord = regexp.MustCompile(`^[a-z_]+`)

// suggestHiss is what can go at the cursor (UTF-16) of rules in Hiss, without what
// the router refuses.
func suggestHiss(text string, cursor int, sites bool, extensions []config.Extension) *suggest.Completion {
	at := 0
	for left := cursor; left > 0 && at < len(text); {
		r, size := utf8.DecodeRuneInString(text[at:])
		if at, left = at+size, left-1; r >= 0x10000 {
			left--
		}
	}
	c := hiss.Complete(text, at, placeOf(sites), hiss.Known{Extensions: config.ExtensionNames(extensions), Declares: ask.Names(extensions)})
	if c == nil {
		return &suggest.Completion{Start: cursor, End: cursor, Items: []suggest.Item{}}
	}
	sites = hiss.PlaceAt(text, at, placeOf(sites)) == hiss.Interception
	c.Items = slices.DeleteFunc(c.Items, func(i suggest.Item) bool {
		return i.Kind == "keyword" && config.NotOnRouter(firstWord.FindString(i.Text), sites)
	})
	if c.Items == nil {
		c.Items = []suggest.Item{}
	}
	return c
}

// convertNote is something to know about a rule that is in version 2 now.
type convertNote struct {
	Sites   bool   `json:"sites,omitempty"` // it is one of the MITM tab
	Line    int    `json:"line"`            // in the old text
	Rule    string `json:"rule"`            // as it was
	Message string `json:"message"`
	Lost    bool   `json:"lost,omitempty"` // it is only a comment now
}

// convertRules writes rules of version 1 in version 2: a rule list, or a policy's
// rules and its MITM tab, which have one version. Nothing is saved.
func (s *Server) convertRules(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Rules string   `json:"rules"`
		Sites string   `json:"sites"`
		List  bool     `json:"list"`
		Lists []string `json:"lists"` // the policy's rule lists
		// One: in version 2.1, where a policy has one text. What is in version 2
		// already is brought to it too.
		One bool `json:"one"`
		// Newest: in version 2.2, where the text names the policy's rule lists.
		Newest bool `json:"newest"`
	}
	if !readBody(w, r, &req) {
		return
	}
	cfg := s.E.Config()
	out, err := toHiss(cfg, req.Rules, req.Sites, req.List, req.Lists)
	if err == nil && (req.One || req.Newest) {
		out = toOne(cfg, out, req.List, req.Lists)
	}
	if err == nil && req.Newest {
		out = toNewest(cfg, out, req.List, req.Lists)
	}
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	writeJSON(w, out)
}

type converted struct {
	Rules string        `json:"rules"`
	Sites string        `json:"sites"`
	Notes []convertNote `json:"notes"`
	Lost  int           `json:"lost"`
	// Errors are what the router refuses in the new text, which can be more than in
	// version 1.
	Errors []rulefile.Issue `json:"errors"`
	// Stays: version 2.2 would not do the same, so there is no text in it. The notes
	// say why.
	Stays bool `json:"stays,omitempty"`
}

// toOne brings what toHiss gave to version 2.1.
func toOne(cfg *config.Config, v2 converted, list bool, lists []string) converted {
	out := converted{Rules: v2.Rules, Notes: v2.Notes, Lost: v2.Lost, Errors: []rulefile.Issue{}}
	if config.IsNewer(strings.Split(v2.Rules, "\n")) {
		if out.Sites = v2.Sites; strings.TrimSpace(v2.Sites) != "" {
			out.Errors = v2.Errors
			return out // two texts, as they were: saving says what is wrong
		}
	} else {
		up := hiss.Upgrade(v2.Rules, v2.Sites)
		out.Rules = up.Text
		for _, n := range up.Notes {
			out.Notes = append(out.Notes, convertNote{Rule: n.Rule, Message: n.Text, Lost: n.Lost})
			if n.Lost {
				out.Lost++
			}
		}
	}
	var errs []config.RuleError
	if list {
		_, errs = config.CheckHissList("", out.Rules)
	} else {
		_, errs = cfg.CheckRules(strings.Split(out.Rules, "\n"), lists)
	}
	out.Errors = hissIssues(out.Rules, errs)
	return out
}

var placeLine = regexp.MustCompile(`(?m)^[ \t]*@place[ \t]+\w+[ \t]*(#.*)?$`)

// withTab puts MITM rules that still stand in a text of their own beside one in version
// 2.1 (someone typed its first line) into that text.
func withTab(c converted) converted {
	up := hiss.Upgrade("", c.Sites)
	_, block, _ := strings.Cut(up.Text, "\n")
	rules := strings.TrimRight(c.Rules, "\n")
	if m := placeLine.FindStringIndex(rules); m != nil { // it says where all rules go: a block instead
		line := rules[m[0]:m[1]]
		place, comment, _ := strings.Cut(line, "#")
		if comment != "" {
			comment = " #" + comment
		}
		rules = rules[:m[0]] + strings.TrimRight(place, " \t") + " {" + comment + rules[m[1]:] + "\n}"
	}
	c.Rules, c.Sites = rules+"\n\n"+strings.TrimLeft(block, "\n"), ""
	for _, n := range up.Notes {
		c.Notes = append(c.Notes, convertNote{Sites: true, Rule: n.Rule, Message: n.Text, Lost: n.Lost})
		if n.Lost {
			c.Lost++
		}
	}
	return c
}

// toNewest brings what toOne gave to version 2.2. Its rule lists go into the text.
func toNewest(cfg *config.Config, one converted, list bool, lists []string) converted {
	out := one
	if out.Sites != "" && !shared.IsNewer22(out.Rules) {
		out = withTab(out)
	}
	if out.Sites != "" || shared.IsNewer22(out.Rules) {
		return out // what toOne left as it was
	}
	box := convert.Box{}
	if !list {
		box.Lists = lists
	}
	up := convert.Apps(out.Rules, box)
	for _, n := range up.Notes {
		if n.Lost && !out.Stays {
			out.Stays, out.Notes = true, []convertNote{} // only what stands in the way
		}
		if n.Lost == out.Stays {
			out.Notes = append(out.Notes, convertNote{Message: n.Text, Lost: n.Lost})
		}
	}
	if out.Errors = []rulefile.Issue{}; out.Stays {
		return out
	}
	out.Rules = up.Text
	var errs []config.RuleError
	if list {
		_, errs = config.CheckHissList("", out.Rules)
	} else {
		_, errs = cfg.CheckRules(strings.Split(out.Rules, "\n"), nil)
	}
	out.Errors = hissIssues(out.Rules, errs)
	return out
}

func toHiss(cfg *config.Config, rules, sites string, list bool, lists []string) (converted, error) {
	out := converted{Rules: rules, Sites: sites, Notes: []convertNote{}, Errors: []rulefile.Issue{}}
	options := convert.Options{Session: time.Duration(cfg.Settings.SessionTTL) * time.Second}
	take := func(text string, sites bool, do func([]string, convert.Options) convert.Result) []string {
		lines := strings.Split(strings.ReplaceAll(strings.TrimPrefix(text, "\ufeff"), "\r\n", "\n"), "\n")
		if !sites { // what a rule file has besides rules
			for i, l := range lines {
				if l = strings.TrimSpace(l); strings.HasPrefix(l, "@") || strings.HasPrefix(l, "# snake rules v1") {
					lines[i] = ""
				}
			}
		}
		if config.CountRules(lines) == 0 && !slices.ContainsFunc(lines, func(l string) bool { return strings.TrimSpace(l) != "" }) {
			return []string{config.HissHead, ""}
		}
		res := do(lines, options)
		for _, n := range res.Notes {
			note := convertNote{Sites: sites, Line: n.Line, Message: n.Text, Lost: n.Lost}
			if n.Line > 0 && n.Line <= len(lines) {
				note.Rule = strings.TrimSpace(lines[n.Line-1])
			}
			if n.Lost {
				out.Lost++
			}
			out.Notes = append(out.Notes, note)
		}
		return strings.Split(res.Text, "\n")
	}
	if !inHiss(rules) {
		parse := ParseRules
		if list {
			parse = ParseList
		}
		res := parse(rules, false)
		if len(res.Errors) > 0 {
			return out, errors.New("fix the mistakes in the rules first, then change the version")
		}
		f := res.File
		f.Domains, f.ASNs, f.CIDRs = take(rules, false, convert.Policy), nil, nil
		out.Rules = strings.Join(f.Domains, "\n")
		if list {
			out.Rules = formatHiss(f)
		}
	}
	if !list && !inHiss(sites) && strings.TrimSpace(sites) != "" {
		if errs, _ := parseSites(sites, true, nil)["errors"].([]rulefile.Issue); len(errs) > 0 {
			return out, errors.New("fix the mistakes in the MITM rules first, then change the version")
		}
		out.Sites = strings.Join(take(sites, true, convert.Interception), "\n")
	}
	var errs []config.RuleError
	if list {
		_, errs = config.CheckHissList("", out.Rules)
	} else {
		_, errs = cfg.CheckRules(strings.Split(out.Rules, "\n"), lists)
	}
	out.Errors = append(out.Errors, hissIssues(out.Rules, errs)...)
	if !list && inHiss(out.Sites) {
		out.Errors = append(out.Errors, hissIssues(out.Sites, config.CheckTab(strings.Split(out.Sites, "\n"), nil))...)
	}
	return out, nil
}
