package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	shared "github.com/irisariuan/snake-core/shared/config"
	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/content"
	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake-hiss/rulefile"
	"github.com/irisariuan/snake-hiss/sitelist"
	"github.com/irisariuan/snake-hiss/suggest"
	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/engine"
)

const maxRuleFile = 4 << 20

func (s *Server) ruleRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/rulefile/parse", s.parseRuleFile)
	mux.HandleFunc("POST /api/rulefile/suggest", s.suggestRule)
	mux.HandleFunc("POST /api/rulefile/convert", s.convertRules)
	mux.HandleFunc("POST /api/rulefile/fetch", s.fetchRuleFile)
	mux.HandleFunc("GET /api/rulefile/export", s.exportRuleFile)
	mux.HandleFunc("PUT /api/lists/{name}", s.putList)
	mux.HandleFunc("GET /api/rulefile/state", s.rulesState)
	mux.HandleFunc("GET /api/lists/{name}/mitm", s.showListMITM)
	mux.HandleFunc("POST /api/lists/{name}/mitm", s.takeListMITM)
	mux.HandleFunc("DELETE /api/lists/{name}", s.deleteList)
	mux.HandleFunc("POST /api/lists/{name}/refresh", s.refreshList)
	s.mitmListRoutes(mux)
}

type parseReq struct {
	Text    string `json:"text"`
	Convert bool   `json:"convert"`
	Name    string `json:"name"` // optional: test this name against the rules
	// Sites: the text is the list of intercepted sites (package sitelist).
	Sites bool `json:"sites"`
	// Of are the rules and rule lists of the policy that the sites are for:
	// "*" stands for its sites. Without it "*" is every site.
	Of *struct {
		Domains []string `json:"domains"`
		Lists   []string `json:"lists"`
	} `json:"of"`
	// List: the text is a rule list's, not a policy's.
	List bool `json:"list"`
	// Lists are the rule lists of the policy that the text is of: rules in Hiss
	// are checked together with them.
	Lists []string `json:"lists"`
	// Old: the text is a list of MITM rules, which are in version 1 only.
	Old bool `json:"old"`
}

// ParseRules reads a rule file. In one that is converted, as it is not the
// owner's own, extension: rules are errors.
func ParseRules(text string, convert bool) rulefile.Result {
	if e := belowTop(text); e != nil {
		return rulefile.Result{File: rulefile.File{Domains: []string{}, ASNs: []int{}, CIDRs: []string{}}, Errors: []rulefile.Issue{*e}}
	}
	res := rulefile.Parse(text, convert)
	res.Errors = slices.DeleteFunc(res.Errors, func(e rulefile.Issue) bool {
		// "! Extension: x" is a comment in other programs' lists.
		return convert && e.Message == rulefile.ErrExtension && strings.HasPrefix(strings.TrimSpace(e.Text), "!")
	})
	return res
}

// ParseList is ParseRules for a rule list, which cannot ask extensions.
func ParseList(text string, convert bool) rulefile.Result {
	if inHiss(text) {
		return parseHiss(text)
	}
	res := ParseRules(text, convert)
	if !convert && slices.ContainsFunc(res.File.Domains, match.IsExtension) {
		for i, l := range strings.Split(strings.TrimPrefix(text, "\ufeff"), "\n") {
			if l = strings.TrimSpace(l); match.IsExtension(l) && !slices.ContainsFunc(res.Errors, func(e rulefile.Issue) bool { return e.Line == i+1 }) {
				res.Errors = append(res.Errors, rulefile.Issue{Line: i + 1, Text: l, Message: rulefile.ErrExtension})
			}
		}
		slices.SortStableFunc(res.Errors, func(a, b rulefile.Issue) int { return a.Line - b.Line })
	}
	return res
}

// noExtension is the warning for a line that asks an extension that is not
// there ("": it is).
func noExtension(name string, extensions []string) string {
	if slices.ContainsFunc(extensions, func(n string) bool { return match.ExtensionKey(n) == match.ExtensionKey(name) }) {
		return ""
	}
	return fmt.Sprintf("there is no extension %q: until there is one, the rule counts as an extension that gives no answer", name)
}

// parseRuleFile validates rule-file text for the editor: per-line errors,
// counts, the canonical form and an optional match test.
func (s *Server) parseRuleFile(w http.ResponseWriter, r *http.Request) {
	var req parseReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRuleFile)).Decode(&req); err != nil {
		writeErr(w, 400, err)
		return
	}
	if req.Sites && inHiss(req.Text) {
		writeJSON(w, s.parseTab(req))
		return
	}
	if req.Sites {
		out := parseSites(req.Text, req.Of != nil, s.E.ExtensionNames())
		if req.Name != "" {
			lines := strings.Split(req.Text, "\n")
			var sites []string
			if req.Of == nil {
				lines = sitelist.Everywhere(lines)
			} else if sitelist.HasNamed(lines) {
				sites = s.E.Config().NamedSites(config.Policy{Domains: req.Of.Domains, Lists: req.Of.Lists})
			}
			out["result"] = sitelist.CompileFor(lines, sites).Match(match.Normalize(req.Name))
		}
		writeJSON(w, out)
		return
	}
	parse := ParseRules
	if req.List {
		parse = ParseList
	}
	res := rulefile.Result{}
	var rules []string // in version 1
	version := 1
	var one oneText
	if inHiss(req.Text) {
		version = 2
		var errs []config.RuleError
		if lines := strings.Split(req.Text, "\n"); req.List {
			res.File = readHiss(req.Text)
			rules, errs = config.CheckHissList("", req.Text)
		} else {
			res.File = rulefile.File{Domains: lines, ASNs: []int{}, CIDRs: []string{}}
			rules, errs = s.E.Config().CheckRules(lines, req.Lists)
		}
		if config.IsNewer(strings.Split(req.Text, "\n")) {
			one = s.oneText(req, errs)
			errs = one.errs
		}
		res.Errors = hissIssues(req.Text, errs)
	} else {
		res = parse(req.Text, req.Convert)
		rules = res.File.Domains
	}
	set := match.MustCompile(rules)
	kinds := map[string]int{}
	for _, d := range rules {
		if match.IsRoute(d) {
			if rt, err := match.ParseRoute(d); err == nil && rt.If != nil {
				kinds["conditional"]++
			} else {
				kinds["route"]++
			}
			continue
		}
		if p, err := match.Parse(d); err == nil && match.StripComment(d) != "" {
			k := string(p.Kind)
			if p.Negate {
				k = "!" + k
			}
			if p.Drop {
				k = "drop " + k
			}
			if p.Session {
				k = "session " + k
			}
			kinds[k]++
		}
	}
	extensions := s.E.ExtensionNames()
	for i, l := range strings.Split(req.Text, "\n") {
		if version == 2 {
			break
		}
		if match.IsExtension(l) && !req.List {
			if p, err := match.Parse(l); err == nil {
				if w := noExtension(p.Value, extensions); w != "" {
					res.Warnings = append(res.Warnings, rulefile.Issue{Line: i + 1, Text: l, Message: w})
				}
			}
		}
		if match.BrowserRedirect(match.StripComment(l)) {
			res.Warnings = append(res.Warnings, rulefile.Issue{Line: i + 1, Text: l, Message: "the browser mode is gone, and this line now blocks the site: delete it"})
		}
	}
	out := map[string]any{
		"file": res.File, "errors": res.Errors, "warnings": res.Warnings, "converted": res.Converted,
		"version": version, "kinds": kinds, "inspector": set.NeedsInspector(),
	}
	if version == 2 {
		out["colours"] = colours(req.Text, false)
		if lines := strings.Split(req.Text, "\n"); !req.List {
			if names, ok := shared.UsedLists(lines); ok {
				out["lists"] = append([]string{}, names...) // the policy's, as its text says
			}
			out["mitm_lists"] = append([]config.ListMITM{}, s.E.Config().ListsWithMITM(config.Policy{Domains: strings.Split(req.Text, "\n"), Lists: req.Lists})...)
		}
	}
	if one.newer {
		one.warnings = append(one.warnings, appBlocks(req.Text)...)
		out["newer"], out["mitm"], out["notes"] = true, one.mitm, one.notes
		if one.test != nil {
			out["mitm_result"] = one.test
		}
		out["warnings"] = append(append([]rulefile.Issue{}, res.Warnings...), one.warnings...)
	}
	if len(res.Errors) == 0 {
		if version == 2 {
			out["formatted"] = hiss.Format(req.Text)
		} else {
			out["formatted"] = rulefile.Format(res.File)
		}
	}
	if req.Name != "" {
		out["result"] = set.MatchAny(match.Normalize(req.Name))
	}
	writeJSON(w, out)
}

// parseSites is parseRuleFile for a list of intercepted sites. policy: it is
// one of a policy, where "*" is not every site.
func parseSites(text string, policy bool, extensions []string) map[string]any {
	errs, warns, kinds, lines := []rulefile.Issue{}, []rulefile.Issue{}, map[string]int{}, strings.Split(text, "\n")
	means := lines
	if !policy {
		means = sitelist.Everywhere(lines)
	}
	var limits sitelist.Limits
	for i, line := range lines {
		l, err := config.ReadSite(&limits, means[i])
		switch {
		case err != nil:
			errs = append(errs, rulefile.Issue{Line: i + 1, Text: line, Message: err.Error()})
		case l.Blank:
		default:
			k := string(l.Pattern.Kind)
			if l.Pattern.Negate {
				k = "!" + k
			}
			if l.Action != nil {
				k = l.Action.Rules[0].Action
				if k == content.Block {
					k = "drop" // as the line says it
				}
			}
			kinds[k]++
			if l.Warning == "" && l.Action != nil && l.Action.Rules[0].Action == content.Extension {
				l.Warning = noExtension(l.Action.Rules[0].Run.Name, extensions)
			}
			if l.Warning != "" {
				warns = append(warns, rulefile.Issue{Line: i + 1, Text: line, Message: l.Warning})
			}
		}
	}
	return map[string]any{"errors": errs, "warnings": warns, "kinds": kinds}
}

// listStart are the lines a rule list has besides its rules.
var listStart = []suggest.Item{
	{Text: "@name ", Detail: "the list's name", Kind: "keyword"},
	{Text: "@description ", Detail: "what the list is for", Kind: "keyword"},
	{Text: "@source ", Detail: "the address the list comes from", Kind: "keyword"},
}

// suggestRule says how the rule at the cursor can go on. The editor sends
// the lines around the cursor, not a whole list.
func (s *Server) suggestRule(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Text   string `json:"text"`
		Cursor int    `json:"cursor"` // in UTF-16 code units, as JavaScript counts
		List   bool   `json:"list"`   // the text is a rule list's, not a policy's
		Sites  bool   `json:"sites"`  // the text is the list of intercepted sites
		Policy bool   `json:"policy"` // and the list is a policy's
		Hiss   bool   `json:"hiss"`   // the text is in version 2, also when its first line is not sent
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<18)).Decode(&req); err != nil {
		writeErr(w, 400, err)
		return
	}
	if req.Hiss {
		writeJSON(w, suggestHiss(req.Text, max(req.Cursor, 0), req.Sites, s.E.ExtensionCodes()))
		return
	}
	if req.Sites {
		c := sitelist.Complete(req.Text, max(req.Cursor, 0), nil, false, s.E.ExtensionNames())
		if c == nil || len(c.Items) == 0 {
			c = &suggest.Completion{Start: req.Cursor, End: req.Cursor, Items: []suggest.Item{}}
		}
		if !req.Policy {
			// There * is what ** is: one of them is enough.
			c.Items = slices.DeleteFunc(c.Items, func(i suggest.Item) bool { return i.Detail == sitelist.InPolicy })
		}
		writeJSON(w, c)
		return
	}
	writeJSON(w, suggestions(req.Text, max(req.Cursor, 0), req.List, s.E.GroupNames(), s.E.ExtensionNames()))
}

// suggestions never returns nil: Items is empty when nothing fits.
func suggestions(text string, cursor int, list bool, groups, extensions []string) *suggest.Completion {
	start := slices.DeleteFunc(slices.Clone(suggest.Start), func(i suggest.Item) bool {
		return list && strings.HasPrefix(i.Text, "redirect") // lists cannot
	})
	if list {
		start = append(start, listStart...)
		extensions = nil // nor ask extensions
	}
	rule := suggest.Rule{Start: start, Extensions: extensions}
	for _, g := range groups {
		rule.Share = append(rule.Share, suggest.Item{Text: g, Detail: "a device group", Kind: "value"})
	}
	if c := rule.Complete(text, cursor); c != nil {
		return c
	}
	return &suggest.Completion{Start: cursor, End: cursor, Items: []suggest.Item{}}
}

// fetchRuleFile downloads a rule list through the router.
func (s *Server) fetchRuleFile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL string `json:"url"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		writeErr(w, 400, err)
		return
	}
	text, err := FetchRules(req.URL)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	writeJSON(w, map[string]string{"text": text})
}

// FetchRules downloads a rule file over HTTP(S).
func FetchRules(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", errors.New("URL must be http:// or https://")
	}
	cl := &http.Client{Timeout: 30 * time.Second}
	req, _ := http.NewRequest("GET", u.String(), nil)
	req.Header.Set("User-Agent", "snake-router/1")
	resp, err := cl.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxRuleFile+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxRuleFile {
		return "", errors.New("file larger than 4 MB")
	}
	// A sign-in or error page. Lines of its style sheet and scripts read as
	// rules: the "*/" that ends a comment is one for every name.
	if t := strings.TrimSpace(strings.TrimPrefix(string(b), "\ufeff")); strings.HasPrefix(t, "<") {
		return "", errors.New("the address answered with a web page, not a rule list")
	}
	return string(b), nil
}

// HasRules reports whether a rule file has any rule: comments are among its
// domains.
func HasRules(f rulefile.File) bool {
	return len(f.ASNs)+len(f.CIDRs) > 0 || config.CountRules(f.Domains) > 0
}

// ExportList renders a rule list.
func ExportList(l config.RuleList) string {
	return FormatRules(rulefile.File{Name: l.Name, Description: l.Description, Source: l.Source, Domains: l.Domains, ASNs: l.ASNs, CIDRs: l.CIDRs})
}

// ExportPolicy renders a policy's rules; expand also inlines its rule lists. Rules
// in Hiss are then in version 1, as the router carries them out at the time of clock. One
// that asks for a variable is a comment: version 1 has none.
func ExportPolicy(c *config.Config, p config.Policy, expand bool, clock config.Clock) string {
	if expand {
		vars := c.VarsOf(p)
		p = c.ExpandAt(p, clock)
		for i, d := range p.Domains {
			if config.AsksVar(d) {
				p.Domains[i] = "# " + vars.Show(d)
			}
		}
	}
	f := rulefile.File{Name: p.Name, Domains: p.Domains, ASNs: p.ASNs, CIDRs: p.CIDRs}
	out := FormatRules(f)
	if !expand && len(p.Lists) > 0 {
		out += "\n# also uses rule lists: " + strings.Join(p.Lists, ", ") + "\n"
	}
	return out
}

func (s *Server) exportRuleFile(w http.ResponseWriter, r *http.Request) {
	c := s.E.Config()
	q := r.URL.Query()
	var text, name string
	switch {
	case q.Get("list") != "":
		l, ok := c.List(q.Get("list"))
		if !ok {
			writeErr(w, 404, errors.New("no such rule list"))
			return
		}
		text, name = ExportList(l), l.Name
	case q.Get("policy") != "":
		id, _ := strconv.Atoi(q.Get("policy"))
		found := false
		for _, p := range c.Policies {
			if p.ID == id || p.Name == q.Get("policy") {
				text, name, found = ExportPolicy(c, p, q.Get("expand") == "1", s.E.Clock()), p.Name, true
				break
			}
		}
		if !found {
			writeErr(w, 404, errors.New("no such policy"))
			return
		}
	default:
		writeErr(w, 400, errors.New("list or policy required"))
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", FileName(name)))
	_, _ = io.WriteString(w, text)
}

// FileName turns a list name into a safe file name.
func FileName(name string) string {
	f := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '_'
	}, name)
	if f == "" {
		f = "rules"
	}
	return f + ".rules"
}

// SaveList parses text and creates or replaces the rule list called orig
// (renaming it, and every policy reference, when the text's @name differs).
func SaveList(c *config.Config, orig, text string, convert bool) (rulefile.Result, error) {
	res := ParseList(text, convert)
	if len(res.Errors) > 0 {
		var msgs []string
		for _, e := range res.Errors {
			msgs = append(msgs, fmt.Sprintf("line %d: %s", e.Line, e.Message))
		}
		return res, errors.New(strings.Join(msgs, "; "))
	}
	f := res.File
	if f.Name == "" {
		f.Name = orig
	}
	if f.Name == "" {
		return res, errors.New("the list needs a name (@name ...)")
	}
	nl := config.RuleList{Name: f.Name, Description: f.Description, Source: f.Source, Domains: f.Domains, ASNs: f.ASNs, CIDRs: f.CIDRs}
	replaced := false
	for i, l := range c.RuleLists {
		if l.Name == orig && orig != "" {
			c.RuleLists[i] = nl
			replaced = true
		} else if l.Name == f.Name {
			return res, fmt.Errorf("a rule list named %q already exists", f.Name)
		}
	}
	if !replaced {
		c.RuleLists = append(c.RuleLists, nl)
	}
	if orig != "" && orig != f.Name {
		for i := range c.Policies {
			c.Policies[i].Domains = shared.RenameInRules(c.Policies[i].Domains, map[string]string{orig: f.Name})
			for j, n := range c.Policies[i].Lists {
				if n == orig {
					c.Policies[i].Lists[j] = f.Name
				}
			}
		}
	}
	return res, nil
}

func (s *Server) putList(w http.ResponseWriter, r *http.Request) {
	var req parseReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRuleFile)).Decode(&req); err != nil {
		writeErr(w, 400, err)
		return
	}
	orig := r.PathValue("name")
	if r.URL.Query().Get("new") == "1" {
		orig = ""
	}
	var res rulefile.Result
	var before string
	c, err := s.E.UpdateConfig(func(c *config.Config) error {
		before = engine.PoliciesRevision(c)
		var err error
		was := s.E.Config()
		if res, err = SaveList(c, orig, req.Text, req.Convert); err == nil {
			c.KeepYes(was)
		}
		return err
	})
	name := res.File.Name
	if name == "" {
		name = orig
	}
	if err != nil {
		changeErr(w, r, err, c, map[string]any{"before": before, "list": name})
		return
	}
	// "list", not "name": the page translates some values of "name".
	writeChanged(w, r, c, map[string]any{"before": before, "list": name, "warnings": res.Warnings, "converted": res.Converted, "waiting": c.WaitingFor(name)})
}

// takeListMITM is the person's yes to the MITM rules of a rule list for one policy.
func (s *Server) takeListMITM(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Policy int    `json:"policy"`
		Mark   string `json:"mark"`
	}
	if !readBody(w, r, &req) {
		return
	}
	var before string
	c, err := s.E.UpdateConfig(func(c *config.Config) error {
		before = engine.PoliciesRevision(c)
		return c.TakeListMITM(r.PathValue("name"), req.Mark, req.Policy)
	})
	if err != nil {
		changeErr(w, r, err, c, map[string]any{"before": before})
		return
	}
	writeChanged(w, r, c, map[string]any{"before": before, "waiting": c.WaitingFor(r.PathValue("name"))})
}

func (s *Server) deleteList(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var before string
	c, err := s.E.UpdateConfig(func(c *config.Config) error {
		before = engine.PoliciesRevision(c)
		var users []string
		for _, p := range c.Policies {
			for _, n := range p.Lists {
				if n == name {
					users = append(users, p.Name)
				}
			}
		}
		if len(users) > 0 {
			return fmt.Errorf("rule list %q is used by: %s", name, strings.Join(users, ", "))
		}
		out := c.RuleLists[:0]
		for _, l := range c.RuleLists {
			if l.Name != name {
				out = append(out, l)
			}
		}
		c.RuleLists = out
		return nil
	})
	if err != nil {
		changeErr(w, r, err, c, map[string]any{"before": before})
		return
	}
	writeChanged(w, r, c, map[string]any{"before": before})
}

// refreshList re-downloads a list from its @source.
func (s *Server) refreshList(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	l, ok := s.E.Config().List(name)
	if !ok || l.Source == "" {
		writeErr(w, 400, errors.New("list not found or has no @source"))
		return
	}
	text, err := FetchRules(l.Source)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	var res rulefile.Result
	if inHiss(text) || belowTop(text) != nil { // all of it counts or nothing
		if res = ParseList(text, true); len(res.Errors) > 0 {
			writeErr(w, 400, fmt.Errorf("the list was not changed: its line %d has a mistake: %s", res.Errors[0].Line, res.Errors[0].Message))
			return
		}
	} else {
		res = ParseRules(text, true)
	}
	if err := wrongDrop(res.Errors); err != nil {
		writeErr(w, 400, err)
		return
	}
	if !HasRules(res.File) { // its policies would lose their rules
		writeErr(w, 400, errors.New("the list was not changed: the download has no rules"))
		return
	}
	var before string
	c, err := s.E.UpdateConfig(func(c *config.Config) error {
		before = engine.PoliciesRevision(c)
		// Keep our name and source even if the remote file says otherwise.
		f := res.File
		f.Name, f.Source = name, l.Source
		if f.Description == "" {
			f.Description = l.Description
		}
		_, err := SaveList(c, name, FormatRules(f), false)
		return err
	})
	if err != nil {
		changeErr(w, r, err, c, map[string]any{"before": before})
		return
	}
	// Of the downloaded text: a line with an error was left out of the list.
	writeChanged(w, r, c, map[string]any{"before": before, "warnings": res.Warnings, "skipped": len(res.Errors), "waiting": c.WaitingFor(name)})
}

// hissDrop finds a rule in Hiss that drops.
var hissDrop = regexp.MustCompile(`->.*\bdrop\b`)

// wrongDrop is an error for a list with a wrong drop: rule of several names.
// Without the rule its names would be routed, or what follows a missing )
// would be gone. So is one for a drop: rule for every name that is refused,
// such as drop:**:443: without it nothing would be blocked.
func wrongDrop(errs []rulefile.Issue) error {
	for _, e := range errs {
		first, _, _ := strings.Cut(e.Text, "\n")
		hiss := hissDrop.MatchString(first) // without the line that says the version
		stars := e.Message == match.ErrStars && strings.HasPrefix(strings.ToLower(strings.TrimSpace(first)), "drop")
		if hiss || stars || match.IsDropExpr(first) || match.OpensDrop(first) {
			return fmt.Errorf("the list was not changed: its line %d has a mistake: %s", e.Line, e.Message)
		}
	}
	return nil
}

// blockOff is said of an app block.
const blockOff = "this block is off on a router, which never knows which app connects: all else in these rules works"

// appBlocks tells of the app blocks of a text.
func appBlocks(text string) (out []rulefile.Issue) {
	lines := strings.Split(text, "\n")
	for _, b := range (&shared.Config{}).Blocks(shared.Policy{Domains: lines}) {
		if b.State == shared.BlockOff {
			out = append(out, rulefile.Issue{Line: b.From, Text: lines[b.From-1], Message: blockOff})
		}
	}
	return out
}
