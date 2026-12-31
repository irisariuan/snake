package api

import (
	"slices"
	"strings"

	"github.com/irisariuan/snake-hiss/rulefile"
	"github.com/irisariuan/snake/internal/config"
)

// A rule file in version 2 (Hiss) begins with the line "@rules 2". What version
// 1 writes as @name are comments right below it, so that the file is one that
// every reader of the language takes:
//
//	@rules 2
//	# @name Ads
//	# @source https://example.com/ads.rules
//	ads.example -> drop

// inHiss reports whether the text of a rule file is in Hiss.
func inHiss(text string) bool { return config.IsHiss(strings.Split(text, "\n")) }

// belowTop finds the line that says the version in a text where it is not the
// first. Such a text is in no version: read as version 1 it would only keep the
// lines that look alike, so blocks of it would be lost.
func belowTop(text string) *rulefile.Issue {
	if inHiss(text) {
		return nil
	}
	for i, l := range strings.Split(text, "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "@rules") {
			return &rulefile.Issue{Line: i + 1, Text: l, Message: "@rules has to be the first line, above the comments: nothing of the text is used"}
		}
	}
	return nil
}

// about are the comments that tell about a list.
func about(f *rulefile.File) map[string]*string {
	return map[string]*string{"name": &f.Name, "description": &f.Description, "source": &f.Source}
}

// parseHiss reads a rule list in Hiss. With an error none of it is to be used.
func parseHiss(text string) rulefile.Result {
	res := rulefile.Result{File: readHiss(text)}
	_, errs := config.CheckHissList("", text)
	res.Errors = hissIssues(text, errs)
	return res
}

// readHiss takes the comments that tell about the list out of its rules.
func readHiss(text string) rulefile.File {
	f := rulefile.File{ASNs: []int{}, CIDRs: []string{}}
	head, top := false, true
	for _, l := range strings.Split(strings.ReplaceAll(strings.TrimPrefix(text, "\ufeff"), "\r\n", "\n"), "\n") {
		if !head {
			head = strings.TrimSpace(l) != ""
		} else if top {
			key, val, _ := strings.Cut(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "#")), " ")
			at := about(&f)[strings.TrimPrefix(key, "@")]
			if strings.HasPrefix(strings.TrimSpace(l), "#") && strings.HasPrefix(key, "@") && at != nil {
				*at = strings.TrimSpace(val)
				continue
			}
			top = false
		}
		f.Domains = append(f.Domains, l)
	}
	return f
}

// formatHiss is rulefile.Format for rules in Hiss.
func formatHiss(f rulefile.File) string {
	rules := f.Domains
	for len(rules) > 0 && strings.TrimSpace(rules[0]) == "" {
		rules = rules[1:]
	}
	if len(rules) == 0 {
		return ""
	}
	out := []string{rules[0]}
	for _, key := range []string{"name", "description", "source"} {
		if v := strings.Join(strings.Fields(*about(&f)[key]), " "); v != "" {
			out = append(out, "# @"+key+" "+v)
		}
	}
	return strings.TrimRight(strings.Join(append(out, rules[1:]...), "\n"), "\n") + "\n"
}

// FormatRules renders a rule file in the version that its rules are in.
func FormatRules(f rulefile.File) string {
	if config.IsHiss(f.Domains) {
		return formatHiss(f)
	}
	return rulefile.Format(f)
}

// hissIssues are errors in a text as the editor shows them.
func hissIssues(text string, errs []config.RuleError) []rulefile.Issue {
	lines := strings.Split(text, "\n")
	out := []rulefile.Issue{}
	for _, e := range errs {
		if e.List != "" {
			out = append(out, rulefile.Issue{Message: e.Error()})
			continue
		}
		i := rulefile.Issue{Line: e.Line, Message: e.Text}
		if e.Line > 0 && e.Line <= len(lines) {
			i.Text = strings.TrimSpace(lines[e.Line-1])
		}
		out = append(out, i)
	}
	slices.SortStableFunc(out, func(a, b rulefile.Issue) int { return a.Line - b.Line })
	return out
}
