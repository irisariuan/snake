package match

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"strings"
)

// TextPattern is a rule of this package's syntax applied to any text
// instead of a domain name, such as a program's name. The forms are the
// domain rules' own, without the parts that only make sense for names
// in the DNS (labels, subdomains, CNAMEs, drop:, session:, route:):
//
//	Google Chrome      the whole text, ignoring case
//	=Google Chrome     the same (= is allowed, as in domain rules)
//	python3.1?         glob: ? is one character
//	Google Chrome*     glob: * (or **) is any run of characters
//	ssh[dk]            glob: [...] is one character from the set
//	~chrome            keyword: the text contains "chrome"
//	/^python3(\.\d+)?$/   regular expression (RE2, case-insensitive)
//	re:^python3(\.\d+)?$  same, alternative syntax
//
// A glob, keyword or plain text matches the whole text, ignoring case;
// a regular expression matches anywhere unless it is anchored.
type TextPattern struct {
	Raw   string `json:"raw"`
	Kind  Kind   `json:"kind"` // exact, glob, keyword or regex
	Value string `json:"value"`
	re    *regexp.Regexp
}

// ParseText parses one text rule.
func ParseText(raw string) (TextPattern, error) {
	s := strings.TrimSpace(StripComment(raw))
	p := TextPattern{Raw: s}
	switch {
	case s == "":
		return p, fmt.Errorf("empty rule")
	case strings.HasPrefix(s, "!"):
		return p, fmt.Errorf("! is for domain lists; to leave something out, use an exclusion list")
	case strings.HasPrefix(s, "re:") || strings.HasPrefix(s, "/"):
		expr := strings.TrimPrefix(s, "re:")
		if strings.HasPrefix(s, "/") {
			if len(s) < 3 || !strings.HasSuffix(s, "/") {
				return p, fmt.Errorf("regex must be written /.../")
			}
			expr = s[1 : len(s)-1]
		}
		if _, err := syntax.Parse(expr, syntax.Perl); err != nil {
			return p, fmt.Errorf("bad regex: %v", err)
		}
		re, err := regexp.Compile("(?i)" + expr)
		if err != nil {
			return p, fmt.Errorf("bad regex: %v", err)
		}
		p.Kind, p.Value, p.re = Regex, expr, re
	case strings.HasPrefix(s, "~"):
		kw := strings.ToLower(s[1:])
		if kw == "" {
			return p, fmt.Errorf("keyword must be non-empty")
		}
		p.Kind, p.Value = Keyword, kw
	case strings.HasPrefix(s, "="):
		v := strings.ToLower(strings.TrimSpace(s[1:]))
		if v == "" {
			return p, fmt.Errorf("empty rule")
		}
		p.Kind, p.Value = Exact, v
	case strings.ContainsAny(s, "*?["):
		expr, err := textGlobToRegex(s)
		if err != nil {
			return p, err
		}
		re, err := regexp.Compile("(?i)" + expr)
		if err != nil {
			return p, fmt.Errorf("bad wildcard: %v", err)
		}
		p.Kind, p.Value, p.re = Glob, s, re
	default:
		p.Kind, p.Value = Exact, strings.ToLower(s)
	}
	return p, nil
}

// Match reports whether text matches the pattern.
func (p TextPattern) Match(text string) bool {
	switch p.Kind {
	case Exact:
		return strings.ToLower(text) == p.Value
	case Keyword:
		return strings.Contains(strings.ToLower(text), p.Value)
	case Glob, Regex:
		return p.re != nil && p.re.MatchString(text)
	}
	return false
}

// textGlobToRegex: * and ** are any run of characters, ? one character,
// [...] one character of a set ([!...] or [^...] negated).
func textGlobToRegex(g string) (string, error) {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(g); i++ {
		switch c := g[i]; c {
		case '*':
			for i+1 < len(g) && g[i+1] == '*' {
				i++
			}
			b.WriteString(`.*`)
		case '?':
			b.WriteString(`.`)
		case '[':
			end := strings.IndexByte(g[i+1:], ']')
			if end < 0 || (end == 0 && !strings.Contains(g[i+2:], "]")) {
				return "", fmt.Errorf("wildcard %q: [ without ]", g)
			}
			if end == 0 { // "[]...]": a ] first is part of the set
				end = 1 + strings.IndexByte(g[i+2:], ']')
			}
			set := g[i+1 : i+1+end]
			if strings.HasPrefix(set, "!") {
				set = "^" + set[1:]
			}
			if set == "" || set == "^" {
				return "", fmt.Errorf("wildcard %q: empty [ ]", g)
			}
			b.WriteString("[" + strings.ReplaceAll(set, `\`, `\\`) + "]")
			i += end + 1
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	return b.String(), nil
}
