package config

import (
	"regexp"
	"strings"
)

// Content rule vocabulary.
const (
	ContentUpload   = "upload"   // what the device sends
	ContentDownload = "download" // what the site answers

	ContentURL     = "url"     // the request's address: https://host/path?query (upload only)
	ContentHeaders = "headers" // each header as a line "name: value" (name in lower case)
	ContentBody    = "body"    // the body, decompressed

	ContentRecord  = "record"  // note the match (live viewer, counters)
	ContentBlock   = "block"   // cut the request or response
	ContentReplace = "replace" // put Replace in place of every match
	ContentRoute   = "route"   // learn the site's address into the policy's sets
)

// Limits of content rules.
const (
	MaxContentRules   = 64
	MaxContentPattern = 1024
)

// ContentRule matches the content of connections the mitm experiment
// intercepts. Rules belong to a policy and apply to its clients; see
// Policy.Content.
type ContentRule struct {
	Name     string `json:"name,omitempty"`
	Disabled bool   `json:"disabled,omitempty"`
	// Sites limits the rule to these names, written as in mitm.domains
	// ("example.com" with its subdomains, "*", "!name"), each optionally
	// with a path: "example.com/shop" is that path and everything below
	// it, "example.com/shop*" every path starting so, "*/api" the path on
	// every site, "!example.com/shop/private" leaves that part out. Paths
	// are case-sensitive and compared without the query. Empty: every
	// intercepted site.
	Sites     []string `json:"sites,omitempty"`
	Direction string   `json:"direction"` // ContentUpload or ContentDownload
	Where     string   `json:"where"`     // ContentURL, ContentHeaders or ContentBody
	// Pattern is plain text (matched without regard to case) or, with
	// Regex, a regular expression (RE2 syntax, as Go's regexp).
	Pattern string `json:"pattern"`
	Regex   bool   `json:"regex,omitempty"`
	Action  string `json:"action"` // ContentRecord, ContentBlock, ContentReplace or ContentRoute
	// Replace is what ContentReplace puts in place of a match. With
	// Regex, $1 or ${name} stand for the pattern's groups.
	Replace string `json:"replace,omitempty"`
}

// Regexp returns the rule's pattern as a regular expression.
func (r ContentRule) Regexp() (*regexp.Regexp, error) {
	if r.Regex {
		return regexp.Compile(r.Pattern)
	}
	return regexp.Compile("(?i)" + regexp.QuoteMeta(r.Pattern))
}

// Covers reports whether the rule can apply to a site: to some request
// to it, whatever the path. Known before the connection is decrypted.
func (r ContentRule) Covers(name string) bool { return r.covers(name, nil) }

// CoversPath reports whether the rule applies to a request to a site
// with this path (as in the request, without the query).
func (r ContentRule) CoversPath(name, path string) bool { return r.covers(name, &path) }

func (r ContentRule) covers(name string, path *string) bool {
	if len(r.Sites) == 0 {
		return true
	}
	under := func(d string) bool { return d == MITMAll || name == d || strings.HasSuffix(name, "."+d) }
	in, any := false, false
	for _, s := range r.Sites {
		not, host, pat := SplitContentSite(s)
		if not {
			// An exclusion with a path leaves the rest of the site in.
			if under(host) && (pat == "" || (path != nil && pathUnder(pat, *path))) {
				return false
			}
			continue
		}
		any = true
		if under(host) && (pat == "" || path == nil || pathUnder(pat, *path)) {
			in = true
		}
	}
	return in || !any // only exclusions: everything but those
}

// SplitContentSite splits an entry of ContentRule.Sites: "example.com",
// "example.com/shop", "!example.com/shop/private", "*/api", "*".
func SplitContentSite(s string) (not bool, host, path string) {
	s, not = strings.CutPrefix(s, "!")
	if i := strings.IndexByte(s, '/'); i >= 0 {
		return not, s[:i], s[i:]
	}
	return not, s, ""
}

// pathUnder: a path pattern covers the path itself and everything below
// it ("/shop" covers "/shop" and "/shop/cart", not "/shopping"); ending
// in "*" it covers every path that starts with it ("/shop*").
func pathUnder(pat, path string) bool {
	if p, ok := strings.CutSuffix(pat, "*"); ok {
		return strings.HasPrefix(path, p)
	}
	return path == pat || strings.HasPrefix(path, pat+"/")
}

// normalizeContentSite normalizes one entry of ContentRule.Sites. The
// name is lower-cased like an entry of mitm.domains; the path keeps its
// case. A pasted address loses its scheme, query and fragment, and an
// entry that is only a path ("/api") stands for every site.
func normalizeContentSite(s string) string {
	s = strings.TrimSpace(s)
	s, not := strings.CutPrefix(s, "!")
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "://"); i >= 0 && !strings.Contains(s[:i], "/") {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	host, path := s, ""
	if i := strings.IndexByte(s, '/'); i >= 0 {
		host, path = s[:i], s[i:]
	}
	if host == "" && path != "" {
		host = MITMAll
	}
	host = normalizeMITMDomain(host)
	for len(path) > 1 && strings.HasSuffix(path, "/") {
		path = path[:len(path)-1]
	}
	if path == "/" || path == "/*" {
		path = ""
	}
	if host == "" {
		return ""
	}
	if not {
		host = "!" + host
	}
	return host + path
}

// HasContent reports whether the policy has content rules that are on.
func (p Policy) HasContent() bool {
	for _, r := range p.Content {
		if !r.Disabled {
			return true
		}
	}
	return false
}

func (c *Config) normalizeContent() {
	for i := range c.Policies {
		rules := c.Policies[i].Content
		for j := range rules {
			r := &rules[j]
			r.Name = strings.TrimSpace(r.Name)
			r.Direction = strings.ToLower(strings.TrimSpace(r.Direction))
			r.Where = strings.ToLower(strings.TrimSpace(r.Where))
			r.Action = strings.ToLower(strings.TrimSpace(r.Action))
			if r.Action == "" {
				r.Action = ContentRecord
			}
			var sites []string
			for _, s := range r.Sites {
				if s = normalizeContentSite(s); s != "" {
					sites = append(sites, s)
				}
			}
			r.Sites = sites
			if r.Action != ContentReplace {
				r.Replace = ""
			}
		}
	}
}

func (c *Config) validateContent(add func(string, ...any)) {
	for _, p := range c.Policies {
		if len(p.Content) > MaxContentRules {
			add("policy %q: at most %d content rules", p.Name, MaxContentRules)
		}
		for i, r := range p.Content {
			at := func(f string, a ...any) {
				add("policy %q, content rule %d: "+f, append([]any{p.Name, i + 1}, a...)...)
			}
			if r.Direction != ContentUpload && r.Direction != ContentDownload {
				at("direction must be %q or %q", ContentUpload, ContentDownload)
			}
			switch r.Where {
			case ContentHeaders, ContentBody:
			case ContentURL:
				if r.Direction == ContentDownload {
					at("the address belongs to the request: use direction %q", ContentUpload)
				}
			default:
				at("where must be %q, %q or %q", ContentURL, ContentHeaders, ContentBody)
			}
			switch r.Action {
			case ContentRecord, ContentBlock, ContentReplace, ContentRoute:
			default:
				at("action must be %q, %q, %q or %q", ContentRecord, ContentBlock, ContentReplace, ContentRoute)
			}
			switch {
			case r.Pattern == "":
				at("the pattern is empty")
			case len(r.Pattern) > MaxContentPattern:
				at("the pattern is longer than %d characters", MaxContentPattern)
			default:
				re, err := r.Regexp()
				if err != nil {
					at("the pattern is not a regular expression: %v", err)
				} else if re.MatchString("") {
					at("the pattern matches the empty text")
				}
			}
			if r.Action == ContentRoute && (len(p.Tunnels) == 0 || (!p.HasDomains() && len(p.Lists) == 0)) {
				at("action %q needs a policy with a tunnel and domain rules (the site's address joins the policy's learned addresses)", ContentRoute)
			}
			if len(r.Replace) > 64<<10 {
				at("the replacement is longer than 64 KB")
			}
			for _, s := range r.Sites {
				not, host, path := SplitContentSite(s)
				if host != MITMAll && !validDomain(host) {
					at("site %q is not a domain name (use example.com, example.com/path, */path, or ! in front to leave one out)", s)
				}
				if not && host == MITMAll && path == "" {
					at("site %q leaves out everything", s)
				}
				if len(path) > 512 || strings.ContainsAny(path, " \t\r\n\x00") {
					at("site %q: the path must not contain spaces and is at most 512 characters", s)
				}
			}
		}
	}
}
