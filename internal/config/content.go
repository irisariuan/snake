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
	// ("example.com" with its subdomains, "*", "!name"). Empty: every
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

// Covers reports whether the rule applies to a site.
func (r ContentRule) Covers(name string) bool {
	if len(r.Sites) == 0 {
		return true
	}
	if !MITMIncludes(r.Sites) { // only exclusions: every site but those
		return MITMCovers(append([]string{MITMAll}, r.Sites...), name)
	}
	return MITMCovers(r.Sites, name)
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
				if s = normalizeMITMDomain(s); s != "" {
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
				if s != MITMAll && !validDomain(strings.TrimPrefix(s, "!")) {
					at("site %q is not a domain name", s)
				}
			}
		}
	}
}
