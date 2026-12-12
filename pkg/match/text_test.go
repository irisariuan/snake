package match

import "testing"

func TestTextRules(t *testing.T) {
	cases := []struct {
		rule string
		yes  []string
		no   []string
	}{
		{"Google Chrome", []string{"Google Chrome", "google chrome"}, []string{"Google Chrome Helper", "Chrome"}},
		{"=curl", []string{"curl", "CURL"}, []string{"curl.exe"}},
		{"Google Chrome*", []string{"Google Chrome", "Google Chrome Helper (Renderer)"}, []string{"Chrome"}},
		{"python3.1?", []string{"python3.12", "Python3.10"}, []string{"python3.1", "python3.123"}},
		{"**helper**", []string{"Code Helper (GPU)", "helper"}, []string{"help"}},
		{"ssh[dk]", []string{"sshd", "SSHK"}, []string{"ssh", "sshx"}},
		{"ssh[!d]", []string{"sshk"}, []string{"sshd"}},
		{"~chrome", []string{"Google Chrome Helper", "chromedriver"}, []string{"Safari"}},
		{"/^python3(\\.\\d+)?$/", []string{"python3", "Python3.12"}, []string{"python", "ipython3"}},
		{"re:node", []string{"node", "nodejs", "Node Helper"}, []string{"deno"}},
		{"Code # the editor", []string{"code"}, []string{"Code # the editor"}},
	}
	for _, c := range cases {
		p, err := ParseText(c.rule)
		if err != nil {
			t.Errorf("%q: %v", c.rule, err)
			continue
		}
		for _, s := range c.yes {
			if !p.Match(s) {
				t.Errorf("%q does not match %q", c.rule, s)
			}
		}
		for _, s := range c.no {
			if p.Match(s) {
				t.Errorf("%q matches %q", c.rule, s)
			}
		}
	}
	for _, bad := range []string{"", "  ", "!curl", "/unclosed", "re:(", "~", "=", "ssh[d", "a[]"} {
		if _, err := ParseText(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
