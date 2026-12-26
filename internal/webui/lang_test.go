package webui

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func TestPickLang(t *testing.T) {
	for accept, want := range map[string]string{
		"":                                    "",
		"en-US,en;q=0.9,ja;q=0.8":             "",
		"ja":                                  "ja",
		"ko-KR,ko;q=0.9,en;q=0.8":             "ko",
		"zh":                                  "zh-Hans",
		"zh-CN,zh;q=0.9":                      "zh-Hans",
		"zh-TW,zh;q=0.9,en;q=0.8":             "zh-Hant",
		"zh-HK":                               "zh-Hant",
		"zh-Hant-HK":                          "zh-Hant",
		"zh-Hans-HK":                          "zh-Hans",
		"fr-FR,fr;q=0.9,ja;q=0.8,en;q=0.7":    "ja", // the first one there is
		"fr, de;q=0.5":                        "",
		"en;q=0.5, ko;q=0.9":                  "ko",
		"ja;q=0, en":                          "",
		"ja;q=x, *;q=0.1, ;;, ../../etc, zh-": "zh-Hans",
	} {
		if got := PickLang(accept); got != want {
			t.Errorf("PickLang(%q) = %q, want %q", accept, got, want)
		}
	}
}

func TestLang(t *testing.T) {
	for _, l := range Langs {
		plain, gz := Lang(l)
		body, ok := strings.CutPrefix(string(plain), "window.SNAKE_LANG=")
		if !ok || strings.Contains(body, "<") {
			t.Fatalf("%s: not a script that is safe in a page: %.60s", l, plain)
		}
		var d struct {
			Lang        string
			App, Daemon map[string]string
		}
		if err := json.Unmarshal([]byte(strings.TrimSuffix(body, ";\n")), &d); err != nil {
			t.Fatal(l, err)
		}
		if d.Lang != l || len(d.App) < 1000 || len(d.Daemon) < 500 {
			t.Errorf("%s: lang %q, %d and %d texts", l, d.Lang, len(d.App), len(d.Daemon))
		}
		zr, err := gzip.NewReader(bytes.NewReader(gz))
		if err != nil {
			t.Fatal(err)
		}
		if b, _ := io.ReadAll(zr); !bytes.Equal(b, plain) {
			t.Errorf("%s: gzip holds something else", l)
		}
	}
	for _, l := range []string{"", "../lang/ja", "xx"} {
		if plain, _ := Lang(l); len(plain) != 0 {
			t.Errorf("Lang(%q) = %.40s", l, plain)
		}
	}
}
