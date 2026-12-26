package webui

import (
	"bytes"
	"compress/gzip"
	"embed"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// The page's texts in other languages, by the English text
// (web/i18n/README.md). app: the page's own, daemon: the daemon's.
//
//go:embed lang/*.json
var langFiles embed.FS

// Langs are the languages besides English.
var Langs = []string{"zh-Hans", "zh-Hant", "ja", "ko"}

// PickLang is the language for a browser that sent this Accept-Language
// header: "" is English.
func PickLang(accept string) string {
	type choice struct {
		lang string
		q    float64
	}
	var cs []choice
	for _, part := range strings.Split(accept, ",") {
		tag, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		q := 1.0
		if v, ok := strings.CutPrefix(strings.TrimSpace(params), "q="); ok {
			f, err := strconv.ParseFloat(v, 64)
			if err != nil {
				continue
			}
			q = f
		}
		if l, ok := langOf(tag); ok && q > 0 {
			cs = append(cs, choice{l, q})
		}
	}
	if len(cs) == 0 {
		return ""
	}
	sort.SliceStable(cs, func(i, j int) bool { return cs[i].q > cs[j].q })
	return cs[0].lang
}

// langOf is the page's language for a language tag, false when it has
// none.
func langOf(tag string) (string, bool) {
	sub := strings.Split(strings.ToLower(strings.TrimSpace(tag)), "-")
	switch sub[0] {
	case "en":
		return "", true
	case "ja", "ko":
		return sub[0], true
	case "zh":
		for _, s := range sub[1:] {
			switch s {
			case "hans":
				return "zh-Hans", true
			case "hant", "tw", "hk", "mo":
				return "zh-Hant", true
			}
		}
		return "zh-Hans", true
	}
	return "", false
}

var (
	langMu   sync.Mutex
	langDone = map[string][2][]byte{}
)

// Lang is the script that gives the page its texts in lang, plain and
// compressed with gzip. It is empty for English.
func Lang(lang string) (plain, gz []byte) {
	langMu.Lock()
	defer langMu.Unlock()
	if d, ok := langDone[lang]; ok {
		return d[0], d[1]
	}
	if b, err := langFiles.ReadFile("lang/" + lang + ".json"); err == nil {
		var texts struct {
			Lang   string            `json:"lang"`
			App    map[string]string `json:"app"`
			Daemon map[string]string `json:"daemon"`
		}
		if json.Unmarshal(b, &texts) == nil {
			texts.Lang = lang
			// Marshal writes <, > and & as \u003c and so on, and the two
			// line separators too: safe in a script.
			if b, err = json.Marshal(texts); err == nil {
				plain = []byte("window.SNAKE_LANG=" + string(b) + ";\n")
			}
		}
	}
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	_, _ = zw.Write(plain)
	_ = zw.Close()
	langDone[lang] = [2][]byte{plain, buf.Bytes()}
	return plain, buf.Bytes()
}
