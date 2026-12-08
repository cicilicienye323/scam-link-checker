package checker

import (
	_ "embed"
	"encoding/json"
	"strings"
	"unicode"
)

// confusables.json maps letters from other alphabets to the Latin letter or digit they
// look like, taken from Unicode's confusables.txt. limit: Unicode 18.0.0; replace the
// file when Unicode publishes a new version, or new look-alike letters pass unseen.
//
//go:embed confusables.json
var confusablesJSON []byte

var confusables = mustLoadConfusables(confusablesJSON)

func mustLoadConfusables(data []byte) map[rune]rune {
	var f struct {
		Map map[string]string `json:"map"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		panic("checker: invalid confusables.json: " + err.Error())
	}
	m := make(map[rune]rune, len(f.Map))
	for from, to := range f.Map {
		m[[]rune(from)[0]] = []rune(to)[0]
	}
	return m
}

// FakeLetter is a letter from another alphabet that looks like a Latin letter.
type FakeLetter struct {
	Letter    string `json:"letter"`
	LooksLike string `json:"looksLike"`
	// Script is Cyrillic, Greek, Armenian, or Other.
	Script string `json:"script"`
}

// latinForm replaces every look-alike letter of host with the Latin letter it copies.
func latinForm(host string) (string, []FakeLetter) {
	var b strings.Builder
	var fakes []FakeLetter
	for _, r := range host {
		latin, ok := confusables[r]
		if !ok {
			b.WriteRune(r)
			continue
		}
		b.WriteRune(latin)
		fakes = append(fakes, FakeLetter{Letter: string(r), LooksLike: string(latin), Script: scriptOf(r)})
	}
	return b.String(), fakes
}

func scriptOf(r rune) string {
	switch {
	case unicode.Is(unicode.Cyrillic, r):
		return "Cyrillic"
	case unicode.Is(unicode.Greek, r):
		return "Greek"
	case unicode.Is(unicode.Armenian, r):
		return "Armenian"
	}
	return "Other"
}
