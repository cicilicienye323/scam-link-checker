// Package unshort asks known link shorteners where a short link leads.
// It is the only package that opens outbound connections.
package unshort

import (
	_ "embed"
	"encoding/json"
	"slices"
	"strings"
)

// shortener is one entry of shorteners.json. Every entry cites a report of the service being abused.
type shortener struct {
	Name   string `json:"name"`
	Source string `json:"source"`
}

//go:embed shorteners.json
var shortenersJSON []byte

var shorteners = mustLoadShorteners(shortenersJSON)

func mustLoadShorteners(data []byte) []string {
	var list []shortener
	if err := json.Unmarshal(data, &list); err != nil {
		panic("unshort: invalid shorteners.json: " + err.Error())
	}
	names := make([]string, len(list))
	for i, s := range list {
		names[i] = s.Name
	}
	return names
}

// IsShortener reports whether host is a listed shortener, with or without "www.".
func IsShortener(host string) bool {
	return slices.Contains(shorteners, strings.TrimPrefix(host, "www."))
}
