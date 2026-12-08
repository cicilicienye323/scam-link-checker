// Package rdap asks domain registries when a domain was registered.
// It talks only to the RDAP servers named in the embedded IANA bootstrap file,
// never to the domain itself.
package rdap

import (
	_ "embed"
	"encoding/json"
	"strings"
)

// dns.json is the IANA RDAP bootstrap file for domains, published 2026-12-02.
// limit: a top-level domain added later has no server until this file is replaced
// with a fresh copy of https://data.iana.org/rdap/dns.json.
//
//go:embed dns.json
var bootstrapJSON []byte

var bases = mustLoadBootstrap(bootstrapJSON)

// mustLoadBootstrap maps each top-level domain to its first https RDAP server.
// Entries offering only plain http are left out.
func mustLoadBootstrap(b []byte) map[string]string {
	var f struct {
		Services [][][]string `json:"services"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		panic("rdap: invalid dns.json: " + err.Error())
	}
	m := make(map[string]string)
	for _, s := range f.Services {
		if len(s) < 2 {
			continue
		}
		for _, u := range s[1] {
			if !strings.HasPrefix(u, "https://") {
				continue
			}
			for _, tld := range s[0] {
				m[strings.ToLower(tld)] = u
			}
			break
		}
	}
	return m
}

// BaseFor returns the RDAP server URL for a top-level domain, or "" when there is none.
func BaseFor(tld string) string {
	return bases[strings.ToLower(tld)]
}
