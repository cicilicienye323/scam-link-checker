// Package checker judges a pasted link by reading its address only.
// It never connects to the link and stores nothing.
package checker

import (
	"errors"
	"net"
	"net/url"
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// MaxLinkLength is the longest pasted text accepted as a link.
const MaxLinkLength = 2048

// ErrNotALink means the text cannot be read as a web address.
var ErrNotALink = errors.New("not a link")

// Verdicts and reasons sent to the UI, which picks the plain-language text.
const (
	VerdictOfficial = "official"
	VerdictDanger   = "danger"
	VerdictUnknown  = "unknown"

	ReasonOfficialDomain = "official_domain"
	ReasonOfficialPrefix = "official_prefix"
	ReasonBrandInHost    = "brand_in_host"
	ReasonNoMatch        = "no_match"
)

// BrandInfo is the brand named in a result.
type BrandInfo struct {
	Name            string   `json:"name"`
	OfficialDomains []string `json:"officialDomains"`
}

// Result is the outcome of one check.
type Result struct {
	Verdict string     `json:"verdict"`
	Reason  string     `json:"reason"`
	Link    string     `json:"link"`
	Host    string     `json:"host"`
	Owner   string     `json:"owner"`
	Brand   *BrandInfo `json:"brand"`
}

// Check reads the pasted text as a link and judges its address.
func Check(input string) (Result, error) {
	u, err := parse(input)
	if err != nil {
		return Result{}, err
	}
	host := u.Hostname()
	res := Result{Verdict: VerdictUnknown, Reason: ReasonNoMatch, Link: u.String(), Host: host, Owner: host}
	if net.ParseIP(host) != nil {
		return res, nil
	}
	owner, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return Result{}, ErrNotALink
	}
	res.Owner = owner
	for _, b := range brands {
		if slices.Contains(b.OfficialDomains, owner) {
			res.Verdict, res.Reason, res.Brand = VerdictOfficial, ReasonOfficialDomain, b.info()
			return res, nil
		}
	}
	for _, b := range brands {
		for _, d := range b.OfficialDomains {
			if strings.HasPrefix(host, d+".") {
				res.Verdict, res.Reason, res.Brand = VerdictDanger, ReasonOfficialPrefix, b.info()
				return res, nil
			}
		}
	}
	if b, ok := brandInHost(host); ok {
		res.Verdict, res.Reason, res.Brand = VerdictDanger, ReasonBrandInHost, b.info()
		return res, nil
	}
	return res, nil
}

// brandInHost finds a brand keyword anywhere in the host, glued words included.
// When several brands match, the longest keyword wins.
func brandInHost(host string) (brand, bool) {
	var best brand
	bestLen := 0
	for _, b := range brands {
		for _, k := range b.Keywords {
			if len(k) > bestLen && strings.Contains(host, k) {
				best, bestLen = b, len(k)
			}
		}
	}
	return best, bestLen > 0
}

// parse trims the paste, adds https:// when no scheme is given and lowercases the host.
func parse(input string) (*url.URL, error) {
	s := strings.TrimSpace(input)
	if s == "" || len(s) > MaxLinkLength {
		return nil, ErrNotALink
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, ErrNotALink
	}
	u.Host = strings.ToLower(u.Host)
	if host := u.Hostname(); !strings.Contains(host, ".") || strings.HasSuffix(host, ".") {
		return nil, ErrNotALink
	}
	return u, nil
}
