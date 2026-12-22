// Package checker judges a pasted link by reading its address only.
// It never connects to the link and stores nothing.
package checker

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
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
	ReasonLookalike      = "lookalike"
	ReasonNoMatch        = "no_match"
	// ReasonHomograph means the address matches a brand once look-alike letters are read as Latin.
	ReasonHomograph = "homograph"
	// ReasonUntraceable is set by the server when a short link's target stays unknown.
	ReasonUntraceable = "untraceable"
	// ReasonReported is set by the server when Google Safe Browsing lists a link the address check left unknown.
	ReasonReported = "reported"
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
	// Keyword is the brand keyword found in the host, set only for brand_in_host.
	Keyword string `json:"keyword,omitempty"`
	// ShortLink is the pasted short link, set by the server when the result is for its target.
	ShortLink string `json:"shortLink,omitempty"`
	// RegisteredAt is when the owner was registered (RFC 3339, UTC), set by the server from RDAP.
	RegisteredAt string `json:"registeredAt,omitempty"`
	// Age is "unknown" when RDAP was asked but gave no registration date.
	Age string `json:"age,omitempty"`
	// LooksLike is the owner with look-alike letters read as Latin, set only for homograph.
	LooksLike string `json:"looksLike,omitempty"`
	// FakeLetters lists the look-alike letters in the host, set for homograph and mixed script.
	FakeLetters []FakeLetter `json:"fakeLetters,omitempty"`
	// MixedScript is true when a label mixes a-z with letters of another alphabet and no brand matched.
	MixedScript bool `json:"mixedScript,omitempty"`
	// ThreatType is the Google Safe Browsing threat type, set only for reported.
	ThreatType string `json:"threatType,omitempty"`
	// Blocklist is "unavailable" when Google Safe Browsing was asked but gave no answer.
	Blocklist string `json:"blocklist,omitempty"`
	// FreeHosting is the free subdomain service the host sits on (blogspot.com), set when no brand matched.
	FreeHosting string `json:"freeHosting,omitempty"`
	// RiskyTLD is the host's TLD when it is among those most used for phishing (top), set when no brand matched.
	RiskyTLD string `json:"riskyTld,omitempty"`
	// PathBrand is the brand named in a short part of the path, set when no brand matched the host.
	PathBrand string `json:"pathBrand,omitempty"`
	// OtherAddress is the host of another owner carried in a query value (next=https://evil.com).
	OtherAddress string `json:"otherAddress,omitempty"`
}

// Check reads the pasted text as a link and judges its address.
func Check(input string) (Result, error) {
	u, err := parse(input)
	if err != nil {
		return Result{}, err
	}
	host := u.Hostname()
	res := Result{Verdict: VerdictUnknown, Reason: ReasonNoMatch, Link: displayLink(u), Host: host, Owner: host}
	if net.ParseIP(host) != nil {
		return res, nil
	}
	owner, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return Result{}, ErrNotALink
	}
	res.Owner = owner
	res.OtherAddress = otherAddress(u.RawQuery, owner)
	if latin, fakes := latinForm(host); len(fakes) > 0 {
		if latinOwner, err := publicsuffix.EffectiveTLDPlusOne(latin); err == nil {
			var probe Result
			if matchBrand(&probe, latin, latinOwner) {
				res.Verdict, res.Reason, res.Brand = VerdictDanger, ReasonHomograph, probe.Brand
				res.LooksLike, res.FakeLetters = latinOwner, fakes
				return res, nil
			}
		}
	}
	if matchBrand(&res, host, owner) {
		return res, nil
	}
	if mixesScripts(host) {
		_, res.FakeLetters = latinForm(host)
		res.MixedScript = true
	}
	res.FreeHosting, res.RiskyTLD = generalSigns(host)
	res.PathBrand = pathBrand(u.Path)
	return res, nil
}

// matchBrand sets the verdict when host or its owner matches a brand, and reports whether it did.
func matchBrand(res *Result, host, owner string) bool {
	for _, b := range brands {
		if slices.Contains(b.OfficialDomains, owner) {
			res.Verdict, res.Reason, res.Brand = VerdictOfficial, ReasonOfficialDomain, b.info()
			return true
		}
	}
	for _, b := range brands {
		for _, d := range b.OfficialDomains {
			if strings.HasPrefix(host, d+".") {
				res.Verdict, res.Reason, res.Brand = VerdictDanger, ReasonOfficialPrefix, b.info()
				return true
			}
		}
	}
	if b, k, ok := brandInHost(host); ok {
		res.Verdict, res.Reason, res.Brand, res.Keyword = VerdictDanger, ReasonBrandInHost, b.info(), k
		return true
	}
	if b, ok := lookalike(owner); ok {
		res.Verdict, res.Reason, res.Brand = VerdictDanger, ReasonLookalike, b.info()
		return true
	}
	return false
}

// minLookalikeKeyword is the shortest keyword checked for one-letter lookalikes;
// shorter keywords match too many ordinary words.
const minLookalikeKeyword = 5

// lookalike reports a brand whose keyword is one letter away from the owner's name,
// the owner without its public suffix (tokopedla.com -> tokopedla).
func lookalike(owner string) (brand, bool) {
	suffix, _ := publicsuffix.PublicSuffix(owner)
	name := strings.TrimSuffix(owner, "."+suffix)
	for _, b := range brands {
		for _, k := range b.Keywords {
			if len(k) >= minLookalikeKeyword && oneEditApart(name, k) {
				return b, true
			}
		}
	}
	return brand{}, false
}

// oneEditApart reports whether a and b differ by exactly one substituted, inserted,
// deleted, or swapped-neighbour letter.
func oneEditApart(a, b string) bool {
	if a == b {
		return false
	}
	if len(a) < len(b) {
		a, b = b, a
	}
	switch len(a) - len(b) {
	case 0:
		i := 0
		for a[i] == b[i] {
			i++
		}
		if a[i+1:] == b[i+1:] {
			return true // substitution
		}
		return i+1 < len(a) && a[i] == b[i+1] && a[i+1] == b[i] && a[i+2:] == b[i+2:] // swap
	case 1:
		i := 0
		for i < len(b) && a[i] == b[i] {
			i++
		}
		return a[i+1:] == b[i:] // insertion or deletion
	}
	return false
}

// brandInHost finds a brand keyword in the host that stands on its own (between dots, "-", "_" or
// digits) or is glued only to common scam words: klikbcabisnis counts, danamon (dana+mon) does not.
// When several brands match, the longest keyword wins.
func brandInHost(host string) (brand, string, bool) {
	words := strings.FieldsFunc(host, func(r rune) bool {
		return r == '.' || r == '-' || r == '_' || (r >= '0' && r <= '9')
	})
	var best brand
	keyword := ""
	for _, b := range brands {
		for _, k := range b.Keywords {
			if len(k) <= len(keyword) {
				continue
			}
			for _, w := range words {
				if gluedToScamWords(w, k) {
					best, keyword = b, k
					break
				}
			}
		}
	}
	return best, keyword, keyword != ""
}

// gluedToScamWords reports whether w is k with only scamWords, or nothing, before and after it.
func gluedToScamWords(w, k string) bool {
	for i := strings.Index(w, k); i >= 0; {
		if splitsIntoScamWords(w[:i]) && splitsIntoScamWords(w[i+len(k):]) {
			return true
		}
		next := strings.Index(w[i+1:], k)
		if next < 0 {
			break
		}
		i += 1 + next
	}
	return false
}

// splitsIntoScamWords reports whether s is empty or a run of scamWords, such as "klik" or "myonline".
func splitsIntoScamWords(s string) bool {
	ok := make([]bool, len(s)+1) // ok[i]: s[:i] splits into scam words
	ok[0] = true
	for i := 1; i <= len(s); i++ {
		for _, sw := range scamWords {
			if j := i - len(sw); j >= 0 && ok[j] && s[j:i] == sw {
				ok[i] = true
				break
			}
		}
	}
	return ok[len(s)]
}

// scamWords are words fake addresses glue to a brand name. No single letters: they would let
// ordinary words through (abcam = a+bca+m).
// limit: a fake that glues the brand to a word missing here (danacepat) is not caught by this rule;
// add the word when such fakes are reported.
var scamWords = []string{
	"klik", "my", "cs", "care", "help", "call", "center", "official", "resmi", "login", "masuk",
	"secure", "aman", "verify", "verifikasi", "update", "akun", "account", "online", "mobile",
	"bisnis", "business", "bank", "promo", "hadiah", "undian", "bonus", "cashback", "poin", "point",
	"reward", "info", "id", "indonesia", "web", "app", "apps", "pay", "payment", "bayar", "tarif",
	"transfer", "kredit", "pinjaman", "loan", "layanan", "service", "support", "konfirmasi",
	"aktivasi", "blokir", "pengaduan", "kurir", "paket", "resi", "tracking", "cek", "gratis",
	"diskon", "voucher", "shop", "store", "express",
}

// browserIDNA is idna.Lookup without the two rules browsers skip (WHATWG URL "domain to
// ASCII"): "_" in a label and "--" at positions 3-4 are allowed, so such hosts are still checked.
var browserIDNA = idna.New(
	idna.MapForLookup(), idna.BidiRule(), idna.Transitional(false),
	idna.StrictDomainName(false), idna.CheckHyphens(false),
)

func isPlainASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// displayLink writes the link with the host in its own letters; url.URL.String
// would turn letters from other alphabets into %XX codes.
func displayLink(u *url.URL) string {
	s := u.String()
	escaped := strings.TrimPrefix((&url.URL{Scheme: "x", Host: u.Host}).String(), "x://")
	before := u.Scheme + "://"
	if u.User != nil {
		before += u.User.String() + "@"
	}
	return escapeDirectionMarks(strings.Replace(s, before+escaped, before+u.Host, 1))
}

// escapeDirectionMarks writes text-direction marks as %XX. The query keeps them raw,
// and a raw U+202E shows the rest of the link reversed on screen.
func escapeDirectionMarks(s string) string {
	if !strings.ContainsFunc(s, isDirectionMark) {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if !isDirectionMark(r) {
			b.WriteRune(r)
			continue
		}
		for _, c := range []byte(string(r)) {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func isDirectionMark(r rune) bool { return unicode.Is(unicode.Bidi_Control, r) }

// parse trims the paste, adds https:// when no scheme is given and lowercases the host.
func parse(input string) (*url.URL, error) {
	s := strings.TrimSpace(input)
	if s == "" || len(s) > MaxLinkLength {
		return nil, ErrNotALink
	}
	// A scheme only counts at the start: "://" after a "/", "?" or "#" belongs to the path,
	// query or fragment, as in bca.co.id/login?next=https://evil.com.
	if i := strings.Index(s, "://"); i < 0 || strings.ContainsAny(s[:i], "/?#") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, ErrNotALink
	}
	u.Host = strings.ToLower(u.Host)
	if host := u.Hostname(); !isPlainASCII(host) || strings.Contains(host, "xn--") {
		// The same rules browsers use: xn-- is decoded, full-width letters become plain ones.
		uni, err := browserIDNA.ToUnicode(host)
		if err != nil {
			return nil, ErrNotALink
		}
		port := u.Port()
		u.Host = uni
		if port != "" {
			u.Host += ":" + port
		}
	}
	if host := u.Hostname(); !strings.Contains(host, ".") || strings.HasSuffix(host, ".") {
		return nil, ErrNotALink
	}
	return u, nil
}

// mixesScripts reports whether one label of host holds both a-z and a letter outside the
// Latin alphabet. A label written wholly in one other alphabet (яндекс.рф) does not count.
func mixesScripts(host string) bool {
	for _, label := range strings.Split(host, ".") {
		ascii, other := false, false
		for _, r := range label {
			switch {
			case 'a' <= r && r <= 'z':
				ascii = true
			case unicode.IsLetter(r) && !unicode.Is(unicode.Latin, r):
				other = true
			}
		}
		if ascii && other {
			return true
		}
	}
	return false
}
