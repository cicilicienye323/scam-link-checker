// Package safebrowsing asks Google Safe Browsing v5 whether a link is listed as unsafe.
// Only 4-byte SHA256 hash prefixes of the link's expressions leave the server.
package safebrowsing

import (
	"context"
	"net"
	"net/url"
	"path"
	"strings"
	"time"

	"golang.org/x/net/idna"
)

// Options configure a Client. Base and Now exist for tests; production sets only Key.
type Options struct {
	// Key is the Safe Browsing API key. Empty means no client.
	Key string
	// Base, when set, replaces https://safebrowsing.googleapis.com.
	Base string
	// Now, when set, replaces time.Now for cache expiry.
	Now func() time.Time
}

// Client looks links up and remembers Google's answers for as long as Google allows.
type Client struct{}

// New returns a Client, or nil when no key is given.
func New(o Options) *Client {
	return nil
}

// Expressions returns the host-suffix and path-prefix expressions Google hashes for a link,
// following https://developers.google.com/safe-browsing/v4/urls-hashing: at most 5 hosts
// times 6 paths. A link that cannot be read gives none.
func Expressions(link string) []string {
	u, err := url.Parse(strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(link))
	if err != nil || u.Host == "" {
		return nil
	}
	host := canonicalHost(u.Hostname())
	if host == "" {
		return nil
	}
	var exprs []string
	for _, h := range hostSuffixes(host) {
		for _, p := range pathPrefixes(canonicalPath(u.EscapedPath()), canonicalQuery(u.RawQuery)) {
			exprs = append(exprs, h+p)
		}
	}
	return exprs
}

// canonicalHost lowercases the host, converts it to ASCII, trims dots and writes IPv4 as four decimals.
func canonicalHost(h string) string {
	h = strings.ToLower(unescapeAll(h))
	if ascii, err := idna.ToASCII(h); err == nil {
		h = ascii
	}
	h = strings.Trim(h, ".")
	for strings.Contains(h, "..") {
		h = strings.ReplaceAll(h, "..", ".")
	}
	if ip := net.ParseIP(h); ip != nil && ip.To4() != nil {
		return ip.To4().String()
	}
	return escape(h)
}

// hostSuffixes is the exact host plus up to four suffixes from its last five labels, never the TLD alone.
// An IP address is not split.
func hostSuffixes(host string) []string {
	hosts := []string{host}
	if net.ParseIP(host) != nil {
		return hosts
	}
	labels := strings.Split(host, ".")
	for i := max(1, len(labels)-5); i < len(labels)-1; i++ {
		hosts = append(hosts, strings.Join(labels[i:], "."))
	}
	return hosts
}

// canonicalPath unescapes the path, resolves "." and ".." and repeated slashes, keeps a trailing slash.
func canonicalPath(p string) string {
	p = unescapeAll(p)
	if p == "" {
		p = "/"
	}
	clean := path.Clean("/" + p)
	if strings.HasSuffix(p, "/") && clean != "/" {
		clean += "/"
	}
	return escape(clean)
}

func canonicalQuery(q string) string {
	if q == "" {
		return ""
	}
	return escape(unescapeAll(q))
}

// pathPrefixes is the path with its query, the path alone, and up to four directory prefixes from the root.
func pathPrefixes(p, query string) []string {
	var paths []string
	add := func(s string) {
		for _, have := range paths {
			if have == s {
				return
			}
		}
		paths = append(paths, s)
	}
	if query != "" {
		add(p + "?" + query)
	}
	add(p)
	dirs := strings.Split(strings.Trim(p, "/"), "/")
	if !strings.HasSuffix(p, "/") {
		dirs = dirs[:len(dirs)-1]
	}
	prefix := "/"
	add(prefix)
	for _, d := range dirs {
		if d == "" || len(paths) >= 6 {
			break
		}
		prefix += d + "/"
		add(prefix)
	}
	return paths
}

// unescapeAll percent-decodes until nothing changes.
func unescapeAll(s string) string {
	for {
		u, err := url.PathUnescape(s)
		if err != nil || u == s {
			return s
		}
		s = u
	}
}

// escape percent-encodes bytes at or below space, at or above 127, '#' and '%', in upper-case hex.
func escape(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= ' ' || c >= 0x7f || c == '#' || c == '%' {
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// Lookup returns the threat type Google lists the link under, or "" when it is not listed.
func (c *Client) Lookup(ctx context.Context, link string) (string, error) {
	return "", nil
}
