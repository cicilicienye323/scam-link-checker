// Package safebrowsing asks Google Safe Browsing v5 whether a link is listed as unsafe.
// Only 4-byte SHA256 hash prefixes of the link's expressions leave the server.
package safebrowsing

import (
	"container/heap"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/idna"
	"google.golang.org/protobuf/encoding/protowire"
)

const (
	defaultBase = "https://safebrowsing.googleapis.com"
	// lookupTimeout caps one question to Google, connection included.
	lookupTimeout = 3 * time.Second
	// maxBody caps the answer read; an answer for 30 prefixes is a few KB.
	maxBody = 64 << 10
	// maxListedAge: Google's terms allow a warning only on data received within the past 30 minutes.
	maxListedAge = 30 * time.Minute
	// maxCacheAge caps any cache duration Google sends; our own bound, so an absurd value cannot
	// keep "not listed" until restart.
	maxCacheAge = 24 * time.Hour
	// limit: the cache keeps Google's answers for at most maxEntries 4-byte prefixes (about 1 MB).
	// Raise it if the Google quota runs out because the same links are asked again too often.
	maxEntries = 10000
	// limit: Google is asked at most callsPerMinute times in any running minute, all visitors
	// together: 10,000 requests a day (project quota, 2026-12-10) / 1,440 minutes. Raise it with the quota.
	callsPerMinute = 6
	// failurePause: after Google fails to answer, nobody asks it again for this long.
	failurePause = 60 * time.Second
)

// ErrUnavailable means Google gave no usable answer, for any reason.
var ErrUnavailable = errors.New("safebrowsing: no answer from Google")

// Options configure a Client. Base and Now exist for tests; production sets only Key.
type Options struct {
	// Key is the Safe Browsing API key. Empty means no client.
	Key string
	// Base, when set, replaces https://safebrowsing.googleapis.com.
	Base string
	// Now, when set, replaces time.Now for cache expiry.
	Now func() time.Time
}

// Client looks links up and remembers Google's answers for as long as Google allows. While Run
// keeps Google's hash lists fresh, only links with a prefix in them are asked about.
type Client struct {
	key      string
	base     string
	now      func() time.Time
	http     *http.Client
	listHTTP *http.Client

	mu sync.Mutex
	// cache holds Google's answer per 4-byte prefix asked.
	cache map[[4]byte]entry
	// expiring orders cache entries by expiry so eviction pops the soonest; it may hold stale items.
	expiring expiryHeap
	// calls holds when Google was last asked, at most callsPerMinute times.
	calls []time.Time
	// pausedUntil is set after a failed answer; Google is not asked before it.
	pausedUntil time.Time
	// lists holds the local hash lists by name, listsAt when all were last updated, and
	// nextUpdate when Update downloads again.
	lists      map[string]*localList
	listsAt    time.Time
	nextUpdate time.Time
	// listFailures counts failed list updates in a row.
	listFailures int
}

// entry is Google's answer for one 4-byte prefix: the listed full hashes under it with their
// threat type, none when nothing is listed.
type entry struct {
	listed  map[[32]byte]string
	expires time.Time
}

// New returns a Client, or nil when no key is given.
func New(o Options) *Client {
	if o.Key == "" {
		return nil
	}
	base := strings.TrimRight(o.Base, "/")
	if base == "" {
		base = defaultBase
	}
	now := o.Now
	if now == nil {
		now = time.Now
	}
	return &Client{
		key: o.Key, base: base, now: now,
		http:     &http.Client{Timeout: lookupTimeout},
		listHTTP: &http.Client{Timeout: listTimeout},
		cache:    map[[4]byte]entry{},
	}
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
	var hashes [][32]byte
	for _, e := range Expressions(link) {
		hashes = append(hashes, sha256.Sum256([]byte(e)))
	}
	now := c.now()
	threat, missing := c.cached(hashes, now)
	if threat != "" || len(missing) == 0 {
		return threat, nil
	}
	if !c.mayAsk(now) {
		return "", ErrUnavailable
	}
	listed, keep, err := c.search(ctx, missing)
	if err != nil {
		if ctx.Err() == nil { // a visitor leaving is not Google failing
			c.mu.Lock()
			c.pausedUntil = now.Add(failurePause)
			c.mu.Unlock()
		}
		return "", err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.makeRoom(len(missing), now)
	for _, p := range missing {
		e := entry{expires: now.Add(keep)}
		for h, t := range listed {
			if [4]byte(h[:4]) == p {
				if e.listed == nil {
					e.listed = map[[32]byte]string{}
				}
				e.listed[h] = t
				e.expires = now.Add(min(keep, maxListedAge))
			}
		}
		c.cache[p] = e
		heap.Push(&c.expiring, expiring{prefix: p, expires: e.expires})
	}
	for _, h := range hashes {
		if t := listed[h]; t != "" {
			return t, nil
		}
	}
	return "", nil
}

// mayAsk reports whether Google may be asked now, and if so counts the call.
func (c *Client) mayAsk(now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.Before(c.pausedUntil) {
		return false
	}
	recent := c.calls[:0]
	for _, t := range c.calls {
		if now.Sub(t) < time.Minute {
			recent = append(recent, t)
		}
	}
	c.calls = recent
	if len(c.calls) >= callsPerMinute {
		return false
	}
	c.calls = append(c.calls, now)
	return true
}

// cached returns a listed threat found in the cache, and the prefixes Google must be asked about:
// those not answered or expired. With fresh local lists, a prefix outside them needs no answer.
func (c *Client) cached(hashes [][32]byte, now time.Time) (string, [][4]byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	useLists := c.listsFresh(now)
	var missing [][4]byte
	for _, h := range hashes {
		if useLists && !c.inLists(h) {
			continue
		}
		p := [4]byte(h[:4])
		e, ok := c.cache[p]
		if !ok || !now.Before(e.expires) {
			delete(c.cache, p)
			if !slices.Contains(missing, p) {
				missing = append(missing, p)
			}
			continue
		}
		if t := e.listed[h]; t != "" {
			return t, nil
		}
	}
	return "", missing
}

// makeRoom frees space for n entries, closest to expiry first, so expired ones go before live ones.
func (c *Client) makeRoom(n int, now time.Time) {
	if len(c.expiring) > 2*maxEntries {
		c.rebuildExpiring() // stale items pile up as entries expire or are replaced
	}
	for len(c.cache)+n > maxEntries && len(c.expiring) > 0 {
		e := heap.Pop(&c.expiring).(expiring)
		if have, ok := c.cache[e.prefix]; ok && have.expires.Equal(e.expires) {
			delete(c.cache, e.prefix)
		}
	}
}

func (c *Client) rebuildExpiring() {
	c.expiring = c.expiring[:0]
	for p, e := range c.cache {
		c.expiring = append(c.expiring, expiring{prefix: p, expires: e.expires})
	}
	heap.Init(&c.expiring)
}

// expiring is one cache entry's place in the expiry order.
type expiring struct {
	prefix  [4]byte
	expires time.Time
}

// expiryHeap is a min-heap by expiry, for container/heap.
type expiryHeap []expiring

func (h expiryHeap) Len() int           { return len(h) }
func (h expiryHeap) Less(i, j int) bool { return h[i].expires.Before(h[j].expires) }
func (h expiryHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *expiryHeap) Push(x any)        { *h = append(*h, x.(expiring)) }
func (h *expiryHeap) Pop() any {
	old := *h
	e := old[len(old)-1]
	*h = old[:len(old)-1]
	return e
}

// search sends 4-byte prefixes to hashes:search and returns the listed full hashes with their
// threat type, and how long the answer may be kept.
func (c *Client) search(ctx context.Context, prefixes [][4]byte) (map[[32]byte]string, time.Duration, error) {
	q := url.Values{"key": {c.key}}
	for _, p := range prefixes {
		q.Add("hashPrefixes", base64.StdEncoding.EncodeToString(p[:]))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/v5/hashes:search?"+q.Encode(), nil)
	if err != nil {
		return nil, 0, ErrUnavailable
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, ErrUnavailable // the error text holds the URL, and the URL holds the key
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, ErrUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(body) > maxBody {
		return nil, 0, ErrUnavailable // a cut answer can parse and silently drop listed hashes
	}
	return parseSearchHashes(body)
}

// Threat types by wire number, from google/security/safebrowsing/v5/safebrowsing.proto.
var threatTypes = map[uint64]string{
	1: "MALWARE",
	2: "SOCIAL_ENGINEERING",
	3: "UNWANTED_SOFTWARE",
	4: "POTENTIALLY_HARMFUL_APPLICATION",
}

// parseSearchHashes reads a SearchHashesResponse: full_hashes = 1, cache_duration = 2.
func parseSearchHashes(b []byte) (map[[32]byte]string, time.Duration, error) {
	listed := map[[32]byte]string{}
	var keep time.Duration
	err := eachField(b, func(num protowire.Number, typ protowire.Type, v []byte, _ uint64) error {
		switch {
		case num == 1 && typ == protowire.BytesType:
			h, threat, err := parseFullHash(v)
			if err != nil {
				return err
			}
			if threat != "" {
				listed[h] = threat
			}
		case num == 2 && typ == protowire.BytesType:
			d, err := parseDuration(v)
			if err != nil {
				return err
			}
			keep = d
		}
		return nil
	})
	if err != nil {
		return nil, 0, ErrUnavailable
	}
	return listed, keep, nil
}

// parseFullHash reads a FullHash: full_hash = 1, full_hash_details = 2.
// The threat is the first detail that may be enforced, or "" when none may.
func parseFullHash(b []byte) ([32]byte, string, error) {
	var h [32]byte
	threat, haveHash := "", false
	err := eachField(b, func(num protowire.Number, typ protowire.Type, v []byte, _ uint64) error {
		switch {
		case num == 1 && typ == protowire.BytesType && len(v) == len(h):
			copy(h[:], v)
			haveHash = true
		case num == 2 && typ == protowire.BytesType && threat == "":
			t, err := parseDetail(v)
			if err != nil {
				return err
			}
			threat = t
		}
		return nil
	})
	if !haveHash {
		threat = ""
	}
	return h, threat, err
}

// parseDetail reads a FullHashDetail: threat_type = 1, attributes = 2. Google's rules: an unknown or
// unspecified threat type is disregarded, CANARY must not be enforced and FRAME_ONLY only on frames,
// so any attribute at all leaves the detail unused.
func parseDetail(b []byte) (string, error) {
	threat, attributes := "", false
	err := eachField(b, func(num protowire.Number, typ protowire.Type, _ []byte, n uint64) error {
		switch {
		case num == 1 && typ == protowire.VarintType:
			threat = threatTypes[n]
		case num == 2:
			attributes = true
		}
		return nil
	})
	if attributes {
		threat = ""
	}
	return threat, err
}

// parseDuration reads a google.protobuf.Duration: seconds = 1, nanos = 2, kept within
// 0 to maxCacheAge. A negative value (a varint at or above 1<<63) counts as 0.
func parseDuration(b []byte) (time.Duration, error) {
	const maxSeconds = uint64(maxCacheAge / time.Second)
	var seconds, nanos uint64
	err := eachField(b, func(num protowire.Number, typ protowire.Type, _ []byte, n uint64) error {
		if typ != protowire.VarintType {
			return nil
		}
		switch {
		case n >= 1<<63:
			n = 0
		case num == 1 && n > maxSeconds:
			n = maxSeconds
		case num == 2 && n >= uint64(time.Second):
			n = 0
		}
		switch num {
		case 1:
			seconds = n
		case 2:
			nanos = n
		}
		return nil
	})
	return min(time.Duration(seconds)*time.Second+time.Duration(nanos), maxCacheAge), err
}

var errMalformed = errors.New("safebrowsing: malformed answer")

// eachField walks the fields of one protobuf message. Length-delimited values come as v,
// varints as n; other fields are skipped.
func eachField(b []byte, f func(num protowire.Number, typ protowire.Type, v []byte, n uint64) error) error {
	for len(b) > 0 {
		num, typ, tagLen := protowire.ConsumeTag(b)
		if tagLen < 0 {
			return errMalformed
		}
		b = b[tagLen:]
		var v []byte
		var n uint64
		var size int
		switch typ {
		case protowire.BytesType:
			v, size = protowire.ConsumeBytes(b)
		case protowire.VarintType:
			n, size = protowire.ConsumeVarint(b)
		default:
			size = protowire.ConsumeFieldValue(num, typ, b)
		}
		if size < 0 {
			return errMalformed
		}
		b = b[size:]
		if err := f(num, typ, v, n); err != nil {
			return err
		}
	}
	return nil
}
