package rdap

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"github.com/cicilicienye323/scam-link-checker/internal/unshort"
)

const (
	// lookupTimeout caps one registry lookup, connection included.
	lookupTimeout = 3 * time.Second
	// maxBody caps the registry answer read; a domain answer is a few KB.
	maxBody = 256 << 10
)

// ErrUnknown means the registration date could not be learned, for any reason.
var ErrUnknown = errors.New("rdap: registration date unknown")

var errBlocked = errors.New("rdap: address is not public")

// Options exist for tests in other packages; production passes the zero value.
type Options struct {
	// Base, when set, replaces BaseFor.
	Base func(tld string) string
	// AllowPrivate turns the address guard off.
	AllowPrivate bool
}

// Client asks registries for registration dates.
type Client struct {
	client *http.Client
	base   func(tld string) string
}

// New returns a Client. Each Client opens fresh connections and keeps none idle.
func New(o Options) *Client {
	dialer := &net.Dialer{Timeout: lookupTimeout}
	if !o.AllowPrivate {
		dialer.Control = refuseBlocked
	}
	base := o.Base
	if base == nil {
		base = BaseFor
	}
	return &Client{
		client: &http.Client{
			Transport: &http.Transport{
				Proxy:                  nil, // the guard must see the real address, never a proxy's
				DialContext:            dialer.DialContext,
				DisableKeepAlives:      true,
				MaxResponseHeaderBytes: 16 << 10,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		base: base,
	}
}

// refuseBlocked runs after DNS and right before connect, so DNS rebinding cannot slip past it.
func refuseBlocked(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || unshort.IsBlockedIP(ap.Addr()) {
		return errBlocked
	}
	return nil
}

// Registered returns when domain was registered, asking the registry of its top-level domain.
// limit: no retry and no cache, so each call is one request; add an in-memory cache if
// registries start answering 429.
func (c *Client) Registered(ctx context.Context, domain string) (time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()

	if !isDomainName(domain) {
		return time.Time{}, ErrUnknown
	}
	base := c.base(domain[strings.LastIndex(domain, ".")+1:])
	if base == "" {
		return time.Time{}, ErrUnknown
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"domain/"+domain, nil)
	if err != nil {
		return time.Time{}, ErrUnknown
	}
	req.Header.Set("Accept", "application/rdap+json")
	resp, err := c.client.Do(req)
	if err != nil {
		return time.Time{}, ErrUnknown
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return time.Time{}, ErrUnknown
	}

	var body struct {
		Events []struct {
			Action string    `json:"eventAction"`
			Date   time.Time `json:"eventDate"`
		} `json:"events"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(&body); err != nil {
		return time.Time{}, ErrUnknown
	}
	for _, e := range body.Events {
		if e.Action == "registration" && !e.Date.IsZero() {
			return e.Date.UTC(), nil
		}
	}
	return time.Time{}, ErrUnknown
}

// isDomainName reports whether domain holds only a-z, 0-9, "-" and ".", so it goes into
// the request path as is. limit: names in other scripts are not converted to punycode
// (xn--), so their age stays unknown.
func isDomainName(domain string) bool {
	if domain == "" {
		return false
	}
	for _, r := range domain {
		if !('a' <= r && r <= 'z' || '0' <= r && r <= '9' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}
