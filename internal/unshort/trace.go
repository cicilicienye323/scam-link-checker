package unshort

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

const (
	// maxRequests caps the requests sent for one short link, hops between shorteners included.
	maxRequests = 5
	// traceTimeout caps the whole trace, not each hop.
	traceTimeout = 5 * time.Second
)

// ErrUntraceable means the shorteners did not say where the link leads, for any reason.
var ErrUntraceable = errors.New("unshort: short link cannot be traced")

var errBlocked = errors.New("unshort: address is not public")

// Options exist for tests in other packages; production passes the zero value.
type Options struct {
	// Addr, when set, replaces the network address dialed.
	Addr func(addr string) string
	// AllowPrivate turns the address guard off.
	AllowPrivate bool
	// TLS, when set, replaces the TLS settings, so a test shortener's certificate is trusted.
	TLS *tls.Config
}

// Tracer asks listed shorteners where a link leads, reading headers only.
type Tracer struct {
	client *http.Client
}

// New returns a Tracer. Each Tracer opens fresh connections and keeps none idle.
func New(o Options) *Tracer {
	dialer := &net.Dialer{Timeout: traceTimeout}
	if !o.AllowPrivate {
		dialer.Control = refuseBlocked
	}
	transport := &http.Transport{
		Proxy: nil, // the guard must see the real address, never a proxy's
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if o.Addr != nil {
				addr = o.Addr(addr)
			}
			return dialer.DialContext(ctx, network, addr)
		},
		TLSClientConfig:        o.TLS,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 16 << 10,
	}
	return &Tracer{client: &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// refuseBlocked runs after DNS and right before connect, so DNS rebinding cannot slip past it.
func refuseBlocked(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || IsBlockedIP(ap.Addr()) {
		return errBlocked
	}
	return nil
}

// Trace follows link through listed shorteners and returns the first address that is not one.
// That address is never contacted. limit: HEAD only, so a shortener that refuses HEAD is
// untraceable; add a GET fallback that skips the body if real shorteners need it.
func (t *Tracer) Trace(ctx context.Context, link string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, traceTimeout)
	defer cancel()

	u, err := url.Parse(link)
	if err != nil {
		return "", ErrUntraceable
	}
	for range maxRequests {
		if u.Port() != "" {
			return "", ErrUntraceable
		}
		// Shorteners are always asked over https, so nobody on the path can rewrite the answer.
		ask := *u
		ask.Scheme = "https"
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, ask.String(), nil)
		if err != nil {
			return "", ErrUntraceable
		}
		resp, err := t.client.Do(req)
		if err != nil {
			return "", ErrUntraceable
		}
		resp.Body.Close()

		switch resp.StatusCode {
		case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
			http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		default:
			return "", ErrUntraceable
		}
		next, err := u.Parse(resp.Header.Get("Location"))
		if err != nil || resp.Header.Get("Location") == "" || (next.Scheme != "http" && next.Scheme != "https") {
			return "", ErrUntraceable
		}
		if !IsShortener(strings.ToLower(next.Hostname())) {
			return next.String(), nil
		}
		u = next
	}
	return "", ErrUntraceable
}
