package server

import (
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// maxChecksPerMinute is how many checks one visitor address may send in one minute.
// limit: counted in memory per process, so a restart resets it and two processes count apart;
// many phone users share one address (CGNAT), so raise this number if honest visitors are refused.
const maxChecksPerMinute = 30

// visitorLimit refuses a visitor's checks past maxChecksPerMinute within a one-minute window
// that starts at the visitor's first check.
type visitorLimit struct {
	mu   sync.Mutex
	seen map[string]window
}

type window struct {
	start time.Time
	n     int
}

func newVisitorLimit() *visitorLimit {
	return &visitorLimit{seen: map[string]window{}}
}

// wrap answers 429 too_many_checks instead of calling next once the visitor is over the limit.
func (l *visitorLimit) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !l.allow(visitor(r), time.Now()) {
			// Read the small body first: answering before it arrives and then closing the
			// connection resets it, and the visitor never sees the 429.
			_, _ = io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, maxCheckBody))
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too_many_checks"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (l *visitorLimit) allow(who string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	w, ok := l.seen[who]
	if !ok || now.Sub(w.start) >= time.Minute {
		l.forgetOld(now)
		w = window{start: now}
	}
	w.n++
	l.seen[who] = w
	return w.n <= maxChecksPerMinute
}

// forgetOld drops visitors whose window has ended, so the map holds at most one minute of visitors.
func (l *visitorLimit) forgetOld(now time.Time) {
	for who, w := range l.seen {
		if now.Sub(w.start) >= time.Minute {
			delete(l.seen, who)
		}
	}
}

// visitor is the address of whoever sent r. The server listens on 127.0.0.1 only, so a request
// from a loopback address came through the reverse proxy, which appends the real visitor
// as the last X-Forwarded-For value. Anyone else's X-Forwarded-For is ignored.
func visitor(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
			parts := strings.Split(xff[len(xff)-1], ",")
			if last := strings.TrimSpace(parts[len(parts)-1]); last != "" {
				return last
			}
		}
	}
	return host
}
