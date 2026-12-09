// Package server wires the HTTP routes of the app.
package server

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"time"

	"github.com/cicilicienye323/scam-link-checker/internal/checker"
	"github.com/cicilicienye323/scam-link-checker/internal/rdap"
	"github.com/cicilicienye323/scam-link-checker/internal/unshort"
)

// New returns the HTTP handler: the health check and the built web UI.
func New(db *sql.DB, static fs.FS) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", healthz(db))
	mux.Handle("POST /api/check", newVisitorLimit().wrap(http.HandlerFunc(check)))
	mux.Handle("GET /", http.FileServerFS(static))
	return mux
}

// Test seams for short link tracing. Only tests in this package change them.
var (
	// shortenerAddr, when set, replaces the network address dialed for a shortener.
	shortenerAddr func(addr string) string
	// blockPrivateIPs refuses connections to loopback, private and link-local addresses.
	blockPrivateIPs = true
	// shortenerTLS, when set, replaces the TLS settings used with shorteners.
	shortenerTLS *tls.Config
	// rdapBase, when set, replaces the RDAP server URL for a top-level domain; "" means none.
	rdapBase func(tld string) string
)

// maxTraces is how many short link traces may run at once across all visitors, so a flood of
// checks cannot get the server's address blocked by bit.ly and the other shorteners.
const maxTraces = 20

var traceSlots = make(chan struct{}, maxTraces)

// maxCheckBody caps the request body; a valid link is at most checker.MaxLinkLength.
const maxCheckBody = 4096

// check judges one pasted link. Bad input of any kind is answered with not_a_link.
func check(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Link string `json:"link"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxCheckBody)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "not_a_link"})
		return
	}
	res, err := checker.Check(req.Link)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "not_a_link"})
		return
	}
	if unshort.IsShortener(res.Host) {
		res = traceShort(r.Context(), res)
	}
	// An IP address has no registration date; an untraceable short link has no owner to ask about.
	if res.Reason != checker.ReasonUntraceable && net.ParseIP(res.Host) == nil {
		res = addAge(r.Context(), res)
	}
	writeJSON(w, http.StatusOK, res)
}

// traceShort judges the target of a short link, or marks the link untraceable.
func traceShort(ctx context.Context, short checker.Result) checker.Result {
	untraceable := checker.Result{
		Verdict: checker.VerdictUnknown, Reason: checker.ReasonUntraceable,
		Link: short.Link, Host: short.Host, Owner: short.Owner, ShortLink: short.Link,
	}
	select {
	case traceSlots <- struct{}{}:
		defer func() { <-traceSlots }()
	default:
		return untraceable
	}
	tracer := unshort.New(unshort.Options{Addr: shortenerAddr, AllowPrivate: !blockPrivateIPs, TLS: shortenerTLS})
	target, err := tracer.Trace(ctx, short.Link)
	if err != nil {
		return untraceable
	}
	res, err := checker.Check(target)
	if err != nil {
		return untraceable
	}
	res.ShortLink = short.Link
	return res
}

// addAge adds when the owner was registered. The verdict never changes because of it.
func addAge(ctx context.Context, res checker.Result) checker.Result {
	client := rdap.New(rdap.Options{Base: rdapBase, AllowPrivate: !blockPrivateIPs})
	at, err := client.Registered(ctx, res.Owner)
	if err != nil {
		res.Age = "unknown"
		return res
	}
	res.RegisteredAt = at.Format(time.RFC3339)
	return res
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// healthz reports 200 when the database answers a ping, 503 otherwise.
func healthz(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()

		status, body := http.StatusOK, map[string]string{"status": "ok"}
		if err := db.PingContext(ctx); err != nil {
			status, body = http.StatusServiceUnavailable, map[string]string{"status": "database unavailable"}
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
}
