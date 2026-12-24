// Command server runs the scam link checker web app.
package main

import (
	"context"
	"errors"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/cicilicienye323/scam-link-checker/internal/safebrowsing"
	"github.com/cicilicienye323/scam-link-checker/internal/server"
	"github.com/cicilicienye323/scam-link-checker/web"
)

func main() {
	port := envOr("PORT", "8090")

	static, err := fs.Sub(web.Dist, "dist")
	if err != nil {
		log.Fatalf("load web ui: %v", err)
	}

	// Without a key, safebrowsing.New gives nil and links are not asked about.
	sb := safebrowsing.New(safebrowsing.Options{Key: os.Getenv("SAFE_BROWSING_API_KEY")})
	srv := newHTTPServer("127.0.0.1:"+port, server.New(static, server.WithSafeBrowsing(sb)))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if sb != nil {
		go sb.Run(ctx) // keeps Google's hash lists, so most links need no question to Google
	}

	go func() {
		log.Printf("listening on http://%s", srv.Addr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server: %v", err)
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("shutdown: %v", err)
	}
}

// newHTTPServer sets the limits every connection gets. A check needs at most about 8.3 seconds
// (short link trace 5 s, then RDAP 3.3 s alongside Safe Browsing 3 s), so WriteTimeout leaves room.
func newHTTPServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
