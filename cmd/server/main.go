// Command server runs the scam link checker web app.
package main

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	_ "modernc.org/sqlite"

	"github.com/cicilicienye323/scam-link-checker/internal/safebrowsing"
	"github.com/cicilicienye323/scam-link-checker/internal/server"
	"github.com/cicilicienye323/scam-link-checker/web"
)

func main() {
	port := envOr("PORT", "8090")
	dbPath := envOr("DB_PATH", "data/app.db")

	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		log.Fatalf("create database folder: %v", err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		log.Fatalf("open database: %v", err)
	}
	defer db.Close()

	static, err := fs.Sub(web.Dist, "dist")
	if err != nil {
		log.Fatalf("load web ui: %v", err)
	}

	// Without a key, safebrowsing.New gives nil and links are not asked about.
	sb := safebrowsing.New(safebrowsing.Options{Key: os.Getenv("SAFE_BROWSING_API_KEY")})
	srv := newHTTPServer("127.0.0.1:"+port, server.New(db, static, server.WithSafeBrowsing(sb)))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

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
