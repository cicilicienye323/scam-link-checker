# scam-link-checker

Paste a suspicious link, get a plain-language answer on whether it is safe and why.
Built for people in Indonesia who receive scam links over WhatsApp and SMS.

Status: project skeleton only. No checks are implemented yet.

## Stack

- Go 1.26, standard library `net/http`
- SQLite through `modernc.org/sqlite` (pure Go, no cgo)
- React, Vite, Tailwind CSS 4, shadcn/ui, embedded into the Go binary with `embed`

## Run locally

Requirements: Go 1.26.12 or newer, Node 24 or newer.

```
cd web && npm install && npm run build && cd ..
go run ./cmd/server
```

Open http://127.0.0.1:8090. Health check: http://127.0.0.1:8090/healthz.

Settings come from environment variables; see `.env.example`.

## Test

```
go test ./... -p 2
```
