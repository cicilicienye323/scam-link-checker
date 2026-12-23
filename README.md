# scam-link-checker

Paste a suspicious link, get a plain-language answer on whether it is safe and why.
Built for people in Indonesia who receive scam links over WhatsApp and SMS.

Live at https://ceklink.sientechauto.my.id.

## What it checks

- Brand lookalikes: the 18 Indonesian brands in `internal/checker/brands.json`, including look-alike letters.
- Short links: follows 8 known shorteners to the real destination.
- Domain age: registration date through RDAP; younger than 30 days is a warning.
- Free hosting and risky top-level domains.
- Google Safe Browsing, when `SAFE_BROWSING_API_KEY` is set.

Checked links are not saved. The app has no database.

## Stack

- Go 1.26, standard library `net/http`
- React, Vite, Tailwind CSS 4, embedded into the Go binary with `embed`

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
go test ./cmd/... ./internal/... ./web/... -p 2
```
