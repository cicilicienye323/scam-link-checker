# Cek Link

Paste a suspicious link, get a plain-language answer on whether it is safe and why.
Built for people in Indonesia who receive scam links over WhatsApp and SMS.

**Live:** https://ceklink.sientechauto.my.id

![Home screen, a dangerous result in light mode, and the same result in dark mode](.github/screens.png)

## The problem

Fake courier, bank, and e-wallet links reach Indonesian phones every day: `cek-paket-kirim.top/bayar`, `tokopedla.com`, `bit.ly/...`.
The people who receive them are often not technical. They need one clear answer before they tap, in their own language, without installing anything.

Cek Link answers in Bahasa Indonesia (English with one tap), never opens the page behind the link, and saves nothing about the links it checks.

## At a glance

| | |
|---|---|
| Checks per link | 6: brand rules, look-alike letters, short link destination, domain age, free hosting and risky domain lists, Google Safe Browsing |
| Brands protected | 18 Indonesian banks, e-wallets, marketplaces, couriers, and utilities |
| Look-alike letters known | 820, from Unicode `confusables.txt` 18.0.0 |
| Data stored | none: no database, no log of checked links |
| Deploy | one 10.7 MB Go binary with the React UI embedded, behind nginx on a VPS |

## How a check works

```mermaid
sequenceDiagram
    participant B as Browser
    participant S as Go server
    participant U as Shortener
    participant G as Google Safe Browsing
    participant R as RDAP registry
    B->>S: POST /api/check {"link": "..."}
    S->>S: rate limit, body limit, parse link
    S->>S: find the registered owner (Public Suffix List)
    opt host is a known shortener
        S->>U: HEAD requests only, at most 5, within 5 s
        U-->>S: destination
        S->>S: judge the destination instead
    end
    S->>S: brand rules on the owner
    par only when the verdict is still unknown
        S->>G: 4-byte SHA-256 prefixes, 3 s
        G-->>S: matching full hashes
    and at the same time, except for IP addresses and untraceable links
        S->>R: registration date, 3 s
        R-->>S: date
    end
    S-->>B: verdict, reason code, signals
    B->>B: reason code to Indonesian or English sentence
```

1. **Guard the door.** At most 30 checks per minute per visitor, counted from the last `X-Forwarded-For` value that nginx appends. Bodies over 4 KB and links over 2,048 characters are refused as `not_a_link`.
2. **Find the owner.** The link is normalised, and the owner is found with the Public Suffix List, so `bca.co.id.verify-akun.com` is owned by `verify-akun.com`, not by BCA.
3. **Unwrap short links.** For 8 shorteners (`bit.ly`, `s.id`, `tinyurl.com`, and others) the server asks where the link leads with `HEAD` requests. It never downloads a page and refuses to connect to loopback, private, or link-local addresses. A shortener that does not answer in 5 s makes the result `untraceable`.
4. **Apply the brand rules** to the owner. The first rule that matches decides:
   - `homograph`: the owner spells a brand once look-alike letters are read as Latin, such as `bса.co.id` with Cyrillic `с` and `а`.
   - `official_domain`: the owner is a domain the brand really uses, such as `bca.co.id`.
   - `official_prefix`: an official domain is used as the start of someone else's address, as in `bca.co.id.verify-akun.com`.
   - `brand_in_host`: the brand keyword stands alone or is glued to a common scam word, such as `klikbcabisnis.top`.
   - `lookalike`: one letter changed, added, removed, or swapped with its neighbour, against brand keywords of 5 letters or more, such as `tokopedla.com` and `tokopeida.com`.
   - `no_match`: none of the above.
5. **Ask two outside services at the same time.** Google Safe Browsing is asked only when the verdict is still `unknown`, and only hash prefixes leave the server, never the link. The domain's registration date comes from the registry over RDAP. Running both at once keeps the slowest check at about 8 s, under the server's 20 s write timeout.
6. **Answer with codes, not sentences.** The server returns a verdict and a reason code. The UI turns them into a sentence in the visitor's language, so a new language needs no server change.

### What the visitor sees

| Verdict | Colour | When |
|---|---|---|
| `official` | green | The owner is the brand's real domain |
| `danger` | red | `official_prefix`, `homograph`, `lookalike`, `brand_in_host`, or listed by Google (`reported`) |
| `unknown` with a signal | yellow | Registered less than 30 days ago, free hosting (46 suffixes), risky top-level domain (26), a brand name in the path, another domain hidden in the query, or a short link that cannot be traced |
| `unknown` | grey | No sign of danger was found. The screen says so, and does not call the link safe |

The free hosting and top-level domain lists come from Interisle Consulting Group, *Phishing Landscape 2024*, built from 3.9 million phishing reports.

## Design decisions

| Decision | Chosen | Alternative | Why |
|---|---|---|---|
| Read the page behind the link | No, never | Fetch and scan the HTML | Fetching exposes the server to the trap, is slower, and tells the scammer the link is being checked |
| Unwrap short links | `HEAD` only, 5 requests, 5 s | Follow with `GET` like a browser | Learns the destination without downloading content; JavaScript redirects are a known gap |
| Brand list | 18 brands in an embedded JSON file | A database table | It changes rarely, and every change needs a source and a review, so a commit is the right gate |
| Google Safe Browsing | Ask only when the address rules found nothing, at most 6 calls per minute | Ask for every link | Keeps the free quota, and the answer can only change an `unknown` |
| Privacy | 4-byte hash prefixes, cached in memory at most 30 minutes | Send the full link | Google's v5 API allows it, and the link text never leaves the server |
| Storage | None | SQLite | Nothing needs to be kept. An earlier SQLite setup was only pinged by the health check and was removed |
| Packaging | React UI embedded with `go:embed` | Separate frontend host | One file to copy, one service to restart, one rollback |
| Words on screen | Reason codes from the server, sentences in the UI | Sentences from the server | Indonesian and English live in one file, `web/src/text.ts` |

## Security

- **SSRF guard** (server-side request forgery, when a server is tricked into calling an internal address): shortener and RDAP connections refuse loopback, private, and link-local IPs, checked on the resolved address at dial time.
- **Bounded work:** at most 20 short link traces run at once across all visitors; every outside call has a timeout; request bodies are capped.
- **Rate limit:** 30 checks per minute per visitor, in memory.
- **Secrets:** the Google API key is read from the process environment only, from a root-only file on the server.
- **Process:** runs as a system user with `ProtectSystem=strict`, `ProtectHome`, `NoNewPrivileges`, and no writable path.

## Known limits

Cek Link lowers the risk. It does not prove a link is safe.

- Brands outside the 18 on the list are not recognised, for example `bpjs-klaim-saldo.com`.
- A fake that is two letters away (`tok0pediia.com`), or uses a brand keyword under 5 letters (`brl-kredit.com`), returns `unknown`.
- Shorteners outside the 8 known ones are judged by their own domain.
- A scam on a trusted platform, such as a Google Form asking for an OTP, returns `unknown`.
- A link Google has not listed yet, or a domain older than 30 days, gets no extra warning.
- A real site that has been hacked passes every rule, because its domain is old and has a clean record.
- When the registry does not answer within 3 s, the age is reported as unknown and no age warning is shown.
- When Google cannot be asked (more than 6 calls in a minute, or the 60 s pause after a failure), the screen says "The harmful link list can't be checked right now." and the address rules still answer.
- The rate limit and the Google cache live in memory, so a restart resets them.

## Code map

| Where | What it does |
|---|---|
| `cmd/server` | Reads the environment, starts the HTTP server, shuts down cleanly |
| `internal/server` | Routes, the check flow above, rate limit, trace slots |
| `internal/checker` | Parses links, finds the owner, applies the brand rules and signals. No network calls |
| `internal/unshort` | Traces short links with `HEAD`, and the IP guard shared with RDAP |
| `internal/rdap` | Asks the registry for a domain's registration date; embedded IANA bootstrap for 1,205 top-level domains |
| `internal/safebrowsing` | Google Safe Browsing v5 client: hash prefixes, in-memory cache, call budget |
| `web/` | React 19, Vite, Tailwind CSS 4, TypeScript. `src/text.ts` holds every word in both languages |

## Run locally

Requirements: Go 1.26.12 or newer, Node 24 or newer.

```
cd web && npm install && npm run build && cd ..
go run ./cmd/server
```

Open http://127.0.0.1:8090. Health check: http://127.0.0.1:8090/healthz.

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `8090` | Port on 127.0.0.1 |
| `SAFE_BROWSING_API_KEY` | empty | Google Safe Browsing key. Empty turns the Google check off |

## Test

```
go test ./cmd/... ./internal/... ./web/... -p 2
```

## Credits

- Owl mascot: [Microsoft Fluent Emoji](https://github.com/microsoft/fluentui-emoji), MIT License (`web/src/assets/owl-LICENSE.txt`).
- Font: Nunito, SIL Open Font License (`web/src/assets/fonts/OFL.txt`).
