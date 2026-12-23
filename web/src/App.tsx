import { useEffect, useRef, useState } from "react"
import owl from "./assets/owl.png"
import { chooseLang, savedLang, type Lang } from "./lang"
import { texts, type Text } from "./text"
import { chooseTheme, currentTheme, followDevice, type Theme } from "./theme"

// Mirrors internal/checker.Result. The server sends codes; the plain-language text lives here.
type CheckResult = {
  verdict: "official" | "danger" | "unknown"
  reason:
    | "official_domain"
    | "official_prefix"
    | "brand_in_host"
    | "lookalike"
    | "homograph"
    | "no_match"
    | "untraceable"
    | "reported"
  link: string
  host: string
  owner: string
  brand: { name: string; officialDomains: string[] } | null
  keyword?: string
  shortLink?: string
  registeredAt?: string
  age?: "unknown"
  looksLike?: string
  fakeLetters?: { letter: string; looksLike: string; script: string }[]
  mixedScript?: boolean
  threatType?: string
  blocklist?: "unavailable"
  freeHosting?: string
  riskyTld?: string
  pathBrand?: string
  otherAddress?: string
}

type Screen = "home" | "loading" | "result"

// leaveMs is how long a screen fades out before the next one is shown.
const leaveMs = 150
// minLoadingMs keeps the loading screen up this long, because a shorter flash looks like a glitch.
const minLoadingMs = 600

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))

export default function App() {
  const [link, setLink] = useState("")
  const [result, setResult] = useState<CheckResult | null>(null)
  const [notALink, setNotALink] = useState(false)
  const [tooMany, setTooMany] = useState(false)
  const [screen, setScreen] = useState<Screen>("home")
  const [leaving, setLeaving] = useState(false)
  // focusField puts the cursor in the field when the home screen comes back from a result, ready to paste.
  const [focusField, setFocusField] = useState(false)
  // busy blocks a second check until the first one has left the loading screen; state would update too late.
  const busy = useRef(false)
  const [theme, setTheme] = useState<Theme>(currentTheme)
  const [lang, setLang] = useState<Lang>(savedLang)
  const t = texts[lang]

  useEffect(() => followDevice(setTheme), [])
  useEffect(() => {
    document.documentElement.lang = lang
  }, [lang])

  function toggleLang() {
    const next = lang === "en" ? "id" : "en"
    chooseLang(next)
    setLang(next)
  }

  function toggleTheme() {
    const next = theme === "dark" ? "light" : "dark"
    chooseTheme(next)
    setTheme(next)
  }

  // leave fades the current screen out, then shows what show sets up.
  async function leave(show: () => void) {
    setLeaving(true)
    await sleep(leaveMs)
    setLeaving(false)
    show()
  }

  async function check(e: React.FormEvent) {
    e.preventDefault()
    if (busy.current) return
    busy.current = true
    const started = performance.now()
    const shown = leave(() => setScreen("loading"))
    // A failed network call returns to the home screen without a message, as before.
    let next = () => setScreen("home")
    try {
      const res = await fetch("/api/check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ link }),
      })
      if (res.ok) {
        const answer: CheckResult = await res.json()
        next = () => {
          setNotALink(false)
          setTooMany(false)
          setResult(answer)
          setScreen("result")
        }
      } else {
        next = () => {
          setTooMany(res.status === 429)
          setNotALink(res.status !== 429)
          setScreen("home")
        }
      }
    } catch {
      // keep next: back to the home screen
    }
    await shown
    await sleep(minLoadingMs - (performance.now() - started))
    await leave(next)
    busy.current = false
  }

  function reset() {
    void leave(() => {
      setLink("")
      setResult(null)
      setNotALink(false)
      setTooMany(false)
      setFocusField(true)
      setScreen("home")
    })
  }

  const corner = (
    <div className="-mr-3 flex h-11 justify-end gap-1">
      <button
        type="button"
        onClick={toggleTheme}
        aria-label={theme === "dark" ? t.toLight : t.toDark}
        className={cornerButton}
      >
        {theme === "dark" ? <SunIcon /> : <MoonIcon />}
      </button>
      <button type="button" onClick={toggleLang} aria-label={t.switchLang} className={cornerButton}>
        {t.switchLangShort}
      </button>
    </div>
  )

  const motion = leaving ? "motion-leave" : ""
  if (screen === "loading") return <Loading link={link} t={t} className={motion} />
  if (screen === "result" && result) {
    return <ResultView result={result} t={t} corner={corner} onReset={reset} className={motion} />
  }

  return (
    <div className={`flex min-h-dvh flex-col ${motion}`}>
      <Band className="h-[400px]">
        <Cloud className="top-[64px] left-[250px] h-[34px] w-[90px]" />
        <Cloud className="top-[200px] left-[20px] h-[26px] w-[70px]" />
        {corner}
        <ExampleMessage t={t} />
        <Owl className="absolute inset-x-0 bottom-10 mx-auto" />
      </Band>
      <main className="motion-home mx-auto w-full max-w-[480px] flex-1 px-6 pt-7 pb-8">
        <h1 className="text-center text-[30px] leading-9 font-extrabold">{t.homeTitle}</h1>
        <p className="mt-2 mb-6 text-center text-[18px] leading-[26px] text-lead">{t.homeLead}</p>
        <form onSubmit={check}>
          <input
            type="text"
            inputMode="url"
            autoComplete="off"
            autoFocus={focusField}
            value={link}
            onChange={(e) => setLink(e.target.value)}
            placeholder={t.placeholder}
            aria-label={t.inputLabel}
            aria-invalid={notALink}
            className={`h-15 w-full rounded-[20px] border-2 bg-surface px-5 text-[17px] placeholder:text-muted-foreground ${notALink ? "border-destructive" : "border-input"}`}
          />
          {notALink && <p className="mt-[10px] text-[16px] leading-[22px] text-destructive">{t.notALink}</p>}
          {tooMany && <p className="mt-[10px] text-[16px] leading-[22px] text-destructive">{t.tooMany}</p>}
          <button type="submit" className={`mt-4 flex ${primaryButton}`}>
            {t.check}
          </button>
        </form>
      </main>
    </div>
  )
}

// Loading fills the screen with sky while the server checks the link. The bar only shows that work goes on:
// the server sends no progress. After 2 seconds a line explains that short links take longer.
function Loading({ link, t, className }: { link: string; t: Text; className: string }) {
  const [waiting, setWaiting] = useState(false)
  useEffect(() => {
    const timer = setTimeout(() => setWaiting(true), 2000)
    return () => clearTimeout(timer)
  }, [])
  return (
    <div
      data-loading
      role="status"
      className={`motion-fade flex min-h-dvh flex-col items-center justify-center bg-band px-8 text-center ${className}`}
    >
      <img src={owl} alt="" aria-hidden="true" width={128} height={128} className="block size-32" />
      <p className="mt-5 text-[26px] leading-8 font-extrabold">{t.loadingTitle}</p>
      <p className="mt-5 max-w-full rounded-full bg-surface px-4 py-2 text-[16px] leading-[22px] break-all text-lead">
        {link.trim()}
      </p>
      <div data-bar aria-hidden="true" className="mt-7 h-2 w-50 overflow-hidden rounded-[4px] bg-loading-track">
        <span className="motion-bar block h-full w-20 rounded-[4px] bg-primary" />
      </div>
      {/* The room for the line is kept from the start, so nothing above it moves when it appears. */}
      <p className="mt-3 min-h-11 text-[16px] leading-[22px]">
        {waiting && <span className="motion-wait">{t.stillChecking}</span>}
      </p>
    </div>
  )
}

// Band is the sky at the top, closed by a curved hill. It spans the whole width; its content keeps the page column.
function Band({ className = "", children }: { className?: string; children: React.ReactNode }) {
  return (
    <div data-band className="relative bg-band">
      <div className={`relative mx-auto w-full max-w-[480px] px-6 pt-2 pb-2 ${className}`}>{children}</div>
      <svg
        data-hill
        viewBox="0 0 390 44"
        preserveAspectRatio="none"
        aria-hidden="true"
        className="absolute -bottom-px left-0 block h-11 w-full"
      >
        <path d="M0 20 C 110 -5, 250 36, 390 9 L390 44 L0 44 Z" fill="var(--background)" />
      </svg>
    </div>
  )
}

// Cloud is one soft ellipse in the sky. Decoration only.
function Cloud({ className }: { className: string }) {
  return <span aria-hidden="true" className={`absolute rounded-[50%] bg-cloud ${className}`} />
}

// Owl is the 128px mascot standing on its own shadow. Decoration only.
function Owl({ className }: { className: string }) {
  return (
    <div aria-hidden="true" className={`z-1 w-32 ${className}`}>
      <img src={owl} alt="" width={128} height={128} className="block size-32" />
      <span className="mx-auto -mt-1.5 block h-3.5 w-30 rounded-[50%] bg-ground" />
    </div>
  )
}

// ExampleMessage shows the kind of message people receive. The link is plain text on purpose, so nobody can open it.
function ExampleMessage({ t }: { t: Text }) {
  return (
    <div
      data-message
      aria-hidden="true"
      className="motion-message absolute top-[60px] left-4 z-1 w-56 rounded-[20px_20px_20px_4px] bg-surface px-4 py-3 text-[16px] leading-[22px] shadow-[0_6px_14px_var(--shadow)]"
    >
      {t.exampleMessage}
      <span className="mt-1 block font-bold text-link underline">{exampleLink}</span>
    </div>
  )
}

const exampleLink = "cek-paket-kirim.top/bayar"

type Tone = "safe" | "warn" | "danger" | "calm"

type View = { tone: Tone; title: string; line: string; official?: { label: string; href: string } }

// view turns one result into the screen's tone, title, one action line and, for a copied brand, its real site.
function view(r: CheckResult, t: Text): View {
  const name = r.brand?.name ?? ""
  const apk = r.verdict !== "official" && isApk(r.link)
  const dontFill = apk ? t.dontInstall : t.dontFill
  if (r.reason === "reported") return { tone: "danger", title: t.reportedTitle, line: dontFill }
  if (r.verdict === "danger") {
    const site = r.brand?.officialDomains[0]
    return {
      tone: "danger",
      title: t.brandDangerTitle(name),
      line: dontFill,
      official: site ? { label: t.openOfficial(name), href: `https://${site}` } : undefined,
    }
  }
  if (r.verdict === "official" && r.otherAddress) {
    return { tone: "warn", title: t.careful, line: t.otherAddress(name, r.otherAddress) }
  }
  if (r.verdict === "official") return { tone: "safe", title: t.safeTitle(name), line: t.safeLine }
  if (r.reason === "untraceable") {
    return { tone: "warn", title: t.untraceableTitle, line: t.untraceableLine }
  }
  if (apk || r.mixedScript || hasWarningSign(r)) {
    return { tone: "warn", title: t.careful, line: apk ? t.dontInstall : t.noPersonalData }
  }
  return { tone: "calm", title: t.calmTitle, line: t.calmLine }
}

const toneText: Record<Tone, string> = {
  safe: "text-safe",
  warn: "text-warn",
  danger: "text-destructive",
  calm: "text-foreground",
}

// toneBubble colours the owl's speech bubble with the result's own colour.
const toneBubble: Record<Tone, string> = {
  safe: "bg-safe-bg border-safe",
  warn: "bg-warn-bg border-warn",
  danger: "bg-danger-bg border-destructive",
  calm: "bg-neutral-bg border-neutral",
}

function ResultView({
  result,
  t,
  corner,
  onReset,
  className,
}: {
  result: CheckResult
  t: Text
  corner: React.ReactNode
  onReset: () => void
  className: string
}) {
  const v = view(result, t)
  return (
    <div className={`flex min-h-dvh flex-col ${className}`}>
      <Band>
        {corner}
        <div
          data-bubble
          className={`motion-pop mt-2 w-full rounded-[24px_24px_4px_24px] border-2 p-5 shadow-[0_8px_18px_var(--shadow)] ${toneBubble[v.tone]}`}
        >
          <Symbol tone={v.tone} />
          <h1 className={`mt-3 text-[26px] leading-8 font-extrabold ${toneText[v.tone]}`}>{v.title}</h1>
          <p className="mt-3 text-[18px] leading-[26px]">{v.line}</p>
        </div>
        <Owl className="relative mr-2 -mt-3.5 ml-auto" />
      </Band>

      <main className="motion-rise mx-auto flex w-full max-w-[480px] flex-1 flex-col px-6 pt-6 pb-8">
        <div className="w-full rounded-[20px] border-2 border-border bg-surface p-5">
          <span className="mb-2 block text-[16px] font-bold text-muted-foreground">{t.checkedLink}</span>
          {result.shortLink && <span className="block text-[17px] leading-[25px] break-all">{result.shortLink}</span>}
          {result.reason !== "untraceable" && (
            <>
              {result.shortLink && <span className="my-1 block text-[16px] text-muted-foreground">{t.leadsTo}</span>}
              <span className="block text-[17px] leading-[25px] break-all">{result.link}</span>
            </>
          )}
        </div>

        {result.reason === "reported" && (
          // Google's Safe Browsing terms require the attribution and the not-guaranteed notice.
          <p className="mt-4 text-[16px] leading-[22px] text-muted-foreground">
            {t.googleBefore}
            <a href="https://developers.google.com/safe-browsing/v4/advisory" className="underline">
              Advisory provided by Google
            </a>
            {t.googleAfter}
          </p>
        )}
        {result.blocklist === "unavailable" && (
          <p className="mt-4 text-[16px] leading-[22px] text-muted-foreground">{t.blocklistUnavailable}</p>
        )}

        <div className="mt-auto flex w-full flex-col gap-4 pt-10">
          {v.official && (
            <a href={v.official.href} target="_blank" rel="noopener noreferrer" className={`flex ${primaryButton}`}>
              {v.official.label}
            </a>
          )}
          <button
            type="button"
            onClick={onReset}
            className="h-15 w-full rounded-[20px] border-2 border-primary bg-surface text-[19px] font-extrabold text-primary shadow-[0_4px_0_var(--input)] transition-[translate] duration-80 ease-out active:translate-y-[3px] motion-reduce:transition-none motion-reduce:active:translate-y-0 active:shadow-[0_1px_0_var(--input)] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
          >
            {t.checkAnother}
          </button>
        </div>
      </main>
    </div>
  )
}

// primaryButton is the thick blue button with a solid shadow underneath; pressing sinks it 3px onto the shadow.
// Only the sinking is animated; the shadow changes at once, so the press stays a transform.
const primaryButton =
  "h-15 w-full items-center justify-center rounded-[20px] bg-primary text-[19px] font-extrabold text-primary-foreground shadow-[0_5px_0_var(--primary-shadow)] transition-[translate] duration-80 ease-out active:translate-y-[3px] motion-reduce:transition-none motion-reduce:active:translate-y-0 active:shadow-[0_2px_0_var(--primary-shadow)] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"

// cornerButton is the plain 44px button for the theme and language picks in the top-right corner.
const cornerButton =
  "inline-flex size-11 items-center justify-center rounded-[10px] text-[16px] font-extrabold text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"

function MoonIcon() {
  return (
    <svg viewBox="0 0 24 24" width="20" height="20" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z" />
    </svg>
  )
}

function SunIcon() {
  return (
    <svg viewBox="0 0 24 24" width="20" height="20" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round">
      <circle cx="12" cy="12" r="4" />
      <path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" />
    </svg>
  )
}

// Symbol draws the result's mark: shield for safe, exclamation for warn, cross for danger, dots for calm.
// The inner line of the first three draws itself as the result appears.
function Symbol({ tone }: { tone: Tone }) {
  const color = { safe: "var(--safe)", warn: "var(--warn)", danger: "var(--destructive)", calm: "var(--neutral)" }[tone]
  const fill = { safe: "var(--safe-bg)", warn: "var(--warn-bg)", danger: "var(--danger-bg)", calm: "var(--neutral-bg)" }[tone]
  return (
    <svg viewBox="0 0 48 48" width="48" height="48" aria-hidden="true" fill="none" stroke={color} strokeWidth="2.5">
      {tone === "safe" && (
        <>
          <path d="M24 4c6 4 11 5 16 5v13c0 11-7 18-16 22C15 40 8 33 8 22V9c5 0 10-1 16-5z" fill={fill} strokeLinejoin="round" />
          <path className="motion-draw" d="M16 24l6 6 10-11" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
        </>
      )}
      {tone === "warn" && (
        <>
          <circle cx="24" cy="24" r="20" fill={fill} />
          <path className="motion-draw" d="M24 14v13" strokeWidth="3.5" strokeLinecap="round" />
          <circle cx="24" cy="33.5" r="2.3" fill={color} stroke="none" />
        </>
      )}
      {tone === "danger" && (
        <>
          <rect x="5" y="5" width="38" height="38" rx="9" fill={fill} />
          <path className="motion-draw" d="M18 18l12 12M30 18L18 30" strokeWidth="3.5" strokeLinecap="round" />
        </>
      )}
      {tone === "calm" && (
        <>
          <circle cx="24" cy="24" r="20" fill={fill} />
          {[17, 24, 31].map((x) => (
            <circle key={x} cx={x} cy="24" r="2.3" fill={color} stroke="none" />
          ))}
        </>
      )}
    </svg>
  )
}

// hasWarningSign reports a general sign: free hosting, a risky TLD, a brand in the path, another address, or a new address.
function hasWarningSign(r: CheckResult): boolean {
  const isNew = r.registeredAt !== undefined && ageInDays(new Date(r.registeredAt)) < newAddressDays
  return Boolean(r.freeHosting || r.riskyTld || r.pathBrand || r.otherAddress) || isNew
}

// newAddressDays is the age below which an address counts as new.
const newAddressDays = 30

// ageInDays counts whole days from the registration to now, by the phone's clock.
function ageInDays(at: Date): number {
  return Math.floor((Date.now() - at.getTime()) / 86_400_000)
}

// isApk reports whether the link path ends in .apk, an Android app installer.
function isApk(link: string): boolean {
  try {
    return new URL(link).pathname.toLowerCase().endsWith(".apk")
  } catch {
    return false
  }
}
