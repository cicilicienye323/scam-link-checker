import { useEffect, useState } from "react"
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

export default function App() {
  const [link, setLink] = useState("")
  const [result, setResult] = useState<CheckResult | null>(null)
  const [notALink, setNotALink] = useState(false)
  const [tooMany, setTooMany] = useState(false)
  const [checking, setChecking] = useState(false)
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

  async function check(e: React.FormEvent) {
    e.preventDefault()
    if (checking) return
    setChecking(true)
    try {
      const res = await fetch("/api/check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ link }),
      })
      setTooMany(res.status === 429)
      if (!res.ok) {
        setNotALink(res.status !== 429)
        return
      }
      setNotALink(false)
      setResult(await res.json())
    } finally {
      setChecking(false)
    }
  }

  function reset() {
    setLink("")
    setResult(null)
    setNotALink(false)
    setTooMany(false)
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

  if (result) return <ResultView result={result} t={t} corner={corner} onReset={reset} />

  return (
    <div className="flex min-h-dvh flex-col">
      <Band>
        {corner}
        <ExampleMessage t={t} />
        <img src={owl} alt="" aria-hidden="true" width={128} height={128} className="mt-1 mr-2 ml-auto block size-32" />
      </Band>
      <main className="mx-auto w-full max-w-[480px] flex-1 px-6 pt-8 pb-8">
        <h1 className="text-[32px] leading-[38px] font-semibold">{t.homeTitle}</h1>
        <p className="mt-2 mb-6 text-[18px] leading-[26px] text-lead">{t.homeLead}</p>
        <form onSubmit={check}>
          <input
            type="text"
            inputMode="url"
            autoComplete="off"
            value={link}
            onChange={(e) => setLink(e.target.value)}
            placeholder={t.placeholder}
            aria-label={t.inputLabel}
            aria-invalid={notALink}
            className={`h-15 w-full rounded-2xl border-2 bg-surface px-5 text-[17px] placeholder:text-muted-foreground ${notALink ? "border-destructive" : "border-input"}`}
          />
          {notALink && <p className="mt-2 text-[16px] leading-[22px] text-destructive">{t.notALink}</p>}
          {tooMany && <p className="mt-2 text-[16px] leading-[22px] text-destructive">{t.tooMany}</p>}
          <button
            type="submit"
            disabled={checking}
            aria-busy={checking}
            className={`mt-4 flex gap-2 ${primaryButton} disabled:opacity-80`}
          >
            {checking && <Spinner />}
            {checking ? t.checking : t.check}
          </button>
        </form>
      </main>
    </div>
  )
}

// Band is the sand strip at the top. It spans the whole width; its content keeps the page column.
function Band({ children }: { children: React.ReactNode }) {
  return (
    <div data-band className="rounded-b-[36px] bg-band">
      <div className="mx-auto w-full max-w-[480px] px-6 pt-2 pb-2">{children}</div>
    </div>
  )
}

// ExampleMessage shows the kind of message people receive. The link is plain text on purpose, so nobody can open it.
function ExampleMessage({ t }: { t: Text }) {
  return (
    <div
      aria-hidden="true"
      className="mt-3 w-[290px] max-w-[82%] rotate-3 rounded-[22px] bg-surface p-4 shadow-[0_10px_20px_var(--shadow)]"
    >
      <div className="flex items-center gap-3">
        <span className="size-8 shrink-0 rounded-full bg-avatar" />
        <span className="text-[16px] font-medium">{t.exampleSender}</span>
      </div>
      <div className="mt-3 rounded-[4px_16px_16px_16px] bg-message p-3 text-[16px] leading-[22px]">
        {t.exampleMessage}
        <span className="mt-1 block font-medium text-link underline">{exampleLink}</span>
      </div>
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
}: {
  result: CheckResult
  t: Text
  corner: React.ReactNode
  onReset: () => void
}) {
  const v = view(result, t)
  return (
    <div className="flex min-h-dvh flex-col">
      <Band>
        {corner}
        <div
          data-bubble
          className={`mt-2 w-[316px] max-w-[88%] rounded-[24px_24px_4px_24px] border-2 p-5 shadow-[0_8px_18px_var(--shadow)] ${toneBubble[v.tone]}`}
        >
          <Symbol tone={v.tone} />
          <h1 className={`mt-3 text-[26px] leading-8 font-semibold ${toneText[v.tone]}`}>{v.title}</h1>
          <p className="mt-3 text-[18px] leading-[26px]">{v.line}</p>
        </div>
        <img src={owl} alt="" aria-hidden="true" width={120} height={120} className="mr-2 -mt-2 ml-auto block size-30" />
      </Band>

      <main className="mx-auto flex w-full max-w-[480px] flex-1 flex-col px-6 pt-7 pb-8">
        <div className="w-full rounded-[20px] border-2 border-border bg-surface p-5">
          <span className="mb-2 block text-[16px] font-medium text-muted-foreground">{t.checkedLink}</span>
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
            className="h-15 w-full rounded-2xl border-2 border-primary bg-surface text-[20px] font-semibold text-primary shadow-[0_4px_0_var(--input)] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
          >
            {t.checkAnother}
          </button>
        </div>
      </main>
    </div>
  )
}

// primaryButton is the thick brown button with a solid shadow underneath, so it looks pressable.
const primaryButton =
  "h-15 w-full items-center justify-center rounded-2xl bg-primary text-[20px] font-semibold text-primary-foreground shadow-[0_5px_0_var(--primary-shadow)] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"

// cornerButton is the plain 44px button for the theme and language picks in the top-right corner.
const cornerButton =
  "inline-flex size-11 items-center justify-center rounded-[10px] text-[16px] font-semibold text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"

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

// Spinner is the turning ring shown in the button while a link is being checked.
function Spinner() {
  return (
    <svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true" className="animate-spin">
      <circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" strokeOpacity="0.3" strokeWidth="3" />
      <path d="M21 12a9 9 0 0 0-9-9" fill="none" stroke="currentColor" strokeWidth="3" strokeLinecap="round" />
    </svg>
  )
}

// Symbol draws the result's mark: shield for safe, exclamation for warn, cross for danger, dots for calm.
function Symbol({ tone }: { tone: Tone }) {
  const color = { safe: "var(--safe)", warn: "var(--warn)", danger: "var(--destructive)", calm: "var(--neutral)" }[tone]
  const fill = { safe: "var(--safe-bg)", warn: "var(--warn-bg)", danger: "var(--danger-bg)", calm: "var(--neutral-bg)" }[tone]
  return (
    <svg viewBox="0 0 48 48" width="48" height="48" aria-hidden="true" fill="none" stroke={color} strokeWidth="2.5">
      {tone === "safe" && (
        <>
          <path d="M24 4c6 4 11 5 16 5v13c0 11-7 18-16 22C15 40 8 33 8 22V9c5 0 10-1 16-5z" fill={fill} strokeLinejoin="round" />
          <path d="M16 24l6 6 10-11" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
        </>
      )}
      {tone === "warn" && (
        <>
          <circle cx="24" cy="24" r="20" fill={fill} />
          <path d="M24 14v13" strokeWidth="3.5" strokeLinecap="round" />
          <circle cx="24" cy="33.5" r="2.3" fill={color} stroke="none" />
        </>
      )}
      {tone === "danger" && (
        <>
          <rect x="5" y="5" width="38" height="38" rx="9" fill={fill} />
          <path d="M18 18l12 12M30 18L18 30" strokeWidth="3.5" strokeLinecap="round" />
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
