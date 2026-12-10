import { useState, type ReactNode } from "react"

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
  fakeLetters?: FakeLetter[]
  mixedScript?: boolean
  threatType?: string
  blocklist?: "unavailable"
  freeHosting?: string
  riskyTld?: string
  pathBrand?: string
  otherAddress?: string
}

// FakeLetter is a letter from another alphabet that looks like the Latin letter it copies.
type FakeLetter = { letter: string; looksLike: string; script: "Cyrillic" | "Greek" | "Armenian" | "Other" }

export default function App() {
  const [link, setLink] = useState("")
  const [result, setResult] = useState<CheckResult | null>(null)
  const [notALink, setNotALink] = useState(false)
  const [tooMany, setTooMany] = useState(false)

  async function check(e: React.FormEvent) {
    e.preventDefault()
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
  }

  function reset() {
    setLink("")
    setResult(null)
    setNotALink(false)
    setTooMany(false)
  }

  return (
    <div className="min-h-dvh">
      <header className="border-b bg-primary-soft">
        <p className="mx-auto max-w-[480px] px-5 py-[18px] text-base font-extrabold tracking-tight">Cek Link</p>
      </header>
      <main className="mx-auto max-w-[480px] px-5 py-6">
        {result ? <ResultView result={result} onReset={reset} /> : (
          <>
            <h1 className="mb-2 text-[22px] leading-tight font-bold">Dapat link mencurigakan?</h1>
            <p className="mb-5 text-[15px] leading-relaxed text-muted-foreground">
              Tempel link-nya di sini. Kami jelaskan dalam bahasa sehari-hari apakah link itu berbahaya.
            </p>
            <form onSubmit={check}>
              <input
                type="text"
                inputMode="url"
                autoComplete="off"
                value={link}
                onChange={(e) => setLink(e.target.value)}
                placeholder="Tempel link di sini"
                aria-invalid={notALink}
                className={`w-full rounded-lg border bg-background p-3.5 text-[15px] placeholder:text-muted-foreground ${notALink ? "border-destructive" : ""}`}
              />
              {notALink && (
                <p className="mt-2 text-sm leading-relaxed text-destructive">
                  Ini bukan link yang bisa kami cek. Contoh link: bca.co.id/promo
                </p>
              )}
              {tooMany && (
                <p className="mt-2 text-sm leading-relaxed text-destructive">
                  Terlalu banyak pengecekan dari jaringan Anda. Coba lagi dalam 1 menit.
                </p>
              )}
              <button
                type="submit"
                className="mt-3 w-full rounded-lg bg-primary p-3.5 text-base font-semibold text-primary-foreground"
              >
                Cek link
              </button>
            </form>
            <p className="mt-3.5 text-[13px] leading-relaxed text-muted-foreground">
              Kami tidak membuka halaman tujuan link Anda. Untuk link pendek seperti bit.ly, kami hanya bertanya ke
              layanan pemendek link ke mana link itu mengarah.
            </p>
          </>
        )}
      </main>
    </div>
  )
}

function ResultView({ result, onReset }: { result: CheckResult; onReset: () => void }) {
  const { verdict, reason, owner } = result
  const brand = result.brand?.name ?? ""
  const official = result.brand?.officialDomains ?? []
  const apk = verdict !== "official" && isApk(result.link)
  const fakes = result.fakeLetters ?? []

  return (
    <>
      <Badge verdict={verdict} />
      <h1 className="mb-3 text-[22px] leading-tight font-bold">{title(result)}</h1>
      <div className="mb-[18px] rounded-lg bg-primary-soft px-3 py-2.5 text-sm break-all text-muted-foreground">
        {reason === "untraceable" ? (
          <>
            <div>{result.shortLink}</div>
            <small className="mt-1 block text-[13px] break-normal">Layanan pemendek link tidak memberi tahu tujuannya.</small>
          </>
        ) : (
          <>
            {result.shortLink && (
              <>
                <div>{result.shortLink}</div>
                <div className="my-0.5">↓ link pendek ini mengarah ke</div>
              </>
            )}
            <div>
              <LinkWithOwner link={result.link} owner={owner} fakes={result.fakeLetters ?? []} />
            </div>
            {result.fakeLetters?.length ? (
              <small className="mt-1 block text-[13px] break-normal">
                Huruf yang ditandai adalah {scriptWords(result.fakeLetters)}, bukan huruf{" "}
                {joinWords(unique(result.fakeLetters.map((f) => f.looksLike)))} biasa.
              </small>
            ) : null}
          </>
        )}
      </div>
      {result.blocklist === "unavailable" && <p className="mb-4 text-sm">Daftar link jahat tidak bisa dicek saat ini.</p>}

      {verdict === "official" && (
        <>
          <Section title="Yang kami temukan">
            Alamat <b>{owner}</b> ada di daftar alamat resmi {brand} yang kami simpan.
            <OtherAddressLine result={result} />
            <AgeLine result={result} />
          </Section>
          <Section title="Yang harus Anda lakukan">
            Alamatnya asli. Tetap jangan beri PIN atau kode OTP ke siapa pun, termasuk yang mengaku petugas.
          </Section>
        </>
      )}

      {reason === "reported" && (
        <>
          {/* Google's Safe Browsing terms require the attribution and the not-guaranteed notice. */}
          <Section title="Yang kami temukan">
            <p>
              Peringatan dari Google (
              <a href="https://developers.google.com/safe-browsing/v4/advisory" className="underline">
                Advisory provided by Google
              </a>
              )
            </p>
            <p>Data ini tidak dijamin lengkap atau bebas salah.</p>
            <AgeLine result={result} />
          </Section>
          {apk && <ApkWarning />}
          <Section title="Yang harus Anda lakukan">
            <ol className="list-decimal space-y-1 pl-5">
              <li>Jangan isi apa pun di link ini.</li>
              <li>Jangan beri PIN atau kode OTP ke siapa pun.</li>
            </ol>
          </Section>
        </>
      )}

      {verdict === "danger" && reason !== "reported" && (
        <>
          <Section title="Yang kami temukan">
            {reason === "homograph" ? (
              <p>
                Alamat ini terlihat sama dengan <b>{result.looksLike}</b>, tapi {countWord(fakes.length)} hurufnya
                berasal dari {alphabetWords(fakes)}. Bagi komputer, ini alamat lain milik orang lain.
              </p>
            ) : reason === "official_prefix" ? (
              <>
                Alamat ini diawali <b>{official.find((d) => result.host.startsWith(d + ".")) ?? official[0]}</b>, tapi
                pemilik sebenarnya adalah <b>{owner}</b>. Pemilik alamat dibaca dari bagian paling kanan sebelum garis
                miring pertama.
              </>
            ) : (
              <>
                Link ini memakai alamat <b>{owner}</b>. Alamat resmi {brand} adalah <Domains list={official} />.{" "}
                {reason === "lookalike"
                  ? "Bedanya hanya satu huruf."
                  : `Kata "${result.keyword}" di dalam alamat tidak membuat link ini milik ${brand}.`}
              </>
            )}
            <AgeLine result={result} />
          </Section>
          {apk && <ApkWarning />}
          <Section title="Kenapa berbahaya">
            {reason === "homograph"
              ? "Penipu memakai huruf yang bentuknya sama supaya alamat palsu tidak bisa dibedakan dengan mata."
              : reason === "lookalike"
              ? "Penipu membuat alamat yang beda satu huruf supaya tidak ketahuan saat dibaca sekilas."
              : "Penipu memasang nama merek di alamat palsu supaya terlihat resmi. Data yang Anda isi di sana langsung sampai ke penipu."}
          </Section>
          <Section title="Yang harus Anda lakukan">
            <ol className="list-decimal space-y-1 pl-5">
              <li>Jangan isi apa pun di link ini.</li>
              <li>Jangan beri PIN atau kode OTP ke siapa pun.</li>
              <li>
                {reason === "homograph"
                  ? `Buka ${brand} dengan mengetik sendiri alamatnya atau lewat aplikasi resminya.`
                  : `Kalau ragu, hubungi ${brand} lewat aplikasi atau situs resminya.`}
              </li>
            </ol>
          </Section>
        </>
      )}

      {reason === "untraceable" && (
        <Section title="Yang harus Anda lakukan">
          <ol className="list-decimal space-y-1 pl-5">
            <li>Jangan buka link pendek yang tidak bisa dicek tujuannya.</li>
            <li>Minta pengirim memberi alamat lengkapnya, lalu cek lagi di sini.</li>
          </ol>
        </Section>
      )}

      {verdict === "unknown" && reason !== "untraceable" && (
        <>
          <Section title="Yang kami temukan">
            Alamat <b>{owner}</b> tidak meniru merek yang kami kenal. Kami belum bisa memastikan siapa pemiliknya.
            {result.freeHosting && (
              <p className="mt-2">
                Alamat ini dibuat di layanan situs gratis ({result.freeHosting}). Siapa pun bisa membuat situs di sana
                tanpa biaya.
              </p>
            )}
            {result.riskyTld && (
              <p className="mt-2">Akhiran .{result.riskyTld} termasuk yang paling sering dipakai situs phishing.</p>
            )}
            {result.pathBrand && (
              <p className="mt-2">
                Bagian setelah nama situs menyebut {result.pathBrand}, padahal situs ini bukan milik {result.pathBrand}.
              </p>
            )}
            <OtherAddressLine result={result} />
            <AgeLine result={result} />
          </Section>
          {result.mixedScript && (
            <div className="mb-4 rounded-lg border px-3.5 py-3 text-sm leading-relaxed">
              <b className="mb-0.5 block">Alamat ini memakai huruf dari alfabet lain</b>
              Alamat ini mencampur huruf biasa dengan huruf yang bentuknya sama dari alfabet lain. Alamat usaha yang
              jujur jarang mencampur alfabet.
            </div>
          )}
          {result.registeredAt && ageInDays(new Date(result.registeredAt)) < newAddressDays && (
            <div className="mb-4 rounded-lg border px-3.5 py-3 text-sm leading-relaxed">
              <b className="mb-0.5 block">Alamat baru sering dipakai penipu</b>
              Penipu membuat alamat baru terus-menerus, karena alamat lama cepat masuk daftar hitam. Usaha yang jujur
              biasanya sudah memakai alamatnya bertahun-tahun.
            </div>
          )}
          {apk && <ApkWarning />}
          <div className="mb-4 rounded-lg border px-3.5 py-3 text-sm leading-relaxed">
            <b className="mb-0.5 block">Gembok di browser bukan tanda aman</b>
            Gembok hanya berarti koneksi Anda terenkripsi. Penipu juga bisa memasang gembok dengan gratis.
          </div>
          <Section title="Yang harus Anda lakukan">
            <ol className="list-decimal space-y-1 pl-5">
              <li>Jangan transfer uang atau isi PIN dan OTP sebelum yakin.</li>
              <li>Tawaran untung pasti atau batas waktu sempit adalah tanda penipuan.</li>
            </ol>
          </Section>
        </>
      )}

      <button
        type="button"
        onClick={onReset}
        className="mt-5 w-full rounded-lg border border-primary bg-background p-3.5 text-base font-semibold text-primary"
      >
        Cek link lain
      </button>
    </>
  )
}

function title(result: CheckResult): string {
  const { verdict, reason, brand } = result
  const name = brand?.name ?? ""
  if (verdict === "official" && result.otherAddress) return `Ini alamat resmi ${name}, tapi membawa alamat lain`
  if (verdict === "official") return `Ini alamat resmi ${name}`
  if (reason === "untraceable") return "Kami tidak bisa melihat ke mana link pendek ini mengarah"
  if (reason === "reported") return "Link ini diduga situs penipuan atau berbahaya"
  if (verdict === "unknown" && hasWarningSign(result)) return "Hati-hati: alamat ini punya tanda yang sering dipakai penipu"
  if (verdict === "unknown") return "Kami belum menemukan tanda bahaya, tapi ini belum tentu aman"
  if (reason === "lookalike") return `Alamat ini mirip ${name}, tapi bukan milik ${name}`
  if (reason === "homograph") return `Alamat ini meniru ${name} dengan huruf dari alfabet lain`
  return `Ini bukan link resmi ${name}`
}

// hasWarningSign reports a general sign: free hosting, a risky TLD, a brand in the path, another address, or a new address.
function hasWarningSign(r: CheckResult): boolean {
  const isNew = r.registeredAt !== undefined && ageInDays(new Date(r.registeredAt)) < newAddressDays
  return Boolean(r.freeHosting || r.riskyTld || r.pathBrand || r.otherAddress) || isNew
}

// OtherAddressLine names another address carried in the link's query.
function OtherAddressLine({ result }: { result: CheckResult }) {
  if (!result.otherAddress) return null
  return (
    <p className="mt-2">
      Link ini membawa alamat lain, <b>{result.otherAddress}</b>. Situs bisa mengalihkan Anda ke sana, jadi periksa
      alamat di browser setelah halaman terbuka.
    </p>
  )
}

// newAddressDays is the age below which an address counts as new.
const newAddressDays = 30

// AgeLine says when the address was registered, as days ago for a new address.
function AgeLine({ result }: { result: CheckResult }) {
  if (result.age === "unknown") return <p className="mt-2">Kami tidak bisa mengecek kapan alamat ini didaftarkan.</p>
  if (!result.registeredAt) return null
  const at = new Date(result.registeredAt)
  if (result.verdict === "official") {
    return (
      <p className="mt-2">
        Alamat ini didaftarkan sejak tahun <b>{wib(at, { year: "numeric" })}</b>.
      </p>
    )
  }
  const date = wib(at, { day: "numeric", month: "long", year: "numeric" })
  const days = ageInDays(at)
  if (days < newAddressDays) {
    return (
      <p className="mt-2">
        Alamat ini baru didaftarkan <b>{days} hari lalu</b>, pada {date}.
      </p>
    )
  }
  return <p className="mt-2">Alamat ini didaftarkan pada {date}.</p>
}

// ageInDays counts whole days from the registration to now, by the phone's clock.
function ageInDays(at: Date): number {
  return Math.floor((Date.now() - at.getTime()) / 86_400_000)
}

// wib formats a date in Indonesian for Western Indonesia Time.
function wib(at: Date, parts: Intl.DateTimeFormatOptions): string {
  return new Intl.DateTimeFormat("id-ID", { ...parts, timeZone: "Asia/Jakarta" }).format(at)
}

// isApk reports whether the link path ends in .apk, an Android app installer.
function isApk(link: string): boolean {
  try {
    return new URL(link).pathname.toLowerCase().endsWith(".apk")
  } catch {
    return false
  }
}

function ApkWarning() {
  return (
    <div className="mb-4 rounded-lg border px-3.5 py-3 text-sm leading-relaxed">
      <b className="mb-0.5 block">Link ini mengunduh file aplikasi (.apk)</b>
      File ini memasang aplikasi di HP Anda. Bank, kurir, dan toko resmi tidak pernah meminta Anda memasang aplikasi
      lewat link di chat.
    </div>
  )
}

function Badge({ verdict }: { verdict: CheckResult["verdict"] }) {
  const style = {
    danger: "bg-danger-bg text-destructive",
    official: "bg-safe-bg text-safe",
    unknown: "border bg-unknown-bg text-unknown",
  }[verdict]
  const label = { danger: "BAHAYA", official: "RESMI", unknown: "BELUM DIKENAL" }[verdict]
  return (
    <span className={`mb-2.5 inline-block rounded-full px-2.5 py-1 text-[13px] font-bold tracking-wide ${style}`}>
      {label}
    </span>
  )
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="mb-4">
      <h2 className="mb-1.5 text-[13px] font-bold tracking-wide text-muted-foreground uppercase">{title}</h2>
      <div className="text-[15px] leading-relaxed">{children}</div>
    </section>
  )
}

// LinkWithOwner prints the link with the owner part in bold and fake letters in the host marked.
function LinkWithOwner({ link, owner, fakes }: { link: string; owner: string; fakes: FakeLetter[] }) {
  const i = link.indexOf(owner)
  if (i < 0) return <>{link}</>
  const marked = new Set(fakes.map((f) => f.letter))
  return (
    <>
      <MarkFakes text={link.slice(0, i)} marked={marked} />
      <b className="text-foreground">
        <MarkFakes text={owner} marked={marked} />
      </b>
      {link.slice(i + owner.length)}
    </>
  )
}

// MarkFakes wraps each fake letter of text in a red mark.
function MarkFakes({ text, marked }: { text: string; marked: Set<string> }) {
  if (marked.size === 0) return <>{text}</>
  return (
    <>
      {Array.from(text).map((ch, i) =>
        marked.has(ch) ? (
          <mark key={i} className="border-b-2 border-destructive bg-danger-bg px-0.5 text-destructive">
            {ch}
          </mark>
        ) : (
          ch
        ),
      )}
    </>
  )
}

const scriptName: Record<FakeLetter["script"], string> = {
  Cyrillic: "Rusia",
  Greek: "Yunani",
  Armenian: "Armenia",
  Other: "",
}

// scriptWords names the alphabets of the fake letters: "huruf Rusia", or "huruf dari alfabet lain".
function scriptWords(fakes: FakeLetter[]): string {
  const names = unique(fakes.map((f) => scriptName[f.script]))
  if (names.includes("")) return "huruf dari alfabet lain"
  return `huruf ${joinWords(names)}`
}

// alphabetWords names where the fake letters come from: "alfabet Rusia", or "alfabet lain".
function alphabetWords(fakes: FakeLetter[]): string {
  const names = unique(fakes.map((f) => scriptName[f.script]))
  if (names.includes("")) return "alfabet lain"
  return `alfabet ${joinWords(names)}`
}

// countWord writes 1 as "satu" and larger counts as digits.
function countWord(n: number): string {
  return n === 1 ? "satu" : String(n)
}

// joinWords joins Indonesian style: "c", "c dan a", "c, a, dan o".
function joinWords(words: string[]): string {
  if (words.length <= 2) return words.join(" dan ")
  return `${words.slice(0, -1).join(", ")}, dan ${words[words.length - 1]}`
}

function unique(list: string[]): string[] {
  return Array.from(new Set(list))
}

function Domains({ list }: { list: string[] }) {
  return (
    <>
      {list.map((d, i) => (
        <span key={d}>
          {i > 0 && (i === list.length - 1 ? " dan " : ", ")}
          <b>{d}</b>
        </span>
      ))}
    </>
  )
}
