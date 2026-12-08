import { useState } from "react"

export default function App() {
  const [link, setLink] = useState("")

  return (
    <div className="min-h-dvh">
      <header className="border-b bg-primary-soft">
        <p className="mx-auto max-w-[480px] px-5 py-[18px] text-base font-extrabold tracking-tight">Cek Link</p>
      </header>
      <main className="mx-auto max-w-[480px] px-5 py-6">
        <h1 className="mb-2 text-[22px] leading-tight font-bold">Dapat link mencurigakan?</h1>
        <p className="mb-5 text-[15px] leading-relaxed text-muted-foreground">
          Tempel link-nya di sini. Kami jelaskan dalam bahasa sehari-hari apakah link itu berbahaya.
        </p>
        <form onSubmit={(e) => e.preventDefault()}>
          <input
            type="text"
            inputMode="url"
            autoComplete="off"
            value={link}
            onChange={(e) => setLink(e.target.value)}
            placeholder="Tempel link di sini"
            className="w-full rounded-lg border bg-background p-3.5 text-[15px] placeholder:text-muted-foreground"
          />
          <button
            type="submit"
            className="mt-3 w-full rounded-lg bg-primary p-3.5 text-base font-semibold text-primary-foreground"
          >
            Cek link
          </button>
        </form>
        <p className="mt-3.5 text-[13px] leading-relaxed text-muted-foreground">
          Kami tidak membuka link Anda. Kami hanya membaca alamatnya.
        </p>
      </main>
    </div>
  )
}
