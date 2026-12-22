// Theme: the visitor's own pick wins; without one the page follows the phone's light or dark setting.
// index.html applies the same rule before the first paint, so a saved dark theme never flashes light.

export type Theme = "light" | "dark"

const storageKey = "theme"
const device = window.matchMedia("(prefers-color-scheme: dark)")

// chosen is kept in memory too, so the pick lasts until the page closes when the browser refuses storage.
let chosen: Theme | null = readSaved()

function readSaved(): Theme | null {
  try {
    const saved = localStorage.getItem(storageKey)
    return saved === "light" || saved === "dark" ? saved : null
  } catch {
    return null
  }
}

function apply(theme: Theme) {
  document.documentElement.classList.toggle("dark", theme === "dark")
}

export function currentTheme(): Theme {
  return document.documentElement.classList.contains("dark") ? "dark" : "light"
}

export function chooseTheme(theme: Theme) {
  chosen = theme
  apply(theme)
  try {
    localStorage.setItem(storageKey, theme)
  } catch {
    // Storage refused: the pick still holds in memory until the page closes.
  }
}

// followDevice applies the phone's setting whenever it changes and no theme was picked; it returns the unsubscribe.
export function followDevice(onChange: (theme: Theme) => void): () => void {
  const listener = () => {
    if (chosen) return
    apply(device.matches ? "dark" : "light")
    onChange(currentTheme())
  }
  device.addEventListener("change", listener)
  return () => device.removeEventListener("change", listener)
}
