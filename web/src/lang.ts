// Language: Indonesian until the visitor picks English, whatever the phone's language is,
// because many Indonesians run their phones in English.

export type Lang = "id" | "en"

const storageKey = "lang"

export function savedLang(): Lang {
  try {
    return localStorage.getItem(storageKey) === "en" ? "en" : "id"
  } catch {
    return "id"
  }
}

export function chooseLang(lang: Lang) {
  try {
    localStorage.setItem(storageKey, lang)
  } catch {
    // Storage refused: the pick holds in the page's state until it closes.
  }
}
