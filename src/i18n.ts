import { createI18n } from "vue-i18n";

import messages from "./langs/langs.js";

function safeDecode(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

export function parseCookieString(rawCookie: string): Record<string, string> {
  const result: Record<string, string> = {};
  for (const entry of (rawCookie || "").split(";")) {
    const trimmed = entry.trim();
    if (!trimmed) continue;
    const eqIdx = trimmed.indexOf("=");
    if (eqIdx < 0) continue;
    const key = safeDecode(trimmed.slice(0, eqIdx).trim());
    const val = safeDecode(trimmed.slice(eqIdx + 1).trim());
    result[key] = val;
  }
  return result;
}

const cookieSet = parseCookieString(typeof document !== "undefined" ? document.cookie : "");

function resolveInitialLocale(candidate: string): string {
  if (!candidate) return "en";
  if (Object.hasOwn(messages, candidate)) return candidate;
  const base = candidate.split(/[-_]/)[0]?.toLowerCase();
  if (base && Object.hasOwn(messages, base)) return base;
  return "en";
}

const i18n = createI18n({
  legacy: false,
  fallbackLocale: "en",
  locale: resolveInitialLocale(cookieSet.lang || navigator?.language || "en"),
  messages,
});

export default i18n;
