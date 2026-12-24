/**
 * THE locale vocabulary of every DoDomain surface (T-26865): the marketing
 * site (apps/landing, SEO Phase 2 G21), the end-user connect flow (apps/web
 * /connect and /setup) and the widget SDKs (packages/connect, packages/react)
 * all speak these five tags and nothing else.
 *
 * Framework-free and zod-free on purpose: packages/connect (the widget) must
 * stay zod-free (F-010), and this module is the one it may import.
 *
 * - The list is the set a surface MAY be translated into, not the set it is:
 *   each surface says which of these it actually has messages for (landing:
 *   `TRANSLATED_PAGES`; the connect flow: apps/web/src/i18n/connect-locales.ts).
 * - `matchLocale` and `negotiateLocale` never throw and never invent a tag: an
 *   unknown, malformed or unavailable tag answers `null`, and the caller falls
 *   back (the connect flow: to the next source, then English).
 *
 * Pinned by packages/core/test/locales.test.ts.
 */
export const LOCALES = ["en", "es", "fr", "de", "pt-BR"] as const;
export type Locale = (typeof LOCALES)[number];
export const DEFAULT_LOCALE = "en" satisfies Locale;

/**
 * Each locale's name in its own language, for every language picker (the
 * marketing site's "Also in" links, the app's switcher): a reader looks for
 * the name of their language, not our word for it.
 */
export const LANGUAGE_NAMES: Record<Locale, string> = {
  en: "English",
  es: "Español",
  fr: "Français",
  de: "Deutsch",
  "pt-BR": "Português (Brasil)",
};

/** Longest tag we look at (RFC 5646 §4.4.1 recommends 35); longer is ignored. */
const MAX_TAG_LENGTH = 35;

export function isLocale(value: unknown): value is Locale {
  return typeof value === "string" && (LOCALES as readonly string[]).includes(value);
}

/**
 * The supported locale a BCP 47 tag means, among `available`, or null.
 *
 * - Exact match first, case-insensitive (`PT-br` is `pt-BR`), `_` read as `-`
 *   (`fr_CA`, the POSIX spelling some integrators send).
 * - Then by language: `fr-CA`, `fr-BE`, `fr-CH` are `fr`; `es-MX` is `es`;
 *   `de-AT` is `de`. Portuguese has ONE supported variant, Brazilian, so any
 *   `pt` / `pt-PT` / `pt-AO` reads as `pt-BR`: closer to the reader than
 *   English, which is the only other choice we could make for them.
 * - Anything else (`ja`, `zh-Hant`, `*`, garbage, an over-long string) is null.
 *
 * `available` is required, so every caller names the set it means: LOCALES for
 * the whole vocabulary, or a surface's own translated subset.
 */
export function matchLocale<L extends Locale>(
  tag: string | null | undefined,
  available: readonly L[],
): L | null {
  if (typeof tag !== "string") return null;
  const cleaned = tag.trim().replace(/_/g, "-");
  if (cleaned === "" || cleaned.length > MAX_TAG_LENGTH) return null;
  if (!/^[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8})*$/.test(cleaned)) return null;
  const lower = cleaned.toLowerCase();
  const exact = available.find((locale) => locale.toLowerCase() === lower);
  if (exact !== undefined) return exact;
  const language = lower.split("-")[0];
  return available.find((locale) => locale.toLowerCase().split("-")[0] === language) ?? null;
}

/**
 * An `Accept-Language` header's tags, best first (RFC 9110 §12.5.4): by
 * q-value, ties in header order; `q=0` means "not this one" and is dropped. A
 * malformed entry is skipped, never thrown on. At most 32 entries are read.
 */
export function parseAcceptLanguage(header: string | null | undefined): string[] {
  if (typeof header !== "string" || header.trim() === "") return [];
  const entries: { tag: string; q: number; order: number }[] = [];
  header
    .split(",")
    .slice(0, 32)
    .forEach((part, order) => {
      const [rawTag, ...params] = part.trim().split(";");
      const tag = rawTag?.trim() ?? "";
      if (tag === "") return;
      let q = 1;
      for (const param of params) {
        const [name, value] = param.trim().split("=");
        if (name?.trim().toLowerCase() !== "q") continue;
        const parsed = Number(value?.trim());
        q = Number.isFinite(parsed) && parsed >= 0 && parsed <= 1 ? parsed : 0;
      }
      if (q > 0) entries.push({ tag, q, order });
    });
  return entries.sort((a, b) => b.q - a.q || a.order - b.order).map((entry) => entry.tag);
}

/**
 * Which locale to serve, first answer wins:
 *   1. `explicit`: an integrator's choice (a session's stored `locale`, a widget
 *      option). Ignored when it is not one of `available`, so an integrator
 *      asking for a language we do not have yet still reaches 2.
 *   2. `acceptLanguage`: the reader's browser, best preference first.
 *   3. `DEFAULT_LOCALE` (English).
 * Never throws: every input is optional and every unknown is skipped.
 */
export function negotiateLocale<L extends Locale>(input: {
  explicit?: string | null;
  acceptLanguage?: string | null;
  available: readonly L[];
}): L | typeof DEFAULT_LOCALE {
  const fromExplicit = matchLocale(input.explicit, input.available);
  if (fromExplicit !== null) return fromExplicit;
  for (const tag of parseAcceptLanguage(input.acceptLanguage)) {
    const match = matchLocale(tag, input.available);
    if (match !== null) return match;
  }
  return DEFAULT_LOCALE;
}
