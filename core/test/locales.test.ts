// The locale vocabulary every surface shares (T-26865, src/locales.ts): which
// tag a reader or an integrator means, and which locale the connect flow serves
// from them. Unknown input never throws and never invents a language.
import assert from "node:assert/strict";
import { test } from "node:test";

import {
  DEFAULT_LOCALE,
  LANGUAGE_NAMES,
  LOCALES,
  isLocale,
  matchLocale,
  negotiateLocale,
  parseAcceptLanguage,
} from "../src/locales.ts";

const CONNECT = ["en", "fr"] as const;

test("the five locales are the marketing site's five, English first and the default", () => {
  assert.deepEqual([...LOCALES], ["en", "es", "fr", "de", "pt-BR"]);
  assert.equal(DEFAULT_LOCALE, "en");
  assert.equal(isLocale("pt-BR"), true);
  assert.equal(isLocale("pt-br"), false);
  assert.equal(isLocale(undefined), false);
});

test("a regional tag reads as its language: fr-CA, fr-BE and fr_CH are French", () => {
  for (const tag of ["fr", "FR", "fr-CA", "fr-BE", "fr_CH", "fr-Latn-FR"]) {
    assert.equal(matchLocale(tag, CONNECT), "fr", tag);
  }
  assert.equal(matchLocale("es-MX", LOCALES), "es");
  assert.equal(matchLocale("de-AT", LOCALES), "de");
});

test("Brazilian Portuguese matches exactly, and any other Portuguese reads as pt-BR", () => {
  assert.equal(matchLocale("pt-BR", LOCALES), "pt-BR");
  assert.equal(matchLocale("PT-br", LOCALES), "pt-BR");
  assert.equal(matchLocale("pt", LOCALES), "pt-BR");
  assert.equal(matchLocale("pt-PT", LOCALES), "pt-BR");
});

test("an unknown, unavailable or malformed tag is null, never an error", () => {
  for (const tag of ["ja", "zh-Hant", "*", "", "   ", "fr--CA", "<script>", "e", "x".repeat(80)]) {
    assert.equal(matchLocale(tag, LOCALES), null, JSON.stringify(tag));
  }
  assert.equal(matchLocale(null, LOCALES), null);
  assert.equal(matchLocale(undefined, LOCALES), null);
  // es exists in the vocabulary, but the connect flow has no Spanish yet.
  assert.equal(matchLocale("es", CONNECT), null);
});

test("Accept-Language is read best first by q, ties in header order, q=0 dropped", () => {
  assert.deepEqual(parseAcceptLanguage("de;q=0.5, fr-CA, en;q=0.8, ja;q=0"), ["fr-CA", "en", "de"]);
  assert.deepEqual(parseAcceptLanguage("en-US,en;q=0.9"), ["en-US", "en"]);
  assert.deepEqual(parseAcceptLanguage(""), []);
  assert.deepEqual(parseAcceptLanguage(null), []);
  assert.deepEqual(parseAcceptLanguage("fr;q=abc, es"), ["es"]);
});

test("the integrator's explicit locale wins over the browser, which wins over English", () => {
  assert.equal(
    negotiateLocale({ explicit: "fr", acceptLanguage: "en-US", available: CONNECT }),
    "fr",
  );
  assert.equal(
    negotiateLocale({ explicit: "en", acceptLanguage: "fr-FR", available: CONNECT }),
    "en",
  );
  assert.equal(
    negotiateLocale({ explicit: null, acceptLanguage: "fr-BE,en;q=0.5", available: CONNECT }),
    "fr",
  );
  assert.equal(negotiateLocale({ available: CONNECT }), "en");
});

test("an explicit locale the surface lacks falls through to the browser, then English", () => {
  assert.equal(negotiateLocale({ explicit: "ja", acceptLanguage: "fr", available: CONNECT }), "fr");
  assert.equal(
    negotiateLocale({ explicit: "es", acceptLanguage: "de, fr;q=0.4", available: CONNECT }),
    "fr",
  );
  assert.equal(negotiateLocale({ explicit: "es", acceptLanguage: "de", available: CONNECT }), "en");
  assert.equal(
    negotiateLocale({ explicit: "garbage!!", acceptLanguage: null, available: CONNECT }),
    "en",
  );
});

test("every locale has its own name, written in that language, for the language pickers", () => {
  assert.deepEqual(Object.keys(LANGUAGE_NAMES).sort(), [...LOCALES].sort());
  assert.equal(LANGUAGE_NAMES.fr, "Français");
  assert.equal(LANGUAGE_NAMES["pt-BR"], "Português (Brasil)");
});
