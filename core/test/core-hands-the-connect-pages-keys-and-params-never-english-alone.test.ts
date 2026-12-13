// T-26865: core stays config-free (no translator, no locale): it hands the
// connect pages message keys + params, and the web app's catalogs say them.
// The web test the-english-connect-catalog-says-exactly-what-core-and-the-
// callbacks-say.test.ts pins those catalogs to core's English byte for byte.
import assert from "node:assert/strict";
import { test } from "node:test";

import {
  GENERIC_GUIDE_KEY,
  guideFor,
  guideNoteKey,
  guideStepKey,
  guideWordsCatalog,
  listProviderGuides,
} from "../src/guides.ts";
import { recordDisplayFields } from "../src/records.ts";
import { tlsIssuanceAdvisoryMessage } from "../src/tls-issuance-advisory-types.ts";
import { judgeCaaAnswers } from "../src/tls-issuance-advisories.ts";

test("the guide words catalog holds every guide's steps and notes under stable keys, the generic guide included", () => {
  const catalog = guideWordsCatalog();
  const guides = [...listProviderGuides(), guideFor("no-such-provider", "example.com")];
  assert.equal(guides.at(-1)?.provider, GENERIC_GUIDE_KEY);
  for (const guide of guides) {
    const words = catalog[guide.provider];
    assert.ok(words, guide.provider);
    assert.equal(Object.keys(words.steps).length, guide.steps.length, guide.provider);
    guide.steps.forEach((_, i) => assert.ok(guideStepKey(i) in words.steps, guide.provider));
    (guide.notes ?? []).forEach((_, i) => assert.ok(guideNoteKey(i) in (words.notes ?? {})));
  }
});

test("every record display row carries the words a page translates, never only its English", () => {
  const rows = recordDisplayFields(
    { type: "CAA", host: "@", value: "letsencrypt.org", flags: 128, tag: "issue", ttl: 300 },
    "example.com",
    "cloudflare_oauth",
  );
  assert.ok(rows.length > 0);
  for (const row of rows) assert.equal(typeof row.words.label, "string", row.key);
});

test("a CAA advisory names its key and params; one core could not judge has none", () => {
  const blocked = judgeCaaAnswers(
    "www.example.com",
    "example.com",
    [{ critical: 0, issue: "digicert.com" }],
    "letsencrypt.org",
  );
  assert.ok(blocked);
  const message = tlsIssuanceAdvisoryMessage(blocked);
  assert.ok(message);
  assert.equal(message.ownerInherited, true);
  assert.ok(Object.values(message.params).includes("letsencrypt.org"));
  assert.equal(tlsIssuanceAdvisoryMessage({ ...blocked, code: "tls_issuance_unchecked" }), null);
});
