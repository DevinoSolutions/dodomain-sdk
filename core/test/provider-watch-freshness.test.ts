// A STALE provider-watch cell (a probe got no answer, so the writer kept the last
// definite result: scripts/ci/dc-provider-watch-verdict.mjs carryForwardCell) is
// a historical result. The Codex review of T-19821 found two ways it still read
// as tonight's: provider pages called a carried cell "one-click, proven" in
// green, and a carried `versionDrift:false` was published as "matches registry"
// after the registry moved on. These pin the ONE home of that rule.

import assert from "node:assert/strict";
import { test } from "node:test";

import {
  cellFreshness,
  freshnessTone,
  freshnessWord,
  providerVerdict,
  servedVersionNote,
  staleCellNote,
  templateVerdictLabel,
  versionReference,
  zProviderWatchTemplate,
  type ProviderWatchProvider,
  type ProviderWatchTemplate,
} from "../src/provider-watch.ts";

const SERVICE_IDS = ["a", "b", "c"];
const SERVED: ProviderWatchTemplate = {
  state: "served",
  status: 200,
  firstSeen: "2026-10-01",
  servedVersion: 1,
  versionDrift: false,
};
const STALE_SERVED: ProviderWatchTemplate = {
  ...SERVED,
  stale: true,
  missedSince: "2026-11-18",
  miss: "network error (TimeoutError)",
};
const PROVEN = SERVICE_IDS.map((serviceId) => ({
  provider: "Acme DNS",
  serviceId,
  date: "2026-10-02",
}));

function provider(templates: ProviderWatchProvider["templates"]): ProviderWatchProvider {
  return {
    name: "Acme DNS",
    urlAPI: "https://dc.acme.example",
    control: { ok: false, status: "network error (TimeoutError)" },
    templates,
  };
}

test("a stale cell is dated with the night its probes stopped answering", () => {
  const freshness = cellFreshness(STALE_SERVED);
  assert.deepEqual(freshness, { missedSince: "2026-11-18", miss: "network error (TimeoutError)" });
  assert.equal(staleCellNote(freshness!), "last answered before 2026-11-18, no answer since then");
  assert.equal(cellFreshness(SERVED), null);
});

test("the reader refuses a stale cell that does not say since when", () => {
  assert.equal(zProviderWatchTemplate.safeParse({ ...SERVED, stale: true }).success, false);
  assert.equal(zProviderWatchTemplate.safeParse(STALE_SERVED).success, true);
});

test("a stale cell never gets the green tone and its word says it is stale", () => {
  const freshness = cellFreshness(STALE_SERVED);
  assert.equal(freshnessTone("ok", freshness), "neutral");
  assert.equal(freshnessTone("bad", freshness), "bad");
  assert.equal(freshnessTone("ok", null), "ok");
  assert.equal(freshnessWord("served", freshness), "served (stale)");
  assert.equal(freshnessWord("served", null), "served");
});

test("a stale served cell never claims to match the registry, even when its carried flag says no drift", () => {
  const note = servedVersionNote(STALE_SERVED, 1);
  assert.ok(note);
  assert.doesNotMatch(note.text, /matches registry/);
  assert.equal(note.text, "v1 when last answered (before 2026-11-18), not rechecked");
  assert.equal(note.drift, null);
  // A cell measured tonight keeps the writer's comparison.
  assert.equal(servedVersionNote(SERVED, 1)?.text, "v1, matches registry");
});

test("a stale cell whose registry moved to v2 while it was carried reads as drift", () => {
  const note = servedVersionNote(STALE_SERVED, 2);
  assert.ok(note);
  assert.equal(note.drift, true);
  assert.equal(
    note.text,
    "DRIFT: served v1 when last answered (before 2026-11-18), registry now v2",
  );
});

test("a version checked against our local template says so, never that it matches the registry (Codex r4)", () => {
  // GoDaddy's -v2 sibling: onboarded directly, never in the registry.
  const sibling = versionReference(
    { source: "registry" },
    "domain-verification",
    "domain-verification-v2",
  );
  assert.equal(sibling, "local");
  assert.equal(
    servedVersionNote(SERVED, undefined, sibling)?.text,
    "v1, matches our local template",
  );
  const drifted = servedVersionNote({ ...SERVED, versionDrift: true }, undefined, sibling);
  assert.equal(drifted?.text, "DRIFT: serves v1, differs from our local template");
  assert.equal(
    servedVersionNote(STALE_SERVED, 2, "local")?.text,
    "DRIFT: served v1 when last answered (before 2026-11-18), our local template now v2",
  );
  // A night the registry master was unreachable: every reference is our copy.
  assert.equal(versionReference({ source: "local" }, "domain-verification"), "local");
  // The registry template on a normal night keeps the registry wording.
  assert.equal(versionReference({ source: "registry" }, "domain-verification"), "registry");
});

test("one failed registry fetch marks only that template's reference as local (Codex r5)", () => {
  const registry = { source: "local" as const, localFallback: ["b"] };
  assert.equal(versionReference(registry, "a"), "registry");
  assert.equal(versionReference(registry, "b"), "local");
  // A snapshot from before the per-template list: `source` is all there is.
  assert.equal(versionReference({ source: "local" }, "a"), "local");
});

test("unanswered templates are counted as unknown, never folded into does not serve (Codex r5)", () => {
  const UNCHECKED: ProviderWatchTemplate = {
    state: "unchecked",
    status: null,
    firstSeen: null,
    servedVersion: null,
    versionDrift: null,
  };
  const NOT_SERVED: ProviderWatchTemplate = { ...UNCHECKED, state: "not_served", status: 404 };
  const v = providerVerdict(
    provider({ a: NOT_SERVED, b: UNCHECKED, c: UNCHECKED }),
    SERVICE_IDS,
    PROVEN,
  );
  assert.equal(v.kind, "manual");
  assert.equal(v.unchecked, 2);
  assert.equal(v.manual, 1);
  assert.doesNotMatch(v.headline, /does not serve DoDomain's templates today/);
  assert.match(v.headline, /serves none of the 1 DoDomain template it answered for/);
  assert.match(v.headline, /2 templates got no answer on the latest probe/);
  // Fully answered: the plain negative stays.
  const all = providerVerdict(
    provider({ a: NOT_SERVED, b: NOT_SERVED, c: NOT_SERVED }),
    SERVICE_IDS,
    PROVEN,
  );
  assert.equal(all.unchecked, 0);
  assert.match(all.headline, /does not serve DoDomain's templates today/);
});

test("a provider whose every result is stale has no current verdict and is never one-click", () => {
  const v = providerVerdict(
    provider({ a: STALE_SERVED, b: STALE_SERVED, c: STALE_SERVED }),
    SERVICE_IDS,
    PROVEN,
  );
  assert.equal(v.kind, "stale");
  assert.equal(v.oneClick, 0);
  assert.equal(v.stale, 3);
  assert.equal(v.staleOneClick, 3);
  assert.equal(v.staleSince, "2026-11-18");
  assert.match(v.headline, /^No current verdict: Acme DNS's Domain Connect API has not answered/);
  assert.match(v.headline, /since 2026-11-18/);
  assert.match(v.headline, /3 were one-click, proven/);
  assert.doesNotMatch(v.headline, /^One-click setup/);
  for (const row of v.rows) {
    const label = templateVerdictLabel(row);
    assert.equal(label.word, "one-click, proven (stale)");
    assert.equal(label.tone, "neutral");
  }
});

test("one stale row among fresh ones is counted apart and named as historical", () => {
  const v = providerVerdict(
    provider({ a: SERVED, b: SERVED, c: STALE_SERVED }),
    SERVICE_IDS,
    PROVEN,
  );
  assert.equal(v.kind, "one_click_some");
  assert.equal(v.oneClick, 2);
  assert.equal(v.manual, 0);
  assert.equal(v.stale, 1);
  assert.match(v.headline, /^One-click setup is proven on 2 of 3 DoDomain templates\./);
  assert.match(
    v.headline,
    /1 result is historical: the provider has not answered for that template since 2026-11-18/,
  );
  assert.doesNotMatch(v.headline, /The other/);
});

test("with no stale cell the verdict copy is unchanged", () => {
  const v = providerVerdict(provider({ a: SERVED, b: SERVED, c: SERVED }), SERVICE_IDS, PROVEN);
  assert.equal(v.kind, "one_click_all");
  assert.equal(v.stale, 0);
  assert.equal(v.staleSince, null);
  assert.equal(
    v.headline,
    "One-click setup on all 3 DoDomain templates, each apply proven on a real zone.",
  );
});

test("T-20372: every template unanswered while the control answers names the template probes and dates the silence", () => {
  const silent: ProviderWatchTemplate = {
    state: "unchecked",
    status: null,
    firstSeen: null,
    servedVersion: null,
    versionDrift: null,
    missedSince: "2026-11-01",
    miss: "HTTP 503",
  };
  const answering = {
    ...provider({ a: silent, b: silent, c: { ...silent, missedSince: "2026-11-05" } }),
  };
  answering.control = { ok: true, status: 200 };
  const v = providerVerdict(answering, SERVICE_IDS, PROVEN);
  assert.equal(v.kind, "unchecked");
  assert.equal(v.controlOk, true);
  assert.equal(v.uncheckedSince, "2026-11-01");
  assert.doesNotMatch(v.headline, /control probe failed/);
  assert.match(
    v.headline,
    /answers the control probe, but none of DoDomain's 3 templates got an answer/,
  );
  assert.match(v.headline, /no answer since 2026-11-01/);
  // A failed control keeps its own wording.
  const blind = providerVerdict(provider({ a: silent, b: silent, c: silent }), SERVICE_IDS, PROVEN);
  assert.equal(blind.controlOk, false);
  assert.match(blind.headline, /^The last control probe failed \(no answer since 2026-11-01\)/);
});
