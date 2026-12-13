// `email-sending` was merged upstream (Domain-Connect/Templates#2661,
// 2026-10-29) and is served by GoDaddy, whose apply was proven 2026-12-12
// (T-26862), while Cloudflare, Glauca and the other providers that serve the
// original five do not serve it. A plain `prepared: false` flip would have
// grown "all templates" to six and downgraded every one of those providers
// from full to partial coverage on the public pages and in the preflight. So
// it is an `extra`: probed and recorded, never part of a coverage verdict.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import {
  COVERAGE_EXCLUDED_SERVICE_IDS,
  DOMAIN_CONNECT_TEMPLATES,
  EXTRA_SERVICE_IDS,
  PREPARED_SERVICE_IDS,
  type DomainConnectTemplate,
} from "../src/domain-connect-templates.ts";
import { templateOneClickCoverage } from "../src/one-click.ts";
import {
  PROVEN_APPLIES,
  providerVerdict,
  provenOneClickProviders,
  templateVerdictRows,
  type ProviderWatchProvider,
} from "../src/provider-watch.ts";
import type { TemplateProbeOutcome } from "../src/schemas.ts";

const TEMPLATES = DOMAIN_CONNECT_TEMPLATES as readonly DomainConnectTemplate[];
const CORE = TEMPLATES.map((t) => t.serviceId).filter(
  (id) => !COVERAGE_EXCLUDED_SERVICE_IDS.has(id),
);

test("email-sending is an extra, not prepared, and no template is ever both", () => {
  const emailSending = TEMPLATES.find((t) => t.serviceId === "email-sending");
  assert.equal(emailSending?.prepared, undefined);
  assert.equal(emailSending?.extra, true);
  assert.deepEqual([...EXTRA_SERVICE_IDS], ["email-sending"]);
  // The four purpose-scoped templates that are not upstream stay prepared.
  assert.deepEqual(
    [...PREPARED_SERVICE_IDS],
    ["website", "site-verification", "caa", "dns-records"],
  );
  for (const template of TEMPLATES) {
    assert.ok(
      !(template.prepared === true && template.extra === true),
      `${template.serviceId} is both prepared and extra`,
    );
  }
  assert.deepEqual(
    [...COVERAGE_EXCLUDED_SERVICE_IDS].sort(),
    [...PREPARED_SERVICE_IDS, ...EXTRA_SERVICE_IDS].sort(),
  );
  // "All templates" is still exactly the five originals.
  assert.deepEqual(CORE, [
    "email-authentication",
    "custom-subdomain-cname",
    "domain-verification",
    "custom-subdomain-cname-with-verification",
    "apex-a-with-verification",
  ]);
});

test("a provider serving every core template but not email-sending still covers all of them", () => {
  const served: TemplateProbeOutcome = { probed: true, supported: true };
  const outcomes: Record<string, TemplateProbeOutcome> = {};
  for (const template of TEMPLATES) outcomes[template.serviceId] = served;
  outcomes["email-sending"] = { probed: true, supported: false };
  assert.equal(templateOneClickCoverage(outcomes), "all");
  // And serving ONLY the extra is not coverage of the core set.
  const onlyExtra: Record<string, TemplateProbeOutcome> = {};
  for (const id of CORE) onlyExtra[id] = { probed: true, supported: false };
  onlyExtra["email-sending"] = served;
  assert.equal(templateOneClickCoverage(onlyExtra), "none");
});

const SERVED_CELL = {
  state: "served",
  status: 200,
  firstSeen: "2026-10-01",
  servedVersion: 1,
  versionDrift: false,
} as const;
const NOT_SERVED_CELL = {
  state: "not_served",
  status: 404,
  firstSeen: null,
  servedVersion: null,
  versionDrift: null,
} as const;

function watched(name: string, extraCell: typeof SERVED_CELL | typeof NOT_SERVED_CELL | null) {
  const templates: ProviderWatchProvider["templates"] = {};
  for (const id of CORE) templates[id] = SERVED_CELL;
  if (extraCell) templates["email-sending"] = extraCell;
  return { name, urlAPI: "https://dc.acme.example", control: { ok: true, status: 200 }, templates };
}

test("a provider's verdict over the core templates is the same whether or not it serves email-sending", () => {
  const proven = CORE.map((serviceId) => ({ provider: "Acme DNS", serviceId, date: "2026-10-02" }));
  const without = providerVerdict(watched("Acme DNS", NOT_SERVED_CELL), CORE, proven);
  const absent = providerVerdict(watched("Acme DNS", null), CORE, proven);
  const withIt = providerVerdict(watched("Acme DNS", SERVED_CELL), CORE, [
    ...proven,
    { provider: "Acme DNS", serviceId: "email-sending", date: "2026-12-12" },
  ]);
  for (const v of [without, absent, withIt]) {
    assert.equal(v.kind, "one_click_all");
    assert.equal(v.total, CORE.length);
  }
  assert.equal(without.headline, withIt.headline);
  assert.equal(absent.headline, withIt.headline);
});

test("a provider serving email-sending has it recorded as its own row", () => {
  const [row] = templateVerdictRows(watched("GoDaddy", SERVED_CELL), ["email-sending"]);
  assert.equal(row?.verdict, "one_click");
  assert.equal(row?.provenDate, "2026-12-12");
  const [unproven] = templateVerdictRows(watched("Acme DNS", SERVED_CELL), ["email-sending"]);
  assert.equal(unproven?.verdict, "served_unproven");
});

test("PROVEN_APPLIES records the GoDaddy email-sending apply of 2026-12-12", () => {
  const row = PROVEN_APPLIES.find(
    (p) => p.provider === "GoDaddy" && p.serviceId === "email-sending",
  );
  assert.equal(row?.date, "2026-12-12");
  assert.ok(row?.note);
});

test("a proven extra is carried apart and never changes a provider's scope or first proof", () => {
  const core = CORE.map((serviceId) => ({ provider: "Acme DNS", serviceId, date: "2026-10-02" }));
  const extra = { provider: "Acme DNS", serviceId: "email-sending", date: "2026-01-01" };
  const [acme] = provenOneClickProviders([...core, extra], []);
  assert.deepEqual(acme, {
    provider: "Acme DNS",
    via: "domain-connect",
    scope: { kind: "all" },
    firstProven: "2026-10-02",
    extraServiceIds: ["email-sending"],
  });
  // An extra alone never lists a provider as one-click.
  assert.deepEqual(provenOneClickProviders([extra], []), []);
  // The real ledger: GoDaddy keeps full coverage and gains the extra.
  const godaddy = provenOneClickProviders().find((p) => p.provider === "GoDaddy");
  assert.deepEqual(godaddy?.scope, { kind: "all" });
  assert.equal(godaddy?.firstProven, "2026-11-04");
  assert.deepEqual(godaddy?.extraServiceIds, ["email-sending"]);
});

test("the nightly watch probes exactly core's extra templates, apart from the coverage columns", () => {
  const source = readFileSync(
    join(import.meta.dirname, "..", "..", "..", "scripts", "ci", "dc-provider-watch.mjs"),
    "utf8",
  );
  const literal = /const OUR_EXTRA_SERVICE_IDS = (\[[^\]]*\]);/.exec(source)?.[1];
  assert.ok(literal, "scripts/ci/dc-provider-watch.mjs lost OUR_EXTRA_SERVICE_IDS");
  assert.deepEqual(JSON.parse(literal), [...EXTRA_SERVICE_IDS]);
});
