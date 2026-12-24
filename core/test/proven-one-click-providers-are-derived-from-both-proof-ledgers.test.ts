// provenOneClickProviders() is the ONE source of the public one-click claim
// (landing lib/one-click-claim.ts formats it). It must count a Domain Connect
// provider as full coverage only when every live template is proven, carry the
// scope of a partial proof, count own-API proofs (which PROVEN_APPLIES alone
// never could: the 2026-12-03 home page missed Porkbun, DigitalOcean, Netlify
// and OVHcloud), and refuse a provider recorded in both ledgers.
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { test } from "node:test";

import {
  DOMAIN_CONNECT_TEMPLATES,
  COVERAGE_EXCLUDED_SERVICE_IDS,
} from "../src/domain-connect-templates.ts";
import {
  PROVEN_APPLIES,
  PROVEN_OWN_API_APPLIES,
  provenOneClickProviders,
} from "../src/provider-watch.ts";

const LIVE = (DOMAIN_CONNECT_TEMPLATES as ReadonlyArray<{ serviceId: string }>)
  .map((t) => t.serviceId)
  .filter((id) => !COVERAGE_EXCLUDED_SERVICE_IDS.has(id));

test("a Domain Connect provider proven on every live template counts as full coverage", () => {
  const proofs = LIVE.map((serviceId) => ({ provider: "Acme DNS", serviceId, date: "2026-01-02" }));
  const [acme] = provenOneClickProviders(proofs, []);
  assert.deepEqual(acme, {
    provider: "Acme DNS",
    via: "domain-connect",
    scope: { kind: "all" },
    firstProven: "2026-01-02",
  });
});

test("a Domain Connect provider proven on some templates is scoped to exactly those templates", () => {
  const [acme] = provenOneClickProviders(
    [{ provider: "Acme DNS", serviceId: "custom-subdomain-cname", date: "2026-01-02" }],
    [],
  );
  assert.deepEqual(acme?.scope, { kind: "templates", serviceIds: ["custom-subdomain-cname"] });
});

test("a proof of a prepared or unknown template never makes a provider one-click", () => {
  assert.deepEqual(
    provenOneClickProviders(
      [{ provider: "Acme DNS", serviceId: "not-a-template", date: "2026-01-02" }],
      [],
    ),
    [],
  );
});

test("an own-API proof limited to one region carries that region as its scope", () => {
  const [ovh] = provenOneClickProviders(
    [],
    [{ provider: "OVHcloud", date: "2026-11-11", region: "ca" }],
  );
  assert.deepEqual(ovh, {
    provider: "OVHcloud",
    via: "own-api",
    scope: { kind: "region", region: "ca" },
    firstProven: "2026-11-11",
  });
});

test("a provider recorded in both proof ledgers is refused loudly", () => {
  assert.throws(
    () =>
      provenOneClickProviders(
        [{ provider: "Porkbun", serviceId: "custom-subdomain-cname", date: "2026-01-02" }],
        [{ provider: "Porkbun", date: "2026-10-30", region: null }],
      ),
    /both proof ledgers/,
  );
});

test("full-coverage providers come before partial ones, alphabetical within each group", () => {
  const names = provenOneClickProviders().map((p) => p.provider);
  assert.deepEqual(names, [
    "AWS Route 53",
    "Cloudflare",
    "DigitalOcean",
    "Dynadot",
    "Gandi",
    "Glauca",
    "GoDaddy",
    "Google Cloud DNS",
    "Hostinger",
    "Infomaniak",
    "IONOS",
    "Name.com",
    "Netlify",
    "OVHcloud",
    "Porkbun",
    "Spaceship",
    "Vercel",
  ]);
});

test("the real ledgers yield every proven provider once, own-API ones included", () => {
  const derived = new Set(provenOneClickProviders().map((p) => p.provider));
  for (const proof of PROVEN_APPLIES) assert.ok(derived.has(proof.provider), proof.provider);
  for (const proof of PROVEN_OWN_API_APPLIES)
    assert.ok(derived.has(proof.provider), proof.provider);
  assert.equal(derived.size, provenOneClickProviders().length);
});

test("every own-API proof is dated and points at its evidence", () => {
  for (const proof of PROVEN_OWN_API_APPLIES) {
    assert.match(proof.date, /^\d{4}-\d{2}-\d{2}$/, proof.provider);
    assert.ok(proof.evidence.length > 0, `${proof.provider} evidence`);
    assert.ok(proof.integration.length > 0, `${proof.provider} integration`);
  }
});

// Owner rule "built means live" (Aladdin 2026-12-15): Spaceship's pasted-key
// connect has been live in prod with a real apply since 2026-11-10 (T-9672), so
// it is a whole one-click integration like the other pasted-key hosts (IONOS,
// Gandi, Infomaniak). This test used to assert the opposite.
test("Spaceship's pasted-key flow is a whole one-click integration on its live prod apply", () => {
  const entry = provenOneClickProviders().find((p) => p.provider === "Spaceship");
  assert.deepEqual(entry?.via, "own-api");
  assert.deepEqual(entry?.scope, { kind: "all" });
  const ledger = PROVEN_OWN_API_APPLIES.find((p) => p.provider === "Spaceship");
  assert.equal(ledger?.basis, "live_apply");
  assert.equal(ledger?.integration, "spaceship");
});

test("Hostinger, IONOS, Gandi, Infomaniak, Dynadot, AWS Route 53, Google Cloud DNS and Name.com are listed as whole one-click integrations on their provider contract suites", () => {
  for (const provider of [
    "Hostinger",
    "IONOS",
    "Gandi",
    "Infomaniak",
    "Dynadot",
    "AWS Route 53",
    "Google Cloud DNS",
    "Name.com",
  ]) {
    const entry = provenOneClickProviders().find((p) => p.provider === provider);
    assert.deepEqual(entry?.via, "own-api", provider);
    assert.deepEqual(entry?.scope, { kind: "all" }, provider);
    const ledger = PROVEN_OWN_API_APPLIES.find((p) => p.provider === provider);
    assert.equal(ledger?.basis, "provider_contract", provider);
  }
});

test("every provider_contract entry names a contract suite that exists on disk", () => {
  const contract = PROVEN_OWN_API_APPLIES.filter((p) => p.basis === "provider_contract");
  assert.ok(contract.length > 0);
  for (const entry of contract) {
    const suite = `packages/core/test/${entry.integration}-contract.test.ts`;
    assert.ok(entry.evidence.includes(suite), `${entry.provider} evidence names ${suite}`);
    assert.ok(
      existsSync(new URL(`./${entry.integration}-contract.test.ts`, import.meta.url)),
      `${suite} exists`,
    );
  }
});

test("OVHcloud is one click for Canada and Europe zones alike, Canada live-applied and Europe on its contract suite", () => {
  const ovh = provenOneClickProviders().find((p) => p.provider === "OVHcloud");
  assert.deepEqual(ovh?.scope, { kind: "all" });
  const ledger = PROVEN_OWN_API_APPLIES.find((p) => p.provider === "OVHcloud");
  assert.ok(ledger?.evidence.includes("packages/core/test/ovh-eu-contract.test.ts"));
  assert.ok(existsSync(new URL("./ovh-eu-contract.test.ts", import.meta.url)));
});

test("Namecheap stays off the public claim while its authorize endpoint refuses our callback (T-22248)", () => {
  assert.ok(!provenOneClickProviders().some((p) => p.provider === "Namecheap"));
});
