// provenOneClickProviders() is the ONE source of the public one-click claim
// (landing lib/one-click-claim.ts formats it). It must count a Domain Connect
// provider as full coverage only when every live template is proven, carry the
// scope of a partial proof, count own-API proofs (which PROVEN_APPLIES alone
// never could: the 2026-12-03 home page missed Porkbun, DigitalOcean, Netlify
// and OVHcloud), and refuse a provider recorded in both ledgers.
import assert from "node:assert/strict";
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
    "Cloudflare",
    "DigitalOcean",
    "Glauca",
    "GoDaddy",
    "Netlify",
    "Porkbun",
    "OVHcloud",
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

test("Spaceship's pasted-key flow is never counted as a proven one-click", () => {
  assert.ok(!provenOneClickProviders().some((p) => p.provider === "Spaceship"));
});

test("Gandi's pasted-token flow is never counted as a proven one-click", () => {
  assert.ok(!provenOneClickProviders().some((p) => p.provider === "Gandi"));
});

test("Infomaniak's pasted-token flow is never counted as a proven one-click", () => {
  assert.ok(!provenOneClickProviders().some((p) => p.provider === "Infomaniak"));
});

test("IONOS's pasted-key flow is never counted as a proven one-click", () => {
  assert.ok(!provenOneClickProviders().some((p) => p.provider === "IONOS"));
});
