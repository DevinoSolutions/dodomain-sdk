// A zone matched by Domain Connect discovery alone is labelled from the
// provider's settings JSON. Glauca HexDNS answers providerName
// "AS207960 Cyfyngedig" (the company's legal name) and providerDisplayName
// "Glauca Digital"; the connect page read "Continue with AS207960 Cyfyngedig"
// on prod (2026-11-30, dc.mrneon.online). The label is the brand.

import { test } from "node:test";
import assert from "node:assert/strict";

import { detectProvider, type DetectDeps } from "../src/detect.ts";
import {
  brandedProviderLabel,
  displayProviderLabel,
  domainConnectProviderLabel,
  pinnedBrandFor,
  storedProviderLabels,
} from "../src/provider-brands.ts";

function discoveryAnswering(settings: {
  providerId: string;
  providerName: string;
  providerDisplayName?: string;
}): NonNullable<DetectDeps["discover"]> {
  return async (domain: string) => ({
    domain,
    providerHost: "dns.example",
    settings: { ...settings, urlSyncUX: "https://sync.example", urlAPI: "https://api.example" },
  });
}

// The exact settings dns.glauca.digital answered for dc.mrneon.online on 2026-11-30.
const GLAUCA_SETTINGS = {
  providerId: "glauca.digital",
  providerName: "AS207960 Cyfyngedig",
  providerDisplayName: "Glauca Digital",
};

test("a Glauca HexDNS zone is labelled Glauca, not the company's legal name", async () => {
  const result = await detectProvider("dc.mrneon.online", {
    resolveNs: async () => ["ns1.as207960.net", "ns2.as207960.net"],
    resolveCname: async () => [],
    parentNs: async () => ["ns1.as207960.net", "ns2.as207960.net"],
    discover: discoveryAnswering(GLAUCA_SETTINGS),
  });
  assert.equal(result.tier, 2);
  assert.equal(result.label, "Glauca");
  // The provider id and the discovered names stay as the provider sent them:
  // the guide lookup and the apply route key on them.
  assert.equal(result.provider, "glauca.digital");
  assert.equal(result.domainConnect?.providerName, "AS207960 Cyfyngedig");
});

test("a provider without a pinned brand keeps its plain name, even when it sends a display name", () => {
  assert.equal(
    domainConnectProviderLabel({ providerId: "DanegoDNS", providerName: "Danego DNS" }),
    "Danego DNS",
  );
  assert.equal(
    domainConnectProviderLabel({ providerId: "simply.com", providerName: "Simply.com" }),
    "Simply.com",
  );
});

test("a label stored before the brand rule is shown as the brand; any other label is untouched", () => {
  assert.equal(brandedProviderLabel("AS207960 Cyfyngedig"), "Glauca");
  assert.equal(brandedProviderLabel("Glauca Digital"), "Glauca");
  assert.equal(brandedProviderLabel("Cloudflare"), "Cloudflare");
  assert.equal(brandedProviderLabel("your DNS provider"), "your DNS provider");
});

test("a stored legal-name label reads as the brand in every dashboard list, the CSV and the API", () => {
  assert.equal(displayProviderLabel("AS207960 Cyfyngedig"), "Glauca");
  assert.equal(displayProviderLabel("Glauca Digital"), "Glauca");
  assert.equal(displayProviderLabel("Glauca"), "Glauca");
  assert.equal(displayProviderLabel("Cloudflare"), "Cloudflare");
  assert.equal(displayProviderLabel(null), null);
});

test("the provider facet lists a rebranded provider once, and its one option still finds the old rows", () => {
  const stored = ["AS207960 Cyfyngedig", "Glauca", "Cloudflare", "Glauca Digital"];
  const facet = [...new Set(stored.map((label) => displayProviderLabel(label)))];
  assert.deepEqual(
    facet.sort((a, b) => String(a).localeCompare(String(b))),
    ["Cloudflare", "Glauca"],
  );
  const matches = storedProviderLabels(["Glauca"]);
  for (const label of ["Glauca", "AS207960 Cyfyngedig", "Glauca Digital"]) {
    assert.ok(matches.includes(label), `filtering by Glauca matches rows stored as ${label}`);
  }
  assert.deepEqual(storedProviderLabels(["Cloudflare"]), ["Cloudflare"]);
});

test("the pinned brand is found by its providerId and by any name, whatever the case", () => {
  assert.equal(pinnedBrandFor("glauca.digital"), "Glauca");
  assert.equal(pinnedBrandFor("as207960 cyfyngedig"), "Glauca");
  assert.equal(pinnedBrandFor("Glauca HexDNS"), "Glauca");
  assert.equal(pinnedBrandFor("Cloudflare"), null);
});
