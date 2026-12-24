import {
  COVERAGE_EXCLUDED_SERVICE_IDS,
  DOMAIN_CONNECT_TEMPLATES,
  EXTRA_SERVICE_IDS,
  templateServiceIdForDnsProvider,
  type DomainConnectTemplate,
} from "./domain-connect-templates.ts";
import { z } from "./zod-runtime.ts";

// The nightly Domain Connect provider-watch SNAPSHOT — the shape
// scripts/ci/dc-provider-watch.mjs writes to docs/domain-connect/
// provider-watch.json and apps/landing's /state-of-domain-connect renders.
//
// The writer is a zero-dependency .mjs (the workflow runs it without a pnpm
// install), so it cannot import this schema; this file is the READER's pin.
// packages/core/test/provider-watch.test.ts parses the committed snapshot
// with it, so a writer/reader drift fails `pnpm --filter @dodomain/core test`
// in CI rather than the landing build at 05:10 UTC. Client-safe (zod only),
// exposed as "@dodomain/core/provider-watch".

/** ISO date, `YYYY-MM-DD` — the day a provider was first seen serving a template. */
const zIsoDate = z.string().regex(/^\d{4}-\d{2}-\d{2}$/);

/**
 * What ONE provider's Domain Connect API said about ONE of our templates:
 *   served      — 200: the provider serves the template (support detected;
 *                 NOT the same as a real apply having been proven — the page
 *                 keeps that ledger separately);
 *   not_served  — 404 (or another non-200) with a passing control probe;
 *   regressed   — a pair the watch knows as supported no longer answers 200;
 *   unchecked   — no answer: the provider's control probe failed (the watch was
 *                 blind there), or the template probe itself got no answer
 *                 there tonight; says nothing about support either way.
 * A probe MISS (no definite answer) keeps the previous night's state with
 * `stale: true` instead of turning it unchecked, for a bounded number of nights.
 */
export const zProviderWatchTemplateState = z.enum([
  "served",
  "not_served",
  "regressed",
  "unchecked",
]);

const zProviderWatchTemplateShape = z.object({
  state: zProviderWatchTemplateState,
  /** The HTTP status the template probe returned; null when the probe did not run or did not complete. */
  status: z.union([z.number().int(), z.string()]).nullable(),
  /** The day support was first probed; carried forward across snapshots. Null when never served. */
  firstSeen: zIsoDate.nullable(),
  /** The `version` in the provider's 200 body, when it carried one. */
  servedVersion: z.number().int().nullable(),
  /** true = servedVersion differs from the registry master's (Templates#1570 shape); null when not served or unreadable. */
  versionDrift: z.boolean().nullable(),
  /** true = tonight's probe got no definite answer (network error, timeout, 429,
   * 5xx), so this cell is the last definite result, carried forward
   * (scripts/ci/dc-provider-watch-verdict.mjs carryForwardCell). Absent on a
   * cell measured tonight. */
  stale: z.literal(true).optional(),
  /** On a stale or unchecked cell: the first night of the current run of missed
   * probes. An unchecked cell keeps it across nights (T-20372), so a long
   * silence is dated and escalates (scripts/ci/dc-provider-watch-verdict.mjs
   * longUnansweredPairs). Absent on unchecked cells written before 2026-11-21. */
  missedSince: zIsoDate.optional(),
  /** On a stale or unchecked cell: what tonight's probe got instead of an
   * answer ("control HTTP 503" when the control probe missed, "HTTP 503" when
   * the template probe did). */
  miss: z.string().min(1).optional(),
});

/** A stale cell always says since when it is stale: every surface dates a
 * historical result with `missedSince` (cellFreshness below), so the reader
 * refuses a stale cell without one rather than render it undated. */
export const zProviderWatchTemplate = zProviderWatchTemplateShape.refine(
  (cell) => cell.stale !== true || typeof cell.missedSince === "string",
  { message: "a stale cell must carry missedSince" },
);

export const zProviderWatchProvider = z.object({
  name: z.string().min(1),
  urlAPI: z.string().url(),
  /** The control probe — proves the API answers before any 404 is believed. */
  control: z.object({
    /** `providerId/serviceId` of the control template: google.com/domain-verification
     * unless the provider does not serve it (Host Europe: wix.com/website). Absent in
     * snapshots written before 2026-10-19, which always used the google.com one. */
    template: z.string().min(1).optional(),
    ok: z.boolean(),
    status: z.union([z.number().int(), z.string()]),
  }),
  templates: z.record(z.string(), zProviderWatchTemplate),
});

export const zProviderWatchSnapshot = z.object({
  schemaVersion: z.literal(1),
  /** When the probe that produced this state ran. */
  probedAt: z.string().datetime(),
  /** The GitHub Actions run, when produced by the workflow; null from a local run. */
  run: z.object({ id: z.string(), url: z.string().url() }).nullable(),
  ourTemplates: z.object({
    providerId: z.string(),
    /** The templates every coverage verdict and the state matrix are built from. */
    serviceIds: z.array(z.string().min(1)),
    /** The `extra` templates (core EXTRA_SERVICE_IDS), probed into their own
     * cells but never part of a verdict. Absent in snapshots written before
     * 2026-12-12. TODO(scope): the /domain-connect/<provider> pages do not
     * render these cells yet (apps/landing components/domain-connect/provider-page.tsx). */
    extraServiceIds: z.array(z.string().min(1)).optional(),
  }),
  registry: z.object({
    /** Where the reference versions came from: the registry master, or our submitted copy when GitHub was unreachable. */
    source: z.enum(["registry", "local"]),
    versions: z.record(z.string(), z.number().int()),
    /** The serviceIds whose version came from our submitted copy because their
     * registry fetch failed (T-19821 Codex r5): every other version in
     * `versions` is the registry master's. Absent when none fell back, and in
     * snapshots written before 2026-11-20, where `source` is all there is. */
    localFallback: z.array(z.string().min(1)).optional(),
  }),
  providers: z.array(zProviderWatchProvider),
  /** "provider serviceId" pairs newly served whose support-detected alert has
   * NOT been delivered yet (scripts/ci/dc-provider-watch-verdict.mjs
   * pendingAlertPairs). The workflow removes the key only after its issue step
   * succeeded, so an undelivered alert fires again the next night. Absent when
   * nothing is pending. */
  pendingAlerts: z.array(z.string().min(1)).optional(),
});

export type ProviderWatchSnapshot = z.infer<typeof zProviderWatchSnapshot>;
export type ProviderWatchTemplate = z.infer<typeof zProviderWatchTemplate>;

/* The proven-apply ledger — a REAL signed apply accepted by the provider, the
   record written, verified against the authoritative nameservers, on a zone
   DoDomain controls. Dated and sourced (.claude/rules/domain-connect-tier2.md
   and docs/domain-connect-provider-onboarding.md carry the evidence). A
   provider serving a template (the matrix) is a weaker claim than this; the
   two are never merged into one green mark. Lives here, beside the snapshot
   reader, because /state-of-domain-connect and the conversion guide both
   state it. */
export const PROVEN_APPLIES: ReadonlyArray<{
  provider: string;
  serviceId: string;
  date: string;
  note: string;
}> = [
  {
    provider: "Glauca",
    serviceId: "domain-verification",
    date: "2026-08-06",
    note: "Signed apply accepted, TXT written by HexDNS, verified on all four authoritative nameservers, session completed and webhook delivered.",
  },
  {
    provider: "Glauca",
    serviceId: "custom-subdomain-cname",
    date: "2026-08-12",
    note: "Same zone, CNAME template, after Glauca fixed their CNAME apply bug (AS207960/hexdns#9), which had 500'd every CNAME apply until then.",
  },
  {
    provider: "Cloudflare",
    serviceId: "domain-verification",
    date: "2026-09-25",
    note: "Signed apply accepted on Cloudflare's consent page, TXT written to a Cloudflare-hosted zone and live within 30 seconds, session verified. Cloudflare switched all five DoDomain templates to live mode for every customer the same day.",
  },
  {
    provider: "Cloudflare",
    serviceId: "custom-subdomain-cname",
    date: "2026-09-25",
    note: "Same zone, CNAME template: the first live exercise of the key-before-signature URL order Cloudflare requires.",
  },
  {
    provider: "Cloudflare",
    serviceId: "custom-subdomain-cname-with-verification",
    date: "2026-09-26",
    note: "CNAME plus the ownership TXT under the same host, both written in one approval, verified on the authoritative nameservers, session verified.",
  },
  {
    provider: "Cloudflare",
    serviceId: "apex-a-with-verification",
    date: "2026-09-26",
    note: "Apex A plus the ownership TXT. Cloudflare listed the zone's existing apex A for removal and asked for the zone name to be typed before applying; both records verified, session verified.",
  },
  {
    provider: "Cloudflare",
    serviceId: "email-authentication",
    date: "2026-09-26",
    note: "Every group applied and verified: DKIM as CNAME and as TXT, DMARC, and the SPF merge, where Cloudflare folded our include into the zone's existing SPF record and kept its other terms.",
  },
  {
    provider: "Vercel",
    serviceId: "custom-subdomain-cname",
    date: "2026-10-20",
    note: "Signed apply approved on Vercel's own consent prompt in the domain's dashboard page, CNAME written to a Vercel DNS zone, session verified; repeated on four fresh subdomains the next day.",
  },
  {
    provider: "Glauca",
    serviceId: "custom-subdomain-cname-with-verification",
    date: "2026-10-22",
    note: "Same HexDNS zone: CNAME plus the ownership TXT under the same host, both written in one approval, served by all four authoritative nameservers, session verified.",
  },
  {
    provider: "Glauca",
    serviceId: "email-authentication",
    date: "2026-10-22",
    note: "Every group applied and verified: the SPF merge, DKIM as CNAME and as TXT, and DMARC. HexDNS replaced the zone's default no-mail SPF and DMARC records, leaving exactly one of each.",
  },
  {
    provider: "Glauca",
    serviceId: "apex-a-with-verification",
    date: "2026-10-23",
    note: "Apex A plus the ownership TXT on a second HexDNS zone delegated from a Cloudflare-hosted parent. Glauca's consent page listed exactly the two records with nothing to delete; both served by all four authoritative nameservers, session verified.",
  },
  {
    provider: "GoDaddy",
    serviceId: "custom-subdomain-cname",
    date: "2026-11-04",
    note: "Signed apply approved on GoDaddy's consent page for a GoDaddy-registered zone on GoDaddy DNS, CNAME served by both authoritative nameservers about five minutes later, session verified.",
  },
  {
    provider: "GoDaddy",
    serviceId: "email-authentication",
    date: "2026-11-06",
    note: "SPF merge, DKIM CNAME and DMARC applied in one approval on a second GoDaddy-registered zone; GoDaddy replaced its default DMARC and wrote SPF through its own _spfm include, which verify follows. All three records found on the authoritative nameservers, session verified.",
  },
  {
    provider: "GoDaddy",
    serviceId: "custom-subdomain-cname-with-verification",
    date: "2026-11-12",
    note: "Applied through the -v2 sibling GoDaddy loads for this template (ownership value under verification, since GoDaddy reserves the name token): CNAME plus the ownership TXT under the same host in one approval, both served by the authoritative nameservers, session verified.",
  },
  {
    provider: "GoDaddy",
    serviceId: "apex-a-with-verification",
    date: "2026-11-12",
    note: "Apex A plus the ownership TXT through the -v2 sibling. GoDaddy's consent page unhooked its default parking record and touched nothing else, the zone's SPF included; both records served, session verified.",
  },
  {
    provider: "GoDaddy",
    serviceId: "domain-verification",
    date: "2026-11-12",
    note: "Ownership TXT alone through the -v2 sibling, on a zone that already held another ownership value at the same name; GoDaddy kept both, and the session verified.",
  },
  // email-sending is an `extra` template (core EXTRA_SERVICE_IDS): this row is
  // recorded and dated, but it never changes GoDaddy's scope or any provider's
  // verdict. T-26862: signed with _dck1, host gdses1 on the GoDaddy DNS-Hosting
  // zone dodomaindemo.xyz (ns65/ns66.domaincontrol.com), groups spf,
  // dkim-cname-1..3, dmarc, mail-from-mx, mail-from-spf; all seven read back on
  // ns65 (.claude/rules/domain-connect-tier2.md, 2026-12-12 entry).
  {
    provider: "GoDaddy",
    serviceId: "email-sending",
    date: "2026-12-12",
    note: "The whole sending set in one approval under one host: SPF, three DKIM CNAMEs, DMARC and the bounce subdomain's MX plus SPF. GoDaddy wrote SPF through its own _spfm include, which verify follows; all seven records found on the authoritative nameserver.",
  },
];

/* The own-API proven-apply ledger (2026-12-03). PROVEN_APPLIES above records
   Domain Connect applies only, so every one-click DoDomain built on a
   provider's OWN API (apps/web lib/own-api-one-click.ts OWN_API_ONE_CLICK) was
   invisible to the public claim: the home page said "proven on Cloudflare,
   Glauca HexDNS and Vercel" while Porkbun, DigitalOcean, Netlify and OVHcloud
   one-click had been live in prod for weeks. Same bar as above: a real
   consent, the records written by the provider's API and verified on a zone
   DoDomain controls. `integration` is the OWN_API_ONE_CLICK key; `region` is
   set when the proof covers zones in one API region only. `evidence` points at
   the ledger that carries the proof records.

   `basis` says what the entry stands on:
     live_apply         a real apply on a zone DoDomain controls (the bar above);
     provider_contract  switched on in prod by owner order (Aladdin 2026-12-14:
                        "switch ON every one-click provider that is built", with
                        no test domain bought), its whole write path driven in
                        CI against the provider's OWN documented HTTP shapes
                        (packages/core/test/<provider>-contract.test.ts, every
                        fixture cited to the provider's API docs), and every
                        failure tagged in Sentry by provider and stage
                        (apps/web lib/one-click-telemetry.ts), so a shape the
                        docs got wrong is seen the first time a customer hits it.
   Both are presented the same way publicly. Spaceship joined on 2026-12-15
   (owner rule "built means live": it had been live in prod with a real apply
   since 2026-11-10 yet stayed out of this ledger, so no public page named it).
   Namecheap is NOT here: its registration endpoint hands every registrant one
   shared client whose authorize endpoint refuses our callback (probed
   2026-12-15, core namecheap.ts), so it stays dark until Namecheap allow-lists
   the callback, the one recorded exception in
   scripts/ci/provider-off-exceptions.json. The nightly provider-off watch
   (scripts/ci/provider-off-watch.mjs) fails when any other built provider is
   switched off in prod. */
export type OwnApiProofRegion = "ca";

export const PROVEN_OWN_API_APPLIES: ReadonlyArray<{
  provider: string;
  integration: string;
  date: string;
  region: OwnApiProofRegion | null;
  basis: "live_apply" | "provider_contract";
  evidence: string;
  note: string;
}> = [
  {
    provider: "Porkbun",
    integration: "porkbun",
    date: "2026-10-30",
    region: null,
    basis: "live_apply",
    evidence:
      "T-10494; guides/connect-porkbun-domain-one-click; core porkbun.ts (dev proof 2026-10-29)",
    note: "Porkbun DNS Connect live in prod: approve and deny both proven on prod; the dev proof applied SRV and CAA exactly as sent and both verified.",
  },
  {
    provider: "DigitalOcean",
    integration: "digitalocean",
    date: "2026-11-06",
    region: null,
    basis: "live_apply",
    evidence: "T-9671; RUNBOOK.md DigitalOcean section (doprod1 + dob7a/dob7b proof records)",
    note: "OAuth public client, records written through the v2 DNS API on do.mrneon.online and verified; repeated on the same zone 2026-11-22.",
  },
  {
    provider: "Netlify",
    integration: "netlify",
    date: "2026-11-21",
    region: null,
    basis: "live_apply",
    evidence: "T-20432; apps/web lib/netlify.ts",
    note: "Proven end to end on prod on nf.mrneon.online: token exchange, records written, revoke, then the shared DNS check connected.",
  },
  {
    provider: "OVHcloud",
    integration: "ovh",
    date: "2026-11-11",
    region: null,
    basis: "live_apply",
    evidence:
      "T-6776; apps/web lib/ovh.ts; RUNBOOK.md OVHcloud section; packages/core/test/ovh-eu-contract.test.ts",
    note: "Consent, write, refresh, revoke and verify proven with the Canada application key on a zone on *.ovh.ca nameservers; the refusal path proven on prod the same day. Europe (OVH Europe API, *.ovh.net zones) runs the same adapter with the EU application key, its API pinned by the EU contract suite (2026-12-14).",
  },
  {
    provider: "Hostinger",
    integration: "hostinger",
    date: "2026-12-14",
    region: null,
    basis: "provider_contract",
    evidence:
      "packages/core/test/hostinger-contract.test.ts; apps/web lib/hostinger-flow.ts; RUNBOOK.md one-click provider failures",
    note: "Hostinger OAuth (PKCE public client) and the DNS API: token exchange, portfolio and zone reads, validate and write, revoke, every documented refusal.",
  },
  {
    provider: "IONOS",
    integration: "ionos",
    date: "2026-12-14",
    region: null,
    basis: "provider_contract",
    evidence:
      "packages/core/test/ionos-contract.test.ts; apps/web lib/ionos-flow.ts; RUNBOOK.md one-click provider failures",
    note: "The IONOS DNS API with the customer's own API key: zone lookup, one-record creates that never replace a record, every documented refusal.",
  },
  {
    provider: "Gandi",
    integration: "gandi",
    date: "2026-12-14",
    region: null,
    basis: "provider_contract",
    evidence:
      "packages/core/test/gandi-contract.test.ts; apps/web lib/gandi-flow.ts; RUNBOOK.md one-click provider failures",
    note: "Gandi LiveDNS with the customer's Personal Access Token: RRset appends that keep every existing value, every documented refusal.",
  },
  {
    provider: "Infomaniak",
    integration: "infomaniak",
    date: "2026-12-14",
    region: null,
    basis: "provider_contract",
    evidence:
      "packages/core/test/infomaniak-contract.test.ts; apps/web lib/infomaniak-flow.ts; RUNBOOK.md one-click provider failures",
    note: "The Infomaniak DNS API with the customer's own API token: creates only, never an overwrite, every documented refusal.",
  },
  {
    provider: "Dynadot",
    integration: "dynadot",
    date: "2026-12-15",
    region: null,
    basis: "provider_contract",
    evidence:
      "packages/core/test/dynadot-contract.test.ts; apps/web lib/dynadot-flow.ts; RUNBOOK.md one-click provider failures",
    note: "Dynadot OAuth (PKCE public client) and its MCP server: the records read, one add-mode write that never replaces the zone, every documented refusal (Email Settings, rate limit, MCP switched off).",
  },
  {
    provider: "Spaceship",
    integration: "spaceship",
    date: "2026-11-10",
    region: null,
    basis: "live_apply",
    evidence:
      "T-9672; ssprod1.dodomaintest.shop (A + _dodomain-challenge TXT); apps/web lib/spaceship-flow.ts; core spaceship.ts",
    note: "The customer's own Spaceship API key and secret (domains:read, dnsrecords:read, dnsrecords:write), used for one request: domain lookup, zone read, one PUT with Spaceship's conflict checker on that adds and never deletes. Proven on dev 2026-11-06 (ssdev1) and on prod 2026-11-10 (ssprod1), both verified on launch1/launch2.spaceship.net.",
  },
  {
    provider: "AWS Route 53",
    integration: "route53",
    date: "2026-12-15",
    region: null,
    basis: "provider_contract",
    evidence:
      "packages/core/test/route53-contract.test.ts + route53-sigv4.test.ts (AWS SigV4 test suite); apps/web lib/route53-flow.ts; RUNBOOK.md one-click provider failures",
    note: "The Route 53 API with the customer's own IAM access key: SigV4 signing held to AWS's published test vectors, the public hosted zone matched to the live delegation, one atomic change batch that never replaces an existing value, every documented refusal.",
  },
  {
    provider: "Google Cloud DNS",
    integration: "googleclouddns",
    date: "2026-12-15",
    region: null,
    basis: "provider_contract",
    evidence:
      "packages/core/test/googleclouddns-contract.test.ts (Cloud DNS v1 REST reference + OAuth 2.0 service-account guide + RFC 7515 RS256 example); apps/web lib/googleclouddns-flow.ts; RUNBOOK.md one-click provider failures",
    note: "Cloud DNS v1 with the customer's own service-account key (a self-signed RS256 JWT exchanged at Google's token endpoint for a one-request bearer token): the public managed zone whose name servers are the live delegation, the record sets at every name we write read first, ONE atomic Change that only adds (plus the exact old copy of a TXT set it extends), a bounded wait for done, every documented refusal mapped to a fixed outcome; MOCK transport, no live zone yet.",
  },
  {
    provider: "Name.com",
    integration: "namecom",
    date: "2026-12-15",
    region: null,
    basis: "provider_contract",
    evidence:
      "packages/core/test/namecom-contract.test.ts (Core API OpenAPI 1.37.0 + v4 reference examples); apps/web lib/namecom-flow.ts; RUNBOOK.md one-click provider failures",
    note: "The name.com Core API with the customer's own API username and token (HTTP Basic): the domain read from the account, every record page read, create-only writes one record at a time that never update or delete an existing record, every documented refusal.",
  },
];

/* --- The public one-click claim -------------------------------------------------
   ONE home for "which providers can a DoDomain user set up in one click today":
   derived from the two ledgers above, never typed. Every page, message and
   machine surface that names the one-click providers reads this (landing
   lib/one-click-claim.ts formats it), and apps/landing's one-click claim test
   fails when a public sentence names a provider this list does not, or a
   full-list sentence omits one it does. */

/** How much of a provider's one-click is proven:
 *   all        every live Domain Connect template, or the whole own-API integration;
 *   templates  some Domain Connect templates only (the proven serviceIds);
 *   region     an own-API integration proven for one API region's zones only. */
export type OneClickProofScope =
  | { kind: "all" }
  | { kind: "templates"; serviceIds: readonly string[] }
  | { kind: "region"; region: OwnApiProofRegion };

export interface ProvenOneClickProvider {
  provider: string;
  via: "domain-connect" | "own-api";
  scope: OneClickProofScope;
  /** `YYYY-MM-DD` of the first proven apply of a live template. */
  firstProven: string;
  /** The `extra` templates (core `EXTRA_SERVICE_IDS`) also proven at this
   * provider, registry order. Absent when none is: an extra never changes
   * `scope`, `firstProven` or whether the provider is listed at all. */
  extraServiceIds?: readonly string[];
}

/** The live registry serviceIds (neither `prepared` nor `extra`): what "all
 * templates" means. An extra's proven apply is carried apart, in
 * `extraServiceIds`, and never changes a provider's scope. */
const LIVE_SERVICE_IDS: readonly string[] = (
  DOMAIN_CONNECT_TEMPLATES as readonly DomainConnectTemplate[]
)
  .map((template) => template.serviceId)
  .filter((serviceId) => !COVERAGE_EXCLUDED_SERVICE_IDS.has(serviceId));

/**
 * Every provider with a proven one-click apply: full-coverage providers first,
 * then partial ones, alphabetical within each group (deterministic, no
 * hand-kept ranking).
 */
export function provenOneClickProviders(
  domainConnect: ReadonlyArray<{
    provider: string;
    serviceId: string;
    date: string;
  }> = PROVEN_APPLIES,
  ownApi: ReadonlyArray<{
    provider: string;
    date: string;
    region: OwnApiProofRegion | null;
  }> = PROVEN_OWN_API_APPLIES,
): ProvenOneClickProvider[] {
  const out: ProvenOneClickProvider[] = [];
  const dcProviders = [...new Set(domainConnect.map((p) => p.provider))];
  for (const provider of dcProviders) {
    const proofs = domainConnect.filter((p) => p.provider === provider);
    const proven = LIVE_SERVICE_IDS.filter((id) => proofs.some((p) => p.serviceId === id));
    if (proven.length === 0) continue;
    const extras = [...EXTRA_SERVICE_IDS].filter((id) => proofs.some((p) => p.serviceId === id));
    out.push({
      provider,
      via: "domain-connect",
      scope:
        proven.length === LIVE_SERVICE_IDS.length
          ? { kind: "all" }
          : { kind: "templates", serviceIds: proven },
      firstProven: proofs
        .filter((p) => LIVE_SERVICE_IDS.includes(p.serviceId))
        .map((p) => p.date)
        .sort()[0]!,
      ...(extras.length > 0 ? { extraServiceIds: extras } : {}),
    });
  }
  for (const proof of ownApi) {
    if (out.some((p) => p.provider === proof.provider)) {
      throw new Error(
        `provenOneClickProviders: ${proof.provider} is in both proof ledgers; give it one home`,
      );
    }
    out.push({
      provider: proof.provider,
      via: "own-api",
      scope: proof.region === null ? { kind: "all" } : { kind: "region", region: proof.region },
      firstProven: proof.date,
    });
  }
  const partial = (p: ProvenOneClickProvider) => (p.scope.kind === "all" ? 0 : 1);
  return out.sort((a, b) => partial(a) - partial(b) || a.provider.localeCompare(b.provider, "en"));
}

/* --- Freshness of a cell (T-19821, Codex review M1 + M2) ----------------------
   ONE home for how a CARRIED cell is presented. A probe that got no answer keeps
   the last definite cell, marked `stale` with the night the misses began
   (scripts/ci/dc-provider-watch-verdict.mjs carryForwardCell). That cell is a
   historical result: no surface may show it as tonight's, give it the green
   treatment, or say its served version "matches registry" (nothing was
   compared tonight). The state matrix, the /domain-connect/<provider> pages,
   their metadata and .md twins, the GoDaddy guides and the home strip all read
   these helpers; scripts/check-provider-watch-freshness-bans.sh keeps the
   version wording and the raw `versionDrift` read out of apps/. */

export interface CellFreshness {
  /** `YYYY-MM-DD`: the first night of the current run of missed probes. */
  missedSince: string;
  /** What the latest probe got instead of an answer, when recorded. */
  miss: string | null;
}

/** Null for a cell measured on the snapshot's night; the historical facts otherwise. */
export function cellFreshness(
  template: ProviderWatchTemplate | null | undefined,
): CellFreshness | null {
  if (template?.stale !== true) return null;
  // zProviderWatchTemplate refuses a stale cell without missedSince.
  if (template.missedSince === undefined) throw new Error("a stale cell must carry missedSince");
  return { missedSince: template.missedSince, miss: template.miss ?? null };
}

/** The ONE wording of a historical cell's date. */
export function staleCellNote(freshness: CellFreshness): string {
  return `last answered before ${freshness.missedSince}, no answer since then`;
}

/** The tone vocabulary of a status word (apps/landing StatusTone). */
export type CellTone = "ok" | "neutral" | "bad";

/** A measured tone for a cell that may be historical: green never shows on a stale cell. */
export function freshnessTone(tone: CellTone, freshness: CellFreshness | null): CellTone {
  return freshness !== null && tone === "ok" ? "neutral" : tone;
}

/** A status word for a cell that may be historical: a stale one is labelled so. */
export function freshnessWord(word: string, freshness: CellFreshness | null): string {
  return freshness === null ? word : `${word} (stale)`;
}

export interface ServedVersionNote {
  text: string;
  /** true = the served version is not the reference one; null = cannot be judged. */
  drift: boolean | null;
}

/** What a served version was compared with: the registry master's copy of the
 * template, or our own file (a DNS-provider sibling such as GoDaddy's `-v2`,
 * which is onboarded directly and never in the registry, or any template on a
 * night the registry master was unreachable). Each surface names it, so a
 * version is never said to match the registry when the registry was not read
 * (T-19821 Codex r4). */
export type VersionReference = "registry" | "local";

const REFERENCE_NAME: Record<VersionReference, string> = {
  registry: "registry",
  local: "our local template",
};

/** The reference a cell's version was checked against: `local` for a sibling
 * DoDomain sends instead of the registry template, or when the snapshot's
 * reference versions came from our local copy. */
export function versionReference(
  registry: { source: "registry" | "local"; localFallback?: readonly string[] },
  serviceId: string,
  sentServiceId: string = serviceId,
): VersionReference {
  if (sentServiceId !== serviceId) return "local";
  // Per template (Codex r5): one failed registry fetch makes `source` "local",
  // but the other templates' versions are still the registry master's.
  if (registry.localFallback !== undefined) {
    return registry.localFallback.includes(serviceId) ? "local" : "registry";
  }
  return registry.source;
}

/**
 * What a SERVED cell says about its version. `referenceVersion` is the
 * reference on the snapshot's night (snapshot.registry.versions; undefined for
 * a DNS-provider sibling, whose reference is our own file and is not in the
 * snapshot), and `reference` names it. A cell measured tonight keeps the
 * writer's comparison. A stale cell is never said to match: its version is
 * dated, and compared again here against the snapshot's reference, so a
 * reference that moved while the cell was carried shows as drift.
 */
export function servedVersionNote(
  template: ProviderWatchTemplate,
  referenceVersion: number | undefined,
  reference: VersionReference = "registry",
): ServedVersionNote | null {
  if (template.state !== "served") return null;
  const name = REFERENCE_NAME[reference];
  const version = template.servedVersion;
  const freshness = cellFreshness(template);
  const against = (now: string) =>
    referenceVersion === undefined ? `differs from ${name}` : `${name}${now} v${referenceVersion}`;
  if (freshness === null) {
    if (version === null) return { text: "version not reported", drift: null };
    if (template.versionDrift === true) {
      return { text: `DRIFT: serves v${version}, ${against("")}`, drift: true };
    }
    return { text: `v${version}, matches ${name}`, drift: false };
  }
  const when = `when last answered (before ${freshness.missedSince})`;
  if (version === null) return { text: `version not reported ${when}`, drift: null };
  const drift =
    template.versionDrift === true ||
    (referenceVersion !== undefined && version !== referenceVersion);
  if (drift) {
    return { text: `DRIFT: served v${version} ${when}, ${against(" now")}`, drift: true };
  }
  return { text: `v${version} ${when}, not rechecked`, drift: null };
}

/* --- Per-provider verdicts (T-5811) -------------------------------------------
   ONE home for "what does this provider's measured state mean for a DoDomain
   customer": the /domain-connect/<provider> pages read it, and every sentence
   it returns is built from the snapshot and PROVEN_APPLIES above, never from
   hand-written per-provider copy. A provider fact the data does not carry
   cannot be produced here. A STALE cell (cellFreshness above) is never counted
   as tonight's state: it is counted apart and said to be historical. */

export type ProviderWatchProvider = z.infer<typeof zProviderWatchProvider>;

/** What one template means for a customer at one provider:
 *   one_click        served AND a real apply proven on a zone we control;
 *   served_unproven  served and offered by the flow, no proven apply: never called one-click;
 *   not_served       the provider answered the control probe and 404'd the template;
 *   regressed        was served, no longer answers 200;
 *   unchecked        no answer (control or template probe), so no verdict.
 * On a row whose `freshness` is set, the verdict is the LAST definite answer,
 * not tonight's. */
export type TemplateVerdict =
  "one_click" | "served_unproven" | "not_served" | "regressed" | "unchecked";

export interface TemplateVerdictRow {
  serviceId: string;
  /** The serviceId DoDomain sends this provider (a `-v2` sibling at GoDaddy). */
  sentServiceId: string;
  verdict: TemplateVerdict;
  /** `YYYY-MM-DD` of the proven apply, when there is one. */
  provenDate: string | null;
  template: ProviderWatchTemplate | null;
  /** Set when the cell is historical (carried from an earlier night). */
  freshness: CellFreshness | null;
}

/**
 * The settings-JSON `providerId` of a watched provider whose applies DoDomain
 * sends to a DNS-provider sibling (core domain-connect-templates.ts
 * `templateServiceIdForDnsProvider`). Hand-kept, like WATCH_PROVIDER_GUIDE: the
 * watch names a provider's API, the sibling table names its settings providerId.
 * "GoDaddy reseller" is absent on purpose: its providerId is unknown, so core
 * still sends it the originals (the TODO(scope) beside that table).
 */
export const WATCH_PROVIDER_DNS_PROVIDER_ID: Readonly<Record<string, string>> = {
  GoDaddy: "godaddy.com",
};

function sentServiceIdFor(provider: ProviderWatchProvider, serviceId: string): string {
  const dnsProviderId = WATCH_PROVIDER_DNS_PROVIDER_ID[provider.name];
  return dnsProviderId === undefined
    ? serviceId
    : templateServiceIdForDnsProvider(dnsProviderId, serviceId);
}

/**
 * The snapshot cell that says whether a customer at this provider can one-click
 * a registry template: the cell of the serviceId DoDomain actually SENDS there.
 * At GoDaddy that is the `-v2` sibling of each `token` template (GoDaddy refuses
 * the originals' applies though it serves them), so a verdict never claims an
 * apply the connect flow will not offer. Null when the snapshot has no such cell.
 */
export function watchedTemplateCell(
  provider: ProviderWatchProvider,
  serviceId: string,
): ProviderWatchTemplate | null {
  return provider.templates[sentServiceIdFor(provider, serviceId)] ?? null;
}

export function templateVerdictRows(
  provider: ProviderWatchProvider,
  serviceIds: readonly string[],
  proven: ReadonlyArray<{ provider: string; serviceId: string; date: string }> = PROVEN_APPLIES,
): TemplateVerdictRow[] {
  return serviceIds.map((serviceId) => {
    const template = watchedTemplateCell(provider, serviceId);
    const provenDate =
      proven.find((p) => p.provider === provider.name && p.serviceId === serviceId)?.date ?? null;
    let verdict: TemplateVerdict;
    if (template === null || template.state === "unchecked") verdict = "unchecked";
    else if (template.state === "served") verdict = provenDate ? "one_click" : "served_unproven";
    else verdict = template.state;
    return {
      serviceId,
      sentServiceId: sentServiceIdFor(provider, serviceId),
      verdict,
      provenDate,
      template,
      freshness: cellFreshness(template),
    };
  });
}

/** A row's status word and tone: the ONE vocabulary the provider pages use. */
const TEMPLATE_VERDICT_COPY: Record<TemplateVerdict, { word: string; tone: CellTone }> = {
  one_click: { word: "one-click, proven", tone: "ok" },
  served_unproven: { word: "served, apply not proven", tone: "neutral" },
  not_served: { word: "not served", tone: "neutral" },
  regressed: { word: "regressed", tone: "bad" },
  unchecked: { word: "unchecked", tone: "neutral" },
};

export function templateVerdictLabel(row: TemplateVerdictRow): { word: string; tone: CellTone } {
  const copy = TEMPLATE_VERDICT_COPY[row.verdict];
  return {
    word: freshnessWord(copy.word, row.freshness),
    tone: freshnessTone(copy.tone, row.freshness),
  };
}

/** What the provider-level verdict claims:
 *   one_click_all    every template one-click, measured on the snapshot's night;
 *   one_click_some   some one-click on the snapshot's night;
 *   served_unproven  served there, no proven apply;
 *   manual           answers, serves none of the templates it answered for;
 *   stale            every result is historical (no answer since `staleSince`):
 *                    no current verdict, the last answers are dated;
 *   unchecked        no result at all. */
export type ProviderVerdictKind =
  "one_click_all" | "one_click_some" | "served_unproven" | "manual" | "stale" | "unchecked";

export interface ProviderVerdict {
  kind: ProviderVerdictKind;
  rows: TemplateVerdictRow[];
  total: number;
  /** Rows measured on the snapshot's night only (a stale row is never counted here). */
  oneClick: number;
  servedUnproven: number;
  /** Templates not served there: set up with guided manual records. */
  manual: number;
  /** Rows with no answer at all on the snapshot's night (the control or the
   * template probe missed, nothing to carry): unknown, never counted as served
   * or as not served (T-19821 Codex r5). */
  unchecked: number;
  /** The earliest `missedSince` among the unchecked rows, or null when none is dated. */
  uncheckedSince: string | null;
  /** Whether the provider's control probe answered on the snapshot's night: an
   * unchecked row then means the TEMPLATE probe got no answer, never a control
   * failure (T-20372). */
  controlOk: boolean;
  /** Rows carried from an earlier night (historical), and the earliest `missedSince` among them. */
  stale: number;
  staleSince: string | null;
  /** Stale rows whose last answer was one-click: a proven apply tonight could not re-measure. */
  staleOneClick: number;
  headline: string;
}

/** "2 were one-click, proven and 1 was not served": what the stale rows last said. */
function lastAnswerSummary(rows: readonly TemplateVerdictRow[]): string {
  const parts: string[] = [];
  const say = (verdict: TemplateVerdict, what: string) => {
    const n = rows.filter((r) => r.verdict === verdict).length;
    if (n > 0) parts.push(`${n} ${n === 1 ? "was" : "were"} ${what}`);
  };
  say("one_click", "one-click, proven");
  say("served_unproven", "served with no proven apply");
  say("not_served", "not served");
  say("regressed", "regressed");
  return parts.join(" and ");
}

/** The provider-level verdict. A provider whose every template is unchecked has
 * no verdict at all; otherwise one-click is claimed only for proven applies
 * measured on the snapshot's night, and historical rows are dated, never counted. */
export function providerVerdict(
  provider: ProviderWatchProvider,
  serviceIds: readonly string[],
  proven?: ReadonlyArray<{ provider: string; serviceId: string; date: string }>,
): ProviderVerdict {
  const rows = templateVerdictRows(provider, serviceIds, proven);
  const total = rows.length;
  const staleRows = rows.filter((r) => r.freshness !== null);
  const freshRows = rows.filter((r) => r.freshness === null);
  const count = (v: TemplateVerdict) => freshRows.filter((r) => r.verdict === v).length;
  const oneClick = count("one_click");
  const servedUnproven = count("served_unproven");
  const unchecked = count("unchecked");
  const uncheckedSince =
    freshRows
      .filter((r) => r.verdict === "unchecked")
      .map((r) => r.template?.missedSince ?? "")
      .filter(Boolean)
      .sort()
      .at(0) ?? null;
  const controlOk = provider.control.ok;
  const stale = staleRows.length;
  const manual = total - oneClick - servedUnproven - unchecked - stale;
  const staleSince =
    staleRows
      .map((r) => r.freshness?.missedSince ?? "")
      .sort()
      .at(0) ?? null;
  const staleOneClick = staleRows.filter((r) => r.verdict === "one_click").length;

  // What the connect flow does where a template is SERVED but no apply is proven:
  // it OFFERS the provider's one-click approval (apps/web/src/lib/
  // domain-connect-config.ts has no proof gate) and falls back to guided manual
  // records if the apply fails. DoDomain just does not PROMISE it, so the copy
  // says offered-not-proven, never "uses manual records".
  const unprovenSentence = `The connect flow offers the provider's one-click approval for ${servedUnproven === 1 ? "it" : "these"}, but DoDomain has not yet proven an end-to-end apply on this provider, so it does not promise it; if an apply fails the flow falls back to guided manual records verified the same way.`;
  const usesManual = `${manual === 1 ? "uses" : "use"} guided manual records, verified against the authoritative nameservers.`;
  const manualSentence =
    manual === total
      ? "Setup uses guided manual records, verified against the authoritative nameservers."
      : stale > 0 || unchecked > 0
        ? `${manual} ${usesManual}`
        : `The other ${manual} ${usesManual}`;
  // A historical row is said to be one, dated, and never counted above.
  const staleSentence =
    stale === 0
      ? ""
      : `${stale} ${stale === 1 ? "result is" : "results are"} historical: the provider has not answered for ${stale === 1 ? "that template" : "those templates"} since ${staleSince}, and when it last answered, before then, ${lastAnswerSummary(staleRows)}. DoDomain does not count ${stale === 1 ? "it" : "them"} as today's state.`;

  // An unanswered row is unknown: said, counted, and never folded into "does not serve".
  const uncheckedSentence =
    unchecked === 0
      ? ""
      : `${unchecked} ${unchecked === 1 ? "template got" : "templates got"} no answer on the latest probe${controlOk ? "" : " (the control probe failed)"}, so DoDomain does not count ${unchecked === 1 ? "it" : "them"} either way.`;

  let kind: ProviderVerdictKind;
  let headline: string;
  if (unchecked === total) {
    kind = "unchecked";
    const since = uncheckedSince === null ? "" : ` (no answer since ${uncheckedSince})`;
    // Name the probe that went silent (T-20372): with the control answering, the
    // API is up and it is DoDomain's template probes that got no answer.
    headline = controlOk
      ? `Its Domain Connect API answers the control probe, but none of DoDomain's ${total} templates got an answer on the latest probe${since}, so there is no verdict for this provider yet.`
      : `The last control probe failed${since}, so there is no verdict for this provider yet.`;
  } else if (stale > 0 && oneClick + servedUnproven + manual === 0) {
    kind = "stale";
    headline = [
      `No current verdict: ${provider.name}'s Domain Connect API has not answered for ${stale === total ? `any of DoDomain's ${total} templates` : `${stale} of DoDomain's ${total} templates`} since ${staleSince}. When it last answered, before then, ${lastAnswerSummary(staleRows)}. DoDomain does not count those results as today's state.`,
      uncheckedSentence,
    ]
      .filter(Boolean)
      .join(" ");
  } else if (oneClick === total) {
    kind = "one_click_all";
    headline = `One-click setup on all ${total} DoDomain templates, each apply proven on a real zone.`;
  } else if (oneClick > 0) {
    kind = "one_click_some";
    headline = [
      `One-click setup is proven on ${oneClick} of ${total} DoDomain templates.`,
      servedUnproven > 0
        ? `${servedUnproven} more ${servedUnproven === 1 ? "is" : "are"} served there with no end-to-end apply proven yet. ${unprovenSentence}`
        : "",
      manual > 0 ? manualSentence : "",
      staleSentence,
      uncheckedSentence,
    ]
      .filter(Boolean)
      .join(" ");
  } else if (servedUnproven > 0) {
    kind = "served_unproven";
    headline = [
      `Serves ${servedUnproven} of ${total} DoDomain templates. ${unprovenSentence}`,
      manual > 0 ? manualSentence : "",
      staleSentence,
      uncheckedSentence,
    ]
      .filter(Boolean)
      .join(" ");
  } else {
    kind = "manual";
    headline =
      stale === 0 && unchecked === 0
        ? `Its Domain Connect API answers, but it does not serve DoDomain's templates today. ${manualSentence}`
        : [
            `Its Domain Connect API answers, but it serves none of the ${manual} DoDomain ${manual === 1 ? "template" : "templates"} it answered for.`,
            manualSentence,
            staleSentence,
            uncheckedSentence,
          ]
            .filter(Boolean)
            .join(" ");
  }
  return {
    kind,
    rows,
    total,
    oneClick,
    servedUnproven,
    manual,
    unchecked,
    uncheckedSince,
    controlOk,
    stale,
    staleSince,
    staleOneClick,
    headline,
  };
}

/** Which dedicated manual-setup guide (packages/core/src/guides.ts provider id)
 * belongs to a watched provider, where one exists. Hand-kept because the watch
 * names a provider's Domain Connect API and the guide names its DNS panel;
 * packages/core/test/provider-watch.test.ts pins every value to a real guide.
 * "1&1", "GoDaddy reseller" and "Danego DNS" have no guide of their own and are
 * left out. */
export const WATCH_PROVIDER_GUIDE: Readonly<Record<string, string>> = {
  GoDaddy: "godaddy",
  IONOS: "ionos",
  Cloudflare: "cloudflare",
  Vercel: "vercel",
  NameSilo: "namesilo",
  "Squarespace Domains": "squarespace",
  "WordPress.com": "wordpress",
};
