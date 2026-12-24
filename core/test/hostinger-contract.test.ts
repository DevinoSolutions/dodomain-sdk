// Contract tests: our Hostinger client driven against Hostinger's own documented
// HTTP shapes. We have no Hostinger account or domain, so every fixture below is
// copied from (or assembled field by field from) the provider's published
// documents, with the URL and the read date beside it. Everything the provider
// would answer is a MOCK: no network, no real credential.
//
// Sources, all read 2026-12-14:
//   [AS]   https://auth.hostinger.com/.well-known/oauth-authorization-server
//   [AUTH] https://auth.hostinger.com/auth.md (Steps 5-6, Revocation, Errors)
//   [API]  https://developers.hostinger.com/openapi/openapi.json (Hostinger API
//          8.7.3: /api/dns/v1/zones/{domain} GET+PUT, .../validate, and
//          /api/domains/v1/portfolio; Common.Response.* error bodies)
//
// What user-facing outcome a stage becomes (apps/web/src/lib/hostinger-flow.ts
// handleHostingerCallback): stage "ownership" -> notice "ownership", "records" ->
// "records", "conflict" -> "conflict" (all three are the customer's situation,
// logged at info, not reported). Every other stage (exchange, portfolio, read,
// validate, write) -> notice "error": reported to Sentry, the session is failed
// and the customer is sent to guided manual setup. A revoke failure is reported
// on its own and never changes the outcome.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { inspect } from "node:util";

import {
  applyHostingerRecords,
  buildHostingerAuthorizeUrl,
  hostingerPkce,
  HOSTINGER_API_ORIGIN,
  HOSTINGER_AUTHORIZE_URL,
  HOSTINGER_REVOKE_URL,
  HOSTINGER_TOKEN_URL,
  HostingerError,
  type HostingerApplyOutcome,
} from "../src/hostinger.ts";
import { TIER_WRITABLE_TYPES } from "../src/record-capabilities.ts";
import type { SessionRecord } from "../src/records.ts";

// ---------------------------------------------------------------------------
// Fixtures from the documents.
// ---------------------------------------------------------------------------

// [AS] verbatim JSON body of the authorization-server metadata document.
const AS_METADATA = JSON.parse(
  '{"issuer":"https:\\/\\/auth.hostinger.com","authorization_endpoint":"https:\\/\\/auth.hostinger.com\\/api\\/external\\/v1\\/oauth-server\\/authorize","token_endpoint":"https:\\/\\/auth.hostinger.com\\/api\\/external\\/v1\\/oauth-server\\/token","revocation_endpoint":"https:\\/\\/auth.hostinger.com\\/api\\/external\\/v1\\/oauth-server\\/token\\/revoke","registration_endpoint":"https:\\/\\/auth.hostinger.com\\/api\\/external\\/v1\\/oauth-server\\/register","user_profile_endpoint":"https:\\/\\/auth.hostinger.com\\/api\\/external\\/v1\\/oauth-server\\/user-profile","code_challenge_methods_supported":["S256"],"scopes_supported":[],"response_types_supported":["code"],"grant_types_supported":["authorization_code","refresh_token"],"token_endpoint_auth_methods_supported":["none"]}',
) as Record<string, unknown>;

// RFC 7636 appendix B: the one S256 vector every OAuth server implements.
const RFC7636_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const RFC7636_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

// [AUTH] Step 5a 200 response. The document prints `<JWT>` for both token
// fields and states that "refresh_token and access_token carry the same JWT
// string", so one distinctive stand-in value fills both.
const ACCESS_JWT = "mock.jwt-SECRET-access-token.value";
const TOKEN_RESPONSE = {
  access_token: ACCESS_JWT,
  token_type: "Bearer",
  expires_in: 1440,
  refresh_token: ACCESS_JWT,
  scope: "",
};

// [AUTH] Errors table: every token/revoke failure is HTTP 400 `{"error": <code>}`.
const oauthError = (error: string) => ({ error });

// [API] GET /api/domains/v1/portfolio 200 = Domains.V1.Domain.DomainCollection of
// DomainResource. Property examples: id 13632, domain "mydomain.tld", type
// "domain", status "active", created_at "2025-02-27T11:54:22Z", expires_at
// "2025-03-27T11:54:22Z". `domain` is documented nullable ("null when not
// claimed free domain"), `folders` an array, `verification` nullable.
const portfolioRow = (domain: string | null, type = "domain") => ({
  id: 13632,
  domain,
  type,
  status: "active",
  created_at: "2025-02-27T11:54:22Z",
  expires_at: "2025-03-27T11:54:22Z",
  verification: null,
  folders: [],
});

// [API] GET /api/dns/v1/zones/{domain} 200 = DNS.V1.Zone.RecordCollection: an
// array of RecordResource {name, ttl, type, records:[{content, is_disabled}]}.
// The document publishes only per-property examples (name "www", ttl 14400,
// content "mydomain.tld."); this row pairs them in the enumerated type CNAME,
// because the document's own type example (A) would make the hostname content
// an address.
const DOC_ZONE_ROW = {
  name: "www",
  ttl: 14400,
  type: "CNAME",
  records: [{ content: "mydomain.tld.", is_disabled: false }],
};

// [API] Common.Response.UnauthorizedResponse example body.
const UNAUTHENTICATED = {
  message: "Unauthenticated",
  correlation_id: "26a91bd9-f8c8-4a83-9df9-83e23d696fe3",
};
// [API] Common.Response.UnprocessableContentResponse example body (validate/PUT 422).
const UNPROCESSABLE = {
  message: "The name field is required. (and 1 more error)",
  errors: {
    field_1: ["The field_1 field is required.", "The field_1 must be a number."],
    field_2: ["The field_2 field is required.", "The field_2 must be a string."],
  },
  correlation_id: "26a91bd9-f8c8-4a83-9df9-83e23d696fe3",
};
// [API] Common.Response.ErrorResponse example body (500 on every operation).
const SERVER_ERROR = { message: "Error message", correlation_id: UNAUTHENTICATED.correlation_id };

// ---------------------------------------------------------------------------
// MOCK Hostinger: one router for the token endpoint, the API and revoke.
// ---------------------------------------------------------------------------

const config = {
  clientId: "mock-public-client-id",
  redirectUri: "https://app.dodomain.io/api/v1/hostinger/callback",
};
const CODE = "mock-auth-code-SECRET";
const VERIFIER = "mock-verifier-SECRET-".padEnd(43, "v");

type Step =
  "exchange" | "portfolio" | "read" | "validate" | "write" | "forwarding" | "replace" | "revoke";
interface Call {
  step: Step;
  method: string;
  url: string;
  headers: Record<string, string>;
  body: string;
}
interface Failure {
  status: number;
  body?: unknown;
  headers?: Record<string, string>;
}
interface MockOptions {
  portfolio?: unknown;
  zone?: unknown;
  token?: unknown;
  fail?: Partial<Record<Step, Failure>>;
  /** Fail only the nth call (1-based) of a step. */
  failNth?: Partial<Record<Step, Record<number, Failure>>>;
  /** The customer's domain forwarding; without one the check answers 404. */
  forwarding?: unknown;
}

function mockHostinger(zoneName: string, options: MockOptions = {}) {
  const calls: Call[] = [];
  const zoneUrl = `${HOSTINGER_API_ORIGIN}/api/dns/v1/zones/${zoneName}`;
  const fetcher = (async (input: Parameters<typeof fetch>[0], init: RequestInit = {}) => {
    const url = input instanceof Request ? input.url : input.toString();
    const method = init.method ?? "GET";
    let step: Step | null = null;
    if (url === HOSTINGER_TOKEN_URL) step = "exchange";
    else if (url === HOSTINGER_REVOKE_URL) step = "revoke";
    else if (url === `${HOSTINGER_API_ORIGIN}/api/domains/v1/portfolio`) step = "portfolio";
    else if (url === zoneUrl && method === "GET") step = "read";
    else if (url === `${zoneUrl}/validate` && method === "POST") step = "validate";
    else if (url === zoneUrl && method === "PUT") step = "write";
    else if (url === `${zoneUrl}/records` && method === "PATCH") step = "replace";
    else if (url === `${HOSTINGER_API_ORIGIN}/api/domains/v1/forwarding/${zoneName}`)
      step = "forwarding";
    assert.ok(step !== null, `unexpected Hostinger request ${method} ${url}`);
    assert.equal(typeof (init.body ?? ""), "string");
    calls.push({
      step,
      method,
      url,
      headers: (init.headers ?? {}) as Record<string, string>,
      body: (init.body as string | undefined) ?? "",
    });
    const nth = calls.filter((c) => c.step === step).length;
    const failure = options.failNth?.[step]?.[nth] ?? options.fail?.[step];
    if (failure) {
      return Response.json(failure.body ?? SERVER_ERROR, {
        status: failure.status,
        headers: failure.headers,
      });
    }
    switch (step) {
      case "exchange":
        return Response.json(options.token ?? TOKEN_RESPONSE);
      case "portfolio":
        return Response.json(options.portfolio ?? [portfolioRow(zoneName)]);
      case "read":
        return Response.json(options.zone ?? []);
      case "forwarding":
        // [API] "Returns 404 when the domain has no forwarding."
        return options.forwarding
          ? Response.json(options.forwarding)
          : Response.json({ message: "Not found" }, { status: 404 });
      case "revoke":
        // [AUTH] Revocation: success is HTTP 200 with an empty body.
        return new Response(null, { status: 200 });
      default:
        // [API] validate and PUT 200 = Common.SuccessEmptyResource.
        return Response.json({ message: "Request accepted" });
    }
  }) as typeof fetch;
  const steps = () => calls.map((c) => c.step);
  return { calls, fetcher, steps };
}

const input = (domain: string, records: SessionRecord[]) => ({
  config,
  code: CODE,
  verifier: VERIFIER,
  domain,
  records,
  expiresAt: new Date(Date.now() + 3_600_000),
});

/** Nothing credential-shaped may be visible through any way of looking at the outcome. */
function assertNoSecrets(outcome: HostingerApplyOutcome, label: string) {
  const seen: string[] = [inspect(outcome, { depth: 6, showHidden: true })];
  for (const e of [outcome.ok ? null : outcome.error, outcome.revokeFailure]) {
    if (e === null) continue;
    seen.push(
      String(e),
      e.message,
      e.stack ?? "",
      JSON.stringify(e),
      JSON.stringify(Object.getOwnPropertyDescriptors(e)),
      JSON.stringify(Object.fromEntries(Object.entries(e))),
    );
    assert.equal((e as { cause?: unknown }).cause, undefined, `${label}: error has a cause`);
  }
  seen.push(JSON.stringify(outcome));
  for (const text of seen) {
    for (const secret of [ACCESS_JWT, CODE, VERIFIER, "SECRET"]) {
      assert.equal(text.includes(secret), false, `${label}: leaked ${secret.slice(0, 8)}`);
    }
  }
}

function failedWith(outcome: HostingerApplyOutcome): HostingerError {
  assert.equal(outcome.ok, false);
  assert.ok(!outcome.ok && outcome.error instanceof HostingerError);
  return outcome.error as HostingerError;
}

const writeBody = (call: Call | undefined) => JSON.parse(call?.body ?? "null") as unknown;

// ---------------------------------------------------------------------------
// 1. OAuth discovery, authorize URL, PKCE.
// ---------------------------------------------------------------------------

test("Hostinger's endpoint constants are exactly the endpoints its authorization-server metadata publishes", () => {
  assert.equal(HOSTINGER_AUTHORIZE_URL, AS_METADATA.authorization_endpoint);
  assert.equal(HOSTINGER_TOKEN_URL, AS_METADATA.token_endpoint);
  assert.equal(HOSTINGER_REVOKE_URL, AS_METADATA.revocation_endpoint);
  // The properties our client design depends on, as published.
  assert.deepEqual(AS_METADATA.code_challenge_methods_supported, ["S256"]);
  assert.deepEqual(AS_METADATA.token_endpoint_auth_methods_supported, ["none"]);
  assert.deepEqual(AS_METADATA.scopes_supported, []);
  assert.deepEqual(AS_METADATA.response_types_supported, ["code"]);
  assert.equal(new URL(HOSTINGER_API_ORIGIN).hostname, "developers.hostinger.com");
});

test("the PKCE S256 transform matches RFC 7636 appendix B and our generated challenge uses it", () => {
  assert.equal(
    createHash("sha256").update(RFC7636_VERIFIER).digest("base64url"),
    RFC7636_CHALLENGE,
  );
  const { verifier, challenge } = hostingerPkce();
  assert.equal(challenge, createHash("sha256").update(verifier).digest("base64url"));
  // RFC 7636 section 4.1: a verifier is 43-128 characters of the unreserved set.
  assert.match(verifier, /^[A-Za-z0-9_-]{43,128}$/);
  assert.match(challenge, /^[A-Za-z0-9_-]{43}$/);
});

test("the Hostinger authorize URL carries only the documented public-client parameters, with no secret and no scope", () => {
  const state = "a".repeat(32);
  const url = new URL(buildHostingerAuthorizeUrl(config, state, RFC7636_CHALLENGE));
  assert.equal(`${url.origin}${url.pathname}`, AS_METADATA.authorization_endpoint);
  assert.deepEqual(Object.fromEntries(url.searchParams), {
    client_id: config.clientId,
    redirect_uri: config.redirectUri,
    response_type: "code",
    state,
    code_challenge: RFC7636_CHALLENGE,
    code_challenge_method: "S256",
  });
  assert.equal(url.searchParams.has("scope"), false);
  assert.equal(url.searchParams.has("client_secret"), false);
  assert.equal(url.searchParams.has("code_verifier"), false);
});

// ---------------------------------------------------------------------------
// 2. Code -> token exchange.
// ---------------------------------------------------------------------------

test("the code exchange is the documented form POST, public client, and the documented token response is accepted", async () => {
  const mock = mockHostinger("customer.com");
  const outcome = await applyHostingerRecords(
    input("customer.com", [{ type: "TXT", host: "@", value: "mock-proof" }]),
    mock.fetcher,
  );
  assert.equal(outcome.ok, true);
  const exchange = mock.calls[0]!;
  assert.equal(exchange.step, "exchange");
  assert.equal(exchange.method, "POST");
  assert.equal(exchange.headers["Content-Type"], "application/x-www-form-urlencoded");
  assert.equal(exchange.headers["Authorization"], undefined);
  // [AUTH] 5a: grant_type, code, redirect_uri, client_id, code_verifier; no secret.
  assert.deepEqual(Object.fromEntries(new URLSearchParams(exchange.body)), {
    grant_type: "authorization_code",
    code: CODE,
    redirect_uri: config.redirectUri,
    client_id: config.clientId,
    code_verifier: VERIFIER,
  });
  // Every later call is a Bearer call with the access token and nothing else.
  for (const call of mock.calls.filter((c) => c.step !== "exchange" && c.step !== "revoke")) {
    assert.equal(call.headers["Authorization"], `Bearer ${ACCESS_JWT}`);
    assert.equal(call.headers["Content-Type"], "application/json");
  }
});

for (const [label, status, body] of [
  ["a refused or already-used code (invalid_grant)", 400, oauthError("invalid_grant")],
  ["a wrong redirect URI (invalid_redirect_uri)", 400, oauthError("invalid_redirect_uri")],
  ["an unknown client (unauthorized_client)", 400, oauthError("unauthorized_client")],
  ["a malformed request (invalid_request)", 400, oauthError("invalid_request")],
  ["rate limiting (429, no Retry-After published)", 429, { message: "Too Many Attempts." }],
] as const) {
  test(`Hostinger refusing the code exchange with ${label} stops at the exchange stage, touches no API and leaks nothing`, async () => {
    const mock = mockHostinger("customer.com", { fail: { exchange: { status, body } } });
    const outcome = await applyHostingerRecords(
      input("customer.com", [{ type: "TXT", host: "@", value: "mock-proof" }]),
      mock.fetcher,
    );
    // User outcome: notice "error" (reported, guided manual setup).
    const error = failedWith(outcome);
    assert.equal(error.stage, "exchange");
    assert.equal(error.status, status);
    // No token was issued, so nothing is revoked and no API call follows.
    assert.deepEqual(mock.steps(), ["exchange"]);
    assert.equal(outcome.revokeFailure, null);
    assertNoSecrets(outcome, label);
  });
}

// ---------------------------------------------------------------------------
// 3. Ownership, zone GET for apex and subdomain sessions.
// ---------------------------------------------------------------------------

test("an apex session reads the documented zone shape from /api/dns/v1/zones/{apex} and writes at the apex name @", async () => {
  const mock = mockHostinger("customer.com", { zone: [DOC_ZONE_ROW] });
  const outcome = await applyHostingerRecords(
    input("customer.com", [{ type: "TXT", host: "@", value: "dodomain-verify=abc" }]),
    mock.fetcher,
  );
  assert.deepEqual(outcome, { ok: true, revokeFailure: null });
  assert.deepEqual(mock.steps(), ["exchange", "portfolio", "read", "validate", "write", "revoke"]);
  const read = mock.calls.find((c) => c.step === "read")!;
  assert.equal(read.url, `${HOSTINGER_API_ORIGIN}/api/dns/v1/zones/customer.com`);
  assert.equal(read.method, "GET");
  assert.deepEqual(writeBody(mock.calls.find((c) => c.step === "write")), {
    overwrite: false,
    zone: [{ name: "@", type: "TXT", records: [{ content: "dodomain-verify=abc" }] }],
  });
});

test("a subdomain session reads and writes the OWNED apex zone, with names relative to that zone", async () => {
  // MOCK portfolio lists the apex only, as a real account holding customer.com would.
  const mock = mockHostinger("customer.com", {
    portfolio: [portfolioRow(null, "free_domain"), portfolioRow("customer.com")],
  });
  const outcome = await applyHostingerRecords(
    input("app.customer.com", [
      { type: "CNAME", host: "@", value: "target.example.net", ttl: 300 },
      { type: "TXT", host: "_dodomain-challenge", value: "dodomain-verify=abc" },
    ]),
    mock.fetcher,
  );
  assert.equal(outcome.ok, true);
  const read = mock.calls.find((c) => c.step === "read")!;
  assert.equal(read.url, `${HOSTINGER_API_ORIGIN}/api/dns/v1/zones/customer.com`);
  assert.deepEqual(writeBody(mock.calls.find((c) => c.step === "write")), {
    overwrite: false,
    zone: [
      { name: "app", type: "CNAME", ttl: 300, records: [{ content: "target.example.net" }] },
      {
        name: "_dodomain-challenge.app",
        type: "TXT",
        records: [{ content: "dodomain-verify=abc" }],
      },
    ],
  });
});

test("a domain missing from the documented portfolio (null free-domain rows included) is refused as ownership before any zone call", async () => {
  const mock = mockHostinger("customer.com", {
    portfolio: [portfolioRow(null, "free_domain"), portfolioRow("mydomain.tld")],
  });
  const outcome = await applyHostingerRecords(
    input("customer.com", [{ type: "TXT", host: "@", value: "mock-proof" }]),
    mock.fetcher,
  );
  // User outcome: notice "ownership".
  assert.equal(failedWith(outcome).stage, "ownership");
  assert.deepEqual(mock.steps(), ["exchange", "portfolio", "revoke"]);
  assertNoSecrets(outcome, "ownership");
});

// ---------------------------------------------------------------------------
// 4. Create, one case per record type the matrix says Hostinger writes.
// ---------------------------------------------------------------------------

test("the Hostinger tier claims exactly A, AAAA, CNAME, TXT and MX, which the create cases below cover", () => {
  assert.deepEqual([...TIER_WRITABLE_TYPES.hostinger_oauth].sort(), [
    "A",
    "AAAA",
    "CNAME",
    "MX",
    "TXT",
  ]);
});

const CREATE_CASES: {
  name: string;
  record: SessionRecord;
  zone: { name: string; type: string; ttl?: number; records: { content: string }[] }[];
}[] = [
  {
    name: "A at a subdomain",
    record: { type: "A", host: "www", value: "192.0.2.10", ttl: 3600 },
    zone: [{ name: "www", type: "A", ttl: 3600, records: [{ content: "192.0.2.10" }] }],
  },
  {
    name: "AAAA at the apex",
    record: { type: "AAAA", host: "@", value: "2001:db8::10" },
    zone: [{ name: "@", type: "AAAA", records: [{ content: "2001:db8::10" }] }],
  },
  {
    name: "CNAME at a subdomain",
    record: { type: "CNAME", host: "shop", value: "shops.example.net", ttl: 300 },
    zone: [{ name: "shop", type: "CNAME", ttl: 300, records: [{ content: "shops.example.net" }] }],
  },
  {
    name: "TXT verification token at the apex",
    record: { type: "TXT", host: "@", value: "dodomain-verify=abc123" },
    zone: [{ name: "@", type: "TXT", records: [{ content: "dodomain-verify=abc123" }] }],
  },
  {
    // The document: MX content is "<priority> <target>" (the update schema has no
    // separate priority field), so the preference is packed into content.
    name: "MX with its priority packed into the content",
    record: { type: "MX", host: "@", value: "mx.example.net", priority: 10 },
    zone: [{ name: "@", type: "MX", records: [{ content: "10 mx.example.net" }] }],
  },
];
for (const c of CREATE_CASES) {
  test(`creating ${c.name} validates then PUTs the documented DNS.V1.Zone.UpdateRequest body with overwrite false`, async () => {
    const mock = mockHostinger("customer.com");
    const outcome = await applyHostingerRecords(input("customer.com", [c.record]), mock.fetcher);
    assert.deepEqual(outcome, { ok: true, revokeFailure: null });
    const body = { overwrite: false, zone: c.zone };
    const validate = mock.calls.find((c2) => c2.step === "validate")!;
    const write = mock.calls.find((c2) => c2.step === "write")!;
    assert.equal(validate.url, `${HOSTINGER_API_ORIGIN}/api/dns/v1/zones/customer.com/validate`);
    assert.equal(validate.method, "POST");
    assert.deepEqual(writeBody(validate), body);
    assert.equal(write.method, "PUT");
    assert.deepEqual(writeBody(write), body);
    // [API] UpdateRequest requires `zone`; each item requires name, records, type.
    for (const item of (writeBody(write) as { zone: Record<string, unknown>[] }).zone) {
      for (const key of ["name", "records", "type"]) assert.ok(key in item, key);
    }
    assert.deepEqual(mock.steps().slice(-3), ["validate", "write", "revoke"]);
  });
}

test("a full email-authentication batch (DKIM CNAME, DKIM TXT, DMARC TXT) is one validated PUT with each name and type its own set", async () => {
  const mock = mockHostinger("customer.com");
  const outcome = await applyHostingerRecords(
    input("customer.com", [
      { type: "CNAME", host: "sel1._domainkey", value: "sel1.dkim.example.net" },
      { type: "TXT", host: "sel2._domainkey", value: "v=DKIM1; k=rsa; p=MIGfMA0GCSq" },
      { type: "TXT", host: "_dmarc", value: "v=DMARC1; p=none" },
    ]),
    mock.fetcher,
  );
  assert.equal(outcome.ok, true);
  assert.deepEqual(writeBody(mock.calls.find((c) => c.step === "write")), {
    overwrite: false,
    zone: [
      { name: "sel1._domainkey", type: "CNAME", records: [{ content: "sel1.dkim.example.net" }] },
      {
        name: "sel2._domainkey",
        type: "TXT",
        records: [{ content: "v=DKIM1; k=rsa; p=MIGfMA0GCSq" }],
      },
      { name: "_dmarc", type: "TXT", records: [{ content: "v=DMARC1; p=none" }] },
    ],
  });
});

// ---------------------------------------------------------------------------
// 5. Existing records: SPF, DMARC, idempotence, conflicts.
// ---------------------------------------------------------------------------

const zoneRow = (name: string, type: string, ...contents: string[]) => ({
  name,
  ttl: 14400,
  type,
  records: contents.map((content) => ({ content, is_disabled: false })),
});

test("an apex SPF already in the zone is a conflict, never merged: nothing is validated or written and the key is revoked", async () => {
  // Pinned behaviour: the writer does NOT merge two SPF policies; the customer
  // keeps theirs and finishes by hand. User outcome: notice "conflict".
  const mock = mockHostinger("customer.com", {
    zone: [zoneRow("@", "TXT", "v=spf1 include:_spf.example.net ~all")],
  });
  const outcome = await applyHostingerRecords(
    input("customer.com", [{ type: "TXT", host: "@", value: "v=spf1 include:amazonses.com ~all" }]),
    mock.fetcher,
  );
  assert.equal(failedWith(outcome).stage, "conflict");
  assert.deepEqual(mock.steps(), ["exchange", "portfolio", "read", "revoke"]);
});

test("an apex SPF is written when the apex holds only unrelated TXT values, which coexist", async () => {
  const mock = mockHostinger("customer.com", {
    zone: [zoneRow("@", "TXT", "google-site-verification=abc")],
  });
  const outcome = await applyHostingerRecords(
    input("customer.com", [{ type: "TXT", host: "@", value: "v=spf1 include:amazonses.com ~all" }]),
    mock.fetcher,
  );
  assert.equal(outcome.ok, true);
  // [API] PUT overwrite:false "resource records' ttl's are updated and new records
  // are appended", and our body omits the ttl of a set the zone already has.
  assert.deepEqual(writeBody(mock.calls.find((c) => c.step === "write")), {
    overwrite: false,
    zone: [{ name: "@", type: "TXT", records: [{ content: "v=spf1 include:amazonses.com ~all" }] }],
  });
});

test("the placeholder anti-spoofing records Hostinger documents on mail-less domains (reject-all SPF and DMARC) are conflicts, not silently overwritten", async () => {
  // [API] POST .../records: "Adding a mail record ... to a domain without real
  // mail records also removes the placeholder anti-spoofing records Hostinger adds
  // to such domains (a null MX and a reject-all SPF and DMARC)". The document says
  // this of the add-one endpoint only; the PUT we use is silent on it. The
  // CONTENT below is our illustration of "reject-all" (the document gives none).
  const mock = mockHostinger("customer.com", {
    zone: [
      zoneRow("@", "MX", "0 ."),
      zoneRow("@", "TXT", "v=spf1 -all"),
      zoneRow("_dmarc", "TXT", "v=DMARC1; p=reject"),
    ],
  });
  for (const record of [
    { type: "TXT", host: "@", value: "v=spf1 include:amazonses.com ~all" },
    { type: "TXT", host: "_dmarc", value: "v=DMARC1; p=none" },
  ] as SessionRecord[]) {
    const outcome = await applyHostingerRecords(input("customer.com", [record]), mock.fetcher);
    assert.equal(failedWith(outcome).stage, "conflict", record.host);
  }
  assert.equal(
    mock.calls.some((c) => c.step === "write" || c.step === "validate"),
    false,
  );
});

test("a DMARC TXT at _dmarc with a different policy is a conflict, and an identical one counts as already present", async () => {
  const different = mockHostinger("customer.com", {
    zone: [zoneRow("_dmarc", "TXT", '"v=DMARC1; p=quarantine"')],
  });
  const refused = await applyHostingerRecords(
    input("customer.com", [{ type: "TXT", host: "_dmarc", value: "v=DMARC1; p=none" }]),
    different.fetcher,
  );
  assert.equal(failedWith(refused).stage, "conflict");
  const same = mockHostinger("customer.com", {
    zone: [zoneRow("_dmarc", "TXT", '"v=DMARC1; p=none"')],
  });
  const accepted = await applyHostingerRecords(
    input("customer.com", [{ type: "TXT", host: "_dmarc", value: "v=DMARC1; p=none" }]),
    same.fetcher,
  );
  assert.deepEqual(accepted, { ok: true, revokeFailure: null });
  assert.equal(
    same.calls.some((c) => c.step === "write"),
    false,
  );
});

test("re-applying records that are all present is idempotent: ok, no validate, no write, the token still revoked", async () => {
  const records: SessionRecord[] = [
    { type: "CNAME", host: "shop", value: "shops.example.net" },
    { type: "TXT", host: "@", value: "dodomain-verify=abc123" },
    { type: "MX", host: "@", value: "mx.example.net", priority: 10 },
    { type: "A", host: "www", value: "192.0.2.10" },
    { type: "AAAA", host: "www", value: "2001:db8::10" },
  ];
  const mock = mockHostinger("customer.com", {
    zone: [
      // A trailing dot on a CNAME/MX target is how the documented example prints it.
      zoneRow("shop", "CNAME", "shops.example.net."),
      zoneRow("@", "TXT", "dodomain-verify=abc123"),
      zoneRow("@", "MX", "10 mx.example.net."),
      zoneRow("www", "A", "192.0.2.10"),
      zoneRow("www", "AAAA", "2001:db8::10"),
    ],
  });
  const outcome = await applyHostingerRecords(input("customer.com", records), mock.fetcher);
  assert.deepEqual(outcome, { ok: true, revokeFailure: null });
  assert.deepEqual(mock.steps(), ["exchange", "portfolio", "read", "revoke"]);
});

test("a different CNAME already at the host is a conflict: nothing is validated or written", async () => {
  const mock = mockHostinger("customer.com", {
    zone: [zoneRow("shop", "CNAME", "elsewhere.example.org.")],
  });
  const outcome = await applyHostingerRecords(
    input("customer.com", [{ type: "CNAME", host: "shop", value: "shops.example.net" }]),
    mock.fetcher,
  );
  assert.equal(failedWith(outcome).stage, "conflict");
  assert.deepEqual(mock.steps(), ["exchange", "portfolio", "read", "revoke"]);
});

test("a disabled record in the documented zone shape (is_disabled true) does not count as present or as a conflict", async () => {
  const mock = mockHostinger("customer.com", {
    zone: [
      {
        name: "shop",
        ttl: 14400,
        type: "CNAME",
        records: [{ content: "old.example.org.", is_disabled: true }],
      },
    ],
  });
  const outcome = await applyHostingerRecords(
    input("customer.com", [{ type: "CNAME", host: "shop", value: "shops.example.net" }]),
    mock.fetcher,
  );
  assert.equal(outcome.ok, true);
  assert.equal(
    mock.calls.some((c) => c.step === "write"),
    true,
  );
});

// Hostinger's own parking records: apex A 2.57.91.91 and www CNAME to the apex,
// read live on newly bought domains 2026-12-16 and 2026-12-23.
const PARKED_ZONE = [
  zoneRow("@", "A", "2.57.91.91"),
  zoneRow("www", "CNAME", "customer.com."),
  zoneRow("@", "TXT", '"v=spf1 -all"'),
];
const APEX_A: SessionRecord = { type: "A", host: "@", value: "192.0.2.10", ttl: 300 };
const WWW_CNAME: SessionRecord = { type: "CNAME", host: "www", value: "shops.example.net" };

test("on a newly bought domain the parked apex A and www CNAME are replaced one by one, and the ownership TXT is added first", async () => {
  const mock = mockHostinger("customer.com", { zone: PARKED_ZONE });
  const outcome = await applyHostingerRecords(
    input("customer.com", [
      APEX_A,
      WWW_CNAME,
      { type: "TXT", host: "_dodomain-challenge", value: "dodomain-verify=abc123" },
    ]),
    mock.fetcher,
  );
  assert.deepEqual(outcome, { ok: true, revokeFailure: null });
  assert.deepEqual(mock.steps().slice(3), [
    "forwarding",
    "validate",
    "write",
    "replace",
    "replace",
    "revoke",
  ]);
  assert.deepEqual(writeBody(mock.calls.find((c) => c.step === "write")), {
    overwrite: false,
    zone: [
      {
        name: "_dodomain-challenge",
        type: "TXT",
        records: [{ content: "dodomain-verify=abc123" }],
      },
    ],
  });
  // [API] DNS.V1.Zone.Record.UpdateRequest: name, type, content, new_content, ttl?
  assert.deepEqual(
    mock.calls.filter((c) => c.step === "replace").map((c) => writeBody(c)),
    [
      { name: "www", type: "CNAME", content: "customer.com.", new_content: "shops.example.net" },
      { name: "@", type: "A", ttl: 300, content: "2.57.91.91", new_content: "192.0.2.10" },
    ],
  );
});

test("a run that replaced www but failed on the apex can simply be retried", async () => {
  const failed = mockHostinger("customer.com", {
    zone: PARKED_ZONE,
    failNth: { replace: { 2: { status: 500 } } },
  });
  const records = [APEX_A, WWW_CNAME];
  const first = await applyHostingerRecords(input("customer.com", records), failed.fetcher);
  assert.equal(failedWith(first).stage, "write");
  const done = failed.calls.filter((c) => c.step === "replace").map((c) => writeBody(c));
  assert.deepEqual(
    done.map((body) => (body as { name: string }).name),
    ["www", "@"],
  );
  // The zone the first run leaves behind: www replaced, the apex still parked.
  const retry = mockHostinger("customer.com", {
    zone: [zoneRow("@", "A", "2.57.91.91"), zoneRow("www", "CNAME", "shops.example.net.")],
  });
  const second = await applyHostingerRecords(input("customer.com", records), retry.fetcher);
  assert.deepEqual(second, { ok: true, revokeFailure: null });
  assert.deepEqual(
    retry.calls.filter((c) => c.step === "replace").map((c) => writeBody(c)),
    [{ name: "@", type: "A", ttl: 300, content: "2.57.91.91", new_content: "192.0.2.10" }],
  );
});

test("a domain forwarding the customer set up is never replaced, and an unanswered forwarding check writes nothing", async () => {
  const forwarded = mockHostinger("customer.com", {
    zone: PARKED_ZONE,
    forwarding: { domain: "customer.com", redirect_url: "https://example.org" },
  });
  const refused = await applyHostingerRecords(input("customer.com", [APEX_A]), forwarded.fetcher);
  assert.equal(failedWith(refused).stage, "conflict");
  assert.deepEqual(forwarded.steps().slice(3), ["forwarding", "revoke"]);
  const unanswered = mockHostinger("customer.com", {
    zone: PARKED_ZONE,
    fail: { forwarding: { status: 401 } },
  });
  const stopped = await applyHostingerRecords(input("customer.com", [APEX_A]), unanswered.fetcher);
  assert.equal(failedWith(stopped).stage, "read");
  assert.deepEqual(unanswered.steps().slice(3), ["forwarding", "revoke"]);
});

for (const [status, stage] of [
  [404, "conflict"],
  [409, "conflict"],
  [422, "write"],
] as const) {
  test(`Hostinger answering ${status} to the replacement is reported as ${stage}`, async () => {
    const mock = mockHostinger("customer.com", {
      zone: PARKED_ZONE,
      fail: { replace: { status } },
    });
    const outcome = await applyHostingerRecords(input("customer.com", [APEX_A]), mock.fetcher);
    assert.equal(failedWith(outcome).stage, stage);
    assert.equal(mock.steps().at(-1), "revoke");
  });
}

test("another record type at a parked www is still refused, since a CNAME cannot share its name", async () => {
  const mock = mockHostinger("customer.com", { zone: PARKED_ZONE });
  const outcome = await applyHostingerRecords(
    input("customer.com", [WWW_CNAME, { type: "TXT", host: "www", value: "token=abc" }]),
    mock.fetcher,
  );
  assert.equal(failedWith(outcome).stage, "conflict");
  assert.equal(
    mock.calls.some((c) => c.step === "write" || c.step === "replace"),
    false,
  );
});

const IN_USE_ZONES: { name: string; zone: unknown[]; record: SessionRecord }[] = [
  {
    name: "the apex points at the customer's own server",
    zone: [zoneRow("@", "A", "198.51.100.7")],
    record: APEX_A,
  },
  {
    name: "the apex holds the parking address beside the customer's own",
    zone: [zoneRow("@", "A", "2.57.91.91", "198.51.100.7")],
    record: APEX_A,
  },
  {
    name: "www points at the apex of a live site",
    zone: [zoneRow("@", "A", "198.51.100.7"), zoneRow("www", "CNAME", "customer.com.")],
    record: WWW_CNAME,
  },
  {
    name: "the apex is parked but www points somewhere the customer chose",
    zone: [zoneRow("@", "A", "2.57.91.91"), zoneRow("www", "CNAME", "elsewhere.example.org.")],
    record: WWW_CNAME,
  },
  {
    name: "the apex is parked but also has an IPv6 address",
    zone: [zoneRow("@", "A", "2.57.91.91"), zoneRow("@", "AAAA", "2001:db8::7")],
    record: APEX_A,
  },
  ...["AAAA", "ALIAS"].map((type) => ({
    name: `the apex is parked but www also reaches the customer's ${type} there`,
    zone: [
      zoneRow("@", "A", "2.57.91.91"),
      zoneRow("@", type, type === "AAAA" ? "2001:db8::7" : "site.example.org."),
      zoneRow("www", "CNAME", "customer.com."),
    ],
    record: WWW_CNAME,
  })),
  {
    name: "the parked apex holds a switched-off address (Hostinger refuses the change with 409)",
    zone: [
      {
        name: "@",
        ttl: 14400,
        type: "A",
        records: [
          { content: "2.57.91.91", is_disabled: false },
          { content: "198.51.100.7", is_disabled: true },
        ],
      },
    ],
    record: APEX_A,
  },
];
for (const c of IN_USE_ZONES) {
  test(`nothing is replaced when ${c.name}`, async () => {
    const mock = mockHostinger("customer.com", { zone: c.zone });
    const outcome = await applyHostingerRecords(input("customer.com", [c.record]), mock.fetcher);
    assert.equal(failedWith(outcome).stage, "conflict");
    assert.deepEqual(mock.steps(), ["exchange", "portfolio", "read", "revoke"]);
  });
}

// ---------------------------------------------------------------------------
// 6. Documented error responses -> stage, per operation.
// ---------------------------------------------------------------------------

// [API] documents 401/500 on GET zone and portfolio, 401/422/500 on validate and
// PUT, and 429 for the whole API (info.description "Rate Limiting", with a
// Retry-After header). 404 is NOT documented for GET zone or PUT (only for the
// single-record PATCH/DELETE); a provider answering 404 or 503 anyway must still
// land on the right stage. All of these become notice "error" for the customer.
const retryAfter = { "Retry-After": "42" };
const ERROR_CASES: [Step, number, unknown, Record<string, string>?][] = [
  ["portfolio", 401, UNAUTHENTICATED],
  ["portfolio", 429, { message: "Too Many Attempts." }, retryAfter],
  ["portfolio", 500, SERVER_ERROR],
  ["read", 401, UNAUTHENTICATED],
  ["read", 404, { message: "Not Found", correlation_id: UNAUTHENTICATED.correlation_id }],
  ["read", 429, { message: "Too Many Attempts." }, retryAfter],
  ["read", 500, SERVER_ERROR],
  ["read", 503, { message: "Service Unavailable" }],
  ["validate", 401, UNAUTHENTICATED],
  ["validate", 422, UNPROCESSABLE],
  ["validate", 429, { message: "Too Many Attempts." }, retryAfter],
  ["validate", 500, SERVER_ERROR],
  ["write", 401, UNAUTHENTICATED],
  ["write", 422, UNPROCESSABLE],
  ["write", 429, { message: "Too Many Attempts." }, retryAfter],
  ["write", 500, SERVER_ERROR],
  ["write", 503, { message: "Service Unavailable" }],
];
for (const [step, status, body, headers] of ERROR_CASES) {
  test(`a Hostinger ${status} answer to the ${step} call maps to stage ${step} with that status, stops the flow and still revokes the token`, async () => {
    // The body carries the token to prove an echoing provider cannot leak it.
    const echoed = {
      ...(body as object),
      message: `${(body as { message: string }).message} ${ACCESS_JWT} ${CODE}`,
    };
    const mock = mockHostinger("customer.com", {
      fail: { [step]: { status, body: echoed, headers } },
    });
    const outcome = await applyHostingerRecords(
      input("customer.com", [{ type: "TXT", host: "@", value: "mock-proof" }]),
      mock.fetcher,
    );
    const error = failedWith(outcome);
    assert.equal(error.stage, step);
    assert.equal(error.status, status);
    assert.equal(error.message, `Hostinger ${step} failed (HTTP ${status})`);
    assert.equal(mock.steps().at(-1), "revoke");
    assert.equal(mock.steps().filter((s) => s === "revoke").length, 1);
    // Failing validate must prevent the PUT; failing read must prevent both.
    const order = ["exchange", "portfolio", "read", "validate", "write"];
    for (const later of order.slice(order.indexOf(step) + 1)) {
      assert.equal(
        mock.steps().includes(later as Step),
        false,
        `${later} ran after ${step} failed`,
      );
    }
    assert.equal(JSON.parse(mock.calls.at(-1)!.body).token, ACCESS_JWT);
    assertNoSecrets(outcome, `${step} ${status}`);
  });
}

test("a Hostinger network failure at any step is a stage error without status and without the transport message", async () => {
  const failing = (async (url: Parameters<typeof fetch>[0], init: RequestInit = {}) => {
    const u = url instanceof Request ? url.url : String(url);
    if (u === HOSTINGER_TOKEN_URL) return Response.json(TOKEN_RESPONSE);
    if (u === HOSTINGER_REVOKE_URL) return new Response(null, { status: 200 });
    void init;
    throw new TypeError(`connect ECONNREFUSED while sending ${ACCESS_JWT}`);
  }) as typeof fetch;
  const outcome = await applyHostingerRecords(
    input("customer.com", [{ type: "TXT", host: "@", value: "mock-proof" }]),
    failing,
  );
  const error = failedWith(outcome);
  assert.equal(error.stage, "portfolio");
  assert.equal(error.status, undefined);
  assertNoSecrets(outcome, "network");
});

// ---------------------------------------------------------------------------
// 7. Revoke.
// ---------------------------------------------------------------------------

test("the token is revoked with the documented JSON body after a successful apply and after a refused one", async () => {
  for (const fail of [undefined, { write: { status: 422, body: UNPROCESSABLE } }] as const) {
    const mock = mockHostinger("customer.com", { fail });
    await applyHostingerRecords(
      input("customer.com", [{ type: "TXT", host: "@", value: "mock-proof" }]),
      mock.fetcher,
    );
    const revoke = mock.calls.at(-1)!;
    assert.equal(revoke.step, "revoke");
    assert.equal(revoke.method, "POST");
    assert.equal(revoke.headers["Content-Type"], "application/json");
    // [AUTH] Revocation: {"token": "<access_token>", "client_id": "{client_id}"}.
    assert.deepEqual(JSON.parse(revoke.body), { token: ACCESS_JWT, client_id: config.clientId });
  }
});

test("a revoke the provider refuses with its documented 400 invalid_request is reported beside a landed write, never instead of it", async () => {
  // [AUTH]: revoke "is not idempotent": an unknown, already-gone or not-bound
  // token is HTTP 400 invalid_request. We keep reporting it (it is also what a
  // client_id mismatch of OURS would look like, which would leave a live token),
  // and it can never turn a landed write into a failure.
  const mock = mockHostinger("customer.com", {
    fail: { revoke: { status: 400, body: oauthError("invalid_request") } },
  });
  const outcome = await applyHostingerRecords(
    input("customer.com", [{ type: "TXT", host: "@", value: "mock-proof" }]),
    mock.fetcher,
  );
  assert.equal(outcome.ok, true);
  assert.equal(outcome.revokeFailure?.stage, "revoke");
  assert.equal(outcome.revokeFailure?.status, 400);
  assertNoSecrets(outcome, "revoke 400");
});

// ---------------------------------------------------------------------------
// 8. Secrecy across the whole success path.
// ---------------------------------------------------------------------------

test("a successful apply outcome holds no access token, code or verifier anywhere", async () => {
  const mock = mockHostinger("customer.com");
  const outcome = await applyHostingerRecords(
    input("customer.com", [{ type: "TXT", host: "@", value: "mock-proof" }]),
    mock.fetcher,
  );
  assert.deepEqual(outcome, { ok: true, revokeFailure: null });
  assertNoSecrets(outcome, "success");
});
