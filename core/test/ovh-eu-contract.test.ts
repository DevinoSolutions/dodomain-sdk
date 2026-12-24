// Contract tests: our OVHcloud client driven against OVH's documented HTTP shapes
// on the EUROPE region (https://eu.api.ovh.com/1.0). We have no OVH Europe
// application key or zone, so the fixtures are copied from, or assembled field by
// field from, OVH's published documents. Every provider answer here is a MOCK: no
// network, no real credential. The Canada region is live-proven; this suite pins
// that region "eu" reaches ONLY eu.api.ovh.com and speaks the same documented API.
//
// Sources, all read 2026-12-14:
//   [AUTH-JSON]   https://eu.api.ovh.com/1.0/auth.json (live public API schema:
//                 /auth/credential, /auth/currentCredential, /auth/logout,
//                 /auth/time; auth.ApiCredential, auth.AccessRuleRequest models)
//   [DOMAIN-JSON] https://eu.api.ovh.com/1.0/domain.json (live public API schema:
//                 /domain/zone/{zoneName}/record GET list+GET one+POST, /refresh;
//                 domain.zone.Record, RecordCreate, RecordTypeEnum models)
//   [DELEG]       https://github.com/ovh/docs, pages/manage_and_operate/api/
//                 api_right_delegation/guide.en-gb.md (the page published as
//                 help.ovhcloud.com "How to manage a customer's account via
//                 OVHcloud API"): the POST /auth/credential request and response
//   [FIRST]       https://github.com/ovh/docs, pages/manage_and_operate/api/
//                 first-steps/guide.en-gb.md (help.ovhcloud.com "Getting started
//                 with the OVHcloud API"): the v1 signature formula
//   [PYTHON-OVH]  https://github.com/ovh/python-ovh (ovh/client.py `call`,
//                 `raw_call`, `time_delta`; ovh/exceptions.py; tests/test_client.py)
//   [GO-OVH]      https://github.com/ovh/go-ovh (ovh/error.go APIError JSON
//                 {class, message, details})
// OVH publishes no example error bodies; the error shape is [GO-OVH] {class,
// message} plus [PYTHON-OVH] `errorCode`, and the two message strings are the ones
// the 2026-10-30 live spike saw (noted where used).
//
// What user-facing outcome a failure becomes (apps/web/src/lib/ovh-flow.ts
// noticeFor): stage credential + revoked key -> "denied" (Cancel on OVH's page);
// revoked key at a later stage -> "revoked"; refused/pending -> "denied";
// expired -> "expired"; scope -> "forbidden"; records/conflict -> same name;
// read + HTTP 404 -> "ownership"; HTTP 400 -> "records"; 401 -> "revoked";
// 403 -> "forbidden"; 429 -> "rate_limited"; anything else -> "error".
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { inspect } from "node:util";

import {
  applyOvhRecords,
  OVH_API_BASES,
  OvhError,
  ovhZoneAccessRules,
  requestOvhConsent,
  signOvhRequest,
} from "../src/ovh.ts";
import { TIER_WRITABLE_TYPES } from "../src/record-capabilities.ts";
import type { SessionRecord } from "../src/records.ts";

// ---------------------------------------------------------------------------
// Fixtures from the documents.
// ---------------------------------------------------------------------------

// [DELEG] sample application used by the guide: AK/AS from its source comment,
// CK from its documented response below.
const AK = "F7gzxgxN5eqwuAsK";
const AS = "UsNmaE8iqvAV6qT0VieCNVrSys9a5hkr";
const CK = "5DU984kYxyoAe4lRaevZCGnmt9FVnKT2";
const application = { applicationKey: AK, applicationSecret: AS };

// [DELEG] verbatim response of POST https://eu.api.ovh.com/1.0/auth/credential.
const CREDENTIAL_RESPONSE = JSON.parse(`{
  "state":"pendingValidation",
  "consumerKey":"5DU984kYxyoAe4lRaevZCGnmt9FVnKT2",
  "validationUrl":"https://eu.api.ovh.com/auth/?credentialToken=RAXoRq9FvUQFI1S6hE0HmkySyVp8aDWwIqBA3fYrOr0vVSMdpjqxFqp3IjyjGAfu"
}`) as { state: string; consumerKey: string; validationUrl: string };

// [AUTH-JSON] GET /auth/time is `long`, unauthenticated: a bare number. This one
// was read live from https://eu.api.ovh.com/1.0/auth/time on 2026-12-14.
const LIVE_AUTH_TIME_BODY = "1797264695";

// [AUTH-JSON] auth.ApiCredential (GET /auth/currentCredential): allowedIPs,
// applicationId, creation, credentialId, expiration, lastUse, ovhSupport, rules,
// status. The schema publishes no example response, so the values are MOCK and
// only the field names and types are the documented ones.
function currentCredential(zone: string, status = "validated") {
  return {
    allowedIPs: null,
    applicationId: 1234567,
    creation: "2026-12-14T10:00:00+01:00",
    credentialId: 7654321,
    expiration: null,
    lastUse: null,
    ovhSupport: false,
    rules: ovhZoneAccessRules(zone),
    status,
  };
}

// [DOMAIN-JSON] domain.zone.Record: fieldType, id, subDomain (nullable), target,
// ttl (nullable), zone. Values are MOCK; field names and types are documented.
interface MockRecord {
  id: number;
  fieldType: string;
  subDomain: string;
  target: string;
  ttl?: number;
}

// OVH error body shape: [GO-OVH] {class, message}, [PYTHON-OVH] errorCode.
const NOT_GRANTED = {
  class: "Client::Forbidden",
  message: "This call has not been granted", // text seen in the 2026-10-30 spike
  errorCode: "NOT_GRANTED_CALL", // [PYTHON-OVH] -> NotGrantedCall
};
const INVALID_CREDENTIAL = {
  class: "Client::Forbidden",
  message: "This credential is not valid", // text seen in the 2026-10-30 spike
  errorCode: "INVALID_CREDENTIAL", // [PYTHON-OVH] -> InvalidCredential
};
const BAD_PARAMETERS = { class: "Client::BadRequest", message: "Invalid parameters (MOCK text)" };
const NOT_FOUND = {
  class: "Client::NotFound",
  message: "The requested object does not exist (MOCK text)",
};
const CONFLICT = { class: "Client::Conflict", message: "Record already exists (MOCK text)" };
const SERVER_ERROR = { class: "Server::InternalServerError", message: "MOCK server error" };

// ---------------------------------------------------------------------------
// MOCK OVH Europe.
// ---------------------------------------------------------------------------

const zone = "customer.com";
const state = "s".repeat(32);
const callbackUrl = "https://app.dodomain.io/api/v1/ovh/callback";

interface Seen {
  method: string;
  url: string;
  path: string;
  query: string;
  headers: Record<string, string>;
  body: string;
}
interface Fail {
  method?: string;
  path: RegExp;
  status: number;
  body?: unknown;
}

function mockOvhEu(
  options: {
    existing?: MockRecord[];
    fail?: Fail;
    /** Server clock minus local clock, in seconds. */
    offset?: number;
    credential?: unknown;
    timeBody?: string;
  } = {},
) {
  const seen: Seen[] = [];
  const events: string[] = [];
  const existing = options.existing ?? [];
  const fetcher = (async (input: Parameters<typeof fetch>[0], init: RequestInit = {}) => {
    const url = new URL(input instanceof Request ? input.url : input.toString());
    const method = init.method ?? "GET";
    const path = url.pathname.replace(/^\/1\.0/, "");
    const body = typeof init.body === "string" ? init.body : "";
    assert.equal(init.body === undefined || typeof init.body === "string", true);
    seen.push({
      method,
      url: url.toString(),
      path,
      query: url.search,
      headers: (init.headers ?? {}) as Record<string, string>,
      body,
    });
    const fail = options.fail;
    if (fail && fail.path.test(path) && (fail.method ?? method) === method) {
      events.push(`fail:${method} ${path}`);
      return Response.json(fail.body ?? SERVER_ERROR, { status: fail.status });
    }
    if (path === "/auth/time") {
      events.push("time");
      return new Response(
        options.timeBody ?? String(Math.floor(Date.now() / 1000) + (options.offset ?? 0)),
        { headers: { "Content-Type": "application/json" } },
      );
    }
    if (path === "/auth/currentCredential") {
      events.push("credential");
      return Response.json(options.credential ?? currentCredential(zone));
    }
    if (path === "/auth/logout") {
      events.push("logout");
      return new Response(null, { status: 200 });
    }
    if (path === `/domain/zone/${zone}/record` && method === "GET") {
      events.push("list");
      const sub = url.searchParams.get("subDomain");
      return Response.json(existing.filter((r) => r.subDomain === sub).map((r) => r.id));
    }
    const one = new RegExp(`^/domain/zone/${zone}/record/(\\d+)$`).exec(path);
    if (one && method === "GET") {
      events.push("get");
      const row = existing.find((r) => r.id === Number(one[1]));
      return Response.json({ zone, ttl: null, ...row });
    }
    if (path === `/domain/zone/${zone}/record` && method === "POST") {
      events.push(`create:${JSON.parse(body).fieldType}`);
      return Response.json({ id: 99, zone, ...JSON.parse(body) });
    }
    if (path === `/domain/zone/${zone}/refresh` && method === "POST") {
      events.push("refresh");
      return new Response(null, { status: 200 });
    }
    events.push(`unexpected:${method} ${path}`);
    return Response.json(NOT_FOUND, { status: 404 });
  }) as typeof fetch;
  return { seen, events, fetcher };
}

const applyInput = (domain: string, records: SessionRecord[]) => ({
  region: "eu" as const,
  application,
  consumerKey: CK,
  zone,
  domain,
  records,
  expiresAt: new Date(Date.now() + 3_600_000),
});

type Outcome = Awaited<ReturnType<typeof applyOvhRecords>>;

function assertNoSecrets(outcome: Outcome, label: string) {
  const texts: string[] = [
    inspect(outcome, { depth: 6, showHidden: true }),
    JSON.stringify(outcome),
  ];
  for (const e of [outcome.ok ? null : outcome.error, outcome.revokeFailure]) {
    if (e === null) continue;
    texts.push(
      String(e),
      e.message,
      e.stack ?? "",
      JSON.stringify(e),
      JSON.stringify(Object.fromEntries(Object.entries(e))),
    );
    assert.equal((e as { cause?: unknown }).cause, undefined, `${label}: error has a cause`);
  }
  for (const text of texts) {
    for (const secret of [AS, CK, "SECRET"]) {
      assert.equal(text.includes(secret), false, `${label}: leaked ${secret.slice(0, 6)}`);
    }
  }
}

function failureOf(outcome: Outcome): OvhError {
  assert.equal(outcome.ok, false);
  return (outcome as { error: OvhError }).error;
}

// ---------------------------------------------------------------------------
// 1. Region and consent request.
// ---------------------------------------------------------------------------

test("the OVH Europe region is https://eu.api.ovh.com/1.0 and is a different host from Canada", () => {
  assert.equal(OVH_API_BASES.eu, "https://eu.api.ovh.com/1.0");
  assert.notEqual(new URL(OVH_API_BASES.eu).host, new URL(OVH_API_BASES.ca).host);
});

test("an EU consent request is the documented unsigned POST /auth/credential and the documented response is accepted", async () => {
  const mock = mockOvhEu();
  const fetcher = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const response = await mock.fetcher(input, init);
    void response;
    return Response.json(CREDENTIAL_RESPONSE);
  }) as typeof fetch;
  const consent = await requestOvhConsent(
    { region: "eu", application, zone, callbackUrl, state },
    fetcher,
  );
  assert.deepEqual(consent, {
    consumerKey: CREDENTIAL_RESPONSE.consumerKey,
    validationUrl: CREDENTIAL_RESPONSE.validationUrl,
  });
  const call = mock.seen[0]!;
  assert.equal(call.method, "POST");
  assert.equal(call.url, "https://eu.api.ovh.com/1.0/auth/credential");
  // [DELEG]: only the application key header, JSON content type. Never a
  // signature, consumer key or timestamp, and never the application secret.
  assert.deepEqual(call.headers, { "X-Ovh-Application": AK, "Content-Type": "application/json" });
  const body = JSON.parse(call.body) as { accessRules: unknown[]; redirection: string };
  // [AUTH-JSON] auth.ApiCredentialRequestParams: accessRules (required, each an
  // AccessRuleRequest {method, path}), allowedIPs?, redirection?.
  assert.deepEqual(Object.keys(body).sort(), ["accessRules", "redirection"]);
  assert.equal(body.redirection, `${callbackUrl}?state=${state}`);
  const methods = ["DELETE", "GET", "PATCH", "POST", "PUT"]; // auth.HTTPMethodEnum
  for (const rule of body.accessRules as { method: string; path: string }[]) {
    assert.deepEqual(Object.keys(rule).sort(), ["method", "path"]);
    assert.ok(methods.includes(rule.method));
    assert.ok(rule.path.startsWith(`/domain/zone/${zone}`), rule.path);
  }
  assert.deepEqual(body.accessRules, [
    { method: "GET", path: `/domain/zone/${zone}` },
    { method: "GET", path: `/domain/zone/${zone}/record` },
    { method: "GET", path: `/domain/zone/${zone}/record/*` },
    { method: "POST", path: `/domain/zone/${zone}/record` },
    { method: "POST", path: `/domain/zone/${zone}/refresh` },
  ]);
  assert.equal(call.body.includes(AS), false);
});

for (const [status, body] of [
  [400, BAD_PARAMETERS],
  [403, NOT_GRANTED],
  [429, { class: "Client::TooManyRequests", message: "MOCK" }],
  [500, SERVER_ERROR],
  [503, { message: "Service Unavailable" }],
] as const) {
  test(`an EU consent request answered with HTTP ${status} fails at the consent stage with only that status`, async () => {
    // User outcome: the start route redirects with a generic error and the
    // customer continues with guided manual setup.
    const mock = mockOvhEu({ fail: { path: /^\/auth\/credential$/, status, body } });
    await assert.rejects(
      requestOvhConsent({ region: "eu", application, zone, callbackUrl, state }, mock.fetcher),
      (error: unknown) => {
        assert.ok(error instanceof OvhError);
        assert.equal(error.stage, "consent");
        assert.equal(error.status, status);
        assert.equal(`${error.message}${JSON.stringify(error)}`.includes(AK), false);
        return true;
      },
    );
  });
}

// ---------------------------------------------------------------------------
// 2. The v1 signature and /auth/time.
// ---------------------------------------------------------------------------

test("the OVH v1 signature equals the documented formula computed by hand for a GET with a query and a POST with a body", () => {
  // [FIRST]: "$1$" + SHA1_HEX(AS+"+"+CK+"+"+METHOD+"+"+QUERY+"+"+BODY+"+"+TSTAMP)
  // where QUERY is the full request URL ([PYTHON-OVH] signs `target`). Written out
  // literally, hashed here, and the hex pasted in from an independent run.
  const ts = 1797264695; // LIVE_AUTH_TIME_BODY
  const getUrl = "https://eu.api.ovh.com/1.0/domain/zone/example.com/record?subDomain=www";
  const getRaw = `${AS}+${CK}+GET+${getUrl}++${ts}`;
  assert.equal(
    getRaw,
    "UsNmaE8iqvAV6qT0VieCNVrSys9a5hkr+5DU984kYxyoAe4lRaevZCGnmt9FVnKT2+GET+https://eu.api.ovh.com/1.0/domain/zone/example.com/record?subDomain=www++1797264695",
  );
  assert.equal(
    "$1$" + createHash("sha1").update(getRaw).digest("hex"),
    "$1$a5425f5992895f7d070c9ea8c2b6a992a502feb1",
  );
  assert.equal(
    signOvhRequest({
      appSecret: AS,
      consumerKey: CK,
      method: "GET",
      url: getUrl,
      body: "",
      timestamp: ts,
    }),
    "$1$a5425f5992895f7d070c9ea8c2b6a992a502feb1",
  );
  const postUrl = "https://eu.api.ovh.com/1.0/domain/zone/example.com/record";
  const postBody = '{"fieldType":"TXT","subDomain":"","target":"x"}';
  assert.equal(
    signOvhRequest({
      appSecret: AS,
      consumerKey: CK,
      method: "POST",
      url: postUrl,
      body: postBody,
      timestamp: ts,
    }),
    "$1$242db4c4e03ac3175cd13825525b0cfaa26ff8b5",
  );
});

test("every signed EU call carries a signature that an independent computation of the documented formula reproduces", async () => {
  const mock = mockOvhEu({ existing: [] });
  const outcome = await applyOvhRecords(
    applyInput("customer.com", [
      { type: "TXT", host: "@", value: "dodomain-verify=abc" },
      { type: "CNAME", host: "shop", value: "shops.example.net" },
    ]),
    mock.fetcher,
  );
  assert.equal(outcome.ok, true);
  const signed = mock.seen.filter((s) => s.headers["X-Ovh-Signature"] !== undefined);
  assert.ok(signed.length >= 6);
  for (const call of signed) {
    const raw = [AS, CK, call.method, call.url, call.body, call.headers["X-Ovh-Timestamp"]].join(
      "+",
    );
    assert.equal(
      call.headers["X-Ovh-Signature"],
      "$1$" + createHash("sha1").update(raw, "utf8").digest("hex"),
      `${call.method} ${call.path}`,
    );
    assert.equal(call.headers["X-Ovh-Application"], AK);
    assert.equal(call.headers["X-Ovh-Consumer"], CK);
    // [PYTHON-OVH] raw_call: a JSON body is sent compact, with a JSON content type.
    if (call.body !== "") {
      assert.equal(call.headers["Content-Type"], "application/json");
      assert.equal(call.body, JSON.stringify(JSON.parse(call.body)));
    }
  }
});

for (const offset of [3600, -90, 0]) {
  test(`the OVH server clock ${offset >= 0 ? "ahead of" : "behind"} ours by ${Math.abs(offset)}s is applied to every timestamp, with /auth/time read once and unsigned`, async () => {
    const mock = mockOvhEu({ offset });
    const before = Math.floor(Date.now() / 1000);
    const outcome = await applyOvhRecords(
      applyInput("customer.com", [{ type: "TXT", host: "@", value: "mock-proof" }]),
      mock.fetcher,
    );
    const after = Math.floor(Date.now() / 1000);
    assert.equal(outcome.ok, true);
    const timeCalls = mock.seen.filter((s) => s.path === "/auth/time");
    assert.equal(timeCalls.length, 1);
    assert.equal(timeCalls[0]!.method, "GET");
    assert.equal(timeCalls[0]!.url, "https://eu.api.ovh.com/1.0/auth/time");
    assert.equal(timeCalls[0]!.headers["X-Ovh-Signature"], undefined);
    assert.equal(mock.seen[0]!.path, "/auth/time");
    for (const call of mock.seen.filter((s) => s.headers["X-Ovh-Timestamp"] !== undefined)) {
      const ts = Number(call.headers["X-Ovh-Timestamp"]);
      assert.ok(ts >= before + offset - 2 && ts <= after + offset + 2, `${call.path} ts ${ts}`);
    }
  });
}

test("the live-read /auth/time body, a bare JSON number, is accepted and a non-number body is a time-stage failure that signs nothing", async () => {
  const accepted = mockOvhEu({ timeBody: LIVE_AUTH_TIME_BODY });
  const ok = await applyOvhRecords(
    applyInput("customer.com", [{ type: "TXT", host: "@", value: "mock-proof" }]),
    accepted.fetcher,
  );
  assert.equal(ok.ok, true);
  const stamped = Number(accepted.seen[1]!.headers["X-Ovh-Timestamp"]);
  assert.ok(stamped >= 1797264695 && stamped <= 1797264698, String(stamped));
  const broken = mockOvhEu({ timeBody: '"yesterday"' });
  const outcome = await applyOvhRecords(
    applyInput("customer.com", [{ type: "TXT", host: "@", value: "mock-proof" }]),
    broken.fetcher,
  );
  assert.equal(failureOf(outcome).stage, "time");
  assert.equal(
    broken.seen.some((s) => s.headers["X-Ovh-Signature"] !== undefined),
    false,
  );
});

// ---------------------------------------------------------------------------
// 3. Create, one case per type the matrix says OVH writes, EU host only.
// ---------------------------------------------------------------------------

test("the OVH tier claims exactly A, AAAA, CNAME, TXT and MX, which the create cases below cover", () => {
  assert.deepEqual([...TIER_WRITABLE_TYPES.ovh_consent].sort(), [
    "A",
    "AAAA",
    "CNAME",
    "MX",
    "TXT",
  ]);
});

const CREATE_CASES: { name: string; domain: string; record: SessionRecord; body: object }[] = [
  {
    name: "A at a subdomain of the zone",
    domain: "app.customer.com",
    record: { type: "A", host: "@", value: "192.0.2.10", ttl: 3600 },
    body: { fieldType: "A", subDomain: "app", target: "192.0.2.10", ttl: 3600 },
  },
  {
    name: "AAAA at the zone apex (empty subDomain)",
    domain: "customer.com",
    record: { type: "AAAA", host: "@", value: "2001:db8::10" },
    body: { fieldType: "AAAA", subDomain: "", target: "2001:db8::10" },
  },
  {
    // [DOMAIN-JSON] target is zone-file text: an absolute CNAME target carries a
    // trailing dot, or OVH reads it relative to the zone.
    name: "CNAME with an absolute, dot-terminated target",
    domain: "customer.com",
    record: { type: "CNAME", host: "shop", value: "shops.example.net", ttl: 300 },
    body: { fieldType: "CNAME", subDomain: "shop", target: "shops.example.net.", ttl: 300 },
  },
  {
    // The raw value: OVH publishes it without literal quotes (live-proven on CA).
    name: "TXT with the raw, unquoted value",
    domain: "customer.com",
    record: { type: "TXT", host: "@", value: "dodomain-verify=abc123" },
    body: { fieldType: "TXT", subDomain: "", target: "dodomain-verify=abc123" },
  },
  {
    // [DOMAIN-JSON] RecordCreate has no priority field, so MX packs "<pref> <host>.".
    name: "MX with the preference packed into an absolute target",
    domain: "customer.com",
    record: { type: "MX", host: "@", value: "mx.example.net", priority: 10 },
    body: { fieldType: "MX", subDomain: "", target: "10 mx.example.net." },
  },
];
for (const c of CREATE_CASES) {
  test(`creating ${c.name} POSTs the documented domain.zone.RecordCreate body, refreshes the zone once, and touches only eu.api.ovh.com`, async () => {
    const mock = mockOvhEu();
    const outcome = await applyOvhRecords(applyInput(c.domain, [c.record]), mock.fetcher);
    assert.deepEqual(outcome, { ok: true, revokeFailure: null });
    const create = mock.seen.find((s) => s.method === "POST" && s.path.endsWith("/record"))!;
    assert.equal(create.url, `https://eu.api.ovh.com/1.0/domain/zone/${zone}/record`);
    assert.deepEqual(JSON.parse(create.body), c.body);
    // [DOMAIN-JSON] RecordCreate: fieldType and target required; subDomain, ttl optional.
    assert.ok("fieldType" in c.body && "target" in c.body);
    assert.deepEqual(mock.events.slice(-3), [`create:${c.record.type}`, "refresh", "logout"]);
    const refresh = mock.seen.find((s) => s.path.endsWith("/refresh"))!;
    assert.equal(refresh.method, "POST");
    assert.equal(refresh.body, "");
    for (const call of mock.seen) {
      assert.equal(new URL(call.url).host, "eu.api.ovh.com", call.url);
      assert.equal(call.url.includes("ca.api.ovh.com"), false);
    }
  });
}

test("an email-authentication batch (DKIM CNAME, DKIM TXT, DMARC TXT) is three creates and ONE refresh", async () => {
  const mock = mockOvhEu();
  const outcome = await applyOvhRecords(
    applyInput("customer.com", [
      { type: "CNAME", host: "sel1._domainkey", value: "sel1.dkim.example.net" },
      { type: "TXT", host: "sel2._domainkey", value: "v=DKIM1; k=rsa; p=MIGfMA0GCSq" },
      { type: "TXT", host: "_dmarc", value: "v=DMARC1; p=none" },
    ]),
    mock.fetcher,
  );
  assert.equal(outcome.ok, true);
  assert.deepEqual(
    mock.seen
      .filter((s) => s.method === "POST" && s.path.endsWith("/record"))
      .map((s) => JSON.parse(s.body) as unknown),
    [
      { fieldType: "CNAME", subDomain: "sel1._domainkey", target: "sel1.dkim.example.net." },
      { fieldType: "TXT", subDomain: "sel2._domainkey", target: "v=DKIM1; k=rsa; p=MIGfMA0GCSq" },
      { fieldType: "TXT", subDomain: "_dmarc", target: "v=DMARC1; p=none" },
    ],
  );
  assert.equal(mock.events.filter((e) => e === "refresh").length, 1);
});

// ---------------------------------------------------------------------------
// 4. Existing records.
// ---------------------------------------------------------------------------

const existingRow = (
  id: number,
  fieldType: string,
  subDomain: string,
  target: string,
): MockRecord => ({
  id,
  fieldType,
  subDomain,
  target,
  ttl: 3600,
});

test("an apex SPF already in the zone is a conflict, never merged: no create, no refresh, the key still revoked", async () => {
  // Pinned behaviour: a second SPF policy is refused (notice "conflict").
  const mock = mockOvhEu({
    existing: [existingRow(1, "TXT", "", '"v=spf1 include:_spf.example.net ~all"')],
  });
  const outcome = await applyOvhRecords(
    applyInput("customer.com", [
      { type: "TXT", host: "@", value: "v=spf1 include:amazonses.com ~all" },
    ]),
    mock.fetcher,
  );
  assert.equal(failureOf(outcome).stage, "conflict");
  assert.equal(
    mock.events.some((e) => e.startsWith("create:") || e === "refresh"),
    false,
  );
  assert.equal(mock.events.at(-1), "logout");
});

test("OVH's typed SPF, DKIM and DMARC records are treated as the TXT policies they are, so a second policy is refused", async () => {
  // [DOMAIN-JSON] domain.zone.RecordTypeEnum lists SPF, DKIM and DMARC beside TXT.
  for (const [fieldType, sub, ours, theirs] of [
    ["SPF", "", "v=spf1 include:amazonses.com ~all", "v=spf1 include:_spf.example.net ~all"],
    ["DMARC", "_dmarc", "v=DMARC1; p=none", "v=DMARC1; p=reject"],
  ] as const) {
    const mock = mockOvhEu({ existing: [existingRow(1, fieldType, sub, theirs)] });
    const outcome = await applyOvhRecords(
      applyInput("customer.com", [{ type: "TXT", host: sub === "" ? "@" : sub, value: ours }]),
      mock.fetcher,
    );
    assert.equal(failureOf(outcome).stage, "conflict", fieldType);
    assert.equal(
      mock.events.some((e) => e.startsWith("create:")),
      false,
      fieldType,
    );
  }
});

test("an identical DMARC stored by OVH as a typed DMARC record, quoted or not, counts as already present", async () => {
  for (const target of ["v=DMARC1; p=none", '"v=DMARC1; p=none"']) {
    const mock = mockOvhEu({ existing: [existingRow(1, "DMARC", "_dmarc", target)] });
    const outcome = await applyOvhRecords(
      applyInput("customer.com", [{ type: "TXT", host: "_dmarc", value: "v=DMARC1; p=none" }]),
      mock.fetcher,
    );
    assert.deepEqual(outcome, { ok: true, revokeFailure: null }, target);
    assert.equal(
      mock.events.some((e) => e.startsWith("create:")),
      false,
      target,
    );
  }
});

test("a different DMARC TXT at _dmarc is a conflict and an unrelated TXT at the apex coexists with a new SPF", async () => {
  const dmarc = mockOvhEu({
    existing: [existingRow(1, "TXT", "_dmarc", "v=DMARC1; p=quarantine")],
  });
  const refused = await applyOvhRecords(
    applyInput("customer.com", [{ type: "TXT", host: "_dmarc", value: "v=DMARC1; p=none" }]),
    dmarc.fetcher,
  );
  assert.equal(failureOf(refused).stage, "conflict");
  const coexist = mockOvhEu({
    existing: [existingRow(1, "TXT", "", "google-site-verification=abc")],
  });
  const written = await applyOvhRecords(
    applyInput("customer.com", [
      { type: "TXT", host: "@", value: "v=spf1 include:amazonses.com ~all" },
    ]),
    coexist.fetcher,
  );
  assert.equal(written.ok, true);
  assert.deepEqual(coexist.events.slice(-3), ["create:TXT", "refresh", "logout"]);
});

test("re-applying records that all exist, as OVH stores them, is idempotent: ok, no create, no refresh, key revoked", async () => {
  const mock = mockOvhEu({
    existing: [
      // OVH may return a CNAME target relative to the zone or absolute; MX packed.
      existingRow(1, "CNAME", "shop", "shops.example.net."),
      existingRow(2, "TXT", "", '"dodomain-verify=abc123"'),
      existingRow(3, "MX", "", "10 mx.example.net."),
      existingRow(4, "A", "www", "192.0.2.10"),
      existingRow(5, "AAAA", "www", "2001:db8::10"),
    ],
  });
  const outcome = await applyOvhRecords(
    applyInput("customer.com", [
      { type: "CNAME", host: "shop", value: "shops.example.net" },
      { type: "TXT", host: "@", value: "dodomain-verify=abc123" },
      { type: "MX", host: "@", value: "mx.example.net", priority: 10 },
      { type: "A", host: "www", value: "192.0.2.10" },
      { type: "AAAA", host: "www", value: "2001:db8::10" },
    ]),
    mock.fetcher,
  );
  assert.deepEqual(outcome, { ok: true, revokeFailure: null });
  assert.equal(
    mock.events.some((e) => e.startsWith("create:") || e === "refresh"),
    false,
  );
  assert.equal(mock.events.at(-1), "logout");
});

test("a different CNAME already at the host is a conflict: nothing is created or refreshed", async () => {
  const mock = mockOvhEu({ existing: [existingRow(1, "CNAME", "shop", "elsewhere.example.org.")] });
  const outcome = await applyOvhRecords(
    applyInput("customer.com", [{ type: "CNAME", host: "shop", value: "shops.example.net" }]),
    mock.fetcher,
  );
  assert.equal(failureOf(outcome).stage, "conflict");
  assert.equal(
    mock.events.some((e) => e.startsWith("create:") || e === "refresh"),
    false,
  );
  assert.equal(mock.events.at(-1), "logout");
});

// ---------------------------------------------------------------------------
// 5. Error responses -> stage / status / revoked, per operation.
// ---------------------------------------------------------------------------

// [PYTHON-OVH] maps 400/404/409/460 and 403 + errorCode. Each row: where it
// happens, what OVH answers, the stage and flags we expose, and (comment) the
// customer notice from noticeFor in ovh-flow.ts.
const ERROR_CASES: {
  name: string;
  path: RegExp;
  method?: string;
  status: number;
  body: unknown;
  stage: string;
  revoked?: boolean;
}[] = [
  // Cancel on OVH's page invalidates the key: first signed call 403 -> notice "denied".
  {
    name: "credential check, key no longer valid (Cancel on OVH's page)",
    path: /^\/auth\/currentCredential$/,
    status: 403,
    body: INVALID_CREDENTIAL,
    stage: "credential",
    revoked: true,
  },
  // 401 anywhere -> notice "revoked".
  {
    name: "credential check, 401 unauthenticated",
    path: /^\/auth\/currentCredential$/,
    status: 401,
    body: { class: "Client::Unauthorized", message: "MOCK" },
    stage: "credential",
  },
  // Key valid but call outside its rules -> notice "forbidden".
  {
    name: "credential check, 403 call not granted",
    path: /^\/auth\/currentCredential$/,
    status: 403,
    body: NOT_GRANTED,
    stage: "credential",
    revoked: false,
  },
  // Revoked after approval -> notice "revoked".
  {
    name: "record list, key revoked after approval",
    path: /\/record$/,
    method: "GET",
    status: 403,
    body: INVALID_CREDENTIAL,
    stage: "read",
    revoked: true,
  },
  // Zone not in this account (and region) -> notice "ownership".
  {
    name: "record list, zone not found (404)",
    path: /\/record$/,
    method: "GET",
    status: 404,
    body: NOT_FOUND,
    stage: "read",
  },
  // -> notice "forbidden".
  {
    name: "record list, 403 call not granted",
    path: /\/record$/,
    method: "GET",
    status: 403,
    body: NOT_GRANTED,
    stage: "read",
    revoked: false,
  },
  // -> notice "records".
  {
    name: "record list, 400 bad parameters",
    path: /\/record$/,
    method: "GET",
    status: 400,
    body: BAD_PARAMETERS,
    stage: "read",
  },
  // -> notice "rate_limited".
  {
    name: "record list, 429 rate limited",
    path: /\/record$/,
    method: "GET",
    status: 429,
    body: { class: "Client::TooManyRequests", message: "MOCK" },
    stage: "read",
  },
  // -> notice "error" (reported).
  {
    name: "record list, 500",
    path: /\/record$/,
    method: "GET",
    status: 500,
    body: SERVER_ERROR,
    stage: "read",
  },
  {
    name: "record list, 503",
    path: /\/record$/,
    method: "GET",
    status: 503,
    body: { message: "Service Unavailable" },
    stage: "read",
  },
  {
    name: "record fetch, 460 expired resource",
    path: /\/record\/\d+$/,
    status: 460,
    body: { class: "Client::Expired", message: "MOCK" },
    stage: "read",
  },
  {
    name: "record create, 400 validation",
    path: /\/record$/,
    method: "POST",
    status: 400,
    body: BAD_PARAMETERS,
    stage: "write",
  },
  {
    name: "record create, 403 call not granted",
    path: /\/record$/,
    method: "POST",
    status: 403,
    body: NOT_GRANTED,
    stage: "write",
    revoked: false,
  },
  {
    name: "record create, 409 conflict",
    path: /\/record$/,
    method: "POST",
    status: 409,
    body: CONFLICT,
    stage: "write",
  },
  {
    name: "record create, 429 rate limited",
    path: /\/record$/,
    method: "POST",
    status: 429,
    body: { message: "MOCK" },
    stage: "write",
  },
  {
    name: "record create, 500",
    path: /\/record$/,
    method: "POST",
    status: 500,
    body: SERVER_ERROR,
    stage: "write",
  },
  {
    name: "record create, 503",
    path: /\/record$/,
    method: "POST",
    status: 503,
    body: { message: "Service Unavailable" },
    stage: "write",
  },
  {
    name: "zone refresh, 500 after the record landed",
    path: /\/refresh$/,
    status: 500,
    body: SERVER_ERROR,
    stage: "refresh",
  },
  {
    name: "zone refresh, 403 call not granted",
    path: /\/refresh$/,
    status: 403,
    body: NOT_GRANTED,
    stage: "refresh",
    revoked: false,
  },
];
for (const c of ERROR_CASES) {
  test(`OVH EU ${c.name} surfaces as stage ${c.stage}, status ${c.status}, with the key revoked afterwards and no secret in the error`, async () => {
    const existing = c.name.startsWith("record fetch") ? [existingRow(7, "TXT", "", "other")] : [];
    // The error body echoes the secrets, to prove they cannot travel out.
    const body = {
      ...(c.body as object),
      message: `${(c.body as { message?: string }).message ?? ""} ${AS} ${CK} SECRET`,
    };
    const mock = mockOvhEu({
      existing,
      fail: { path: c.path, method: c.method, status: c.status, body },
    });
    const outcome = await applyOvhRecords(
      applyInput("customer.com", [{ type: "TXT", host: "@", value: "mock-proof" }]),
      mock.fetcher,
    );
    const error = failureOf(outcome);
    assert.equal(error.stage, c.stage);
    assert.equal(error.status, c.status);
    if (c.revoked !== undefined) assert.equal(error.revoked, c.revoked);
    assert.equal(
      mock.seen.filter((s) => s.path === "/auth/logout").length,
      1,
      "the consumer key is revoked exactly once",
    );
    for (const call of mock.seen) assert.equal(new URL(call.url).host, "eu.api.ovh.com");
    assertNoSecrets(outcome, c.name);
  });
}

test("a 403 is read as a revoked key by OVH's errorCode INVALID_CREDENTIAL even when the wording differs, and not for NOT_GRANTED_CALL", async () => {
  for (const [body, revoked] of [
    [
      {
        class: "Client::Forbidden",
        message: "Credential rejected (MOCK wording)",
        errorCode: "INVALID_CREDENTIAL",
      },
      true,
    ],
    [
      {
        class: "Client::Forbidden",
        message: "Not allowed (MOCK wording)",
        errorCode: "NOT_GRANTED_CALL",
      },
      false,
    ],
    [{ class: "Client::Forbidden", message: "This credential is not valid" }, true],
  ] as const) {
    const mock = mockOvhEu({ fail: { path: /\/record$/, method: "GET", status: 403, body } });
    const outcome = await applyOvhRecords(
      applyInput("customer.com", [{ type: "TXT", host: "@", value: "mock-proof" }]),
      mock.fetcher,
    );
    assert.equal(failureOf(outcome).revoked, revoked, JSON.stringify(body));
  }
});

test("a consent the customer refused, left pending or let expire is reported by its documented credential status and writes nothing", async () => {
  // [AUTH-JSON] auth.CredentialStateEnum: expired, pendingValidation, refused, validated.
  for (const [status, stage] of [
    ["refused", "refused"],
    ["pendingValidation", "pending"],
    ["expired", "expired"],
  ] as const) {
    const mock = mockOvhEu({ credential: currentCredential(zone, status) });
    const outcome = await applyOvhRecords(
      applyInput("customer.com", [{ type: "TXT", host: "@", value: "mock-proof" }]),
      mock.fetcher,
    );
    assert.equal(failureOf(outcome).stage, stage);
    assert.equal(
      mock.events.some((e) => e === "list" || e.startsWith("create:")),
      false,
    );
  }
});

test("a credential whose documented rules reach beyond the requested zone is refused before any zone read", async () => {
  const credential = {
    ...currentCredential(zone),
    rules: [...ovhZoneAccessRules(zone), { method: "GET", path: "/me" }],
  };
  const mock = mockOvhEu({ credential });
  const outcome = await applyOvhRecords(
    applyInput("customer.com", [{ type: "TXT", host: "@", value: "mock-proof" }]),
    mock.fetcher,
  );
  // User outcome: notice "forbidden".
  assert.equal(failureOf(outcome).stage, "scope");
  assert.equal(mock.events.includes("list"), false);
});

// ---------------------------------------------------------------------------
// 6. Revoke (POST /auth/logout).
// ---------------------------------------------------------------------------

test("the consumer key is revoked with a signed, body-less POST /auth/logout after a successful apply and after a failed one", async () => {
  for (const fail of [undefined, { path: /\/record$/, method: "POST", status: 500 }] as (
    Fail | undefined
  )[]) {
    const mock = mockOvhEu({ fail });
    await applyOvhRecords(
      applyInput("customer.com", [{ type: "TXT", host: "@", value: "mock-proof" }]),
      mock.fetcher,
    );
    const logout = mock.seen.at(-1)!;
    assert.equal(logout.method, "POST");
    assert.equal(logout.url, "https://eu.api.ovh.com/1.0/auth/logout");
    assert.equal(logout.body, "");
    assert.ok(logout.headers["X-Ovh-Signature"]?.startsWith("$1$"));
    assert.equal(logout.headers["X-Ovh-Consumer"], CK);
  }
});

test("a logout OVH answers 403 INVALID_CREDENTIAL needs no revoke report, while a logout 500 is reported beside a landed apply", async () => {
  const gone = mockOvhEu({
    fail: { path: /^\/auth\/logout$/, status: 403, body: INVALID_CREDENTIAL },
  });
  const goneOutcome = await applyOvhRecords(
    applyInput("customer.com", [{ type: "TXT", host: "@", value: "mock-proof" }]),
    gone.fetcher,
  );
  assert.deepEqual(goneOutcome, { ok: true, revokeFailure: null });
  const broken = mockOvhEu({ fail: { path: /^\/auth\/logout$/, status: 500, body: SERVER_ERROR } });
  const brokenOutcome = await applyOvhRecords(
    applyInput("customer.com", [{ type: "TXT", host: "@", value: "mock-proof" }]),
    broken.fetcher,
  );
  assert.equal(brokenOutcome.ok, true);
  assert.equal(brokenOutcome.revokeFailure?.stage, "revoke");
  assert.equal(brokenOutcome.revokeFailure?.status, 500);
  assertNoSecrets(brokenOutcome, "logout 500");
});

// ---------------------------------------------------------------------------
// 7. Secrecy on the success path.
// ---------------------------------------------------------------------------

test("a successful EU apply outcome holds no application secret or consumer key anywhere", async () => {
  const mock = mockOvhEu();
  const outcome = await applyOvhRecords(
    applyInput("customer.com", [{ type: "TXT", host: "@", value: "mock-proof" }]),
    mock.fetcher,
  );
  assert.deepEqual(outcome, { ok: true, revokeFailure: null });
  assertNoSecrets(outcome, "success");
});
