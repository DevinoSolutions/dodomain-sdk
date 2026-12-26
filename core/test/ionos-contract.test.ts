// IONOS DNS API CONTRACT test (T-27105), core half. This file drives OUR
// client (applyIonosRecords and its pure helpers) against the request and
// response shapes IONOS itself publishes, as opposed to ionos.test.ts, whose
// stateful mock was written by us. Every FIXTURE constant below is copied
// VERBATIM from IONOS's OpenAPI document "DNS API" 1.0.2:
//   https://developer.hosting.ionos.com/assets/kms-swagger-specs/dns.yaml
// (the page https://developer.hosting.ionos.com/docs/dns renders the same
// document), read on 2026-12-14. If a fixture is changed to make our code
// pass, the test has stopped being a contract test.
//
// What the document does NOT settle, and this file therefore does not claim:
//   - the 429 answer (the document lists no 429 on any endpoint; the module
//     reads the status alone, so the tests send a status-only body),
//   - the 403 on the zone and record endpoints (FORBIDDEN_REQUEST is a
//     published error example, but only the document's other endpoints list
//     403 responses; the module reads the status alone),
//   - how TXT and MX `content` is spelled (the examples show an A record and
//     a CAA rdata string only), so TXT is sent unquoted and MX carries
//     `prio` beside a bare exchange, as the record schema allows.
//
// Everything here is a MOCK: no request leaves the process.
import assert from "node:assert/strict";
import { test } from "node:test";

import {
  IONOS_API_ORIGIN,
  IonosError,
  applyIonosRecords,
  normalizeIonosZone,
  resolveIonosZone,
  type IonosApplyOutcome,
} from "../src/ionos.ts";
import type { SessionRecord } from "../src/records.ts";

// ── fixtures copied verbatim from the IONOS OpenAPI document ────────────────

/** `components.examples.zones` (GET /v1/zones 200). */
const DOC_ZONES = [
  {
    id: "11af3414-ebba-11e9-8df5-66fbe8a334b4",
    name: "test.com",
    type: "NATIVE",
  },
];

/** `components.examples.customer-zone` (GET /v1/zones/{zoneId} 200). */
const DOC_CUSTOMER_ZONE = {
  id: "11af3414-ebba-11e9-8df5-66fbe8a334b4",
  name: "example-zone.de",
  type: "NATIVE",
  records: [
    {
      id: "22af3414-abbe-9e11-5df5-66fbe8e334b4",
      name: "example-zone.de",
      rootName: "example-zone.de",
      type: "A",
      content: "1.1.1.1",
      changeDate: "2019-12-09T13:04:25.772Z",
      ttl: 3600,
      prio: 0,
      disabled: false,
    },
  ],
};

/** `components.examples.record-list` (the request body of POST .../records). */
const DOC_RECORD_LIST = [
  {
    name: "example-zone.de",
    type: "A",
    content: "1.2.3.4",
    ttl: 3600,
    prio: 0,
    disabled: false,
  },
];

/** `components.examples.record-list-created` (POST .../records 201). Note the
 * document's own `changeDate` is not a valid date ("2022-23-03T..."): the
 * client must not parse it. */
const DOC_RECORD_LIST_CREATED = [
  {
    id: "22af3414-abbe-9e11-5df5-66fbe8e334b4",
    name: "example-zone.de",
    rootName: "example-zone.de",
    type: "A",
    content: "1.2.3.4",
    changeDate: "2022-23-03T13:04:25.772Z",
    ttl: 3600,
    prio: 0,
    disabled: false,
  },
];

/** The `record` schema's properties (components.schemas.record): the only
 * keys a create body may carry. */
const DOC_RECORD_SCHEMA_KEYS = ["name", "type", "content", "ttl", "prio", "disabled"];
/** `components.schemas.recordTypes`. */
const DOC_RECORD_TYPES = [
  "A",
  "AAAA",
  "CNAME",
  "MX",
  "NS",
  "SOA",
  "SRV",
  "TXT",
  "CAA",
  "TLSA",
  "SMIMEA",
  "SSHFP",
  "DS",
  "HTTPS",
  "SVCB",
  "CERT",
  "URI",
  "RP",
  "LOC",
  "OPENPGPKEY",
];

/** `components.examples.unauthorized-error` (401 on every endpoint). */
const DOC_ERROR_UNAUTHORIZED = [
  { code: "UNAUTHORIZED", message: "The customer is not authorized to do this operation." },
];
/** `components.examples.forbidden-error`. */
const DOC_ERROR_FORBIDDEN = [{ code: "FORBIDDEN_REQUEST", message: "Request not allowed." }];
/** `components.examples.bad-request-invalid-domain-name-error`. */
const DOC_ERROR_INVALID_DOMAIN = [
  {
    code: "INVALID_DOMAIN_NAME",
    message: "Domain is missing/invalid or its tld is not supported yet.",
  },
];
/** `components.examples.bad-request-invalid-record-error`. */
const DOC_ERROR_INVALID_RECORD = [
  {
    code: "INVALID_RECORD",
    message: "Record is invalid.",
    parameters: { requiredFields: ["type"] },
  },
];
/** `components.examples.records-limit-exceeded-error` (422). */
const DOC_ERROR_RECORDS_LIMIT = [
  {
    code: "RECORDS_LIMIT_EXCEEDED",
    message: "Maximum limit of DNS records reached.",
    parameters: { limit: 10000 },
  },
];
/** `components.examples.internal-server-error` (500). */
const DOC_ERROR_INTERNAL = [{ code: "INTERNAL_SERVER_ERROR" }];
/** `components.examples.record-not-found-error` (404 on GET .../records/{id}). */
const DOC_ERROR_RECORD_NOT_FOUND = [
  { code: "RECORD_NOT_FOUND", message: "Record does not exist." },
];

// ── the contract mock ───────────────────────────────────────────────────────

/** MOCK credential in the documented `<publicprefix>.<secret>` form. Never a real key. */
const MOCK_KEY = "0123456789abcdef0123456789abcdef.mock-secret_value-for-tests-only";
const credentials = { key: MOCK_KEY };
const ZONE_ID = DOC_ZONES[0]!.id;
const ZONE_NAME = DOC_ZONES[0]!.name; // "test.com", the document's own zone name
const DOMAIN = "test.com";
const inAnHour = () => new Date(Date.now() + 3_600_000);

interface DocRecord {
  id: string;
  name: string;
  rootName: string;
  type: string;
  content: string;
  changeDate: string;
  ttl: number;
  prio: number;
  disabled: boolean;
}
interface Call {
  method: string;
  url: URL;
  headers: Record<string, string>;
  body: unknown;
}

/** A record-response in the documented shape, taken from the document's own
 * `record-response` example with the given fields replaced. */
function docRecord(over: Partial<DocRecord> & Pick<DocRecord, "name" | "type" | "content">) {
  return { ...DOC_RECORD_LIST_CREATED[0]!, rootName: ZONE_NAME, ...over } as DocRecord;
}

function reply(status: number, body: unknown): Response {
  return Response.json(body, { status });
}

/**
 * MOCK of the IONOS DNS API as the OpenAPI document describes it: the zone
 * list is the document's `zones` example, the zone read answers a
 * `customer-zone` whose records are `record-response`s, and POST .../records
 * validates its body against the document's `record` schema before it
 * answers 201 with `record-response`s.
 */
function mockIonos(
  initial: DocRecord[] = [],
  options: { override?: (call: Call, n: number) => Response | undefined } = {},
) {
  const state: DocRecord[] = [...initial];
  const calls: Call[] = [];
  let seq = 0;
  const fetcher = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : input.toString());
    const method = init?.method ?? "GET";
    const headers = { ...(init?.headers as Record<string, string>) };
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
    const call: Call = { method, url, headers, body };
    calls.push(call);
    const overridden = options.override?.(call, calls.length);
    if (overridden) return overridden;
    if (headers["X-API-Key"] !== MOCK_KEY) return reply(401, DOC_ERROR_UNAUTHORIZED);
    if (method === "GET" && url.pathname === "/dns/v1/zones") return reply(200, DOC_ZONES);
    if (method === "GET" && url.pathname === `/dns/v1/zones/${ZONE_ID}`)
      return reply(200, { ...DOC_CUSTOMER_ZONE, name: ZONE_NAME, records: state });
    if (method === "POST" && url.pathname === `/dns/v1/zones/${ZONE_ID}/records`) {
      assert.ok(Array.isArray(body), "the documented request body is an array of `record`");
      const created = (body as Array<Record<string, unknown>>).map((sent) => {
        for (const key of Object.keys(sent))
          assert.ok(DOC_RECORD_SCHEMA_KEYS.includes(key), `${key} is not in the record schema`);
        assert.equal(typeof sent.name, "string");
        assert.ok(DOC_RECORD_TYPES.includes(sent.type as string), `${String(sent.type)} unknown`);
        assert.equal(typeof sent.content, "string");
        if ("ttl" in sent) assert.ok(Number.isInteger(sent.ttl));
        if ("prio" in sent) assert.ok(Number.isInteger(sent.prio));
        return docRecord({
          id: `22af3414-abbe-9e11-5df5-66fbe8e334${String(++seq).padStart(2, "0")}`,
          name: sent.name as string,
          type: sent.type as string,
          content: sent.content as string,
          ...(typeof sent.ttl === "number" ? { ttl: sent.ttl } : {}),
          ...(typeof sent.prio === "number" ? { prio: sent.prio } : {}),
        });
      });
      state.push(...created);
      return reply(201, created);
    }
    // DELETE /v1/zones/{zoneId}/records/{recordId}: 200 with no documented
    // body, or 404 with `record-not-found-error`.
    const one = new RegExp(`^/dns/v1/zones/${ZONE_ID}/records/([^/]+)$`).exec(url.pathname);
    if (method === "DELETE" && one) {
      const at = state.findIndex((record) => record.id === decodeURIComponent(one[1]!));
      if (at < 0) return reply(404, DOC_ERROR_RECORD_NOT_FOUND);
      state.splice(at, 1);
      return new Response(null, { status: 200 });
    }
    return reply(404, DOC_ERROR_RECORD_NOT_FOUND);
  }) as typeof fetch;
  return { fetcher, state, calls };
}

const writesOf = (calls: Call[]) => calls.filter((call) => call.method !== "GET");

function apply(
  records: SessionRecord[],
  fetcher: typeof fetch,
  domain = DOMAIN,
): Promise<IonosApplyOutcome> {
  return applyIonosRecords({ credentials, domain, records, expiresAt: inAnHour() }, fetcher);
}

function failure(outcome: IonosApplyOutcome): IonosError {
  assert.equal(outcome.ok, false, "the apply was expected to fail");
  assert.ok(!outcome.ok);
  return outcome.error;
}

/** Everything an outcome could leak: message, stack, own properties, String(),
 * JSON of the whole outcome. None may carry the key or any provider text. */
function assertNoLeak(outcome: IonosApplyOutcome, ...forbidden: string[]) {
  const dump = [
    JSON.stringify(outcome),
    outcome.ok ? "" : outcome.error.message,
    outcome.ok ? "" : String(outcome.error),
    outcome.ok ? "" : JSON.stringify(Object.getOwnPropertyNames(outcome.error)),
    outcome.ok ? "" : JSON.stringify(Object.fromEntries(Object.entries(outcome.error))),
  ].join("\n");
  for (const secret of [MOCK_KEY, MOCK_KEY.split(".")[1]!, ...forbidden].filter(Boolean))
    assert.equal(dump.includes(secret), false, `outcome leaks ${secret.slice(0, 12)}`);
}

const txt = (host: string, value: string, extra: Partial<SessionRecord> = {}) =>
  ({ type: "TXT", host, value, ...extra }) as SessionRecord;

// ── 1. the published fixtures are readable by our parsers ───────────────────

test("the documented zones example resolves a domain to its zone id and name", () => {
  assert.deepEqual(resolveIonosZone("test.com", DOC_ZONES), { id: ZONE_ID, name: "test.com" });
});

test("the documented customer-zone example reads as one enabled apex A record", () => {
  assert.deepEqual(normalizeIonosZone(DOC_CUSTOMER_ZONE.records, "example-zone.de"), [
    { name: "@", type: "A", answer: "1.1.1.1", disabled: false },
  ]);
});

test("a documented record-response with an invalid changeDate is still readable", () => {
  // The document's own created-record example carries "2022-23-03T..." (month 23).
  assert.deepEqual(normalizeIonosZone(DOC_RECORD_LIST_CREATED, "example-zone.de"), [
    { name: "@", type: "A", answer: "1.2.3.4", disabled: false },
  ]);
});

test("the documented SLAVE zone type is refused as ownership because IONOS does not edit it", () => {
  // `components.schemas.zoneTypes` enum: [NATIVE, SLAVE].
  assert.throws(
    () => resolveIonosZone("test.com", [{ ...DOC_ZONES[0]!, type: "SLAVE" }]),
    (error: unknown) => error instanceof IonosError && error.stage === "ownership",
  );
});

// ── 2. key validation: where the key goes and in which form ─────────────────

test("the key is sent only as the documented X-API-Key header to api.hosting.ionos.com", async () => {
  const { fetcher, calls } = mockIonos();
  const outcome = await apply([txt("@", "dodomain-verify=abc")], fetcher);
  assert.deepEqual(outcome, { ok: true, written: 1 });
  assert.ok(calls.length >= 3);
  for (const call of calls) {
    assert.equal(call.url.origin, IONOS_API_ORIGIN);
    assert.equal(call.url.origin, "https://api.hosting.ionos.com");
    assert.equal(call.url.pathname.startsWith("/dns/v1/zones"), true);
    assert.equal(call.headers["X-API-Key"], MOCK_KEY);
    assert.equal(call.headers.Authorization, undefined, "IONOS takes no Authorization header");
    // The key is nowhere else: not in the URL, not in a body.
    assert.equal(call.url.toString().includes(MOCK_KEY), false);
    assert.equal(JSON.stringify(call.body ?? null).includes(MOCK_KEY), false);
  }
});

test("the documented 401 UNAUTHORIZED answer on the zone list is the credentials stage", async () => {
  // user outcome: key_refused (retryable, nothing written).
  const { fetcher, calls } = mockIonos([], { override: () => reply(401, DOC_ERROR_UNAUTHORIZED) });
  const outcome = await apply([txt("@", "dodomain-verify=abc")], fetcher);
  assert.equal(failure(outcome).stage, "credentials");
  assert.equal(failure(outcome).status, 401);
  assert.equal(writesOf(calls).length, 0);
  assertNoLeak(outcome, "not authorized");
});

test("a key IONOS rejects on the very first call never reaches a second request", async () => {
  const { fetcher, calls } = mockIonos([], { override: () => reply(401, DOC_ERROR_UNAUTHORIZED) });
  await apply([txt("@", "dodomain-verify=abc")], fetcher);
  assert.equal(calls.length, 1);
  assert.equal(calls[0]!.url.pathname, "/dns/v1/zones");
});

// ── 3. zone lookup: apex session and subdomain session ──────────────────────

test("an apex session lists the zones, reads the matching zone by id and writes under that id", async () => {
  const { fetcher, calls } = mockIonos();
  await apply([txt("@", "dodomain-verify=abc")], fetcher);
  assert.deepEqual(
    calls.map((call) => `${call.method} ${call.url.pathname}`),
    ["GET /dns/v1/zones", `GET /dns/v1/zones/${ZONE_ID}`, `POST /dns/v1/zones/${ZONE_ID}/records`],
  );
});

test("a subdomain session lands in its parent zone and writes the full subdomain name", async () => {
  const { fetcher, calls } = mockIonos();
  const outcome = await apply(
    [{ type: "CNAME", host: "@", value: "cname.vercel-dns.com." }],
    fetcher,
    "shop.eu.test.com",
  );
  assert.deepEqual(outcome, { ok: true, written: 1 });
  assert.deepEqual(
    writesOf(calls).map((call) => call.body),
    [[{ name: "shop.eu.test.com", type: "CNAME", content: "cname.vercel-dns.com" }]],
  );
});

test("a domain the key's zone list does not hold is the ownership stage with no zone read", async () => {
  // user outcome: not_in_account (retryable).
  const { fetcher, calls } = mockIonos();
  const outcome = await apply([txt("@", "x")], fetcher, "elsewhere.org");
  assert.equal(failure(outcome).stage, "ownership");
  assert.equal(calls.length, 1);
});

test("a zone that vanishes between the list and the read is ownership on a documented 404", async () => {
  const { fetcher } = mockIonos([], {
    override: (call) =>
      call.url.pathname === `/dns/v1/zones/${ZONE_ID}`
        ? reply(404, DOC_ERROR_RECORD_NOT_FOUND)
        : undefined,
  });
  const outcome = await apply([txt("@", "x")], fetcher);
  assert.equal(failure(outcome).stage, "ownership");
  assert.equal(failure(outcome).status, 404);
});

// ── 4. creates: every writable type with the documented body ────────────────

test("a TXT, CNAME, A, AAAA and MX are each created with the documented record body", async () => {
  const { fetcher, calls } = mockIonos();
  const outcome = await apply(
    [
      txt("@", "dodomain-verify=abc"),
      { type: "CNAME", host: "app", value: "target.example.net." },
      { type: "A", host: "@", value: "192.0.2.10" },
      { type: "AAAA", host: "www", value: "2001:db8::1" },
      { type: "MX", host: "mail", value: "mx.example.net.", priority: 10 },
    ],
    fetcher,
  );
  assert.deepEqual(outcome, { ok: true, written: 5 });
  assert.deepEqual(
    writesOf(calls).map((call) => [call.method, call.url.pathname, call.body]),
    [
      [
        "POST",
        `/dns/v1/zones/${ZONE_ID}/records`,
        [{ name: "test.com", type: "TXT", content: "dodomain-verify=abc" }],
      ],
      [
        "POST",
        `/dns/v1/zones/${ZONE_ID}/records`,
        [{ name: "app.test.com", type: "CNAME", content: "target.example.net" }],
      ],
      [
        "POST",
        `/dns/v1/zones/${ZONE_ID}/records`,
        [{ name: "test.com", type: "A", content: "192.0.2.10" }],
      ],
      [
        "POST",
        `/dns/v1/zones/${ZONE_ID}/records`,
        [{ name: "www.test.com", type: "AAAA", content: "2001:db8::1" }],
      ],
      [
        "POST",
        `/dns/v1/zones/${ZONE_ID}/records`,
        [{ name: "mail.test.com", type: "MX", content: "mx.example.net", prio: 10 }],
      ],
    ],
  );
});

test("a requested TTL is sent as the documented integer ttl and none is invented otherwise", async () => {
  const { fetcher, calls } = mockIonos();
  await apply([txt("a", "one", { ttl: 3600 }), txt("b", "two")], fetcher);
  assert.deepEqual(
    writesOf(calls).map((call) => call.body),
    [
      [{ name: "a.test.com", type: "TXT", content: "one", ttl: 3600 }],
      [{ name: "b.test.com", type: "TXT", content: "two" }],
    ],
  );
});

test("the documented request example has the same key set our create bodies draw from", () => {
  // DOC_RECORD_LIST is the document's `record-list` request example: the keys
  // our bodies use (name, type, content, ttl, prio) are all among its keys.
  const documented = Object.keys(DOC_RECORD_LIST[0]!);
  for (const key of ["name", "type", "content", "ttl", "prio"])
    assert.ok(documented.includes(key), key);
});

test("types the provider row does not claim writable (SRV, CAA) are refused before any request", async () => {
  const { fetcher, calls } = mockIonos();
  for (const record of [
    {
      type: "SRV",
      host: "_sip._tcp",
      value: "sip.example.net",
      priority: 1,
      weight: 1,
      port: 5060,
    },
    { type: "CAA", host: "@", value: "letsencrypt.org", flags: 0, tag: "issue" },
  ] as SessionRecord[]) {
    const outcome = await apply([record], fetcher);
    assert.equal(failure(outcome).stage, "records");
  }
  assert.equal(calls.length, 0);
});

// ── 5. email records: SPF, DMARC, DKIM ──────────────────────────────────────

test("an apex SPF already in the zone is a conflict: it is never merged or replaced", async () => {
  // PINNED behaviour: IONOS is create-only, so a second SPF is refused, and the
  // existing record keeps its value. user outcome: conflict (terminal, guided setup).
  const existing = docRecord({
    name: "test.com",
    type: "TXT",
    content: "v=spf1 include:_spf.ionos.com ~all",
  });
  const { fetcher, calls, state } = mockIonos([existing]);
  const outcome = await apply([txt("@", "v=spf1 include:amazonses.com ~all")], fetcher);
  assert.equal(failure(outcome).stage, "conflict");
  assert.equal(writesOf(calls).length, 0);
  assert.deepEqual(state, [existing]);
});

test("a DMARC TXT is created at _dmarc beside an unrelated TXT at the apex", async () => {
  const { fetcher, calls } = mockIonos([
    docRecord({ name: "test.com", type: "TXT", content: "google-site-verification=abc" }),
  ]);
  const outcome = await apply([txt("_dmarc", "v=DMARC1; p=none")], fetcher);
  assert.deepEqual(outcome, { ok: true, written: 1 });
  assert.deepEqual(writesOf(calls)[0]!.body, [
    { name: "_dmarc.test.com", type: "TXT", content: "v=DMARC1; p=none" },
  ]);
});

test("a different DMARC already at _dmarc is a conflict and nothing is written", async () => {
  const { fetcher, calls } = mockIonos([
    docRecord({ name: "_dmarc.test.com", type: "TXT", content: "v=DMARC1; p=reject" }),
  ]);
  const outcome = await apply([txt("_dmarc", "v=DMARC1; p=none")], fetcher);
  assert.equal(failure(outcome).stage, "conflict");
  assert.equal(writesOf(calls).length, 0);
});

test("DKIM is created as three CNAMEs with the target's trailing dot stripped", async () => {
  const { fetcher, calls } = mockIonos();
  const outcome = await apply(
    ["abc1", "abc2", "abc3"].map((k) => ({
      type: "CNAME" as const,
      host: `${k}._domainkey`,
      value: `${k}.dkim.amazonses.com.`,
    })),
    fetcher,
  );
  assert.deepEqual(outcome, { ok: true, written: 3 });
  assert.deepEqual(
    writesOf(calls).map((call) => call.body),
    [
      [{ name: "abc1._domainkey.test.com", type: "CNAME", content: "abc1.dkim.amazonses.com" }],
      [{ name: "abc2._domainkey.test.com", type: "CNAME", content: "abc2.dkim.amazonses.com" }],
      [{ name: "abc3._domainkey.test.com", type: "CNAME", content: "abc3.dkim.amazonses.com" }],
    ],
  );
});

test("DKIM published as a TXT public key is created unquoted at the selector name", async () => {
  const key = "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC";
  const { fetcher, calls } = mockIonos();
  const outcome = await apply([txt("sel1._domainkey", key)], fetcher);
  assert.deepEqual(outcome, { ok: true, written: 1 });
  assert.deepEqual(writesOf(calls)[0]!.body, [
    { name: "sel1._domainkey.test.com", type: "TXT", content: key },
  ]);
});

// ── 6. idempotence and conflicts ────────────────────────────────────────────

test("re-applying a set that is already in the documented zone shape sends no write", async () => {
  const records: SessionRecord[] = [
    txt("@", "dodomain-verify=abc"),
    { type: "CNAME", host: "app", value: "target.example.net." },
    { type: "MX", host: "mail", value: "mx.example.net.", priority: 10 },
  ];
  const { fetcher, calls } = mockIonos();
  assert.deepEqual(await apply(records, fetcher), { ok: true, written: 3 });
  const before = calls.length;
  assert.deepEqual(await apply(records, fetcher), { ok: true, written: 0 });
  assert.equal(writesOf(calls.slice(before)).length, 0);
});

test("a different CNAME already at the host is a conflict and the zone is left as it was", async () => {
  const existing = docRecord({ name: "app.test.com", type: "CNAME", content: "old.example.org" });
  const { fetcher, calls, state } = mockIonos([existing]);
  const outcome = await apply(
    [{ type: "CNAME", host: "app", value: "target.example.net." }],
    fetcher,
  );
  assert.equal(failure(outcome).stage, "conflict");
  assert.equal(writesOf(calls).length, 0);
  assert.deepEqual(state, [existing]);
});

// ── 7. documented error bodies by status ────────────────────────────────────

const ZONE_PATH = `/dns/v1/zones/${ZONE_ID}`;

/** Fails POST .../records with this answer from the nth write on (1-based). */
function failingWrites(status: number, body: unknown, fromWrite = 1) {
  let writes = 0;
  return (call: Call) => {
    if (call.method !== "POST") return undefined;
    writes += 1;
    return writes >= fromWrite ? reply(status, body) : undefined;
  };
}

for (const [status, body, stage, outcomeName] of [
  [400, DOC_ERROR_INVALID_RECORD, "write", "error"],
  [400, DOC_ERROR_INVALID_DOMAIN, "write", "error"],
  [403, DOC_ERROR_FORBIDDEN, "scope", "scope_missing"],
  [422, DOC_ERROR_RECORDS_LIMIT, "write", "error"],
  [
    429,
    [{ code: "TOO_MANY_REQUESTS", message: "MOCK: the document lists no 429 body" }],
    "rate_limited",
    "rate_limited",
  ],
  [500, DOC_ERROR_INTERNAL, "write", "error"],
  [502, [], "write", "error"],
  [503, [], "write", "error"],
] as const) {
  test(`a documented ${status} on the first create is the ${stage} stage (user outcome ${outcomeName}) with nothing landed`, async () => {
    const { fetcher, state } = mockIonos([], { override: failingWrites(status, body) });
    const outcome = await apply([txt("@", "dodomain-verify=abc")], fetcher);
    assert.equal(failure(outcome).stage, stage);
    assert.equal(failure(outcome).status, status);
    assert.equal(state.length, 0);
    assertNoLeak(outcome, JSON.stringify(body).slice(2, 30));
  });
}

for (const [status, body, stage, outcomeName] of [
  [401, DOC_ERROR_UNAUTHORIZED, "credentials", "key_refused"],
  [403, DOC_ERROR_FORBIDDEN, "scope", "scope_missing"],
  [429, [], "rate_limited", "rate_limited"],
  [500, DOC_ERROR_INTERNAL, "read", "retry"],
  [502, [], "read", "retry"],
  [503, [], "read", "retry"],
] as const) {
  test(`a ${status} on the zone list is the ${stage} stage (user outcome ${outcomeName}) and no write is attempted`, async () => {
    const { fetcher, calls } = mockIonos([], {
      override: (call) => (call.url.pathname === "/dns/v1/zones" ? reply(status, body) : undefined),
    });
    const outcome = await apply([txt("@", "x")], fetcher);
    assert.equal(failure(outcome).stage, stage);
    assert.equal(writesOf(calls).length, 0);
  });
}

for (const [status, body, stage] of [
  [401, DOC_ERROR_UNAUTHORIZED, "credentials"],
  [403, DOC_ERROR_FORBIDDEN, "scope"],
  [429, [], "rate_limited"],
  [500, DOC_ERROR_INTERNAL, "write"],
  [502, [], "write"],
  [503, [], "write"],
] as const) {
  test(`a ${status} on the second create after one landed deletes the first by its documented id and answers ${stage}`, async () => {
    // user outcome: as if the second create had been the first, because the
    // documented DELETE removed the one that landed.
    const { fetcher, state, calls } = mockIonos([], { override: failingWrites(status, body, 2) });
    const outcome = await apply([txt("a", "one"), txt("b", "two")], fetcher);
    assert.equal(failure(outcome).stage, stage);
    assert.equal(failure(outcome).status, status);
    assert.ok(!outcome.ok);
    assert.deepEqual(outcome.landed, []);
    assert.deepEqual(
      calls.filter((call) => call.method === "DELETE").map((call) => call.url.pathname),
      [`${ZONE_PATH}/records/22af3414-abbe-9e11-5df5-66fbe8e33401`],
    );
    assert.equal(state.length, 0, "the first record was removed again");
  });
}

test("a documented 500 on the rollback delete leaves the terminal write stage and names the record left", async () => {
  const failSecond = failingWrites(422, DOC_ERROR_RECORDS_LIMIT, 2);
  const { fetcher, state } = mockIonos([], {
    override: (call) =>
      call.method === "DELETE" ? reply(500, DOC_ERROR_INTERNAL) : failSecond(call),
  });
  const outcome = await apply([txt("a", "one"), txt("b", "two")], fetcher);
  assert.equal(failure(outcome).stage, "write");
  assert.ok(!outcome.ok);
  assert.deepEqual(outcome.landed, [0]);
  assert.equal(state.length, 1, "the first record is still in the zone");
  assertNoLeak(outcome, "INTERNAL_SERVER_ERROR", "RECORDS_LIMIT_EXCEEDED");
});

test("a documented zone read answering the wrong shape is the unreadable stage", async () => {
  const { fetcher } = mockIonos([], {
    override: (call) =>
      call.url.pathname === ZONE_PATH ? reply(200, { id: ZONE_ID, name: ZONE_NAME }) : undefined,
  });
  assert.equal(failure(await apply([txt("@", "x")], fetcher)).stage, "unreadable");
});

// ── 8. the key never appears in any error ───────────────────────────────────

test("an error body that echoes the key and a transport error that names it leak nothing", async () => {
  const echo = [{ code: "UNAUTHORIZED", message: `bad key ${MOCK_KEY}` }];
  for (const status of [401, 403, 429, 500]) {
    const first = await apply(
      [txt("@", "x")],
      mockIonos([], { override: () => reply(status, echo) }).fetcher,
    );
    assertNoLeak(first, "bad key");
    const second = await apply(
      [txt("@", "x")],
      mockIonos([], { override: failingWrites(status, echo) }).fetcher,
    );
    assertNoLeak(second, "bad key");
  }
  const transport = (async () => {
    throw new Error(`connect ECONNRESET while sending X-API-Key ${MOCK_KEY}`);
  }) as unknown as typeof fetch;
  const outcome = await apply([txt("@", "x")], transport);
  assert.equal(failure(outcome).stage, "read");
  assertNoLeak(outcome, "ECONNRESET");
});

test("an apply that succeeds returns only a count and no provider text or key", async () => {
  const outcome = await apply([txt("@", "x")], mockIonos().fetcher);
  assert.deepEqual(outcome, { ok: true, written: 1 });
  assertNoLeak(outcome);
});
