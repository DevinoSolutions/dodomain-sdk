// Infomaniak DNS API CONTRACT test (T-26867), core half. This file drives OUR
// client (applyInfomaniakRecords and its pure helpers) against the request and
// response shapes Infomaniak itself publishes, as opposed to
// infomaniak.test.ts, whose stateful mock was written by us. Every FIXTURE
// constant below is copied VERBATIM from Infomaniak's API reference, read on
// 2026-12-14 (the page's embedded OpenAPI data, `x-payload` fields):
//   - POST https://developer.infomaniak.com/docs/api/post/2/zones/{zone}/records
//     ("Store dns record", scope dns:write, bearerAuth, error codes per status)
//   - GET  https://developer.infomaniak.com/docs/api/get/2/zones/{zone}/records
//     ("List dns records", scope dns:read, paging envelope)
//   - https://developer.infomaniak.com/docs/api (the endpoint index)
// If a fixture is changed to make our code pass, the test has stopped being a
// contract test.
//
// What the reference does NOT settle, and this file therefore does not claim:
//   - the spelling of MX, TXT and CNAME `target`: the reference's example
//     values are generated placeholders (its POST example is
//     `{ "target": "1.2.3.4", "ttl": "3600", "type": "MX" }`), so those
//     spellings are pinned here only as OUR documented choice (TODO(scope) in
//     infomaniak.ts),
//   - 403 and 429: neither status is listed on these two endpoints (they list
//     200/400/401/404/500 and 200/401/404). The tests send status-only MOCK
//     answers and assert the module's status-based reading,
//   - the apex spelling a zone GET returns (the create's `source` pattern
//     accepts "." for the apex; the GET example shows only a relative name).
//
// DOCUMENTED FINDING pinned below: the create body's `ttl` is `required: true`
// (minimum 60, maximum 86400), so every body we send carries one.
//
// Everything here is a MOCK: no request leaves the process.
import assert from "node:assert/strict";
import { test } from "node:test";

import {
  INFOMANIAK_API_ORIGIN,
  InfomaniakError,
  applyInfomaniakRecords,
  infomaniakRecordBodies,
  normalizeInfomaniakZone,
  type InfomaniakApplyOutcome,
} from "../src/infomaniak.ts";
import type { SessionRecord } from "../src/records.ts";

// ── fixtures copied verbatim from the Infomaniak reference ──────────────────

/** GET /2/zones/{zone}/records 200 `x-payload`. */
const DOC_LIST_RESPONSE = {
  result: "success",
  data: [
    {
      id: 42463,
      source: "example",
      type: "DNAME",
      ttl: 86213,
      target: "example",
      updated_at: 1796843489,
    },
  ],
  total: 221,
  page: 2,
  pages: 15,
  items_per_page: 15,
};

/** POST /2/zones/{zone}/records request body (`x-payload` of the request). */
const DOC_CREATE_REQUEST = { target: "1.2.3.4", ttl: "3600", type: "MX" };

/** POST /2/zones/{zone}/records 200 `x-payload` (note: 200, not 201). */
const DOC_CREATE_RESPONSE = {
  result: "success",
  data: {
    id: 57239,
    source: "example",
    type: "SSHFP",
    ttl: 66671,
    target: "example",
    updated_at: 1796500124,
  },
};

/** The 400 `x-payload` (code dns_record_already_exists). */
const DOC_ERROR_400 = {
  result: "error",
  error: {
    code: "dns_record_already_exists",
    description: "Something wrong, additional information about the error code",
  },
};
/** The 401 `x-payload` (code not_authorized), on both endpoints. */
const DOC_ERROR_401 = {
  result: "error",
  error: {
    code: "not_authorized",
    description: "Something wrong, additional information about the error code",
  },
};
/** The 404 `x-payload` (code object_not_found), on both endpoints. */
const DOC_ERROR_404 = {
  result: "error",
  error: {
    code: "object_not_found",
    description: "Something wrong, additional information about the error code",
  },
};
/** The 500 `x-payload` (code cannot_create_object). */
const DOC_ERROR_500 = {
  result: "error",
  error: {
    code: "cannot_create_object",
    description: "Something wrong, additional information about the error code",
  },
};
/** The documented 400 code enum: the other three codes use the same envelope. */
const docError400 = (code: string) => ({
  result: "error",
  error: { code, description: DOC_ERROR_400.error.description },
});
/** The documented 404 `zone_does_not_exists` code, same envelope. */
const DOC_ERROR_404_ZONE = {
  result: "error",
  error: { code: "zone_does_not_exists", description: DOC_ERROR_404.error.description },
};

/** The create body's schema: keys, the `source` pattern, the type enum, ttl 60..86400. */
const DOC_CREATE_KEYS = ["source", "target", "ttl", "type"];
const DOC_SOURCE_PATTERN =
  /^((?!(?!xn)..--)[A-Za-z0-9_*][A-Za-z0-9-_*]{0,62}(?<!-)(?:\.(?!(?!xn)..--)[A-Za-z0-9_*][A-Za-z0-9-_*]{0,62}(?<!-))*|\.)$/;
const DOC_CREATE_TYPES = [
  "A",
  "AAAA",
  "CAA",
  "CNAME",
  "DNAME",
  "DS",
  "MX",
  "NS",
  "SMIMEA",
  "SRV",
  "SSHFP",
  "TLSA",
  "TXT",
];
const DOC_TTL_MIN = 60;
const DOC_TTL_MAX = 86400;

// ── the contract mock ───────────────────────────────────────────────────────

/** MOCK credential, never a real Infomaniak token. */
const MOCK_TOKEN = "infomaniak-mock-token-for-tests-only-0123456789abcdef";
const credentials = { token: MOCK_TOKEN };
const inAnHour = () => new Date(Date.now() + 3_600_000);
const PATH = "/2/zones/example.com/records";

interface DocRecord {
  id: number;
  source: string;
  type: string;
  ttl: number;
  target: string;
  updated_at: number;
}
interface Call {
  method: string;
  url: URL;
  headers: Record<string, string>;
  body: unknown;
}

function reply(status: number, body: unknown): Response {
  return Response.json(body, { status });
}

/** A record in the documented list shape, from the document's own example with fields replaced. */
function docRecord(over: Partial<DocRecord> & Pick<DocRecord, "source" | "type" | "target">) {
  return { ...DOC_LIST_RESPONSE.data[0]!, ...over } as DocRecord;
}

/**
 * MOCK of the two documented endpoints. The list answers the documented
 * envelope (`result`, `data`, `total`, `page`, `pages`, `items_per_page`) from
 * the `page` and `per_page` query; the create validates its body against the
 * documented schema, answers 200 with the created record, and refuses a
 * duplicate with the documented 400 `dns_record_already_exists` and a CNAME
 * clash with `dns_record_mutual_exclusion`.
 */
function mockInfomaniak(
  initial: DocRecord[] = [],
  options: { override?: (call: Call, n: number) => Response | undefined } = {},
) {
  const state: DocRecord[] = [...initial];
  const calls: Call[] = [];
  let nextId = 1000;
  const fetcher = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : input.toString());
    const method = init?.method ?? "GET";
    const headers = { ...(init?.headers as Record<string, string>) };
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
    const call: Call = { method, url, headers, body };
    calls.push(call);
    const overridden = options.override?.(call, calls.length);
    if (overridden) return overridden;
    if (headers.Authorization !== `Bearer ${MOCK_TOKEN}`) return reply(401, DOC_ERROR_401);
    if (url.pathname !== PATH) return reply(404, DOC_ERROR_404_ZONE);
    if (method === "GET") {
      const perPage = Number(url.searchParams.get("per_page") ?? "15");
      const page = Number(url.searchParams.get("page") ?? "1");
      return reply(200, {
        result: "success",
        data: state.slice((page - 1) * perPage, page * perPage),
        total: state.length,
        page,
        pages: Math.max(1, Math.ceil(state.length / perPage)),
        items_per_page: perPage,
      });
    }
    if (method === "POST") {
      const sent = body as Record<string, unknown>;
      for (const key of Object.keys(sent)) assert.ok(DOC_CREATE_KEYS.includes(key), `${key}?`);
      assert.match(String(sent.source), DOC_SOURCE_PATTERN);
      assert.ok(DOC_CREATE_TYPES.includes(sent.type as string), String(sent.type));
      assert.equal(typeof sent.target, "string");
      assert.ok(Number.isInteger(sent.ttl), "ttl is required and an integer");
      assert.ok((sent.ttl as number) >= DOC_TTL_MIN && (sent.ttl as number) <= DOC_TTL_MAX);
      const same = state.filter((r) => r.source === sent.source);
      if (same.some((r) => r.type === sent.type && r.target === sent.target))
        return reply(400, DOC_ERROR_400);
      if (
        same.some(
          (r) => (r.type === "CNAME" || sent.type === "CNAME") && r.type !== (sent.type as string),
        )
      )
        return reply(400, docError400("dns_record_mutual_exclusion"));
      const created = docRecord({
        id: ++nextId,
        source: sent.source as string,
        type: sent.type as string,
        target: sent.target as string,
        ttl: sent.ttl as number,
      });
      state.push(created);
      return reply(200, { result: "success", data: created });
    }
    return reply(404, DOC_ERROR_404);
  }) as typeof fetch;
  return { fetcher, state, calls };
}

const writesOf = (calls: Call[]) => calls.filter((call) => call.method !== "GET");

function apply(
  records: SessionRecord[],
  fetcher: typeof fetch,
  domain = "example.com",
): Promise<InfomaniakApplyOutcome> {
  return applyInfomaniakRecords({ credentials, domain, records, expiresAt: inAnHour() }, fetcher);
}

function failure(outcome: InfomaniakApplyOutcome): InfomaniakError {
  assert.equal(outcome.ok, false, "the apply was expected to fail");
  assert.ok(!outcome.ok);
  return outcome.error;
}

/** None of the outcome's surfaces may carry the token, an error code or provider text. */
function assertNoLeak(outcome: InfomaniakApplyOutcome, ...forbidden: string[]) {
  const dump = [
    JSON.stringify(outcome),
    outcome.ok ? "" : outcome.error.message,
    outcome.ok ? "" : String(outcome.error),
    outcome.ok ? "" : JSON.stringify(Object.getOwnPropertyNames(outcome.error)),
    outcome.ok ? "" : JSON.stringify(Object.fromEntries(Object.entries(outcome.error))),
  ].join("\n");
  for (const secret of [MOCK_TOKEN, ...forbidden].filter(Boolean))
    assert.equal(dump.includes(secret), false, `outcome leaks ${secret.slice(0, 12)}`);
}

const txt = (host: string, value: string, extra: Partial<SessionRecord> = {}) =>
  ({ type: "TXT", host, value, ...extra }) as SessionRecord;

// ── 1. the published fixtures are readable by our parsers ───────────────────

test("the documented list example reads as one DNAME record the guard never compares by value", () => {
  assert.deepEqual(normalizeInfomaniakZone(DOC_LIST_RESPONSE.data, "example.com"), [
    { name: "example", type: "DNAME", answer: null },
  ]);
});

test("the documented list envelope's paging keys are the ones the reader follows", async () => {
  // 230 records at per_page=100 => `pages` is 3; the reader must walk all three.
  const filler = Array.from({ length: 230 }, (_, i) =>
    docRecord({ id: i + 1, source: `h${i}`, type: "A", target: "192.0.2.1" }),
  );
  const { fetcher, calls } = mockInfomaniak(filler);
  const outcome = await apply([txt("@", "dodomain-verify=abc")], fetcher);
  assert.deepEqual(outcome, { ok: true, written: 1 });
  assert.deepEqual(
    calls.filter((call) => call.method === "GET").map((call) => call.url.searchParams.get("page")),
    ["1", "2", "3"],
  );
  assert.ok(Object.keys(DOC_LIST_RESPONSE).includes("pages"));
});

test("a documented create example is the shape our bodies are a refinement of", () => {
  // The reference's request has exactly target, ttl and type; ours adds the
  // optional `source` (nullable, not required in the schema).
  assert.deepEqual(Object.keys(DOC_CREATE_REQUEST).sort(), ["target", "ttl", "type"]);
  const [body] = infomaniakRecordBodies("example.com", [txt("@", "x")]);
  assert.deepEqual(Object.keys(body!).sort(), [...DOC_CREATE_KEYS].sort());
});

// ── 2. key validation: where the token goes and in which form ───────────────

test("the token is sent only as the documented Bearer header to api.infomaniak.com", async () => {
  const { fetcher, calls } = mockInfomaniak();
  const outcome = await apply([txt("@", "dodomain-verify=abc")], fetcher);
  assert.deepEqual(outcome, { ok: true, written: 1 });
  assert.equal(INFOMANIAK_API_ORIGIN, "https://api.infomaniak.com");
  for (const call of calls) {
    assert.equal(call.url.origin, "https://api.infomaniak.com");
    assert.equal(call.url.pathname, PATH);
    assert.equal(call.headers.Authorization, `Bearer ${MOCK_TOKEN}`);
    assert.equal(call.url.toString().includes(MOCK_TOKEN), false);
    assert.equal(JSON.stringify(call.body ?? null).includes(MOCK_TOKEN), false);
  }
});

test("the documented 401 not_authorized is the credentials stage (user outcome key_refused)", async () => {
  const { fetcher, calls } = mockInfomaniak([], { override: () => reply(401, DOC_ERROR_401) });
  const outcome = await apply([txt("@", "x")], fetcher);
  assert.equal(failure(outcome).stage, "credentials");
  assert.equal(failure(outcome).status, 401);
  assert.equal(calls.length, 1);
  assertNoLeak(outcome, "not_authorized", "Something wrong");
});

test("not_authorized on a non-401 status still reads as credentials, but a 403 stays scope", async () => {
  // user outcomes: key_refused (retryable) and scope_missing (retryable).
  const code = (status: number) =>
    mockInfomaniak([], { override: () => reply(status, DOC_ERROR_401) }).fetcher;
  assert.equal(failure(await apply([txt("@", "x")], code(400))).stage, "credentials");
  assert.equal(failure(await apply([txt("@", "x")], code(403))).stage, "scope");
});

// ── 3. zone lookup: apex session and subdomain session ──────────────────────

test("an apex session reads the zone's records paged and creates under the same zone path", async () => {
  const { fetcher, calls } = mockInfomaniak();
  await apply([txt("@", "dodomain-verify=abc")], fetcher);
  assert.deepEqual(
    calls.map((call) => `${call.method} ${call.url.pathname}${call.url.search}`),
    [`GET ${PATH}?page=1&per_page=100`, `POST ${PATH}`],
  );
});

test("a subdomain session lands in the registered domain's zone with a zone-relative source", async () => {
  const { fetcher, calls } = mockInfomaniak();
  const outcome = await apply(
    [{ type: "CNAME", host: "@", value: "cname.vercel-dns.com." }],
    fetcher,
    "shop.eu.example.com",
  );
  assert.deepEqual(outcome, { ok: true, written: 1 });
  assert.deepEqual(
    writesOf(calls).map((call) => [call.url.pathname, call.body]),
    [[PATH, { source: "shop.eu", type: "CNAME", target: "cname.vercel-dns.com", ttl: 3600 }]],
  );
});

test("both documented 404 codes on the zone read are the ownership stage (user outcome not_in_account)", async () => {
  for (const body of [DOC_ERROR_404, DOC_ERROR_404_ZONE]) {
    const { fetcher, calls } = mockInfomaniak([], { override: () => reply(404, body) });
    const outcome = await apply([txt("@", "x")], fetcher);
    assert.equal(failure(outcome).stage, "ownership");
    assert.equal(failure(outcome).status, 404);
    assert.equal(writesOf(calls).length, 0);
  }
});

// ── 4. creates: every writable type with the documented body ────────────────

test("a TXT, CNAME, A, AAAA and MX are each created with the documented source/type/target/ttl body", async () => {
  const { fetcher, calls } = mockInfomaniak();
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
      ["POST", PATH, { source: ".", type: "TXT", target: "dodomain-verify=abc", ttl: 3600 }],
      ["POST", PATH, { source: "app", type: "CNAME", target: "target.example.net", ttl: 3600 }],
      ["POST", PATH, { source: ".", type: "A", target: "192.0.2.10", ttl: 3600 }],
      ["POST", PATH, { source: "www", type: "AAAA", target: "2001:db8::1", ttl: 3600 }],
      ["POST", PATH, { source: "mail", type: "MX", target: "10 mx.example.net", ttl: 3600 }],
    ],
  );
});

test("every create body carries the documented required integer ttl, requested or defaulted", () => {
  const bodies = infomaniakRecordBodies("example.com", [
    txt("a", "x"),
    txt("b", "y", { ttl: 600 }),
    txt("c", "z", { ttl: 5 }),
    txt("d", "w", { ttl: 99_999_999 }),
  ]);
  assert.deepEqual(
    bodies.map((body) => body.ttl),
    [3600, 600, 300, 86400],
  );
  for (const body of bodies)
    assert.ok(Number.isInteger(body.ttl) && body.ttl >= DOC_TTL_MIN && body.ttl <= DOC_TTL_MAX);
});

test("the documented 200 on create (not 201) is success and counts as one written record", async () => {
  const { fetcher } = mockInfomaniak([], {
    override: (call) => (call.method === "POST" ? reply(200, DOC_CREATE_RESPONSE) : undefined),
  });
  assert.deepEqual(await apply([txt("@", "x")], fetcher), { ok: true, written: 1 });
});

test("types the provider row does not claim writable (SRV, CAA) are refused before any request", async () => {
  const { fetcher, calls } = mockInfomaniak();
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
    assert.equal(failure(await apply([record], fetcher)).stage, "records");
  }
  assert.equal(calls.length, 0);
});

test("only GET and POST are ever sent: no update or delete of a customer's record", async () => {
  const { fetcher, calls } = mockInfomaniak([
    docRecord({ source: ".", type: "TXT", target: "google-site-verification=abc" }),
  ]);
  await apply([txt("@", "dodomain-verify=abc"), txt("_dmarc", "v=DMARC1; p=none")], fetcher);
  assert.deepEqual([...new Set(calls.map((call) => call.method))].sort(), ["GET", "POST"]);
});

// ── 5. email records: SPF, DMARC, DKIM ──────────────────────────────────────

test("an apex SPF already in the zone is a conflict: it is never merged or replaced", async () => {
  // PINNED behaviour: create-only, so a second SPF is refused and the customer's
  // own SPF is untouched. user outcome: conflict (terminal, guided setup).
  const existing = docRecord({
    source: ".",
    type: "TXT",
    target: "v=spf1 include:spf.infomaniak.ch -all",
  });
  const { fetcher, calls, state } = mockInfomaniak([existing]);
  const outcome = await apply([txt("@", "v=spf1 include:amazonses.com ~all")], fetcher);
  assert.equal(failure(outcome).stage, "conflict");
  assert.equal(writesOf(calls).length, 0);
  assert.deepEqual(state, [existing]);
});

test("a DMARC TXT is created at _dmarc beside an unrelated apex TXT", async () => {
  const { fetcher, calls } = mockInfomaniak([
    docRecord({ source: ".", type: "TXT", target: "google-site-verification=abc" }),
  ]);
  const outcome = await apply([txt("_dmarc", "v=DMARC1; p=none")], fetcher);
  assert.deepEqual(outcome, { ok: true, written: 1 });
  assert.deepEqual(writesOf(calls)[0]!.body, {
    source: "_dmarc",
    type: "TXT",
    target: "v=DMARC1; p=none",
    ttl: 3600,
  });
});

test("a different DMARC already at _dmarc is a conflict and nothing is written", async () => {
  const { fetcher, calls } = mockInfomaniak([
    docRecord({ source: "_dmarc", type: "TXT", target: "v=DMARC1; p=reject" }),
  ]);
  const outcome = await apply([txt("_dmarc", "v=DMARC1; p=none")], fetcher);
  assert.equal(failure(outcome).stage, "conflict");
  assert.equal(writesOf(calls).length, 0);
});

test("DKIM is created as three CNAMEs and, as a TXT public key, unquoted at the selector", async () => {
  const key = "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC";
  const { fetcher, calls } = mockInfomaniak();
  const outcome = await apply(
    [
      ...["abc1", "abc2", "abc3"].map((k) => ({
        type: "CNAME" as const,
        host: `${k}._domainkey`,
        value: `${k}.dkim.amazonses.com.`,
      })),
      txt("sel1._domainkey", key),
    ],
    fetcher,
  );
  assert.deepEqual(outcome, { ok: true, written: 4 });
  assert.deepEqual(
    writesOf(calls).map((call) => call.body),
    [
      { source: "abc1._domainkey", type: "CNAME", target: "abc1.dkim.amazonses.com", ttl: 3600 },
      { source: "abc2._domainkey", type: "CNAME", target: "abc2.dkim.amazonses.com", ttl: 3600 },
      { source: "abc3._domainkey", type: "CNAME", target: "abc3.dkim.amazonses.com", ttl: 3600 },
      { source: "sel1._domainkey", type: "TXT", target: key, ttl: 3600 },
    ],
  );
});

// ── 6. idempotence and conflicts ────────────────────────────────────────────

test("re-applying a set that is already in the documented zone shape sends no write", async () => {
  const records: SessionRecord[] = [
    txt("@", "dodomain-verify=abc"),
    { type: "CNAME", host: "app", value: "target.example.net." },
    { type: "MX", host: "mail", value: "mx.example.net.", priority: 10 },
  ];
  const { fetcher, calls } = mockInfomaniak();
  assert.deepEqual(await apply(records, fetcher), { ok: true, written: 3 });
  const before = calls.length;
  assert.deepEqual(await apply(records, fetcher), { ok: true, written: 0 });
  assert.equal(writesOf(calls.slice(before)).length, 0);
});

test("a different CNAME already at the host is a conflict and the zone is left as it was", async () => {
  const existing = docRecord({ source: "app", type: "CNAME", target: "old.example.org" });
  const { fetcher, calls, state } = mockInfomaniak([existing]);
  const outcome = await apply(
    [{ type: "CNAME", host: "app", value: "target.example.net." }],
    fetcher,
  );
  assert.equal(failure(outcome).stage, "conflict");
  assert.equal(writesOf(calls).length, 0);
  assert.deepEqual(state, [existing]);
});

test("the documented dns_record_mutual_exclusion on a create is the conflict stage (user outcome conflict)", async () => {
  const { fetcher } = mockInfomaniak([], {
    override: (call) =>
      call.method === "POST" ? reply(400, docError400("dns_record_mutual_exclusion")) : undefined,
  });
  const outcome = await apply([txt("app", "x")], fetcher);
  assert.equal(failure(outcome).stage, "conflict");
  assertNoLeak(outcome, "mutual_exclusion");
});

test("a documented dns_record_already_exists that raced our read is success only when our value is there", async () => {
  // The record appears between our read and our create: the 400 is read as success
  // only because a fresh read shows OUR exact value.
  const ours = txt("@", "dodomain-verify=abc");
  const raced = mockInfomaniak([], {
    override: (call) => {
      if (call.method !== "POST") return undefined;
      raced.state.push(docRecord({ source: ".", type: "TXT", target: "dodomain-verify=abc" }));
      return reply(400, DOC_ERROR_400);
    },
  });
  assert.deepEqual(await apply([ours], raced.fetcher), { ok: true, written: 0 });
});

test("a documented dns_record_already_exists with another value there is a conflict, never overwritten", async () => {
  const other = mockInfomaniak([], {
    override: (call) => {
      if (call.method !== "POST") return undefined;
      other.state.push(docRecord({ source: "www", type: "A", target: "198.51.100.7" }));
      return reply(400, DOC_ERROR_400);
    },
  });
  const outcome = await apply([{ type: "A", host: "www", value: "192.0.2.10" }], other.fetcher);
  assert.equal(failure(outcome).stage, "conflict");
  assert.equal(other.state.length, 1);
});

// ── 7. error bodies by status ───────────────────────────────────────────────

/** Fails the nth write onward with this answer (1-based). */
function failingWrites(status: number, body: unknown, fromWrite = 1) {
  let writes = 0;
  return (call: Call) => {
    if (call.method === "GET") return undefined;
    writes += 1;
    return writes >= fromWrite ? reply(status, body) : undefined;
  };
}

for (const [status, body, stage, outcomeName] of [
  [400, docError400("invalid_dns_record"), "write", "error"],
  [400, docError400("unsupported_dns_record_type"), "write", "error"],
  [401, DOC_ERROR_401, "credentials", "key_refused"],
  [
    403,
    { result: "error", error: { code: "forbidden", description: "MOCK: not documented" } },
    "scope",
    "scope_missing",
  ],
  [404, DOC_ERROR_404, "write", "error"],
  [
    429,
    { result: "error", error: { code: "rate_limited", description: "MOCK: not documented" } },
    "rate_limited",
    "rate_limited",
  ],
  [500, DOC_ERROR_500, "write", "error"],
  [502, {}, "write", "error"],
  [503, {}, "write", "error"],
] as const) {
  test(`a ${status} (${(body as { error?: { code: string } }).error?.code ?? "no body"}) on the first create is the ${stage} stage (user outcome ${outcomeName}) with nothing landed`, async () => {
    const { fetcher, state } = mockInfomaniak([], { override: failingWrites(status, body) });
    const outcome = await apply([txt("@", "dodomain-verify=abc")], fetcher);
    assert.equal(failure(outcome).stage, stage);
    assert.equal(failure(outcome).status, status);
    assert.equal(state.length, 0);
    assertNoLeak(outcome, "cannot_create_object", "invalid_dns_record", "Something wrong");
  });
}

for (const [status, body, stage, outcomeName] of [
  [401, DOC_ERROR_401, "credentials", "key_refused"],
  [403, {}, "scope", "scope_missing"],
  [429, {}, "rate_limited", "rate_limited"],
  [500, DOC_ERROR_500, "read", "retry"],
  [502, {}, "read", "retry"],
  [503, {}, "read", "retry"],
] as const) {
  test(`a ${status} on the zone read is the ${stage} stage (user outcome ${outcomeName}) and no write is attempted`, async () => {
    const { fetcher, calls } = mockInfomaniak([], {
      override: (call) => (call.method === "GET" ? reply(status, body) : undefined),
    });
    const outcome = await apply([txt("@", "x")], fetcher);
    assert.equal(failure(outcome).stage, stage);
    assert.equal(writesOf(calls).length, 0);
  });
}

for (const [status, body] of [
  [401, DOC_ERROR_401],
  [403, {}],
  [429, {}],
  [500, DOC_ERROR_500],
  [502, {}],
  [503, {}],
] as const) {
  test(`a ${status} on the second create after one landed is the terminal write stage, never retryable`, async () => {
    // user outcome: error (terminal), because the zone may already have changed.
    const { fetcher, state } = mockInfomaniak([], { override: failingWrites(status, body, 2) });
    const outcome = await apply([txt("a", "one"), txt("b", "two")], fetcher);
    assert.equal(failure(outcome).stage, "write");
    assert.equal(failure(outcome).status, status);
    assert.equal(state.length, 1, "the first record did land");
  });
}

test("a list answer outside the documented envelope is the unreadable stage (terminal, guided setup)", async () => {
  for (const body of [{ data: [] }, { result: "success", data: "nope" }, []]) {
    const { fetcher } = mockInfomaniak([], {
      override: (call) => (call.method === "GET" ? reply(200, body) : undefined),
    });
    assert.equal(failure(await apply([txt("@", "x")], fetcher)).stage, "unreadable");
  }
});

// ── 8. the token never appears in any error ─────────────────────────────────

test("an error body that echoes the token and a transport error that names it leak nothing", async () => {
  const echo = {
    result: "error",
    error: { code: "not_authorized", description: `bad token ${MOCK_TOKEN}` },
  };
  for (const status of [400, 401, 403, 429, 500]) {
    const read = await apply(
      [txt("@", "x")],
      mockInfomaniak([], { override: () => reply(status, echo) }).fetcher,
    );
    assertNoLeak(read, "bad token");
    const write = await apply(
      [txt("@", "x")],
      mockInfomaniak([], { override: failingWrites(status, echo) }).fetcher,
    );
    assertNoLeak(write, "bad token");
  }
  const transport = (async () => {
    throw new Error(`connect ECONNRESET while sending Authorization: Bearer ${MOCK_TOKEN}`);
  }) as unknown as typeof fetch;
  const outcome = await apply([txt("@", "x")], transport);
  assert.equal(failure(outcome).stage, "read");
  assertNoLeak(outcome, "ECONNRESET");
});

test("an apply that succeeds returns only a count and no provider text or token", async () => {
  const outcome = await apply([txt("@", "x")], mockInfomaniak().fetcher);
  assert.deepEqual(outcome, { ok: true, written: 1 });
  assertNoLeak(outcome);
});
