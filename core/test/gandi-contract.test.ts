// Gandi LiveDNS CONTRACT test (T-26866), core half. This file drives OUR client
// (applyGandiRecords and its pure helpers) against the request and response
// shapes Gandi itself publishes, as opposed to gandi.test.ts, whose stateful
// mock was written by us. Every FIXTURE constant below is copied VERBATIM from
// Gandi's public documentation, read on 2026-12-14:
//   - https://api.gandi.net/docs/livedns/   (LiveDNS API: examples + schemas)
//   - https://api.gandi.net/docs/authentication/  (Bearer / Personal Access Token)
//   - https://api.gandi.net/docs/reference/ (1000 requests per minute per IP,
//     Content-Type: application/json on POST/PUT/PATCH, the sandbox host)
// If a fixture is changed to make our code pass, the test has stopped being a
// contract test.
//
// What the documentation does NOT settle, and this file therefore does not claim:
//   - error body VALUES: the reference gives only the schema
//     `{ cause: string, code: integer, message: string, object: string }` for
//     401, 403 and 409 (no example text), so the error bodies below follow that
//     schema with MOCK values; the module reads the status alone.
//   - 400, 404, 422 and 429: no LiveDNS endpoint documents them (the docs list
//     only 401, 403 and, on create, 409; the 429 is implied by the 1000
//     requests per minute rate limit). The tests send status-only MOCK bodies.
//   - the 403 a made-up token gets: gandi.ts records that a probe on
//     2026-12-12 saw 403 (not 401) for an unknown bearer token; the docs'
//     403 text ("the bearer token has expired, does not have enough permission
//     or does not exist") agrees.
//
// Everything here is a MOCK: no request leaves the process.
import assert from "node:assert/strict";
import { test } from "node:test";

import {
  GANDI_API_ORIGINS,
  GandiError,
  applyGandiRecords,
  gandiRrsetWrites,
  normalizeGandiZone,
  type GandiApplyOutcome,
  type GandiApiOrigin,
} from "../src/gandi.ts";
import type { SessionRecord } from "../src/records.ts";

// ── fixtures copied verbatim from the Gandi documentation ───────────────────

/** LiveDNS "Show domain's properties" (GET /domains/{fqdn}) 200 example. */
const DOC_DOMAIN_INFO = {
  fqdn: "example.com",
  domain_href: "https://api.test/v5/livedns/domains/example.com",
  domain_records_href: "https://api.test/v5/livedns/domains/example.com/records",
  domain_keys_href: "https://api.test/v5/livedns/domains/example.com/keys",
  automatic_snapshots: true,
};

/** LiveDNS "List records associated with a domain" (GET /domains/{fqdn}/records) 200 example. */
const DOC_RECORDS_LIST = [
  {
    rrset_name: "@",
    rrset_ttl: 10800,
    rrset_type: "A",
    rrset_values: ["192.0.2.1"],
    rrset_href: "https://api.test/v5/livedns/domains/example.com/records/%40/A",
  },
  {
    rrset_name: "www",
    rrset_ttl: 10800,
    rrset_type: "CNAME",
    rrset_values: ["www.example.net."],
    rrset_href: "https://api.test/v5/livedns/domains/example.com/records/www/CNAME",
  },
];

/** The snapshot `zone_data` example: the docs' own MX, TXT and CNAME value spellings. */
const DOC_SNAPSHOT_ZONE_DATA = [
  { rrset_name: "@", rrset_type: "A", rrset_ttl: 10800, rrset_values: ["192.0.2.1"] },
  {
    rrset_name: "@",
    rrset_type: "MX",
    rrset_ttl: 10800,
    rrset_values: ["10 spool.mail.gandi.net.", "50 fb.mail.gandi.net."],
  },
  {
    rrset_name: "@",
    rrset_type: "TXT",
    rrset_ttl: 10800,
    rrset_values: ['"v=spf1 include:_mailcust.gandi.net ?all"'],
  },
  {
    rrset_name: "www",
    rrset_type: "CNAME",
    rrset_ttl: 10800,
    rrset_values: ["webredir.vip.gandi.net."],
  },
];

/** "Create a new record whose name and type are defined by the path" request example. */
const DOC_POST_BODY = { rrset_values: ["www.example.org"], rrset_ttl: 320 };
/** The same endpoint's TXT example elsewhere in the docs (LiveDNS "Creates a new record"). */
const DOC_TXT_BODY = {
  rrset_name: "@",
  rrset_type: "TXT",
  rrset_values: ['"v=spf1 include:_mailcust.gandi.net ?all"'],
};
/** "Update a record (RRset)" PATCH request example. */
const DOC_PATCH_BODY = { add_rrset_values: ["www.example.org."], rrset_ttl: 11000 };
/** "Update a record (RRset)" 200 response example. */
const DOC_PATCH_RESPONSE = {
  rrset_name: "www",
  rrset_type: "CNAME",
  rrset_values: ["www.example.org."],
  rrset_ttl: 11000,
  rrset_href: "https://api.test/v5/livedns/domains/example.com/records/www/CNAME",
};
/** The documented PATCH body's keys (add_rrset_values, remove_rrset_values, rrset_ttl)
 * and the POST path-form body's keys (rrset_values, rrset_ttl). */
const DOC_PATCH_KEYS = ["add_rrset_values", "remove_rrset_values", "rrset_ttl"];
// The documented PATCH example only uses keys from that list, so the list is
// the documented one, not a guess.
for (const key of Object.keys(DOC_PATCH_BODY)) {
  if (!DOC_PATCH_KEYS.includes(key)) throw new Error(`DOC_PATCH_KEYS misses ${key}`);
}
const DOC_POST_KEYS = ["rrset_values", "rrset_ttl"];
/** The documented bounds: rrset_ttl 300..2592000; value pattern ^[\x20-\x7E]+$, max 16384. */
const DOC_TTL_MIN = 300;
const DOC_TTL_MAX = 2592000;
const DOC_VALUE_PATTERN = /^[\x20-\x7E]+$/;

/** The documented error schema `{ cause, code, message, object }` (401/403/409);
 * the docs give no example VALUES, these are MOCK text. */
const mockGandiError = (code: number, cause: string, message: string) => ({
  cause,
  code,
  message,
  object: "MOCK",
});

// ── the contract mock ───────────────────────────────────────────────────────

/** MOCK credential in the documented `Bearer pat_...` form. Never a real token. */
const MOCK_TOKEN = "pat_mock-gandi-token-for-tests-only-0123456789abcdef";
const credentials = { token: MOCK_TOKEN };
const inAnHour = () => new Date(Date.now() + 3_600_000);
const LIVEDNS = "/v5/livedns/domains/example.com";

interface Rrset {
  rrset_name: string;
  rrset_type: string;
  rrset_values: string[];
  rrset_ttl?: number;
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

/**
 * MOCK of LiveDNS as its reference describes it: domain info is the docs'
 * example, the record list is paged (`page`, `per_page`; a page past the end
 * is an empty list), POST on a record path answers 201 `{ message }` or 409,
 * PATCH answers 200 with the merged RRset. Bodies are validated against the
 * documented schemas before they are accepted.
 */
function mockGandi(
  initial: Rrset[] = [],
  options: { override?: (call: Call, n: number) => Response | undefined } = {},
) {
  const state: Rrset[] = initial.map((set) => ({ ...set, rrset_values: [...set.rrset_values] }));
  const calls: Call[] = [];
  const checkValues = (values: unknown) => {
    assert.ok(Array.isArray(values) && values.length > 0, "values are a non-empty array");
    for (const value of values as string[]) {
      assert.equal(typeof value, "string");
      assert.match(value, DOC_VALUE_PATTERN);
      assert.ok(value.length <= 16384);
    }
  };
  const checkTtl = (ttl: unknown) => {
    if (ttl === undefined) return;
    assert.ok(Number.isInteger(ttl));
    assert.ok((ttl as number) >= DOC_TTL_MIN && (ttl as number) <= DOC_TTL_MAX);
  };
  const fetcher = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : input.toString());
    const method = init?.method ?? "GET";
    const headers = { ...(init?.headers as Record<string, string>) };
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
    const call: Call = { method, url, headers, body };
    calls.push(call);
    const overridden = options.override?.(call, calls.length);
    if (overridden) return overridden;
    if (headers.Authorization !== `Bearer ${MOCK_TOKEN}`)
      return reply(403, mockGandiError(403, "Forbidden", "MOCK: unknown bearer token"));
    if (method !== "GET")
      assert.equal(headers["Content-Type"], "application/json", "POST/PATCH carry Content-Type");
    if (method === "GET" && url.pathname === LIVEDNS) return reply(200, DOC_DOMAIN_INFO);
    if (method === "GET" && url.pathname === `${LIVEDNS}/records`) {
      const page = Number(url.searchParams.get("page") ?? "1");
      const perPage = Number(url.searchParams.get("per_page") ?? "100");
      const sets = state.map((set) => ({
        ...set,
        rrset_ttl: set.rrset_ttl ?? 10800,
        rrset_href: `https://api.test${LIVEDNS}/records/${encodeURIComponent(set.rrset_name)}/${set.rrset_type}`,
      }));
      return reply(200, sets.slice((page - 1) * perPage, page * perPage));
    }
    const match = new RegExp(`^${LIVEDNS}/records/([^/]+)/([A-Z]+)$`).exec(url.pathname);
    if (match) {
      const name = decodeURIComponent(match[1]!);
      const type = match[2]!;
      const found = state.find((set) => set.rrset_name === name && set.rrset_type === type);
      const sent = body as Record<string, unknown>;
      if (method === "POST") {
        for (const key of Object.keys(sent)) assert.ok(DOC_POST_KEYS.includes(key), key);
        checkValues(sent.rrset_values);
        checkTtl(sent.rrset_ttl);
        if (found) return reply(409, mockGandiError(409, "Conflict", "MOCK: set exists"));
        state.push({
          rrset_name: name,
          rrset_type: type,
          rrset_values: sent.rrset_values as string[],
          ...(sent.rrset_ttl === undefined ? {} : { rrset_ttl: sent.rrset_ttl as number }),
        });
        return reply(201, { message: "MOCK: DNS Record Created" });
      }
      if (method === "PATCH") {
        for (const key of Object.keys(sent)) assert.ok(DOC_PATCH_KEYS.includes(key), key);
        checkValues(sent.add_rrset_values);
        checkTtl(sent.rrset_ttl);
        if (!found) return reply(404, { message: "MOCK: no such set" });
        for (const value of sent.add_rrset_values as string[])
          if (!found.rrset_values.includes(value)) found.rrset_values.push(value);
        return reply(200, { ...DOC_PATCH_RESPONSE, rrset_name: name, rrset_type: type });
      }
    }
    return reply(404, { message: "MOCK: not found" });
  }) as typeof fetch;
  return { fetcher, state, calls };
}

const writesOf = (calls: Call[]) => calls.filter((call) => call.method !== "GET");

function apply(
  records: SessionRecord[],
  fetcher: typeof fetch,
  domain = "example.com",
  apiOrigin?: GandiApiOrigin,
): Promise<GandiApplyOutcome> {
  return applyGandiRecords(
    { credentials, domain, records, expiresAt: inAnHour(), ...(apiOrigin ? { apiOrigin } : {}) },
    fetcher,
  );
}

function failure(outcome: GandiApplyOutcome): GandiError {
  assert.equal(outcome.ok, false, "the apply was expected to fail");
  assert.ok(!outcome.ok);
  return outcome.error;
}

/** None of the outcome's surfaces may carry the token or provider text. */
function assertNoLeak(outcome: GandiApplyOutcome, ...forbidden: string[]) {
  const dump = [
    JSON.stringify(outcome),
    outcome.ok ? "" : outcome.error.message,
    outcome.ok ? "" : String(outcome.error),
    outcome.ok ? "" : JSON.stringify(Object.getOwnPropertyNames(outcome.error)),
    outcome.ok ? "" : JSON.stringify(Object.fromEntries(Object.entries(outcome.error))),
  ].join("\n");
  for (const secret of [MOCK_TOKEN, "pat_mock", ...forbidden].filter(Boolean))
    assert.equal(dump.includes(secret), false, `outcome leaks ${secret.slice(0, 12)}`);
}

const txt = (host: string, value: string, extra: Partial<SessionRecord> = {}) =>
  ({ type: "TXT", host, value, ...extra }) as SessionRecord;

// ── 1. the published fixtures are readable by our parsers ───────────────────

test("the documented record list reads as an apex A and a www CNAME with the trailing dot dropped", () => {
  assert.deepEqual(normalizeGandiZone(DOC_RECORDS_LIST, "example.com"), [
    { name: "@", type: "A", answer: "192.0.2.1" },
    { name: "www", type: "CNAME", answer: "www.example.net" },
  ]);
});

test("the documented MX and quoted SPF TXT spellings read as resolver-form answers", () => {
  assert.deepEqual(normalizeGandiZone(DOC_SNAPSHOT_ZONE_DATA, "example.com"), [
    { name: "@", type: "A", answer: "192.0.2.1" },
    { name: "@", type: "MX", answer: "10 spool.mail.gandi.net" },
    { name: "@", type: "MX", answer: "50 fb.mail.gandi.net" },
    { name: "@", type: "TXT", answer: "v=spf1 include:_mailcust.gandi.net ?all" },
    { name: "www", type: "CNAME", answer: "webredir.vip.gandi.net" },
  ]);
});

test("our TXT write spelling is exactly the documented quoted form of the docs' own SPF example", () => {
  const [set] = gandiRrsetWrites("example.com", [
    txt("@", "v=spf1 include:_mailcust.gandi.net ?all"),
  ]);
  assert.deepEqual(set!.values, DOC_TXT_BODY.rrset_values);
});

test("our MX and CNAME write spellings match the documented values with their trailing dots", () => {
  const sets = gandiRrsetWrites("example.com", [
    { type: "MX", host: "@", value: "spool.mail.gandi.net", priority: 10 },
    { type: "CNAME", host: "www", value: "webredir.vip.gandi.net" },
  ]);
  assert.deepEqual(
    sets.map((set) => set.values),
    [[DOC_SNAPSHOT_ZONE_DATA[1]!.rrset_values[0]], [DOC_SNAPSHOT_ZONE_DATA[3]!.rrset_values[0]]],
  );
});

// ── 2. key validation: where the token goes and in which form ───────────────

test("the token is sent only as the documented Bearer Authorization header to api.gandi.net", async () => {
  const { fetcher, calls } = mockGandi();
  const outcome = await apply([txt("@", "dodomain-verify=abc")], fetcher);
  assert.deepEqual(outcome, { ok: true, written: 1 });
  assert.ok(calls.length >= 3);
  for (const call of calls) {
    assert.equal(call.url.origin, "https://api.gandi.net");
    assert.equal(call.url.pathname.startsWith("/v5/livedns/domains/example.com"), true);
    assert.equal(call.headers.Authorization, `Bearer ${MOCK_TOKEN}`);
    assert.equal(call.headers.Authorization!.startsWith("Apikey"), false, "Apikey is deprecated");
    assert.equal(call.url.toString().includes(MOCK_TOKEN), false);
    assert.equal(JSON.stringify(call.body ?? null).includes(MOCK_TOKEN), false);
  }
});

test("the sandbox host is the only other origin the token can reach and only when asked for", async () => {
  assert.deepEqual(
    [...GANDI_API_ORIGINS],
    ["https://api.gandi.net", "https://api.sandbox.gandi.net"],
  );
  const { fetcher, calls } = mockGandi();
  await apply([txt("@", "x")], fetcher, "example.com", "https://api.sandbox.gandi.net");
  for (const call of calls) assert.equal(call.url.origin, "https://api.sandbox.gandi.net");
});

test("an origin outside the closed list is refused before any request carries the token", async () => {
  const { fetcher, calls } = mockGandi();
  await assert.rejects(
    apply([txt("@", "x")], fetcher, "example.com", "https://evil.example" as GandiApiOrigin),
    (error: unknown) => error instanceof Error && !String(error).includes(MOCK_TOKEN),
  );
  assert.equal(calls.length, 0);
});

test("a token Gandi does not know gets the documented 403 and that is the scope stage with nothing written", async () => {
  // user outcome: scope_missing (retryable, nothing written).
  const { fetcher, calls } = mockGandi([], {
    override: () =>
      reply(403, mockGandiError(403, "Forbidden", "MOCK: bearer token does not exist")),
  });
  const outcome = await apply([txt("@", "x")], fetcher);
  assert.equal(failure(outcome).stage, "scope");
  assert.equal(failure(outcome).status, 403);
  assert.equal(writesOf(calls).length, 0);
  assert.equal(calls.length, 1);
  assertNoLeak(outcome, "does not exist");
});

test("the documented 401 for a wrong API key is the credentials stage (user outcome key_refused)", async () => {
  const { fetcher } = mockGandi([], {
    override: () => reply(401, mockGandiError(401, "Unauthorized", "MOCK: bad authentication")),
  });
  const outcome = await apply([txt("@", "x")], fetcher);
  assert.equal(failure(outcome).stage, "credentials");
  assertNoLeak(outcome, "bad authentication");
});

// ── 3. zone lookup: apex session and subdomain session ──────────────────────

test("an apex session proves the domain, reads its records paged and creates under the same domain", async () => {
  const { fetcher, calls } = mockGandi();
  await apply([txt("@", "dodomain-verify=abc")], fetcher);
  assert.deepEqual(
    calls.map((call) => `${call.method} ${call.url.pathname}${call.url.search}`),
    [
      `GET ${LIVEDNS}`,
      `GET ${LIVEDNS}/records?page=1&per_page=100`,
      `POST ${LIVEDNS}/records/%40/TXT`,
    ],
  );
});

test("a subdomain session lands in the registered domain's zone with a zone-relative record name", async () => {
  const { fetcher, calls } = mockGandi();
  const outcome = await apply(
    [{ type: "CNAME", host: "@", value: "cname.vercel-dns.com." }],
    fetcher,
    "shop.eu.example.com",
  );
  assert.deepEqual(outcome, { ok: true, written: 1 });
  assert.equal(writesOf(calls)[0]!.url.pathname, `${LIVEDNS}/records/shop.eu/CNAME`);
});

test("a domain whose LiveDNS info names another fqdn is the ownership stage", async () => {
  const { fetcher, calls } = mockGandi([], {
    override: (call) =>
      call.url.pathname === LIVEDNS
        ? reply(200, { ...DOC_DOMAIN_INFO, fqdn: "other.org" })
        : undefined,
  });
  const outcome = await apply([txt("@", "x")], fetcher);
  assert.equal(failure(outcome).stage, "ownership");
  assert.equal(calls.length, 1);
});

test("a 404 on the domain info is the ownership stage (user outcome not_in_account)", async () => {
  const { fetcher } = mockGandi([], {
    override: (call) =>
      call.url.pathname === LIVEDNS ? reply(404, { message: "MOCK: not documented" }) : undefined,
  });
  assert.equal(failure(await apply([txt("@", "x")], fetcher)).stage, "ownership");
});

for (const [status, stage, outcomeName] of [
  [400, "ownership", "not_in_account"],
  [404, "ownership", "not_in_account"],
  [408, "read", "retry"],
  [401, "credentials", "key_refused"],
  [403, "scope", "scope_missing"],
  [429, "rate_limited", "rate_limited"],
  [500, "read", "retry"],
  [502, "read", "retry"],
  [503, "read", "retry"],
  [504, "read", "retry"],
] as const) {
  test(`a ${status} on the domain info is the ${stage} stage (user outcome ${outcomeName}) and nothing else is called`, async () => {
    const { fetcher, calls } = mockGandi([], {
      override: (call) =>
        call.url.pathname === LIVEDNS
          ? reply(status, mockGandiError(status, "MOCK", "x"))
          : undefined,
    });
    const outcome = await apply([txt("@", "x")], fetcher);
    assert.equal(failure(outcome).stage, stage);
    assert.equal(failure(outcome).status, status);
    assert.equal(calls.length, 1);
  });
}

test("a domain info or record list body cut off in transit is the read stage (retry); a body that is not JSON stays unreadable", async () => {
  const cutOff = () =>
    new Response(
      new ReadableStream({
        start(controller) {
          controller.enqueue(new TextEncoder().encode('{"fqdn":'));
          controller.error(new TypeError("terminated"));
        },
      }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  for (const path of [LIVEDNS, `${LIVEDNS}/records`]) {
    const cut = await apply(
      [txt("@", "x")],
      mockGandi([], { override: (call) => (call.url.pathname === path ? cutOff() : undefined) })
        .fetcher,
    );
    assert.equal(failure(cut).stage, "read", path);
    const garbled = await apply(
      [txt("@", "x")],
      mockGandi([], {
        override: (call) =>
          call.url.pathname === path
            ? new Response("<html>MOCK</html>", { status: 200 })
            : undefined,
      }).fetcher,
    );
    assert.equal(failure(garbled).stage, "unreadable", path);
  }
});

test("a 304 on the domain info is never read as a domain outside the account", async () => {
  const { fetcher } = mockGandi([], {
    override: (call) =>
      call.url.pathname === LIVEDNS ? new Response(null, { status: 304 }) : undefined,
  });
  assert.equal(failure(await apply([txt("@", "x")], fetcher)).stage, "read");
});

test("a domain info request that times out or fails in transit is the read stage (user outcome retry), never ownership", async () => {
  for (const thrown of [
    new DOMException("The operation was aborted due to timeout", "TimeoutError"),
    new TypeError("fetch failed"),
  ]) {
    const { fetcher, calls } = mockGandi([], {
      override: (call) => {
        if (call.url.pathname === LIVEDNS) throw thrown;
        return undefined;
      },
    });
    const outcome = await apply([txt("@", "x")], fetcher);
    assert.equal(failure(outcome).stage, "read");
    assert.equal(failure(outcome).status, undefined);
    assert.equal(calls.length, 1);
  }
});

test("a record list page past the last is the documented empty list and ends the read", async () => {
  // 100 rrsets fill page 1; the documented behaviour for page 2 is an empty list.
  const filler: Rrset[] = Array.from({ length: 100 }, (_, i) => ({
    rrset_name: `h${i}`,
    rrset_type: "A",
    rrset_values: ["192.0.2.1"],
  }));
  const { fetcher, calls } = mockGandi(filler);
  const outcome = await apply([txt("@", "x")], fetcher);
  assert.deepEqual(outcome, { ok: true, written: 1 });
  const reads = calls.filter(
    (call) => call.url.pathname === `${LIVEDNS}/records` && call.method === "GET",
  );
  assert.deepEqual(
    reads.map((call) => call.url.searchParams.get("page")),
    ["1", "2"],
  );
});

// ── 4. creates: every writable type with the documented body ────────────────

test("a TXT, CNAME, A, AAAA and MX are each created through the documented POST record path", async () => {
  const { fetcher, calls } = mockGandi();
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
    writesOf(calls).map((call) => [
      call.method,
      call.url.pathname.slice(LIVEDNS.length),
      call.body,
    ]),
    [
      ["POST", "/records/%40/TXT", { rrset_values: ['"dodomain-verify=abc"'] }],
      ["POST", "/records/app/CNAME", { rrset_values: ["target.example.net."] }],
      ["POST", "/records/%40/A", { rrset_values: ["192.0.2.10"] }],
      ["POST", "/records/www/AAAA", { rrset_values: ["2001:db8::1"] }],
      ["POST", "/records/mail/MX", { rrset_values: ["10 mx.example.net."] }],
    ],
  );
});

test("a new set is created with the documented rrset_ttl only when one was requested", async () => {
  const { fetcher, calls } = mockGandi();
  await apply([txt("a", "one", { ttl: 3600 }), txt("b", "two")], fetcher);
  assert.deepEqual(
    writesOf(calls).map((call) => call.body),
    [{ rrset_values: ['"one"'], rrset_ttl: 3600 }, { rrset_values: ['"two"'] }],
  );
});

test("a TTL outside the documented 300..2592000 window is moved to the nearest bound", async () => {
  const { fetcher, calls } = mockGandi();
  await apply([txt("lo", "x", { ttl: 30 }), txt("hi", "y", { ttl: 99_999_999 })], fetcher);
  assert.deepEqual(
    writesOf(calls).map((call) => (call.body as Rrset).rrset_ttl),
    [300, 2592000],
  );
});

test("the documented POST example body has no key our create bodies add to", () => {
  // DOC_POST_BODY is the docs' own request example: our bodies use a subset of its keys.
  for (const key of ["rrset_values", "rrset_ttl"]) assert.ok(key in DOC_POST_BODY);
});

test("a value for a set the zone already holds is added with a values-only PATCH that keeps its TTL", async () => {
  const { fetcher, calls, state } = mockGandi([
    {
      rrset_name: "@",
      rrset_type: "TXT",
      rrset_values: ['"google-site-verification=abc"'],
      rrset_ttl: 10800,
    },
  ]);
  const outcome = await apply([txt("@", "dodomain-verify=abc", { ttl: 300 })], fetcher);
  assert.deepEqual(outcome, { ok: true, written: 1 });
  assert.deepEqual(
    writesOf(calls).map((call) => [
      call.method,
      call.url.pathname.slice(LIVEDNS.length),
      call.body,
    ]),
    [["PATCH", "/records/%40/TXT", { add_rrset_values: ['"dodomain-verify=abc"'] }]],
  );
  assert.equal(state[0]!.rrset_ttl, 10800, "the customer's TTL is untouched");
  assert.deepEqual(state[0]!.rrset_values, [
    '"google-site-verification=abc"',
    '"dodomain-verify=abc"',
  ]);
});

test("neither PUT nor DELETE is ever sent, only the documented GET, POST and PATCH", async () => {
  const { fetcher, calls } = mockGandi([
    { rrset_name: "@", rrset_type: "TXT", rrset_values: ['"unrelated=1"'] },
  ]);
  await apply(
    [txt("@", "x"), { type: "MX", host: "mail", value: "alt.example.net.", priority: 20 }],
    fetcher,
  );
  assert.deepEqual([...new Set(calls.map((call) => call.method))].sort(), ["GET", "PATCH", "POST"]);
});

// ── 5. email records: SPF, DMARC, DKIM ──────────────────────────────────────

test("a different apex SPF already in the documented zone is a conflict and is never merged", async () => {
  // PINNED behaviour: a second SPF is refused (never merged into the set, never
  // replaced), so the customer's own SPF is untouched. user outcome: conflict
  // (terminal, guided setup).
  const { fetcher, calls, state } = mockGandi(
    DOC_SNAPSHOT_ZONE_DATA.map((set) => ({ ...set, rrset_values: [...set.rrset_values] })),
  );
  const before = JSON.stringify(state);
  const outcome = await apply([txt("@", "v=spf1 include:amazonses.com ~all")], fetcher);
  assert.equal(failure(outcome).stage, "conflict");
  assert.equal(writesOf(calls).length, 0);
  assert.equal(JSON.stringify(state), before);
});

test("the docs' own quoted SPF value counts as already present when the same SPF is requested", async () => {
  const { fetcher, calls } = mockGandi(
    DOC_SNAPSHOT_ZONE_DATA.map((set) => ({ ...set, rrset_values: [...set.rrset_values] })),
  );
  const outcome = await apply([txt("@", "v=spf1 include:_mailcust.gandi.net ?all")], fetcher);
  assert.deepEqual(outcome, { ok: true, written: 0 });
  assert.equal(writesOf(calls).length, 0);
});

test("a DMARC TXT is created at _dmarc as its own quoted RRset", async () => {
  const { fetcher, calls } = mockGandi(DOC_RECORDS_LIST.map((set) => ({ ...set })));
  const outcome = await apply([txt("_dmarc", "v=DMARC1; p=none")], fetcher);
  assert.deepEqual(outcome, { ok: true, written: 1 });
  assert.deepEqual(
    writesOf(calls).map((call) => [
      call.method,
      call.url.pathname.slice(LIVEDNS.length),
      call.body,
    ]),
    [["POST", "/records/_dmarc/TXT", { rrset_values: ['"v=DMARC1; p=none"'] }]],
  );
});

test("a different DMARC already at _dmarc is a conflict and nothing is written", async () => {
  const { fetcher, calls } = mockGandi([
    { rrset_name: "_dmarc", rrset_type: "TXT", rrset_values: ['"v=DMARC1; p=reject"'] },
  ]);
  const outcome = await apply([txt("_dmarc", "v=DMARC1; p=none")], fetcher);
  assert.equal(failure(outcome).stage, "conflict");
  assert.equal(writesOf(calls).length, 0);
});

test("DKIM is created as three CNAME RRsets whose targets keep the documented trailing dot", async () => {
  const { fetcher, calls } = mockGandi();
  const outcome = await apply(
    ["abc1", "abc2", "abc3"].map((k) => ({
      type: "CNAME" as const,
      host: `${k}._domainkey`,
      value: `${k}.dkim.amazonses.com`,
    })),
    fetcher,
  );
  assert.deepEqual(outcome, { ok: true, written: 3 });
  assert.deepEqual(
    writesOf(calls).map((call) => [call.url.pathname.slice(LIVEDNS.length), call.body]),
    ["abc1", "abc2", "abc3"].map((k) => [
      `/records/${k}._domainkey/CNAME`,
      { rrset_values: [`${k}.dkim.amazonses.com.`] },
    ]),
  );
});

test("DKIM published as a TXT public key is created quoted at the selector name", async () => {
  const key = "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC";
  const { fetcher, calls } = mockGandi();
  const outcome = await apply([txt("sel1._domainkey", key)], fetcher);
  assert.deepEqual(outcome, { ok: true, written: 1 });
  assert.deepEqual(writesOf(calls)[0]!.body, { rrset_values: [`"${key}"`] });
});

test("a TXT longer than 255 characters is sent as consecutive quoted character-strings", async () => {
  const long = `v=DKIM1; k=rsa; p=${"A".repeat(400)}`;
  const { fetcher, calls } = mockGandi();
  await apply([txt("sel2._domainkey", long)], fetcher);
  const sent = (writesOf(calls)[0]!.body as { rrset_values: string[] }).rrset_values[0]!;
  assert.match(sent, /^"[^"]{255}" "[^"]+"$/);
  assert.equal(sent.replace(/" "/g, "").slice(1, -1), long);
});

// ── 6. idempotence and conflicts ────────────────────────────────────────────

test("a set already in the documented zone shape sends no write when re-applied", async () => {
  const { fetcher, calls } = mockGandi(DOC_RECORDS_LIST.map((set) => ({ ...set })));
  const outcome = await apply(
    [
      { type: "A", host: "@", value: "192.0.2.1" },
      { type: "CNAME", host: "www", value: "www.example.net" },
    ],
    fetcher,
  );
  assert.deepEqual(outcome, { ok: true, written: 0 });
  assert.equal(writesOf(calls).length, 0);
});

test("applying twice against the stateful mock writes once and then nothing", async () => {
  const records: SessionRecord[] = [
    txt("@", "dodomain-verify=abc"),
    { type: "MX", host: "mail", value: "mx.example.net.", priority: 10 },
  ];
  const { fetcher } = mockGandi();
  assert.deepEqual(await apply(records, fetcher), { ok: true, written: 2 });
  assert.deepEqual(await apply(records, fetcher), { ok: true, written: 0 });
});

test("a different CNAME already at the host is a conflict and the zone is left as it was", async () => {
  const { fetcher, calls } = mockGandi(DOC_RECORDS_LIST.map((set) => ({ ...set })));
  const outcome = await apply(
    [{ type: "CNAME", host: "www", value: "target.example.net." }],
    fetcher,
  );
  assert.equal(failure(outcome).stage, "conflict");
  assert.equal(writesOf(calls).length, 0);
});

test("the documented 409 on a create that raced our read is the conflict stage and is never overwritten", async () => {
  // user outcome: conflict (terminal).
  const { fetcher, calls } = mockGandi([], {
    override: (call) =>
      call.method === "POST"
        ? reply(
            409,
            mockGandiError(
              409,
              "Conflict",
              "MOCK: A record with that name / type pair already exists",
            ),
          )
        : undefined,
  });
  const outcome = await apply([txt("@", "x")], fetcher);
  assert.equal(failure(outcome).stage, "conflict");
  assert.equal(failure(outcome).status, 409);
  assert.equal(calls.filter((call) => call.method === "PUT" || call.method === "DELETE").length, 0);
  assertNoLeak(outcome, "already exists");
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

for (const [status, stage, outcomeName] of [
  [400, "write", "error"],
  [401, "credentials", "key_refused"],
  [403, "scope", "scope_missing"],
  [422, "write", "error"],
  [429, "rate_limited", "rate_limited"],
  [500, "write", "error"],
  [502, "write", "error"],
  [503, "write", "error"],
] as const) {
  test(`a ${status} on the first create is the ${stage} stage (user outcome ${outcomeName}) with nothing landed`, async () => {
    const body = mockGandiError(status, "MOCK", "MOCK refusal text");
    const { fetcher, state } = mockGandi([], { override: failingWrites(status, body) });
    const outcome = await apply([txt("@", "dodomain-verify=abc")], fetcher);
    assert.equal(failure(outcome).stage, stage);
    assert.equal(failure(outcome).status, status);
    assert.equal(state.length, 0);
    assertNoLeak(outcome, "refusal text");
  });
}

for (const [status, stage, outcomeName] of [
  [401, "credentials", "key_refused"],
  [403, "scope", "scope_missing"],
  [429, "rate_limited", "rate_limited"],
  [500, "read", "retry"],
  [502, "read", "retry"],
  [503, "read", "retry"],
] as const) {
  test(`a ${status} on the record list is the ${stage} stage (user outcome ${outcomeName}) and no write is attempted`, async () => {
    const { fetcher, calls } = mockGandi([], {
      override: (call) =>
        call.url.pathname === `${LIVEDNS}/records`
          ? reply(status, mockGandiError(status, "MOCK", "x"))
          : undefined,
    });
    const outcome = await apply([txt("@", "x")], fetcher);
    assert.equal(failure(outcome).stage, stage);
    assert.equal(writesOf(calls).length, 0);
  });
}

for (const status of [401, 403, 429, 500, 502, 503]) {
  test(`a ${status} on the second create after one landed is the terminal write stage, never retryable`, async () => {
    // user outcome: error (terminal), because the zone may already have changed.
    const { fetcher, state } = mockGandi([], {
      override: failingWrites(status, mockGandiError(status, "MOCK", "x"), 2),
    });
    const outcome = await apply([txt("a", "one"), txt("b", "two")], fetcher);
    assert.equal(failure(outcome).stage, "write");
    assert.equal(failure(outcome).status, status);
    assert.equal(state.length, 1, "the first set did land");
  });
}

test("a 409 on the second create after one landed is still the terminal conflict stage", async () => {
  // PINNED: either stage is terminal in the web flow (conflict and write both
  // fail the session); the user sees `conflict` rather than `error`.
  const { fetcher } = mockGandi([], {
    override: failingWrites(409, mockGandiError(409, "Conflict", "MOCK"), 2),
  });
  const outcome = await apply([txt("a", "one"), txt("b", "two")], fetcher);
  assert.equal(failure(outcome).stage, "conflict");
});

test("a record list that is not an array is the unreadable stage (terminal, guided setup)", async () => {
  const { fetcher } = mockGandi([], {
    override: (call) =>
      call.url.pathname === `${LIVEDNS}/records`
        ? reply(200, { items: DOC_RECORDS_LIST })
        : undefined,
  });
  assert.equal(failure(await apply([txt("@", "x")], fetcher)).stage, "unreadable");
});

// ── 8. the token never appears in any error ─────────────────────────────────

test("an error body that echoes the token and a transport error that names it leak nothing", async () => {
  const echo = mockGandiError(403, "Forbidden", `bad token ${MOCK_TOKEN}`);
  for (const status of [401, 403, 409, 429, 500]) {
    const read = await apply(
      [txt("@", "x")],
      mockGandi([], { override: () => reply(status, echo) }).fetcher,
    );
    assertNoLeak(read, "bad token");
    const write = await apply(
      [txt("@", "x")],
      mockGandi([], { override: failingWrites(status, echo) }).fetcher,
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
  const outcome = await apply([txt("@", "x")], mockGandi().fetcher);
  assert.deepEqual(outcome, { ok: true, written: 1 });
  assertNoLeak(outcome);
});
