import assert from "node:assert/strict";
import { test } from "node:test";
import { addressWriteCases } from "./address-write-cases.ts";

import {
  applyInfomaniakRecords,
  infomaniakRecordBodies,
  InfomaniakError,
  INFOMANIAK_API_ORIGIN,
  normalizeInfomaniakZone,
  planInfomaniakWrite,
  readInfomaniakTxtValue,
  type InfomaniakStage,
} from "../src/infomaniak.ts";
import type { SessionRecord } from "../src/records.ts";

// MOCK credential value: not a real Infomaniak API token, chosen to be easy to
// find in any string it might leak into.
const MOCK_TOKEN = "MOCK-INFOMANIAK-TOKEN-DO-NOT-LOG-00000000000000";
const credentials = { token: MOCK_TOKEN };
const inAnHour = () => new Date(Date.now() + 3600_000);

interface Call {
  method: string;
  url: URL;
  headers: Record<string, string>;
  body: unknown;
}

interface MockRecord {
  id: number;
  source: string;
  type: string;
  target: string;
  ttl: number;
}

const PATH = "/2/zones/customer.com/records";

const infomaniakError = (code: string, status: number) =>
  Response.json({ result: "error", error: { code, description: `MOCK ${code}` } }, { status });

/** MOCK Infomaniak DNS API: an in-memory account whose token reaches the zone
 * `customer.com`, holding the records given. It answers the way the reference
 * documents (a create of an identical record is `dns_record_already_exists`, a
 * CNAME beside another type `dns_record_mutual_exclusion`), and refuses PUT
 * and DELETE so a destructive call can never pass unnoticed. `pageSize` pages
 * the list the way a paged envelope would. Every override answers instead of
 * the default route. No network is ever opened. */
function mockInfomaniakFetch(
  zone: Omit<MockRecord, "id">[] = [],
  override: (call: Call) => Response | Promise<Response> | undefined = () => undefined,
  pageSize?: number,
) {
  const calls: Call[] = [];
  let nextId = 1;
  const state: MockRecord[] = structuredClone(zone).map((record) => ({ id: nextId++, ...record }));
  const fetcher: typeof fetch = async (input, init) => {
    const call: Call = {
      method: init?.method ?? "GET",
      url: new URL(input instanceof Request ? input.url : input.toString()),
      headers: Object.fromEntries(Object.entries((init?.headers ?? {}) as Record<string, string>)),
      body: typeof init?.body === "string" ? JSON.parse(init.body) : undefined,
    };
    calls.push(call);
    assert.equal(init?.redirect, "error");
    assert.equal(init?.cache, "no-store");
    const answered = await override(call);
    if (answered) return answered;
    if (call.url.pathname !== PATH)
      return Response.json({ result: "error", error: { code: "not_found" } }, { status: 404 });
    if (call.method === "GET") {
      if (pageSize === undefined) return Response.json({ result: "success", data: state });
      const page = Number(call.url.searchParams.get("page"));
      return Response.json({
        result: "success",
        data: state.slice((page - 1) * pageSize, page * pageSize),
        page,
        pages: Math.max(1, Math.ceil(state.length / pageSize)),
      });
    }
    if (call.method === "POST") {
      const body = call.body as Omit<MockRecord, "id" | "ttl"> & { ttl?: number };
      if (
        state.some(
          (r) => r.source === body.source && r.type === body.type && r.target === body.target,
        )
      )
        return infomaniakError("dns_record_already_exists", 400);
      if (
        state.some(
          (r) =>
            r.source === body.source &&
            r.type !== body.type &&
            (r.type === "CNAME" || body.type === "CNAME"),
        )
      )
        return infomaniakError("dns_record_mutual_exclusion", 400);
      const created: MockRecord = { id: nextId++, ...body, ttl: body.ttl ?? 3600 };
      state.push(created);
      return Response.json({ result: "success", data: created }, { status: 201 });
    }
    return Response.json({ result: "error", error: { code: "MOCK refused" } }, { status: 405 });
  };
  return { fetcher, calls, state };
}

const cname: SessionRecord = { type: "CNAME", host: "app", value: "target.example.net." };

test("record bodies are named relative to the registered zone, apex as '.', priority inline", () => {
  const bodies = infomaniakRecordBodies("app.customer.com", [
    { type: "CNAME", host: "@", value: "Target.Example.NET." },
    { type: "TXT", host: "_dodomain-challenge", value: "dodomain-verify=CaseMatters", ttl: 30 },
    { type: "MX", host: "@", value: "mx.example.net.", priority: 10, ttl: 9_999_999 },
    { type: "A", host: "www", value: "192.0.2.10", ttl: 600 },
    { type: "AAAA", host: "v6", value: "2001:db8::1" },
  ]);
  assert.deepEqual(bodies, [
    // No TTL requested: the reference requires one, so the documented 3600 goes.
    { source: "app", type: "CNAME", target: "Target.Example.NET", ttl: 3600 },
    // TXT unquoted, case kept; a TTL under the 300 s floor is raised to it.
    {
      source: "_dodomain-challenge.app",
      type: "TXT",
      target: "dodomain-verify=CaseMatters",
      ttl: 300,
    },
    // Over the 86400 s ceiling is lowered to it.
    { source: "app", type: "MX", target: "10 mx.example.net", ttl: 86_400 },
    { source: "www.app", type: "A", target: "192.0.2.10", ttl: 600 },
    { source: "v6.app", type: "AAAA", target: "2001:db8::1", ttl: 3600 },
  ]);
  assert.deepEqual(
    infomaniakRecordBodies("customer.com", [{ type: "TXT", host: "@", value: "v=spf1 -all" }]),
    [{ source: ".", type: "TXT", target: "v=spf1 -all", ttl: 3600 }],
  );
  // The same record asked twice is one body.
  assert.equal(infomaniakRecordBodies("customer.com", [cname, cname]).length, 1);
});

test("records Infomaniak cannot take are refused before any provider call", () => {
  for (const records of [
    [],
    [{ type: "MX", host: "@", value: "mx.example.net" }],
    [{ type: "MX", host: "@", value: "mx.example.net", priority: 70000 }],
    [{ type: "TXT", host: "@", value: "x", ttl: 0 }],
    [{ type: "CAA", host: "@", value: "0 issue x" }],
    [{ type: "A", host: "@", value: "   " }],
    [{ type: "TXT", host: "@", value: "café" }],
  ] as SessionRecord[][]) {
    assert.throws(
      () => infomaniakRecordBodies("customer.com", records),
      (err: unknown) => err instanceof InfomaniakError && err.stage === "records",
    );
  }
  assert.throws(
    () => infomaniakRecordBodies("not a domain!", [cname]),
    (err: unknown) => err instanceof InfomaniakError && err.stage === "records",
  );
});

test("TXT values read back quoted or bare", () => {
  assert.equal(readInfomaniakTxtValue('"v=spf1 -all"'), "v=spf1 -all");
  assert.equal(readInfomaniakTxtValue('"a" "b"'), "ab");
  assert.equal(readInfomaniakTxtValue("bare-token"), "bare-token");
  assert.equal(readInfomaniakTxtValue('"open'), null);
  assert.equal(readInfomaniakTxtValue('"a" b'), null);
});

test("zone normalisation reads '.', '@', relative and fully qualified sources and every value", () => {
  const zone = normalizeInfomaniakZone(
    [
      { id: 1, source: ".", type: "A", target: "192.0.2.1", ttl: 3600 },
      { id: 2, source: "APP.customer.com.", type: "cname", target: "target.example.net." },
      { id: 3, source: "@", type: "TXT", target: '"v=spf1 -all"' },
      { id: 4, source: ".", type: "TXT", target: "bare-token" },
      { id: 5, source: ".", type: "MX", target: "5 mx.example.net." },
      { id: 6, source: "sub", type: "NS", target: "ns1.example.net." },
    ],
    "customer.com",
  );
  assert.deepEqual(zone, [
    { name: "@", type: "A", answer: "192.0.2.1" },
    { name: "app", type: "CNAME", answer: "target.example.net" },
    { name: "@", type: "TXT", answer: "v=spf1 -all" },
    { name: "@", type: "TXT", answer: "bare-token" },
    { name: "@", type: "MX", answer: "5 mx.example.net" },
    // A type we never compare by value can only ever conflict by type.
    { name: "sub", type: "NS", answer: null },
  ]);
});

test("a record that cannot be read with confidence is unreadable, never guessed", () => {
  for (const item of [
    null,
    { source: ".", type: "A" },
    { source: ".", type: "A", target: "   " },
    { source: ".", type: "TXT", target: '"unterminated' },
    { source: ".", type: "MX", target: "mx.example.net." },
    { source: "bad name!", type: "A", target: "192.0.2.1" },
    { source: ".", type: "A?", target: "192.0.2.1" },
  ]) {
    assert.throws(
      () => normalizeInfomaniakZone([item], "customer.com"),
      (err: unknown) => err instanceof InfomaniakError && err.stage === "unreadable",
    );
  }
});

test("the conflict guard skips records already present and refuses anything that changes the zone", () => {
  const plan = (records: SessionRecord[], existing: Parameters<typeof planInfomaniakWrite>[3]) =>
    planInfomaniakWrite("customer.com", records, "customer.com", existing);
  const conflict = (err: unknown) => err instanceof InfomaniakError && err.stage === "conflict";

  assert.deepEqual(
    plan([cname], [{ name: "app", type: "CNAME", answer: "TARGET.example.net" }]),
    [],
  );
  const proof: SessionRecord = { type: "TXT", host: "@", value: "dodomain-verify=abc" };
  assert.deepEqual(
    plan([cname, proof], [{ name: "@", type: "TXT", answer: "google-site-verification=x" }]),
    [cname, proof],
  );
  assert.throws(() => plan([cname], [{ name: "app", type: "A", answer: "192.0.2.1" }]), conflict);
  assert.throws(
    () =>
      plan(
        [{ type: "CNAME", host: "app", value: "other.example.net" }],
        [{ name: "app", type: "CNAME", answer: "target.example.net" }],
      ),
    conflict,
  );
  assert.throws(
    () =>
      plan(
        [{ type: "MX", host: "@", value: "mx.new.net", priority: 10 }],
        [{ name: "@", type: "MX", answer: "10 mx.old.net" }],
      ),
    conflict,
  );
  // A second, different SPF policy at the apex is refused, never merged or replaced.
  assert.throws(
    () =>
      plan(
        [{ type: "TXT", host: "@", value: "v=spf1 include:amazonses.com ~all" }],
        [{ name: "@", type: "TXT", answer: "v=spf1 include:_spf.google.com ~all" }],
      ),
    conflict,
  );
});

test("an apply against the MOCK API only creates records and leaves every existing one as it was", async () => {
  // 150 unrelated records over two pages of 100, plus the customer's apex TXTs.
  const filler = Array.from({ length: 150 }, (_, i) => ({
    source: `filler${i}`,
    type: "TXT",
    target: `v${i}`,
    ttl: 10800,
  }));
  const apexTxt = [
    { source: ".", type: "TXT", target: "v=spf1 include:spf.infomaniak.ch -all", ttl: 10800 },
    { source: ".", type: "TXT", target: "google-site-verification=keep", ttl: 10800 },
  ];
  const mock = mockInfomaniakFetch([...filler, ...apexTxt], undefined, 100);
  const before = structuredClone(mock.state);
  const outcome = await applyInfomaniakRecords(
    {
      credentials,
      domain: "customer.com",
      records: [cname, { type: "TXT", host: "@", value: "dodomain-verify=abc", ttl: 60 }],
      expiresAt: inAnHour(),
    },
    mock.fetcher,
  );
  assert.deepEqual(outcome, { ok: true, written: 2 });
  assert.deepEqual(
    mock.calls.map((call) => `${call.method} ${call.url.pathname}${call.url.search}`),
    [
      `GET ${PATH}?page=1&per_page=100`,
      `GET ${PATH}?page=2&per_page=100`,
      `POST ${PATH}`,
      `POST ${PATH}`,
    ],
  );
  for (const call of mock.calls) {
    assert.equal(call.url.origin, INFOMANIAK_API_ORIGIN);
    assert.equal(call.headers.Authorization, `Bearer ${MOCK_TOKEN}`);
  }
  assert.deepEqual(mock.calls[2]!.body, {
    source: "app",
    type: "CNAME",
    target: "target.example.net",
    ttl: 3600,
  });
  assert.deepEqual(mock.calls[3]!.body, {
    source: ".",
    type: "TXT",
    target: "dodomain-verify=abc",
    ttl: 300,
  });
  assert.equal(mock.calls[3]!.headers["Content-Type"], "application/json");
  // The zone after is the zone before plus exactly the two creations.
  assert.equal(mock.state.length, before.length + 2);
  assert.deepEqual(mock.state.slice(0, before.length), before);
});

test("an unpaged answer is the whole zone in one read", async () => {
  const mock = mockInfomaniakFetch([]);
  const outcome = await applyInfomaniakRecords(
    { credentials, domain: "customer.com", records: [cname], expiresAt: inAnHour() },
    mock.fetcher,
  );
  assert.deepEqual(outcome, { ok: true, written: 1 });
  assert.equal(mock.calls.filter((call) => call.method === "GET").length, 1);
});

test("records that are all present already send no write", async () => {
  const mock = mockInfomaniakFetch([
    { source: "app", type: "CNAME", target: "target.example.net", ttl: 3600 },
  ]);
  const outcome = await applyInfomaniakRecords(
    { credentials, domain: "customer.com", records: [cname], expiresAt: inAnHour() },
    mock.fetcher,
  );
  assert.deepEqual(outcome, { ok: true, written: 0 });
  assert.equal(
    mock.calls.some((call) => call.method !== "GET"),
    false,
  );
});

test("dns_record_already_exists with OUR value (it appeared after the read) is success", async () => {
  let reads = 0;
  const mock = mockInfomaniakFetch([], (call) => {
    if (call.method === "GET" && ++reads === 1)
      return Response.json({ result: "success", data: [] });
    return undefined;
  });
  // The record lands between our read and our create.
  mock.state.push({ id: 99, source: "app", type: "CNAME", target: "target.example.net", ttl: 60 });
  const outcome = await applyInfomaniakRecords(
    { credentials, domain: "customer.com", records: [cname], expiresAt: inAnHour() },
    mock.fetcher,
  );
  assert.deepEqual(outcome, { ok: true, written: 0 });
  // Read, create (already exists), re-read to confirm the value.
  assert.deepEqual(
    mock.calls.map((call) => call.method),
    ["GET", "POST", "GET"],
  );
  assert.equal(mock.state.length, 1);
  assert.equal(mock.state[0]!.ttl, 60);
});

test("dns_record_already_exists with a DIFFERENT value is a conflict, never an overwrite", async () => {
  let reads = 0;
  // The first read is empty; by the re-read someone else's CNAME is there.
  const mock = mockInfomaniakFetch([], (call) => {
    if (call.method === "GET")
      return Response.json({
        result: "success",
        data:
          ++reads === 1
            ? []
            : [{ id: 7, source: "app", type: "CNAME", target: "someone-else.example.net" }],
      });
    if (call.method === "POST") return infomaniakError("dns_record_already_exists", 400);
    return undefined;
  });
  const outcome = await applyInfomaniakRecords(
    { credentials, domain: "customer.com", records: [cname], expiresAt: inAnHour() },
    mock.fetcher,
  );
  assert.equal(outcome.ok, false);
  if (outcome.ok) return;
  assert.equal(outcome.error.stage, "conflict");
  assert.equal(outcome.error.status, 400);
  assert.equal(
    mock.calls.some((call) => call.method === "PUT" || call.method === "DELETE"),
    false,
  );
});

const failures: Array<{
  name: string;
  stage: InfomaniakStage;
  status?: number;
  zone?: Omit<MockRecord, "id">[];
  records?: SessionRecord[];
  expiresAt?: Date;
  respond?: (call: Call) => Response | Promise<Response> | undefined;
}> = [
  {
    name: "a refused token (401 not_authorized)",
    stage: "credentials",
    status: 401,
    respond: () => infomaniakError("not_authorized", 401),
  },
  {
    name: "a not_authorized code on another status",
    stage: "credentials",
    status: 400,
    respond: () => infomaniakError("not_authorized", 400),
  },
  {
    name: "a token without dns:write",
    stage: "scope",
    status: 403,
    respond: () => infomaniakError("forbidden", 403),
  },
  {
    name: "a token that reads but may not write",
    stage: "scope",
    status: 403,
    respond: (c) => (c.method === "POST" ? infomaniakError("forbidden", 403) : undefined),
  },
  {
    name: "a zone outside the token's account",
    stage: "ownership",
    status: 404,
    respond: (c) => (c.method === "GET" ? infomaniakError("not_found", 404) : undefined),
  },
  {
    name: "Infomaniak's rate limit",
    stage: "rate_limited",
    status: 429,
    respond: () => new Response(null, { status: 429 }),
  },
  {
    name: "a zone read that fails in transit",
    stage: "read",
    respond: (c) => {
      if (c.method === "GET") throw new Error(`hang up ${MOCK_TOKEN}`);
      return undefined;
    },
  },
  {
    name: "a zone read with a server error",
    stage: "read",
    status: 500,
    respond: (c) => (c.method === "GET" ? Response.json({}, { status: 500 }) : undefined),
  },
  {
    name: "a zone answer in an unknown shape",
    stage: "unreadable",
    respond: (c) => (c.method === "GET" ? Response.json({ items: [] }) : undefined),
  },
  {
    name: "a zone answer that says error with a 200",
    stage: "unreadable",
    respond: (c) => (c.method === "GET" ? Response.json({ result: "error", data: [] }) : undefined),
  },
  {
    name: "more pages than we read",
    stage: "unreadable",
    respond: (c) =>
      c.method === "GET" ? Response.json({ result: "success", data: [], pages: 21 }) : undefined,
  },
  {
    name: "an existing record in the way",
    stage: "conflict",
    zone: [{ source: "app", type: "A", target: "192.0.2.1", ttl: 3600 }],
  },
  {
    name: "a dns_record_mutual_exclusion refusal",
    stage: "conflict",
    status: 400,
    respond: (c) =>
      c.method === "POST" ? infomaniakError("dns_record_mutual_exclusion", 400) : undefined,
  },
  {
    name: "a write that fails after it was sent",
    stage: "write",
    status: 500,
    respond: (c) =>
      c.method === "POST"
        ? Response.json({ result: "error", error: { code: MOCK_TOKEN } }, { status: 500 })
        : undefined,
  },
  {
    name: "a rate limit after an earlier record landed",
    stage: "write",
    status: 429,
    records: [cname, { type: "TXT", host: "_dd", value: "dodomain-verify=abc" }],
    respond: (c) =>
      c.method === "POST" && (c.body as { type: string }).type === "TXT"
        ? new Response(null, { status: 429 })
        : undefined,
  },
  { name: "a session that expired before the write", stage: "expired", expiresAt: new Date(0) },
];

for (const failure of failures) {
  test(`${failure.name} stops the apply at ${failure.stage} with no token on the error`, async () => {
    const mock = mockInfomaniakFetch(failure.zone ?? [], failure.respond);
    const outcome = await applyInfomaniakRecords(
      {
        credentials,
        domain: "customer.com",
        records: failure.records ?? [cname],
        expiresAt: failure.expiresAt ?? inAnHour(),
      },
      mock.fetcher,
    );
    assert.equal(outcome.ok, false);
    if (outcome.ok) return;
    const { error } = outcome;
    assert.ok(error instanceof InfomaniakError);
    assert.equal(error.stage, failure.stage);
    assert.equal(error.status, failure.status);
    assert.equal(error.cause, undefined);
    // No provider error code rides out on the error either.
    assert.equal("code" in error, false);
    const everything = [
      error.message,
      String(error.stack),
      JSON.stringify(error),
      JSON.stringify(Object.getOwnPropertyNames(error).map((k) => (error as never)[k])),
      JSON.stringify(outcome),
    ].join("\n");
    assert.equal(everything.includes(MOCK_TOKEN), false);
    // Never an update or a delete, whatever happened.
    assert.equal(
      mock.calls.some((call) => call.method === "PUT" || call.method === "DELETE"),
      false,
    );
    if (!["scope", "conflict", "write"].includes(failure.stage) || failure.zone)
      assert.equal(
        mock.calls.some((call) => call.method !== "GET"),
        false,
      );
  });
}

test("a transport exception that quotes the token becomes a fixed-stage error without it", async () => {
  const outcome = await applyInfomaniakRecords(
    { credentials, domain: "customer.com", records: [cname], expiresAt: inAnHour() },
    (() => {
      throw new TypeError(`fetch exploded with ${MOCK_TOKEN}`);
    }) as unknown as typeof fetch,
  );
  assert.equal(outcome.ok, false);
  if (outcome.ok) return;
  assert.equal(outcome.error.stage, "read");
  assert.equal(String(outcome.error.stack).includes(MOCK_TOKEN), false);
});

for (const scenario of addressWriteCases) {
  test(`infomaniak address set: ${scenario.name}`, async () => {
    const plan = () =>
      planInfomaniakWrite(
        "app.customer.com",
        scenario.requested,
        "customer.com",
        scenario.existing.map((row) => ({ name: row.name, type: row.type, answer: row.value })),
      );
    if (scenario.conflict) {
      assert.throws(
        plan,
        (error: unknown) => error instanceof InfomaniakError && error.stage === "conflict",
      );
    } else {
      assert.equal(plan().length, scenario.writes);
    }
  });
}

test("the token only ever goes to the hard-coded api.infomaniak.com", async () => {
  assert.equal(INFOMANIAK_API_ORIGIN, "https://api.infomaniak.com");
  const hosts: string[] = [];
  // MOCK fetch: records the host of every request and answers nothing useful.
  const spy: typeof fetch = async (input) => {
    hosts.push(new URL(input instanceof Request ? input.url : input.toString()).host);
    return new Response(null, { status: 401 });
  };
  for (const domain of ["app.customer.com", "customer.com", "x.customer.co.uk"]) {
    const refused = await applyInfomaniakRecords(
      {
        credentials,
        domain,
        records: [{ type: "CNAME", host: "@", value: "target.example.net" }],
        expiresAt: inAnHour(),
      },
      spy,
    );
    assert.equal(refused.ok, false);
  }
  assert.deepEqual([...new Set(hosts)], ["api.infomaniak.com"]);
});
