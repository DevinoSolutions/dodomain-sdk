// IONOS API-key connect (T-27105), core half. Every network answer below
// comes from a MOCK IONOS DNS API, built from the shapes in IONOS's own OpenAPI
// document (developer.hosting.ionos.com/docs/dns, "DNS API" 1.0.2): zones as
// `[{ id, name, type }]`, a customer zone as `{ id, name, type, records: [...] }`
// with full record names, POST /v1/zones/{zoneId}/records taking an array and
// answering 201 with the created records, DELETE
// /v1/zones/{zoneId}/records/{recordId} answering 200 (the rollback's one
// call), and errors as `[{ code, message }]`.
// No request leaves the process and no IONOS account exists yet.
import assert from "node:assert/strict";
import { test } from "node:test";

import {
  IONOS_API_ORIGIN,
  IonosError,
  applyIonosRecords,
  ionosRecordBodies,
  normalizeIonosZone,
  planIonosWrite,
  readIonosTxtValue,
  resolveIonosZone,
  type IonosExistingRecord,
} from "../src/ionos.ts";
import type { SessionRecord } from "../src/records.ts";

/** MOCK credential: never a real IONOS key. */
const MOCK_KEY = "0123456789abcdef0123456789abcdef.mock-secret_value-for-tests-only";
const credentials = { key: MOCK_KEY };
const ZONE_ID = "11af3414-ebba-11e9-8df5-66fbe8a334b4";
const inAnHour = () => new Date(Date.now() + 3_600_000);

const cname: SessionRecord = { type: "CNAME", host: "app", value: "target.example.net." };

/** The full Amazon SES set a customer adds for sending mail from their domain:
 * SPF, three DKIM CNAMEs, DMARC, and the custom MAIL FROM MX + SPF. */
const SES_SET: SessionRecord[] = [
  { type: "TXT", host: "@", value: "v=spf1 include:amazonses.com ~all" },
  { type: "CNAME", host: "abc1._domainkey", value: "abc1.dkim.amazonses.com" },
  { type: "CNAME", host: "abc2._domainkey", value: "abc2.dkim.amazonses.com" },
  { type: "CNAME", host: "abc3._domainkey", value: "abc3.dkim.amazonses.com" },
  { type: "TXT", host: "_dmarc", value: "v=DMARC1; p=none" },
  { type: "MX", host: "mail", value: "feedback-smtp.eu-west-1.amazonses.com", priority: 10 },
  { type: "TXT", host: "mail", value: "v=spf1 include:amazonses.com ~all" },
];

interface MockRecord {
  id: string;
  name: string;
  rootName: string;
  type: string;
  content: string;
  ttl: number;
  prio: number;
  disabled: boolean;
  changeDate: string;
}

interface MockCall {
  method: string;
  url: URL;
  headers: Record<string, string>;
  body: unknown;
}

/** One error answer in the documented `[{ code, message }]` shape. */
function ionosError(status: number, code: string, message = "MOCK refusal"): Response {
  return Response.json([{ code, message }], { status });
}

/**
 * A stateful MOCK of the three endpoints the adapter may call. `zones` is what
 * GET /v1/zones lists; `state` holds the records of zone ZONE_ID (named
 * `zoneName`). `override` answers a call first when it returns a Response.
 */
function mockIonos(
  initial: Array<Partial<MockRecord> & { name: string; type: string; content: string }>,
  options: {
    zoneName?: string;
    zones?: Array<{ id: string; name: string; type: string }>;
    override?: (call: MockCall) => Response | undefined;
  } = {},
) {
  const zoneName = options.zoneName ?? "customer.com";
  const zones = options.zones ?? [
    { id: ZONE_ID, name: zoneName, type: "NATIVE" },
    { id: "22bf0000-0000-0000-0000-000000000000", name: "unrelated.org", type: "NATIVE" },
  ];
  let seq = 0;
  const state: MockRecord[] = initial.map((r) => ({
    id: `rec-${++seq}`,
    rootName: zoneName,
    ttl: 3600,
    prio: 0,
    disabled: false,
    changeDate: "2026-12-13T10:00:00.000Z",
    ...r,
  }));
  const calls: MockCall[] = [];
  const fetcher = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : input.toString());
    const method = init?.method ?? "GET";
    const headers = { ...(init?.headers as Record<string, string>) };
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
    const call = { method, url, headers, body };
    calls.push(call);
    const overridden = options.override?.(call);
    if (overridden) return overridden;
    if (headers["X-API-Key"] !== MOCK_KEY)
      return ionosError(
        401,
        "UNAUTHORIZED",
        "The customer is not authorized to do this operation.",
      );
    if (method === "GET" && url.pathname === "/dns/v1/zones") return Response.json(zones);
    if (method === "GET" && url.pathname === `/dns/v1/zones/${ZONE_ID}`)
      return Response.json({ id: ZONE_ID, name: zoneName, type: "NATIVE", records: state });
    if (method === "POST" && url.pathname === `/dns/v1/zones/${ZONE_ID}/records`) {
      const sent = body as Array<
        Partial<MockRecord> & { name: string; type: string; content: string }
      >;
      const created: MockRecord[] = sent.map((r) => ({
        id: `rec-${++seq}`,
        rootName: zoneName,
        ttl: 3600,
        prio: 0,
        disabled: false,
        changeDate: "2026-12-13T10:05:00.000Z",
        ...r,
      }));
      state.push(...created);
      return Response.json(created, { status: 201 });
    }
    const one = new RegExp(`^/dns/v1/zones/${ZONE_ID}/records/([^/]+)$`).exec(url.pathname);
    if (method === "DELETE" && one) {
      const at = state.findIndex((r) => r.id === decodeURIComponent(one[1]!));
      if (at < 0) return ionosError(404, "RECORD_NOT_FOUND", "Record does not exist.");
      state.splice(at, 1);
      return new Response(null, { status: 200 });
    }
    return ionosError(404, "NOT_FOUND");
  }) as typeof fetch;
  return { fetcher, state, calls };
}

const writes = (calls: MockCall[]) => calls.filter((call) => call.method !== "GET");
const posts = (calls: MockCall[]) => calls.filter((call) => call.method === "POST");
const deletes = (calls: MockCall[]) => calls.filter((call) => call.method === "DELETE");

// ── record bodies ───────────────────────────────────────────────────────────

test("record bodies carry the full name, the bare content and the MX priority in prio", () => {
  assert.deepEqual(
    ionosRecordBodies("customer.com", [
      cname,
      { type: "MX", host: "@", value: "mx.example.net.", priority: 10, ttl: 3600 },
      { type: "TXT", host: "_dmarc", value: "v=DMARC1; p=none" },
      { type: "A", host: "@", value: "192.0.2.10" },
      { type: "AAAA", host: "www", value: "2001:db8::1" },
    ]),
    [
      { name: "app.customer.com", type: "CNAME", content: "target.example.net" },
      { name: "customer.com", type: "MX", content: "mx.example.net", ttl: 3600, prio: 10 },
      { name: "_dmarc.customer.com", type: "TXT", content: "v=DMARC1; p=none" },
      { name: "customer.com", type: "A", content: "192.0.2.10" },
      { name: "www.customer.com", type: "AAAA", content: "2001:db8::1" },
    ],
  );
});

test("a subdomain session's records are composed against the session domain inside the zone", () => {
  assert.deepEqual(
    ionosRecordBodies("shop.customer.com", [{ type: "TXT", host: "@", value: "verify=1" }]),
    [{ name: "shop.customer.com", type: "TXT", content: "verify=1" }],
  );
});

test("a requested TTL is clamped into the 300 to 86400 window and none is sent unrequested", () => {
  const [low, high, none] = ionosRecordBodies("customer.com", [
    { type: "TXT", host: "a", value: "x", ttl: 30 },
    { type: "TXT", host: "b", value: "x", ttl: 9_999_999 },
    { type: "TXT", host: "c", value: "x" },
  ]);
  assert.equal(low!.ttl, 300);
  assert.equal(high!.ttl, 86_400);
  assert.equal("ttl" in none!, false);
});

test("types the adapter does not write, a missing MX priority and non-ASCII content are refused as records", () => {
  for (const records of [
    [
      {
        type: "SRV",
        host: "_sip._tcp",
        value: "sip.example.net",
        priority: 1,
        weight: 1,
        port: 5060,
      },
    ],
    [{ type: "CAA", host: "@", value: "letsencrypt.org", flags: 0, tag: "issue" }],
    [{ type: "MX", host: "@", value: "mx.example.net" }],
    [{ type: "TXT", host: "@", value: "café" }],
  ] as SessionRecord[][]) {
    assert.throws(
      () => ionosRecordBodies("customer.com", records),
      (error: unknown) => error instanceof IonosError && error.stage === "records",
    );
  }
});

test("duplicate requested records collapse to one body", () => {
  assert.equal(ionosRecordBodies("customer.com", [cname, { ...cname }]).length, 1);
});

// ── zone resolution ─────────────────────────────────────────────────────────

test("zone resolution picks the zone that holds a subdomain, by the longest matching name", () => {
  const zones = [
    { id: "a", name: "example.co.uk", type: "NATIVE" },
    { id: "b", name: "other.com", type: "NATIVE" },
    { id: "c", name: "eu.example.co.uk", type: "NATIVE" },
  ];
  assert.deepEqual(resolveIonosZone("shop.example.co.uk", zones), {
    id: "a",
    name: "example.co.uk",
  });
  assert.deepEqual(resolveIonosZone("app.eu.example.co.uk", zones), {
    id: "c",
    name: "eu.example.co.uk",
  });
  // A suffix that is not a label boundary is not a parent zone.
  assert.throws(
    () => resolveIonosZone("notexample.co.uk", zones),
    (error: unknown) => error instanceof IonosError && error.stage === "ownership",
  );
});

test("zone resolution matches a trailing-dot or upper-case zone name the same way", () => {
  assert.deepEqual(
    resolveIonosZone("www.Customer.com", [{ id: "z", name: "CUSTOMER.COM.", type: "NATIVE" }]),
    { id: "z", name: "customer.com" },
  );
});

test("a domain no zone holds, or held only by a secondary zone, is ownership", () => {
  for (const zones of [[], [{ id: "s", name: "customer.com", type: "SLAVE" }]]) {
    assert.throws(
      () => resolveIonosZone("customer.com", zones),
      (error: unknown) => error instanceof IonosError && error.stage === "ownership",
    );
  }
});

test("a zone list outside the documented shape is unreadable", () => {
  assert.throws(
    () => resolveIonosZone("customer.com", { zones: [] }),
    (error: unknown) => error instanceof IonosError && error.stage === "unreadable",
  );
});

// ── zone normalisation ──────────────────────────────────────────────────────

test("zone records are read relative to the zone, MX with its prio, TXT quoted or bare", () => {
  assert.deepEqual(
    normalizeIonosZone(
      [
        { name: "customer.com", type: "A", content: "192.0.2.1", prio: 0, disabled: false },
        { name: "www.customer.com.", type: "CNAME", content: "customer.com.", prio: 0 },
        { name: "customer.com", type: "MX", content: "mx00.ionos.de", prio: 10 },
        { name: "customer.com", type: "MX", content: "20 mx01.ionos.de.", prio: 0 },
        { name: "customer.com", type: "TXT", content: '"v=spf1 include:_spf-eu.ionos.com ~all"' },
        { name: "_dmarc.customer.com", type: "TXT", content: "v=DMARC1; p=none" },
        { name: "customer.com", type: "NS", content: "ns1045.ui-dns.com", disabled: true },
      ],
      "customer.com",
    ),
    [
      { name: "@", type: "A", answer: "192.0.2.1", disabled: false },
      { name: "www", type: "CNAME", answer: "customer.com", disabled: false },
      { name: "@", type: "MX", answer: "10 mx00.ionos.de", disabled: false },
      { name: "@", type: "MX", answer: "20 mx01.ionos.de", disabled: false },
      { name: "@", type: "TXT", answer: "v=spf1 include:_spf-eu.ionos.com ~all", disabled: false },
      { name: "_dmarc", type: "TXT", answer: "v=DMARC1; p=none", disabled: false },
      { name: "@", type: "NS", answer: null, disabled: true },
    ],
  );
});

test("a record that cannot be read with confidence makes the zone unreadable", () => {
  for (const record of [
    { type: "A", content: "192.0.2.1" },
    { name: "customer.com", type: "TXT", content: '"unclosed' },
    { name: "customer.com", type: "MX", content: "mx.example.net" },
    { name: "bad name!.customer.com", type: "A", content: "192.0.2.1" },
  ]) {
    assert.throws(
      () => normalizeIonosZone([record], "customer.com"),
      (error: unknown) => error instanceof IonosError && error.stage === "unreadable",
    );
  }
});

test("a quoted TXT value joins its strings and undoes escapes", () => {
  assert.equal(readIonosTxtValue('"v=DKIM1; k=rsa; " "p=AB\\"C"'), 'v=DKIM1; k=rsa; p=AB"C');
  assert.equal(readIonosTxtValue("bare value"), "bare value");
  assert.equal(readIonosTxtValue('"open'), null);
});

// ── the conflict guard ──────────────────────────────────────────────────────

const row = (name: string, type: string, answer: string | null, disabled = false) =>
  ({ name, type, answer, disabled }) satisfies IonosExistingRecord;

test("the plan skips records already present and keeps the rest", () => {
  const plan = planIonosWrite("customer.com", SES_SET, "customer.com", [
    row("abc1._domainkey", "CNAME", "abc1.dkim.amazonses.com"),
  ]);
  assert.equal(plan.length, SES_SET.length - 1);
});

test("a second, different SPF at the same name is a conflict, never merged or replaced", () => {
  assert.throws(
    () =>
      planIonosWrite("customer.com", [SES_SET[0]!], "customer.com", [
        row("@", "TXT", "v=spf1 include:_spf-eu.ionos.com ~all"),
      ]),
    (error: unknown) => error instanceof IonosError && error.stage === "conflict",
  );
});

test("an unrelated TXT at the same name coexists", () => {
  assert.equal(
    planIonosWrite("customer.com", [SES_SET[0]!], "customer.com", [
      row("@", "TXT", "google-site-verification=keep"),
    ]).length,
    1,
  );
});

test("a CNAME beside another type, a second A value and a second MX value are conflicts", () => {
  for (const [record, existing] of [
    [cname, row("app", "TXT", "hello")],
    [{ type: "TXT", host: "app", value: "x" }, row("app", "CNAME", "elsewhere.example.net")],
    [{ type: "A", host: "@", value: "192.0.2.10" }, row("@", "A", "198.51.100.1")],
    [
      { type: "MX", host: "@", value: "mx.example.net", priority: 10 },
      row("@", "MX", "10 mx00.ionos.de"),
    ],
  ] as const) {
    assert.throws(
      () => planIonosWrite("customer.com", [record], "customer.com", [existing]),
      (error: unknown) => error instanceof IonosError && error.stage === "conflict",
    );
  }
});

test("our exact value sitting disabled in the zone is a conflict, never re-enabled or duplicated", () => {
  assert.throws(
    () =>
      planIonosWrite("customer.com", [cname], "customer.com", [
        row("app", "CNAME", "target.example.net", true),
      ]),
    (error: unknown) => error instanceof IonosError && error.stage === "conflict",
  );
});

// ── the apply against the MOCK API ──────────────────────────────────────────

test("a full Amazon SES set fits one apply: two reads, seven one-record creates, nothing else", async () => {
  const mock = mockIonos([
    { name: "customer.com", type: "A", content: "192.0.2.1" },
    { name: "customer.com", type: "TXT", content: "google-site-verification=keep" },
  ]);
  const before = structuredClone(mock.state);
  const outcome = await applyIonosRecords(
    { credentials, domain: "customer.com", records: SES_SET, expiresAt: inAnHour() },
    mock.fetcher,
  );
  assert.deepEqual(outcome, { ok: true, written: 7 });
  assert.deepEqual(
    mock.calls.map((call) => `${call.method} ${call.url.pathname}`),
    [
      "GET /dns/v1/zones",
      `GET /dns/v1/zones/${ZONE_ID}`,
      ...SES_SET.map(() => `POST /dns/v1/zones/${ZONE_ID}/records`),
    ],
  );
  for (const call of mock.calls) {
    assert.equal(call.url.origin, IONOS_API_ORIGIN);
    assert.equal(call.headers["X-API-Key"], MOCK_KEY);
    assert.equal("Authorization" in call.headers, false);
  }
  // Each create is an array of exactly one record.
  for (const call of writes(mock.calls)) {
    assert.ok(Array.isArray(call.body));
    assert.equal((call.body as unknown[]).length, 1);
    assert.equal(call.headers["Content-Type"], "application/json");
  }
  assert.deepEqual(writes(mock.calls)[5]!.body, [
    {
      name: "mail.customer.com",
      type: "MX",
      content: "feedback-smtp.eu-west-1.amazonses.com",
      prio: 10,
    },
  ]);
  // The zone after is the zone before plus exactly the seven creations.
  assert.equal(mock.state.length, before.length + 7);
  assert.deepEqual(mock.state.slice(0, before.length), before);
});

test("a subdomain session lands in its parent zone with full names", async () => {
  const mock = mockIonos([]);
  const outcome = await applyIonosRecords(
    {
      credentials,
      domain: "shop.customer.com",
      records: [{ type: "TXT", host: "_verify", value: "token-1" }],
      expiresAt: inAnHour(),
    },
    mock.fetcher,
  );
  assert.deepEqual(outcome, { ok: true, written: 1 });
  assert.deepEqual(writes(mock.calls)[0]!.body, [
    { name: "_verify.shop.customer.com", type: "TXT", content: "token-1" },
  ]);
});

test("records that are all present already send no write", async () => {
  const mock = mockIonos([
    { name: "app.customer.com", type: "CNAME", content: "target.example.net" },
  ]);
  const outcome = await applyIonosRecords(
    { credentials, domain: "customer.com", records: [cname], expiresAt: inAnHour() },
    mock.fetcher,
  );
  assert.deepEqual(outcome, { ok: true, written: 0 });
  assert.equal(writes(mock.calls).length, 0);
});

test("an existing SPF at the apex stops the apply before any write, and the SPF is untouched", async () => {
  const spf = "v=spf1 include:_spf-eu.ionos.com ~all";
  const mock = mockIonos([{ name: "customer.com", type: "TXT", content: spf }]);
  const outcome = await applyIonosRecords(
    { credentials, domain: "customer.com", records: SES_SET, expiresAt: inAnHour() },
    mock.fetcher,
  );
  assert.equal(outcome.ok, false);
  if (outcome.ok) return;
  assert.equal(outcome.error.stage, "conflict");
  assert.equal(writes(mock.calls).length, 0);
  assert.deepEqual(
    mock.state.map((r) => r.content),
    [spf],
  );
});

test("a refused key is credentials (401), a forbidden one is scope (403), and nothing is written", async () => {
  for (const [status, code, stage] of [
    [401, "UNAUTHORIZED", "credentials"],
    [403, "FORBIDDEN_REQUEST", "scope"],
  ] as const) {
    const mock = mockIonos([], { override: () => ionosError(status, code) });
    const outcome = await applyIonosRecords(
      { credentials, domain: "customer.com", records: [cname], expiresAt: inAnHour() },
      mock.fetcher,
    );
    assert.equal(outcome.ok, false);
    if (outcome.ok) continue;
    assert.equal(outcome.error.stage, stage);
    assert.equal(outcome.error.status, status);
    assert.equal(writes(mock.calls).length, 0);
  }
});

test("a key IONOS does not know is refused by the MOCK the same way a real 401 is", async () => {
  const mock = mockIonos([]);
  const outcome = await applyIonosRecords(
    {
      credentials: { key: "ffffffffffffffffffffffffffffffff.wrong-secret-value" },
      domain: "customer.com",
      records: [cname],
      expiresAt: inAnHour(),
    },
    mock.fetcher,
  );
  assert.deepEqual(outcome.ok ? null : [outcome.error.stage, outcome.error.status], [
    "credentials",
    401,
  ]);
});

test("a 429 before any write is rate_limited, so the customer may try again", async () => {
  const mock = mockIonos([], { override: () => new Response(null, { status: 429 }) });
  const outcome = await applyIonosRecords(
    { credentials, domain: "customer.com", records: [cname], expiresAt: inAnHour() },
    mock.fetcher,
  );
  assert.deepEqual(outcome.ok ? null : [outcome.error.stage, outcome.error.status], [
    "rate_limited",
    429,
  ]);
});

test("a 429 after two writes landed deletes both by their ids and answers rate_limited, as if nothing was written", async () => {
  let n = 0;
  const mock = mockIonos([], {
    override: (call) =>
      call.method === "POST" && ++n === 3 ? new Response(null, { status: 429 }) : undefined,
  });
  const outcome = await applyIonosRecords(
    { credentials, domain: "customer.com", records: SES_SET, expiresAt: inAnHour() },
    mock.fetcher,
  );
  assert.equal(outcome.ok, false);
  if (outcome.ok) return;
  // Nothing of ours is left, so the 429 is retryable again.
  assert.deepEqual([outcome.error.stage, outcome.error.status], ["rate_limited", 429]);
  assert.deepEqual(outcome.landed, []);
  // Two landed, the third was refused, nothing after it was sent.
  assert.equal(posts(mock.calls).length, 3);
  // The two creates are deleted, newest first, by the ids IONOS returned.
  assert.deepEqual(
    deletes(mock.calls).map((call) => call.url.pathname),
    [`/dns/v1/zones/${ZONE_ID}/records/rec-2`, `/dns/v1/zones/${ZONE_ID}/records/rec-1`],
  );
  assert.deepEqual(mock.state, []);
});

test("a refused first create (400 INVALID_RECORD) is the write stage with nothing landed", async () => {
  const mock = mockIonos([], {
    override: (call) =>
      call.method === "POST" ? ionosError(400, "INVALID_RECORD", "Record is invalid.") : undefined,
  });
  const outcome = await applyIonosRecords(
    { credentials, domain: "customer.com", records: SES_SET, expiresAt: inAnHour() },
    mock.fetcher,
  );
  assert.deepEqual(outcome.ok ? null : [outcome.error.stage, outcome.error.status], ["write", 400]);
  assert.equal(writes(mock.calls).length, 1);
  assert.equal(mock.state.length, 0);
});

test("a records limit (422 RECORDS_LIMIT_EXCEEDED) mid-set is rolled back and reported as a write that changed nothing", async () => {
  let n = 0;
  const mock = mockIonos([], {
    override: (call) =>
      call.method === "POST" && ++n === 2
        ? ionosError(422, "RECORDS_LIMIT_EXCEEDED", "Maximum limit of DNS records reached.")
        : undefined,
  });
  const outcome = await applyIonosRecords(
    { credentials, domain: "customer.com", records: SES_SET, expiresAt: inAnHour() },
    mock.fetcher,
  );
  assert.equal(outcome.ok, false);
  if (outcome.ok) return;
  // The same answer a refused FIRST create gets: write, nothing landed.
  assert.deepEqual([outcome.error.stage, outcome.error.status], ["write", 422]);
  assert.deepEqual(outcome.landed, []);
  assert.equal(deletes(mock.calls).length, 1);
  assert.equal(mock.state.length, 0);
});

test("a rollback delete that fails keeps the terminal write stage and names every record left", async () => {
  let n = 0;
  const mock = mockIonos([], {
    override: (call) => {
      if (call.method === "POST" && ++n === 4)
        return ionosError(422, "RECORDS_LIMIT_EXCEEDED", "Maximum limit of DNS records reached.");
      // The newest create's delete fails; the rest succeed.
      if (call.method === "DELETE" && call.url.pathname.endsWith("/rec-3"))
        return ionosError(500, "INTERNAL_SERVER_ERROR");
      if (call.method === "DELETE" && call.url.pathname.endsWith("/rec-1"))
        return new Response(null, { status: 502 });
      return undefined;
    },
  });
  const outcome = await applyIonosRecords(
    { credentials, domain: "customer.com", records: SES_SET, expiresAt: inAnHour() },
    mock.fetcher,
  );
  assert.equal(outcome.ok, false);
  if (outcome.ok) return;
  assert.deepEqual([outcome.error.stage, outcome.error.status], ["write", 422]);
  // Indices into the requested records: the SPF (0) and the second DKIM CNAME
  // (2) are still in the zone; the first DKIM CNAME (1) was removed.
  assert.deepEqual(outcome.landed, [0, 2]);
  assert.equal(deletes(mock.calls).length, 3, "every delete is tried, a failure stops none");
  assert.deepEqual(
    mock.state.map((r) => r.name),
    ["customer.com", "abc2._domainkey.customer.com"],
  );
});

test("the rollback never deletes a record the zone held before the apply, whatever a create answered", async () => {
  const before = [
    { name: "customer.com", type: "TXT", content: "google-site-verification=keep" },
    { name: "www.customer.com", type: "CNAME", content: "customer.com" },
  ];
  let n = 0;
  const mock = mockIonos(before, {
    override: (call) => {
      if (call.method !== "POST") return undefined;
      n += 1;
      // The first create lands, but its answer names a record that was already
      // in the zone (rec-1); the second create lands normally; the third fails.
      if (n === 1) {
        mock.state.push({
          ...mock.state[0]!,
          id: "landed-1",
          name: "customer.com",
          content: "v=spf1 include:amazonses.com ~all",
        });
        return Response.json([{ ...mock.state[0]!, id: "rec-1" }], { status: 201 });
      }
      if (n === 3) return ionosError(422, "RECORDS_LIMIT_EXCEEDED");
      return undefined;
    },
  });
  const outcome = await applyIonosRecords(
    { credentials, domain: "customer.com", records: SES_SET, expiresAt: inAnHour() },
    mock.fetcher,
  );
  assert.equal(outcome.ok, false);
  if (outcome.ok) return;
  // The record whose id we cannot trust stays, and is named.
  assert.equal(outcome.error.stage, "write");
  assert.deepEqual(outcome.landed, [0]);
  // Only the second create (an id IONOS returned for it) was deleted.
  const deleted = deletes(mock.calls).map((call) => call.url.pathname.split("/").pop());
  assert.equal(deleted.length, 1);
  assert.equal(["rec-1", "rec-2"].includes(deleted[0]!), false);
  // Both records from before the apply are untouched.
  for (const record of before)
    assert.ok(mock.state.some((r) => r.name === record.name && r.content === record.content));
  assert.ok(mock.state.some((r) => r.id === "rec-1"));
  assert.ok(mock.state.some((r) => r.id === "rec-2"));
});

test("a rollback beside existing records deletes only this apply's creates and leaves the rest as they were", async () => {
  const mock = mockIonos(
    [
      { name: "customer.com", type: "TXT", content: "google-site-verification=keep" },
      { name: "customer.com", type: "MX", content: "mx.mail.example", prio: 10 },
    ],
    {
      override: (call) =>
        call.method === "POST" && (call.body as Array<{ type: string }>)[0]!.type === "MX"
          ? new Response(null, { status: 503 })
          : undefined,
    },
  );
  const before = structuredClone(mock.state);
  const outcome = await applyIonosRecords(
    { credentials, domain: "customer.com", records: SES_SET, expiresAt: inAnHour() },
    mock.fetcher,
  );
  assert.equal(outcome.ok, false);
  if (outcome.ok) return;
  assert.deepEqual([outcome.error.stage, outcome.error.status, outcome.landed], ["write", 503, []]);
  const deleted = deletes(mock.calls).map((call) => call.url.pathname.split("/").pop());
  assert.equal(deleted.length, 5, "the five creates before the MX");
  for (const record of before) assert.equal(deleted.includes(record.id), false);
  assert.deepEqual(mock.state, before);
});

test("a create whose answer carries no usable id is never deleted, and is named as left", async () => {
  let n = 0;
  const mock = mockIonos([], {
    override: (call) => {
      if (call.method !== "POST") return undefined;
      n += 1;
      if (n === 1) {
        mock.state.push({
          ...(call.body as MockRecord[])[0]!,
          id: "rec-x",
          rootName: "customer.com",
          ttl: 3600,
          prio: 0,
          disabled: false,
          changeDate: "",
        });
        return new Response("not json", { status: 201 });
      }
      return n === 3 ? new Response(null, { status: 429 }) : undefined;
    },
  });
  const outcome = await applyIonosRecords(
    { credentials, domain: "customer.com", records: SES_SET, expiresAt: inAnHour() },
    mock.fetcher,
  );
  assert.equal(outcome.ok, false);
  if (outcome.ok) return;
  assert.deepEqual(
    [outcome.error.stage, outcome.error.status, outcome.landed],
    ["write", 429, [0]],
  );
  assert.equal(deletes(mock.calls).length, 1);
  assert.deepEqual(
    mock.state.map((r) => r.id),
    ["rec-x"],
  );
});

test("a 404 on a rollback delete means the record is already gone, so nothing of ours is left", async () => {
  let n = 0;
  const mock = mockIonos([], {
    override: (call) => {
      if (call.method === "POST" && ++n === 2) return ionosError(422, "RECORDS_LIMIT_EXCEEDED");
      if (call.method === "DELETE") {
        // The customer removed it by hand between the create and the rollback.
        mock.state.splice(0, mock.state.length);
        return ionosError(404, "RECORD_NOT_FOUND");
      }
      return undefined;
    },
  });
  const outcome = await applyIonosRecords(
    { credentials, domain: "customer.com", records: SES_SET, expiresAt: inAnHour() },
    mock.fetcher,
  );
  assert.deepEqual(outcome.ok ? null : [outcome.error.stage, outcome.landed], ["write", []]);
  assert.equal(deletes(mock.calls).length, 1);
  assert.deepEqual(mock.state, []);
});

test("a zone record read without an id makes the rollback delete nothing: any create's id could be that record's", async () => {
  let n = 0;
  const mock = mockIonos([{ name: "customer.com", type: "TXT", content: "keep" }], {
    override: (call) => {
      if (call.method === "GET" && call.url.pathname === `/dns/v1/zones/${ZONE_ID}`)
        return Response.json({
          id: ZONE_ID,
          name: "customer.com",
          type: "NATIVE",
          records: mock.state.map(({ id: _id, ...rest }) => rest),
        });
      return call.method === "POST" && ++n === 3
        ? ionosError(422, "RECORDS_LIMIT_EXCEEDED")
        : undefined;
    },
  });
  const outcome = await applyIonosRecords(
    { credentials, domain: "customer.com", records: SES_SET, expiresAt: inAnHour() },
    mock.fetcher,
  );
  assert.deepEqual(outcome.ok ? null : [outcome.error.stage, outcome.landed], ["write", [0, 1]]);
  assert.equal(deletes(mock.calls).length, 0);
  assert.equal(mock.state.length, 3);
});

test("two creates answered with the same id are both named as left and neither is deleted", async () => {
  let n = 0;
  const mock = mockIonos([], {
    override: (call) => {
      if (call.method !== "POST") return undefined;
      n += 1;
      if (n === 3) return ionosError(422, "RECORDS_LIMIT_EXCEEDED");
      const [sent] = call.body as Array<{ name: string; type: string; content: string }>;
      mock.state.push({
        ...sent!,
        id: `stored-${n}`,
        rootName: "customer.com",
        ttl: 3600,
        prio: 0,
        disabled: false,
        changeDate: "",
      });
      return Response.json([{ ...sent!, id: "same-id" }], { status: 201 });
    },
  });
  const outcome = await applyIonosRecords(
    { credentials, domain: "customer.com", records: SES_SET, expiresAt: inAnHour() },
    mock.fetcher,
  );
  assert.deepEqual(outcome.ok ? null : [outcome.error.stage, outcome.landed], ["write", [0, 1]]);
  assert.equal(deletes(mock.calls).length, 0);
  assert.equal(mock.state.length, 2);
});

test("a domain this key's zones do not hold is ownership, and no zone is read", async () => {
  const mock = mockIonos([], { zones: [{ id: "x", name: "elsewhere.net", type: "NATIVE" }] });
  const outcome = await applyIonosRecords(
    { credentials, domain: "customer.com", records: [cname], expiresAt: inAnHour() },
    mock.fetcher,
  );
  assert.deepEqual(outcome.ok ? null : outcome.error.stage, "ownership");
  assert.deepEqual(
    mock.calls.map((call) => call.url.pathname),
    ["/dns/v1/zones"],
  );
});

test("a read that fails in transit or with a 500 is read; a malformed zone is unreadable", async () => {
  const transit = (async () => {
    throw new TypeError("MOCK network down");
  }) as typeof fetch;
  const a = await applyIonosRecords(
    { credentials, domain: "customer.com", records: [cname], expiresAt: inAnHour() },
    transit,
  );
  assert.deepEqual(a.ok ? null : a.error.stage, "read");

  const server = mockIonos([], { override: () => ionosError(500, "INTERNAL_SERVER_ERROR") });
  const b = await applyIonosRecords(
    { credentials, domain: "customer.com", records: [cname], expiresAt: inAnHour() },
    server.fetcher,
  );
  assert.deepEqual(b.ok ? null : [b.error.stage, b.error.status], ["read", 500]);

  const malformed = mockIonos([], {
    override: (call) =>
      call.url.pathname === `/dns/v1/zones/${ZONE_ID}` ? Response.json({ id: ZONE_ID }) : undefined,
  });
  const c = await applyIonosRecords(
    { credentials, domain: "customer.com", records: [cname], expiresAt: inAnHour() },
    malformed.fetcher,
  );
  assert.deepEqual(c.ok ? null : c.error.stage, "unreadable");
});

test("an expired session sends no write", async () => {
  const mock = mockIonos([]);
  const outcome = await applyIonosRecords(
    { credentials, domain: "customer.com", records: [cname], expiresAt: new Date(Date.now() - 1) },
    mock.fetcher,
  );
  assert.deepEqual(outcome.ok ? null : outcome.error.stage, "expired");
  assert.equal(writes(mock.calls).length, 0);
});

test("no error, message or status ever carries the key or the provider's text", async () => {
  const mock = mockIonos([], {
    override: () => ionosError(401, "UNAUTHORIZED", `key ${MOCK_KEY} rejected`),
  });
  const outcome = await applyIonosRecords(
    { credentials, domain: "customer.com", records: [cname], expiresAt: inAnHour() },
    mock.fetcher,
  );
  assert.equal(outcome.ok, false);
  if (outcome.ok) return;
  const serialized = `${outcome.error.message} ${JSON.stringify(outcome.error)} ${String(outcome.error.stack)}`;
  assert.equal(serialized.includes(MOCK_KEY), false);
  assert.equal(serialized.includes("rejected"), false);
  assert.equal(outcome.error.cause, undefined);
});

test("an apply that succeeds sends only POST as a write: never the zone PATCH or PUT, a record PUT or a DELETE", async () => {
  const mock = mockIonos([
    { name: "customer.com", type: "TXT", content: "google-site-verification=keep" },
  ]);
  await applyIonosRecords(
    { credentials, domain: "customer.com", records: SES_SET, expiresAt: inAnHour() },
    mock.fetcher,
  );
  assert.deepEqual([...new Set(mock.calls.map((call) => call.method))].sort(), ["GET", "POST"]);
  assert.equal(
    writes(mock.calls).every((call) => call.url.pathname === `/dns/v1/zones/${ZONE_ID}/records`),
    true,
  );
});
