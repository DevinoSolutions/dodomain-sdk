import assert from "node:assert/strict";
import { test } from "node:test";
import { addressWriteCases } from "./address-write-cases.ts";

import {
  applyGandiRecords,
  gandiRrsetWrites,
  gandiTxtValue,
  GandiError,
  GANDI_API_ORIGINS,
  gandiLiveDnsBase,
  normalizeGandiZone,
  planGandiWrite,
  readGandiTxtValue,
  type GandiStage,
} from "../src/gandi.ts";
import type { SessionRecord } from "../src/records.ts";

// MOCK credential value: not a real Gandi Personal Access Token, chosen to be
// easy to find in any string it might leak into.
const MOCK_TOKEN = "pat_MOCK-GANDI-TOKEN-DO-NOT-LOG-000000000000";
const credentials = { token: MOCK_TOKEN };
const inAnHour = () => new Date(Date.now() + 3600_000);

interface Call {
  method: string;
  url: URL;
  headers: Record<string, string>;
  body: unknown;
}

interface MockRrset {
  rrset_name: string;
  rrset_type: string;
  rrset_values: string[];
  rrset_ttl?: number;
}

const PATH = "/v5/livedns/domains/customer.com";

/** MOCK Gandi LiveDNS API: an in-memory organization whose token reaches the
 * LiveDNS domain `customer.com`, holding the RRsets given. It answers the way
 * the reference documents (POST 409 on an existing set, 200 on the same
 * values; PATCH merges `add_rrset_values`), and refuses PUT and DELETE so a
 * destructive call can never pass unnoticed. Every override answers instead
 * of the default route. No network is ever opened. */
function mockGandiFetch(
  zone: MockRrset[] = [],
  override: (call: Call) => Response | Promise<Response> | undefined = () => undefined,
) {
  const calls: Call[] = [];
  const state: MockRrset[] = structuredClone(zone);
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
    const path = call.url.pathname;
    if (path === PATH && call.method === "GET") return Response.json({ fqdn: "customer.com" });
    if (path === `${PATH}/records` && call.method === "GET") {
      const page = Number(call.url.searchParams.get("page"));
      const perPage = Number(call.url.searchParams.get("per_page"));
      return Response.json(state.slice((page - 1) * perPage, page * perPage));
    }
    const one = new RegExp(`^${PATH}/records/([^/]+)/([^/]+)$`).exec(path);
    if (one) {
      const name = decodeURIComponent(one[1]!);
      const type = decodeURIComponent(one[2]!);
      const set = state.find((s) => s.rrset_name === name && s.rrset_type === type);
      const body = call.body as Record<string, unknown>;
      if (call.method === "POST") {
        const values = body.rrset_values as string[];
        if (set) {
          return JSON.stringify(set.rrset_values) === JSON.stringify(values)
            ? Response.json({ message: "MOCK same" }, { status: 200 })
            : Response.json({ message: "MOCK exists" }, { status: 409 });
        }
        state.push({
          rrset_name: name,
          rrset_type: type,
          rrset_values: values,
          ...(typeof body.rrset_ttl === "number" ? { rrset_ttl: body.rrset_ttl } : {}),
        });
        return Response.json({ message: "MOCK created" }, { status: 201 });
      }
      if (call.method === "PATCH") {
        if (!set) return Response.json({ message: "MOCK not found" }, { status: 404 });
        for (const value of (body.add_rrset_values as string[]) ?? [])
          if (!set.rrset_values.includes(value)) set.rrset_values.push(value);
        return Response.json(set);
      }
    }
    return Response.json({ message: "MOCK refused" }, { status: 405 });
  };
  return { fetcher, calls, state };
}

const cname: SessionRecord = { type: "CNAME", host: "app", value: "target.example.net." };

test("RRset writes are named relative to the registered zone in LiveDNS's value form", () => {
  const sets = gandiRrsetWrites("app.customer.com", [
    { type: "CNAME", host: "@", value: "Target.Example.NET" },
    { type: "TXT", host: "_dodomain-challenge", value: "dodomain-verify=CaseMatters", ttl: 30 },
    { type: "MX", host: "@", value: "mx.example.net.", priority: 10, ttl: 9_999_999 },
    { type: "A", host: "www", value: "192.0.2.10", ttl: 600 },
    { type: "AAAA", host: "v6", value: "2001:db8::1" },
  ]);
  assert.deepEqual(sets, [
    // Targets fully qualified with a trailing dot (relative in master-file form otherwise).
    { name: "app", type: "CNAME", values: ["Target.Example.NET."] },
    // TXT quoted as the docs' own TXT bodies are, case kept; a TTL under
    // LiveDNS's 300 s floor is raised to it.
    {
      name: "_dodomain-challenge.app",
      type: "TXT",
      values: ['"dodomain-verify=CaseMatters"'],
      ttl: 300,
    },
    // Over the 2592000 s ceiling is lowered to it.
    { name: "app", type: "MX", values: ["10 mx.example.net."], ttl: 2_592_000 },
    { name: "www.app", type: "A", values: ["192.0.2.10"], ttl: 600 },
    { name: "v6.app", type: "AAAA", values: ["2001:db8::1"] },
  ]);
  // Two values of one name and type are one RRset.
  assert.deepEqual(
    gandiRrsetWrites("customer.com", [
      { type: "TXT", host: "@", value: "a" },
      { type: "TXT", host: "@", value: "b" },
    ]),
    [{ name: "@", type: "TXT", values: ['"a"', '"b"'] }],
  );
});

test("TXT values are quoted, escaped and split into 255-character strings, and read back", () => {
  assert.equal(gandiTxtValue('say "hi" \\ there'), '"say \\"hi\\" \\\\ there"');
  const long = "k".repeat(300);
  assert.equal(gandiTxtValue(long), `"${"k".repeat(255)}" "${"k".repeat(45)}"`);
  for (const value of ["v=spf1 -all", 'say "hi" \\ there', long])
    assert.equal(readGandiTxtValue(gandiTxtValue(value)), value);
  // A bare (unquoted) stored value is taken as is; a broken quote is unreadable.
  assert.equal(readGandiTxtValue("some-text-value"), "some-text-value");
  assert.equal(readGandiTxtValue('"open'), null);
  assert.equal(readGandiTxtValue('"a" b'), null);
});

test("records LiveDNS cannot take are refused before any provider call", () => {
  for (const records of [
    [],
    [{ type: "MX", host: "@", value: "mx.example.net" }],
    [{ type: "MX", host: "@", value: "mx.example.net", priority: 70000 }],
    [{ type: "TXT", host: "@", value: "x", ttl: 0 }],
    [{ type: "CAA", host: "@", value: "0 issue x" }],
    [{ type: "A", host: "@", value: "   " }],
    // add_rrset_values items are printable ASCII only (the PATCH schema's pattern).
    [{ type: "TXT", host: "@", value: "café" }],
  ] as SessionRecord[][]) {
    assert.throws(
      () => gandiRrsetWrites("customer.com", records),
      (err: unknown) => err instanceof GandiError && err.stage === "records",
    );
  }
  assert.throws(
    () => gandiRrsetWrites("not a domain!", [cname]),
    (err: unknown) => err instanceof GandiError && err.stage === "records",
  );
});

test("zone normalisation reads relative, apex and fully qualified names and every value", () => {
  const zone = normalizeGandiZone(
    [
      { rrset_name: "@", rrset_type: "A", rrset_values: ["192.0.2.1"], rrset_ttl: 10800 },
      {
        rrset_name: "APP.customer.com.",
        rrset_type: "cname",
        rrset_values: ["target.example.net."],
      },
      { rrset_name: "@", rrset_type: "TXT", rrset_values: ['"v=spf1 -all"', "bare-token"] },
      { rrset_name: "@", rrset_type: "MX", rrset_values: ["5 mx.example.net."] },
      { rrset_name: "sub", rrset_type: "NS", rrset_values: ["ns1.example.net."] },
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

test("an RRset that cannot be read with confidence is unreadable, never guessed", () => {
  for (const item of [
    null,
    { rrset_name: "@", rrset_type: "A" },
    { rrset_name: "@", rrset_type: "A", rrset_values: [] },
    { rrset_name: "@", rrset_type: "TXT", rrset_values: ['"unterminated'] },
    { rrset_name: "@", rrset_type: "MX", rrset_values: ["mx.example.net."] },
    { rrset_name: "bad name!", rrset_type: "A", rrset_values: ["192.0.2.1"] },
    { rrset_name: "@", rrset_type: "A?", rrset_values: ["192.0.2.1"] },
  ]) {
    assert.throws(
      () => normalizeGandiZone([item], "customer.com"),
      (err: unknown) => err instanceof GandiError && err.stage === "unreadable",
    );
  }
});

test("the conflict guard skips records already present and refuses anything that changes the zone", () => {
  const plan = (records: SessionRecord[], existing: Parameters<typeof planGandiWrite>[3]) =>
    planGandiWrite("customer.com", records, "customer.com", existing);
  const conflict = (err: unknown) => err instanceof GandiError && err.stage === "conflict";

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
        [{ type: "A", host: "@", value: "192.0.2.2" }],
        [{ name: "@", type: "ALIAS", answer: null }],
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

test("an apply against the MOCK API appends to an existing TXT set without touching its other values or TTL", async () => {
  // 150 unrelated RRsets: two pages of 100.
  const filler: MockRrset[] = Array.from({ length: 150 }, (_, i) => ({
    rrset_name: `filler${i}`,
    rrset_type: "TXT",
    rrset_values: [`"v${i}"`],
    rrset_ttl: 10800,
  }));
  const apexTxt: MockRrset = {
    rrset_name: "@",
    rrset_type: "TXT",
    rrset_values: ['"v=spf1 include:_mailcust.gandi.net ?all"', '"google-site-verification=keep"'],
    rrset_ttl: 10800,
  };
  const mock = mockGandiFetch([...filler, apexTxt]);
  const before = structuredClone(mock.state);
  const outcome = await applyGandiRecords(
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
      `GET ${PATH}`,
      `GET ${PATH}/records?page=1&per_page=100`,
      `GET ${PATH}/records?page=2&per_page=100`,
      `POST ${PATH}/records/app/CNAME`,
      `PATCH ${PATH}/records/%40/TXT`,
    ],
  );
  for (const call of mock.calls) {
    assert.ok(call.url.toString().startsWith("https://api.gandi.net/v5/livedns/"));
    assert.equal(call.headers.Authorization, `Bearer ${MOCK_TOKEN}`);
  }
  // A new set is created with its values (and the clamped TTL when one was asked).
  assert.deepEqual(mock.calls[3]!.body, { rrset_values: ["target.example.net."] });
  // An existing set only gains a value: no removal and no TTL in the body.
  assert.deepEqual(mock.calls[4]!.body, { add_rrset_values: ['"dodomain-verify=abc"'] });
  assert.equal(mock.calls[4]!.headers["Content-Type"], "application/json");
  // The zone after is the zone before plus exactly the two additions.
  const after = mock.state;
  assert.equal(after.length, before.length + 1);
  assert.deepEqual(
    after.find((s) => s.rrset_name === "@")!,
    {
      ...apexTxt,
      rrset_values: [...apexTxt.rrset_values, '"dodomain-verify=abc"'],
    },
  );
  assert.deepEqual(after.at(-1), {
    rrset_name: "app",
    rrset_type: "CNAME",
    rrset_values: ["target.example.net."],
  });
  assert.deepEqual(after.slice(0, 150), before.slice(0, 150));
});

test("records that are all present already send no write", async () => {
  const mock = mockGandiFetch([
    { rrset_name: "app", rrset_type: "CNAME", rrset_values: ["target.example.net."] },
  ]);
  const outcome = await applyGandiRecords(
    { credentials, domain: "customer.com", records: [cname], expiresAt: inAnHour() },
    mock.fetcher,
  );
  assert.deepEqual(outcome, { ok: true, written: 0 });
  assert.equal(
    mock.calls.some((call) => call.method !== "GET"),
    false,
  );
});

const failures: Array<{
  name: string;
  stage: GandiStage;
  status?: number;
  zone?: MockRrset[];
  records?: SessionRecord[];
  expiresAt?: Date;
  respond?: (call: Call) => Response | Promise<Response> | undefined;
}> = [
  {
    name: "a refused token",
    stage: "credentials",
    status: 401,
    respond: () => Response.json({ code: 401, message: "Unauthorized" }, { status: 401 }),
  },
  {
    name: "an expired or under-permissioned token",
    stage: "scope",
    status: 403,
    respond: () => Response.json({ code: 403, message: "Forbidden" }, { status: 403 }),
  },
  {
    name: "a token that reads but may not write",
    stage: "scope",
    status: 403,
    respond: (c) =>
      c.method === "POST"
        ? Response.json({ code: 403, message: "no" }, { status: 403 })
        : undefined,
  },
  {
    name: "a domain outside LiveDNS or the token's organization",
    stage: "ownership",
    status: 404,
    respond: (c) =>
      c.url.pathname === PATH ? Response.json({ code: 404 }, { status: 404 }) : undefined,
  },
  {
    name: "a domain lookup with a server error",
    stage: "read",
    status: 503,
    respond: (c) =>
      c.url.pathname === PATH ? Response.json({ code: 503 }, { status: 503 }) : undefined,
  },
  {
    name: "a domain lookup that times out",
    stage: "read",
    respond: (c) => {
      if (c.url.pathname === PATH)
        throw new DOMException("The operation timed out.", "TimeoutError");
      return undefined;
    },
  },
  {
    name: "a domain lookup that fails in transit",
    stage: "read",
    respond: (c) => {
      if (c.url.pathname === PATH) throw new TypeError(`fetch failed ${MOCK_TOKEN}`);
      return undefined;
    },
  },
  {
    name: "domain info naming another domain",
    stage: "ownership",
    respond: (c) =>
      c.url.pathname === PATH && c.method === "GET"
        ? Response.json({ fqdn: "other.com" })
        : undefined,
  },
  {
    name: "Gandi's rate limit",
    stage: "rate_limited",
    status: 429,
    respond: () => new Response(null, { status: 429 }),
  },
  {
    name: "a zone read that fails in transit",
    stage: "read",
    respond: (c) => {
      if (c.url.pathname.startsWith(`${PATH}/records`)) throw new Error(`hang up ${MOCK_TOKEN}`);
      return undefined;
    },
  },
  {
    name: "a zone read with a server error",
    stage: "read",
    status: 500,
    respond: (c) =>
      c.url.pathname.startsWith(`${PATH}/records`) ? Response.json({}, { status: 500 }) : undefined,
  },
  {
    name: "a zone answer in an unknown shape",
    stage: "unreadable",
    respond: (c) =>
      c.url.pathname === `${PATH}/records` ? Response.json({ items: [] }) : undefined,
  },
  {
    name: "an existing record in the way",
    stage: "conflict",
    zone: [{ rrset_name: "app", rrset_type: "A", rrset_values: ["192.0.2.1"] }],
  },
  {
    name: "a set that appeared between the read and the create",
    stage: "conflict",
    status: 409,
    respond: (c) =>
      c.method === "POST" ? Response.json({ code: 409 }, { status: 409 }) : undefined,
  },
  {
    name: "a write that fails after it was sent",
    stage: "write",
    status: 500,
    respond: (c) =>
      c.method === "POST" ? Response.json({ message: MOCK_TOKEN }, { status: 500 }) : undefined,
  },
  {
    name: "a rate limit after an earlier set landed",
    stage: "write",
    status: 429,
    records: [cname, { type: "TXT", host: "_dd", value: "dodomain-verify=abc" }],
    respond: (c) =>
      c.method === "POST" && c.url.pathname.endsWith("/TXT")
        ? new Response(null, { status: 429 })
        : undefined,
  },
  { name: "a session that expired before the write", stage: "expired", expiresAt: new Date(0) },
];

for (const failure of failures) {
  test(`${failure.name} stops the apply at ${failure.stage} with no token on the error`, async () => {
    const mock = mockGandiFetch(failure.zone ?? [], failure.respond);
    const outcome = await applyGandiRecords(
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
    assert.ok(error instanceof GandiError);
    assert.equal(error.stage, failure.stage);
    assert.equal(error.status, failure.status);
    assert.equal(error.cause, undefined);
    const everything = [
      error.message,
      String(error.stack),
      JSON.stringify(error),
      JSON.stringify(Object.getOwnPropertyNames(error).map((k) => (error as never)[k])),
      JSON.stringify(outcome),
    ].join("\n");
    assert.equal(everything.includes(MOCK_TOKEN), false);
    assert.equal(everything.includes("pat_"), false);
    // Never a replace or a delete, whatever happened.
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
  const outcome = await applyGandiRecords(
    { credentials, domain: "customer.com", records: [cname], expiresAt: inAnHour() },
    (() => {
      throw new TypeError(`fetch exploded with ${MOCK_TOKEN}`);
    }) as unknown as typeof fetch,
  );
  assert.equal(outcome.ok, false);
  if (outcome.ok) return;
  // Nothing reached Gandi, so nothing says the domain is outside the account.
  assert.equal(outcome.error.stage, "read");
  assert.equal(String(outcome.error.stack).includes(MOCK_TOKEN), false);
});

for (const scenario of addressWriteCases) {
  test(`gandi address set: ${scenario.name}`, async () => {
    const plan = () =>
      planGandiWrite(
        "app.customer.com",
        scenario.requested,
        "customer.com",
        scenario.existing.map((row) => ({ name: row.name, type: row.type, answer: row.value })),
      );
    if (scenario.conflict) {
      assert.throws(
        plan,
        (error: unknown) => error instanceof GandiError && error.stage === "conflict",
      );
    } else {
      assert.equal(plan().length, scenario.writes);
    }
  });
}

test("the API host is production by default, Gandi's sandbox on request, and never any other host", async () => {
  assert.deepEqual(
    [...GANDI_API_ORIGINS],
    ["https://api.gandi.net", "https://api.sandbox.gandi.net"],
  );
  assert.equal(gandiLiveDnsBase(), "https://api.gandi.net/v5/livedns");
  assert.equal(
    gandiLiveDnsBase("https://api.sandbox.gandi.net"),
    "https://api.sandbox.gandi.net/v5/livedns",
  );
  const hosts: string[] = [];
  // MOCK fetch: records the host of every request and answers nothing useful.
  const spy: typeof fetch = async (input) => {
    hosts.push(new URL(input instanceof Request ? input.url : input.toString()).host);
    return new Response(null, { status: 401 });
  };
  const input = {
    credentials: { token: "mock-gandi-token-0000" },
    domain: "app.customer.com",
    records: [{ type: "CNAME" as const, host: "app", value: "target.example.net" }],
    expiresAt: new Date(Date.now() + 60_000),
  };
  const refused = await applyGandiRecords(
    { ...input, apiOrigin: "https://api.sandbox.gandi.net" },
    spy,
  );
  assert.equal(refused.ok, false);
  assert.deepEqual(hosts, ["api.sandbox.gandi.net"]);
  hosts.length = 0;
  await assert.rejects(
    applyGandiRecords(
      { ...input, apiOrigin: "https://attacker.example" as unknown as "https://api.gandi.net" },
      spy,
    ),
    /not one of GANDI_API_ORIGINS/,
  );
  assert.deepEqual(hosts, []);
});
