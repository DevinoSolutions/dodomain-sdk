// name.com Core API contract (packages/core namecom.ts). Every fixture below is
// copied from name.com's own documents, read 2026-12-15:
//
//   - the Core API OpenAPI document, "name.com Core API" 1.37.0
//     (https://docs.name.com/api/v1/namecom.api.yaml): the paths
//     /core/v1/domains/{domainName}, /core/v1/domains/{domainName}/records
//     and DeleteRecord's /core/v1/domains/{domainName}/records/{id} (204, the
//     CreateRecord answer's own `DeleteCreatedRecord` link, `id` an int32),
//     the `Record`, `DNSCreateRecordBody`, `ListRecordsResponse`,
//     `PerPageLimit` (1..1000) and the 400/401/403/404/429 error schemas with
//     their `example` values;
//   - the Authentication guide (https://docs.name.com/guides/authentication.md):
//     `Authorization: Basic <base64(username:token)>`, the `janedoe:tok_12345`
//     example, production host https://api.name.com;
//   - the legacy v4 reference's DNS examples (https://www.name.com/api-docs/dns,
//     "[Deprecated] name.com v4 API Documentation"), whose `Record` model the
//     Core API kept: the ListRecords and CreateRecord example bodies.
//
// The transport is a MOCK: no request leaves the process and no name.com
// account exists. scripts/provider-smoke/namecom.mjs is the opt-in live check.
import assert from "node:assert/strict";
import { test } from "node:test";

import {
  NAMECOM_API_ORIGIN,
  applyNamecomRecords,
  namecomBasicAuthorization,
  namecomRecordBodies,
  normalizeNamecomRecords,
  readNamecomDomain,
  readNamecomRecordPage,
} from "../src/namecom.ts";

// Authentication guide: "Combine your credentials: <username>:<API-token>
// (e.g., janedoe:tok_12345)" then base64 it. The value below is that string's
// base64, so the header is the one `curl -u janedoe:tok_12345` sends.
test("the Authorization header is HTTP Basic over username:token, as the Authentication guide spells it", () => {
  assert.equal(
    namecomBasicAuthorization({ username: "janedoe", token: "tok_12345" }),
    "Basic amFuZWRvZTp0b2tfMTIzNDU=",
  );
  // The sandbox username carries "-test" (Getting Started); the header is the
  // same construction, with nothing trimmed or re-cased.
  assert.equal(
    namecomBasicAuthorization({ username: "Company-Dev-test", token: "T0k" }),
    `Basic ${Buffer.from("Company-Dev-test:T0k").toString("base64")}`,
  );
});

test("the production host is api.name.com, never the api.dev.name.com sandbox", () => {
  assert.equal(NAMECOM_API_ORIGIN, "https://api.name.com");
});

// v4 CreateRecord example request body, the Core API's DNSCreateRecordBody:
//   curl ... -X POST -H 'Content-Type: application/json'
//     --data '{"host":"www","type":"A","answer":"10.0.0.1","ttl":300}'
test("an A record's body is the documented CreateRecord example, key for key", () => {
  assert.deepEqual(
    namecomRecordBodies("example.org", [{ type: "A", host: "www", value: "10.0.0.1", ttl: 300 }]),
    [{ host: "www", type: "A", answer: "10.0.0.1", ttl: 300 }],
  );
});

test("bodies follow the Record field descriptions: apex host, MX priority field, target without a dot, TXT text", () => {
  const bodies = namecomRecordBodies("example.org", [
    // "An apex record would be specified by either an empty host "" or "@"."
    { type: "A", host: "@", value: "10.0.0.1" },
    // "Priority is only required for MX and SRV records"; answer is "the
    // target for ... MX".
    { type: "MX", host: "@", value: "mail.example.org.", priority: 10 },
    // "the target for ANAME, CNAME, MX, or NS records"
    { type: "CNAME", host: "blog", value: "target.example.net." },
    // "the text for TXT records"
    { type: "TXT", host: "_dmarc", value: "v=DMARC1; p=none" },
  ]);
  assert.deepEqual(bodies, [
    { host: "@", type: "A", answer: "10.0.0.1", ttl: 300 },
    { host: "@", type: "MX", answer: "mail.example.org", ttl: 300, priority: 10 },
    { host: "blog", type: "CNAME", answer: "target.example.net", ttl: 300 },
    { host: "_dmarc", type: "TXT", answer: "v=DMARC1; p=none", ttl: 300 },
  ]);
  // Every body carries the three required keys of DNSCreateRecordBody.
  for (const body of bodies) for (const key of ["type", "host", "answer"]) assert.ok(key in body);
});

test("a TTL under name.com's documented 300-second minimum is raised to it", () => {
  // Record.ttl: "name.com allows a minimum TTL of 300, or 5 minutes."
  const [body] = namecomRecordBodies("example.org", [
    { type: "A", host: "www", value: "10.0.0.1", ttl: 60 },
  ]);
  assert.equal(body!.ttl, 300);
});

// GetDomain answers a `Domain`; its documented example domainName is
// "example.com", "The punycode-encoded value of the domain name".
test("the GetDomain answer names the zone, and a different domain is unreadable", () => {
  const domain = { domainName: "example.com", nameservers: ["ns1.example.com", "ns2.example.com"] };
  assert.equal(readNamecomDomain("shop.example.com", domain), "example.com");
  assert.throws(() => readNamecomDomain("example.org", domain), { stage: "unreadable" });
  assert.throws(() => readNamecomDomain("example.com", { nameservers: [] }), {
    stage: "unreadable",
  });
});

// v4 ListRecords example response (the Record model the Core API kept), plus
// the ListRecordsResponse fields the Core API requires (to, from, totalCount).
const LIST_EXAMPLE = {
  records: [
    {
      id: 12345,
      domainName: "example.org",
      host: "www",
      fqdn: "www.example.org",
      type: "A",
      answer: "10.0.0.1",
      ttl: 300,
    },
  ],
  totalCount: 1,
  from: 1,
  to: 1,
};

test("the documented ListRecords example reads as one A record at www", () => {
  const page = readNamecomRecordPage(LIST_EXAMPLE, 1);
  assert.equal(page.nextPage, null);
  assert.deepEqual(normalizeNamecomRecords(page.records, "example.org"), [
    { name: "www", type: "A", answer: "10.0.0.1" },
  ]);
});

test("nextPage is followed only forward, and an explicit 0 or null default means the last page", () => {
  // "NextPage ... is only populated if there is another page of results"; the
  // Core API returns defaults explicitly (migration guide), so 0 can appear.
  assert.equal(readNamecomRecordPage({ ...LIST_EXAMPLE, nextPage: 0 }, 1).nextPage, null);
  assert.equal(readNamecomRecordPage({ ...LIST_EXAMPLE, nextPage: null }, 1).nextPage, null);
  assert.equal(readNamecomRecordPage({ ...LIST_EXAMPLE, nextPage: 2, lastPage: 3 }, 1).nextPage, 2);
  assert.throws(() => readNamecomRecordPage({ ...LIST_EXAMPLE, nextPage: 1 }, 1), {
    stage: "unreadable",
  });
  assert.throws(() => readNamecomRecordPage({ totalCount: 0 }, 1), { stage: "unreadable" });
});

test("a Record's fqdn ending in a dot, an empty or null apex host, and the MX priority field all read", () => {
  // fqdn: "It always ends in a "."". host: "" or "@" for the apex, and the
  // schema types it string|null.
  const rows = normalizeNamecomRecords(
    [
      { host: "", fqdn: "example.org.", type: "TXT", answer: "v=spf1 -all", ttl: 300 },
      { host: null, type: "MX", answer: "mx.example.net.", priority: 20, ttl: 300 },
      { host: "@", type: "A", answer: "10.0.0.1", ttl: 300 },
      {
        host: "_sip._tcp.phone",
        type: "SRV",
        answer: "1 5061 sip.example.org",
        priority: 10,
        ttl: 300,
      },
    ],
    "example.org",
  );
  assert.deepEqual(rows, [
    { name: "@", type: "TXT", answer: "v=spf1 -all" },
    { name: "@", type: "MX", answer: "20 mx.example.net" },
    { name: "@", type: "A", answer: "10.0.0.1" },
    { name: "_sip._tcp.phone", type: "SRV", answer: null },
  ]);
});

/** The JSON body the adapter sent (it always sends a string). */
const sentBody = (init?: RequestInit) => (typeof init?.body === "string" ? init.body : "");

/** One documented error answer: the schema's own `example` values. */
const ERRORS: Record<number, unknown> = {
  400: { message: "Bad Request", details: "'domainName' cannot be null" },
  401: { message: "Unauthorized" },
  403: { message: "Permission denied", details: "Failed authentication" },
  404: { message: "Not Found", details: "The requested domain does not exist." },
  429: { message: "Rate Limit Exceeded", details: "You have exceeded the rate limit." },
  500: { message: "Internal Server Error", details: "Something went wrong." },
};

function answering(status: number, at: "domain" | "list" | "create") {
  return async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : input.toString());
    const method = init?.method ?? "GET";
    const step =
      method === "POST" ? "create" : url.pathname.endsWith("/records") ? "list" : "domain";
    if (step === at)
      return Response.json(ERRORS[status], {
        status,
        headers: status === 429 ? { "x-ratelimit-reset": "1747668270" } : {},
      });
    if (step === "domain") return Response.json({ domainName: "example.org" });
    if (step === "list") return Response.json({ records: [], totalCount: 0, from: 0, to: 0 });
    return Response.json({ id: 1, domainName: "example.org", ...JSON.parse(sentBody(init)) });
  };
}

test("every documented refusal maps to its fixed stage and carries no provider text", async () => {
  const cases: Array<[number, "domain" | "list" | "create", string]> = [
    [401, "domain", "credentials"],
    [403, "domain", "scope"],
    [404, "domain", "ownership"],
    [404, "list", "ownership"],
    [429, "list", "rate_limited"],
    [500, "domain", "read"],
    [400, "create", "write"],
    [401, "create", "credentials"],
    [429, "create", "rate_limited"],
  ];
  for (const [status, at, stage] of cases) {
    const outcome = await applyNamecomRecords(
      {
        credentials: { username: "janedoe", token: "tok_12345" },
        domain: "example.org",
        records: [{ type: "A", host: "www", value: "10.0.0.1" }],
        expiresAt: new Date(Date.now() + 3_600_000),
      },
      answering(status, at),
    );
    assert.equal(outcome.ok, false, `${status} at ${at}`);
    if (outcome.ok) continue;
    assert.equal(outcome.error.stage, stage, `${status} at ${at}`);
    assert.equal(outcome.error.status, status);
    assert.doesNotMatch(
      outcome.error.message,
      /Unauthorized|Permission|Not Found|Rate Limit|Bad Request/,
    );
  }
});

test("the requests are the documented ones: GetDomain, ListRecords with perPage and page, then CreateRecord as JSON", async () => {
  const calls: Array<{ method: string; url: URL; headers: Record<string, string>; body?: string }> =
    [];
  const outcome = await applyNamecomRecords(
    {
      credentials: { username: "janedoe", token: "tok_12345" },
      domain: "www.example.org",
      records: [{ type: "A", host: "@", value: "10.0.0.1", ttl: 300 }],
      expiresAt: new Date(Date.now() + 3_600_000),
    },
    async (input, init) => {
      const url = new URL(input instanceof Request ? input.url : input.toString());
      calls.push({
        method: init?.method ?? "GET",
        url,
        headers: init?.headers as Record<string, string>,
        body: typeof init?.body === "string" ? init.body : undefined,
      });
      if (url.pathname.endsWith("/records") && init?.method === "POST")
        return Response.json({
          id: 12345,
          domainName: "example.org",
          ...JSON.parse(sentBody(init)),
        });
      // An empty zone: ListRecordsResponse with its required counters.
      if (url.pathname.endsWith("/records"))
        return Response.json({ records: [], totalCount: 0, from: 0, to: 0 });
      return Response.json({ domainName: "example.org" });
    },
  );
  assert.deepEqual(outcome, { ok: true, written: 1 });
  assert.deepEqual(
    calls.map((c) => `${c.method} ${c.url.pathname}${c.url.search}`),
    [
      "GET /core/v1/domains/example.org",
      "GET /core/v1/domains/example.org/records?perPage=1000&page=1",
      "POST /core/v1/domains/example.org/records",
    ],
  );
  for (const call of calls) {
    assert.equal(call.url.origin, "https://api.name.com");
    assert.equal(call.headers.Authorization, "Basic amFuZWRvZTp0b2tfMTIzNDU=");
  }
  // "All POST, PUT, PATCH requests for this API must include the
  // `Content-Type: application/json` header" (415 otherwise).
  assert.equal(calls[2]!.headers["Content-Type"], "application/json");
  assert.deepEqual(JSON.parse(calls[2]!.body!), {
    host: "www",
    type: "A",
    answer: "10.0.0.1",
    ttl: 300,
  });
});

/** A documented zone with two creates: the first answers the documented
 * `Record` with its server-assigned `id`, the second answers `createStatus`,
 * and DeleteRecord answers `deleteStatus` (204 when it succeeds). */
function twoCreates(createStatus: number, deleteStatus: number) {
  const calls: string[] = [];
  let posts = 0;
  const fetcher = async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : input.toString());
    const method = init?.method ?? "GET";
    calls.push(`${method} ${url.pathname}`);
    if (method === "DELETE")
      return deleteStatus === 204
        ? new Response(null, { status: 204 })
        : Response.json(ERRORS[deleteStatus], { status: deleteStatus });
    if (method === "POST") {
      posts += 1;
      if (posts === 2) return Response.json(ERRORS[createStatus], { status: createStatus });
      return Response.json({ id: 12345, domainName: "example.org", ...JSON.parse(sentBody(init)) });
    }
    if (url.pathname.endsWith("/records"))
      return Response.json({ records: [], totalCount: 0, from: 0, to: 0 });
    return Response.json({ domainName: "example.org" });
  };
  const apply = () =>
    applyNamecomRecords(
      {
        credentials: { username: "janedoe", token: "tok_12345" },
        domain: "example.org",
        records: [
          { type: "A", host: "www", value: "10.0.0.1" },
          { type: "TXT", host: "@", value: "dodomain-verify=abc" },
        ],
        expiresAt: new Date(Date.now() + 3_600_000),
      },
      fetcher,
    );
  return { calls, apply };
}

test("a refused second create deletes the first by its documented id (204) and answers as if nothing was written", async () => {
  for (const [status, stage] of [
    [400, "write"],
    [401, "credentials"],
    [403, "scope"],
    [429, "rate_limited"],
    [500, "write"],
  ] as const) {
    const { calls, apply } = twoCreates(status, 204);
    const outcome = await apply();
    assert.equal(outcome.ok, false);
    if (outcome.ok) continue;
    assert.deepEqual(
      [outcome.error.stage, outcome.error.status, outcome.landed],
      [stage, status, []],
    );
    assert.deepEqual(calls.slice(-1), ["DELETE /core/v1/domains/example.org/records/12345"]);
  }
});

test("a documented refusal of the rollback's DeleteRecord keeps the write stage and names the record left", async () => {
  for (const deleteStatus of [401, 403, 429, 500]) {
    const { apply } = twoCreates(400, deleteStatus);
    const outcome = await apply();
    assert.equal(outcome.ok, false);
    if (outcome.ok) continue;
    assert.deepEqual(
      [outcome.error.stage, outcome.error.status, outcome.landed],
      ["write", 400, [0]],
    );
    assert.doesNotMatch(outcome.error.message, /Unauthorized|Permission|Rate Limit|Internal/);
  }
});
