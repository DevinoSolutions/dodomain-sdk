import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { addressWriteCases } from "./address-write-cases.ts";

import { detectProvider } from "../src/detect.ts";
import {
  applyNamecheapRecords,
  buildNamecheapAuthorizeUrl,
  namecheapPkce,
  namecheapRecordItems,
  parseNamecheapMcpMessages,
  parseNamecheapZone,
  planNamecheapWrite,
  zNamecheapCallback,
  NAMECHEAP_AUTHORIZE_URL,
  NAMECHEAP_ISSUER,
  NAMECHEAP_MCP_RESOURCE,
  NAMECHEAP_MCP_URL,
  NAMECHEAP_SCOPE,
  NAMECHEAP_TOKEN_URL,
  NamecheapError,
} from "../src/namecheap.ts";
import { RECORD_TYPES, TIER_WRITABLE_TYPES } from "../src/record-capabilities.ts";
import type { SessionRecord } from "../src/records.ts";

const config = {
  clientId: "mock-public-client",
  redirectUri: "https://dev-app.dodomain.io/api/v1/namecheap/callback",
};
const mockCredential = "MOCK-NAMECHEAP-TOKEN-NEVER-LOG";
const baseInput = {
  config,
  code: "mock-code",
  verifier: "mock-verifier",
  domain: "app.customer.com",
  records: [{ type: "TXT", host: "_dodomain-challenge", value: "mock-proof" }] as SessionRecord[],
  expiresAt: new Date(Date.now() + 3600_000),
};

function urlOf(input: Parameters<typeof fetch>[0]): URL {
  return new URL(input instanceof Request ? input.url : input.toString());
}
function bodyOf(init?: RequestInit): string {
  assert.equal(typeof init?.body, "string");
  return init!.body as string;
}

interface ToolCall {
  name: string;
  arguments: Record<string, unknown>;
}

/** A dns_records_get result as Namecheap documents it, in structuredContent. */
function zone(items: unknown[], extra: Record<string, unknown> = {}) {
  return { structuredContent: { items, total: items.length, ...extra } };
}

// MOCK Namecheap OAuth + MCP over HTTP. Every call is confined to these fake
// responses: no real provider, resolver, database, credentials or queue.
function mockNamecheap(
  options: {
    /** What dns_records_get returns as its tool result. */
    readResult?: unknown;
    /** What dns_records_get returns once a save was made (the re-read). */
    rereadResult?: unknown;
    /** The token endpoint's raw response body. */
    tokenBody?: string;
    /** What dns_records_save returns as its tool result. */
    saveResult?: unknown;
    /** Make one stage answer with an HTTP status. */
    failStage?: "exchange" | "initialize" | "read" | "write";
    status?: number;
    /** Make one tool answer HTTP 200 with isError and this documented code. */
    toolError?: { tool: string; code: string };
    /** Make one tool answer a JSON-RPC error with this code. */
    rpcError?: { tool: string; code: number };
    /** Answer JSON-RPC with SSE (default) or plain JSON. */
    sse?: boolean;
  } = {},
) {
  const calls: string[] = [];
  const tools: ToolCall[] = [];
  const sessionIds: (string | null)[] = [];
  let saved = false;
  const fetcher: typeof fetch = async (rawUrl, init) => {
    const url = urlOf(rawUrl);
    assert.equal(init?.cache, "no-store");
    assert.equal(init?.redirect, "error");
    assert.ok(init?.signal);
    assert.equal(init?.method, "POST");
    if (url.href === NAMECHEAP_TOKEN_URL) {
      calls.push("exchange");
      const headers = new Headers(init?.headers);
      assert.equal(headers.get("content-type"), "application/x-www-form-urlencoded");
      const body = new URLSearchParams(bodyOf(init));
      assert.equal(body.get("grant_type"), "authorization_code");
      assert.equal(body.get("code"), baseInput.code);
      assert.equal(body.get("redirect_uri"), config.redirectUri);
      assert.equal(body.get("client_id"), config.clientId);
      assert.equal(body.get("code_verifier"), baseInput.verifier);
      assert.equal(body.get("resource"), NAMECHEAP_MCP_RESOURCE);
      assert.equal(body.has("client_secret"), false);
      if (options.failStage === "exchange")
        return Response.json({ error: mockCredential }, { status: options.status ?? 400 });
      if (options.tokenBody !== undefined)
        return new Response(options.tokenBody, {
          headers: { "content-type": "application/json" },
        });
      return Response.json({
        access_token: mockCredential,
        token_type: "Bearer",
        expires_in: 3600,
      });
    }
    assert.equal(url.href, NAMECHEAP_MCP_URL);
    const headers = new Headers(init?.headers);
    assert.equal(headers.get("authorization"), `Bearer ${mockCredential}`);
    assert.equal(headers.get("accept"), "application/json, text/event-stream");
    assert.equal(headers.get("mcp-protocol-version"), "2025-06-18");
    const message = JSON.parse(bodyOf(init)) as {
      id?: number;
      method: string;
      params?: Record<string, unknown>;
    };
    calls.push(message.method);
    sessionIds.push(headers.get("mcp-session-id"));
    const send = (payload: unknown, extra: Record<string, string> = {}) =>
      options.sse === false
        ? Response.json(payload, { headers: extra })
        : new Response(`event: message\ndata: ${JSON.stringify(payload)}\n\n`, {
            headers: { "content-type": "text/event-stream", ...extra },
          });
    const reply = (result: unknown, extra: Record<string, string> = {}) =>
      send({ jsonrpc: "2.0", id: message.id, result }, extra);
    if (message.method === "initialize") {
      if (options.failStage === "initialize")
        return new Response(mockCredential, { status: options.status ?? 500 });
      return reply(
        { protocolVersion: "2025-06-18", capabilities: {}, serverInfo: { name: "mock" } },
        { "mcp-session-id": "mock-session-1" },
      );
    }
    if (message.method === "notifications/initialized") {
      assert.equal(message.id, undefined);
      return new Response(null, { status: 202 });
    }
    assert.equal(message.method, "tools/call");
    const call = message.params as unknown as ToolCall;
    tools.push(call);
    const stage = call.name === "dns_records_get" ? "read" : "write";
    if (options.failStage === stage)
      return new Response(mockCredential, { status: options.status ?? 500 });
    if (options.rpcError?.tool === call.name)
      return send({
        jsonrpc: "2.0",
        id: message.id,
        error: { code: options.rpcError.code, message: `Tool ${call.name} not found` },
      });
    if (options.toolError?.tool === call.name)
      return reply({
        isError: true,
        content: [{ type: "text", text: `${options.toolError.code}: ${mockCredential}` }],
        structuredContent: { error: { code: options.toolError.code, detail: mockCredential } },
      });
    if (call.name === "dns_records_get" && saved && options.rereadResult !== undefined)
      return reply(options.rereadResult);
    if (call.name === "dns_records_save") saved = true;
    if (call.name === "dns_records_get")
      return reply(
        options.readResult ??
          zone([{ type: "A", name: "@", address: "192.0.2.1", ttl: 1800, group: "custom" }]),
      );
    return reply(options.saveResult ?? { structuredContent: { saved: 1 } });
  };
  return { fetcher, calls, tools, sessionIds };
}

test("the authorize URL asks for the write scope only, with PKCE S256 and the MCP server as the resource", () => {
  const { verifier, challenge } = namecheapPkce();
  assert.equal(challenge, createHash("sha256").update(verifier).digest("base64url"));
  const state = "a".repeat(32);
  const url = new URL(buildNamecheapAuthorizeUrl(config, state, challenge));
  assert.equal(`${url.origin}${url.pathname}`, NAMECHEAP_AUTHORIZE_URL);
  assert.deepEqual(Object.fromEntries(url.searchParams), {
    response_type: "code",
    client_id: config.clientId,
    redirect_uri: config.redirectUri,
    scope: "mcp.namecheap.com.write",
    code_challenge: challenge,
    code_challenge_method: "S256",
    state,
    resource: "https://mcp.namecheap.com/",
  });
  assert.equal(NAMECHEAP_SCOPE, "mcp.namecheap.com.write");
  assert.doesNotMatch(url.search, /offline_access|openid/);
  assert.throws(() => buildNamecheapAuthorizeUrl({ ...config, clientId: "" }, state, challenge));
  assert.throws(() => buildNamecheapAuthorizeUrl(config, state, "short"));
  assert.throws(() => buildNamecheapAuthorizeUrl(config, "not a state", challenge));
});

test("a code callback must carry Namecheap's own iss (RFC 9207): a missing or foreign issuer is refused, and extra parameters are dropped", () => {
  const state = "b".repeat(32);
  assert.equal(
    zNamecheapCallback.safeParse({ state, code: "c", iss: NAMECHEAP_ISSUER }).success,
    true,
  );
  // No iss on a code response: refused, so the code is never exchanged.
  assert.equal(zNamecheapCallback.safeParse({ state, code: "c" }).success, false);
  // An error response without iss stays accepted until the live proof (it exchanges nothing).
  assert.equal(zNamecheapCallback.safeParse({ state, error: "access_denied" }).success, true);
  assert.equal(
    zNamecheapCallback.safeParse({ state, code: "c", iss: "https://evil.example" }).success,
    false,
  );
  assert.equal(
    zNamecheapCallback.safeParse({ state, error: "access_denied", iss: NAMECHEAP_ISSUER }).success,
    true,
  );
  assert.equal(zNamecheapCallback.safeParse({ state, code: "c", error: "x" }).success, false);
  const parsed = zNamecheapCallback.parse({
    state,
    code: "c",
    iss: NAMECHEAP_ISSUER,
    scope: "x",
    session_state: "y",
  });
  assert.deepEqual(Object.keys(parsed).sort(), ["code", "iss", "state"]);
});

test("each writable type becomes the documented dns_records_save shape, named relative to the registered domain", () => {
  const { zone: zoneName, items } = namecheapRecordItems("app.customer.com", [
    { type: "A", host: "@", value: "192.0.2.10" },
    { type: "AAAA", host: "www", value: "2001:db8::10" },
    { type: "CNAME", host: "cdn", value: "target.example.net." },
    { type: "TXT", host: "_dodomain-challenge", value: 'v=proof "quoted"', ttl: 300 },
    { type: "MX", host: "@", value: "mx.example.net.", priority: 10, ttl: 30 },
  ]);
  assert.equal(zoneName, "customer.com");
  assert.deepEqual(items, [
    { type: "A", name: "app", address: "192.0.2.10" },
    { type: "AAAA", name: "www.app", address: "2001:db8::10" },
    { type: "CNAME", name: "cdn.app", cname: "target.example.net" },
    { type: "TXT", name: "_dodomain-challenge.app", ttl: 300, value: 'v=proof "quoted"' },
    { type: "MX", name: "app", ttl: 60, exchange: "mx.example.net", preference: 10 },
  ]);
  assert.equal(
    namecheapRecordItems("customer.com", [{ type: "TXT", host: "@", value: "x", ttl: 86400 }])
      .items[0]!.ttl,
    3600,
  );
});

test("records the adapter cannot write are refused before any request", async () => {
  const unwritable = RECORD_TYPES.filter(
    (type) => !TIER_WRITABLE_TYPES.namecheap_oauth.includes(type),
  );
  assert.deepEqual([...TIER_WRITABLE_TYPES.namecheap_oauth], ["A", "AAAA", "CNAME", "TXT", "MX"]);
  for (const type of unwritable) {
    assert.throws(
      () =>
        namecheapRecordItems("customer.com", [
          { type, host: "@", value: "x", priority: 1, weight: 1, port: 1, flags: 0, tag: "issue" },
        ] as SessionRecord[]),
      (error: unknown) => error instanceof NamecheapError && error.stage === "records",
      type,
    );
  }
  assert.throws(() =>
    namecheapRecordItems("customer.com", [{ type: "MX", host: "@", value: "mx.example.net" }]),
  );
  const mock = mockNamecheap();
  const outcome = await applyNamecheapRecords(
    { ...baseInput, records: [{ type: "SRV", host: "_sip._tcp", value: "x" } as SessionRecord] },
    mock.fetcher,
  );
  assert.equal(outcome.ok, false);
  if (!outcome.ok) assert.equal(outcome.error.stage, "records");
  assert.deepEqual(mock.calls, []);
});

test("one apply exchanges the code, reads the zone, and saves only the missing records without force", async () => {
  const mock = mockNamecheap({
    readResult: zone([
      { type: "TXT", name: "_dodomain-challenge.app", value: "mock-proof", ttl: 1800 },
    ]),
  });
  const records: SessionRecord[] = [
    { type: "TXT", host: "_dodomain-challenge", value: "mock-proof" },
    { type: "CNAME", host: "www", value: "edge.example.net" },
  ];
  const outcome = await applyNamecheapRecords({ ...baseInput, records }, mock.fetcher);
  assert.deepEqual(outcome, { ok: true, written: 1, afterSave: { kind: "intact" } });
  assert.deepEqual(mock.calls, [
    "exchange",
    "initialize",
    "notifications/initialized",
    "tools/call",
    "tools/call",
    "tools/call",
  ]);
  // The session id from initialize rides on every later request.
  assert.deepEqual(mock.sessionIds, [
    null,
    "mock-session-1",
    "mock-session-1",
    "mock-session-1",
    "mock-session-1",
  ]);
  assert.deepEqual(mock.tools, [
    { name: "dns_records_get", arguments: { domainName: "customer.com", take: 500 } },
    {
      name: "dns_records_save",
      arguments: {
        domainName: "customer.com",
        records: [{ type: "CNAME", name: "www.app", cname: "edge.example.net" }],
      },
    },
    // The re-read after the save.
    { name: "dns_records_get", arguments: { domainName: "customer.com", take: 500 } },
  ]);
  assert.equal(JSON.stringify(mock.tools).includes("force"), false);
});

test("plain JSON replies work as well as SSE", async () => {
  const mock = mockNamecheap({ sse: false });
  const outcome = await applyNamecheapRecords(baseInput, mock.fetcher);
  assert.deepEqual(outcome, { ok: true, written: 1, afterSave: { kind: "intact" } });
});

test("records already present send no save at all, so no TTL is rewritten", async () => {
  const mock = mockNamecheap({
    readResult: {
      content: [
        {
          type: "text",
          text: JSON.stringify({
            items: [
              { type: "TXT", name: "_dodomain-challenge.app", value: '"mock-proof"', ttl: 60 },
            ],
            total: 1,
          }),
        },
      ],
    },
  });
  const outcome = await applyNamecheapRecords(baseInput, mock.fetcher);
  assert.deepEqual(outcome, { ok: true, written: 0, afterSave: { kind: "skipped" } });
  assert.deepEqual(
    mock.tools.map((call) => call.name),
    ["dns_records_get"],
  );
});

test("a zone read that does not account for every record refuses instead of guessing", async () => {
  for (const readResult of [
    { structuredContent: { items: [], total: 3 } },
    zone([{ type: "A", name: "@" }]),
    zone([{ type: "MX", name: "@", exchange: "mx.example.net" }]),
    zone([{ name: "@", address: "192.0.2.1" }]),
    { content: [{ type: "text", text: "not json" }] },
    zone([], { omittedRecords: [{ name: "@" }] }),
  ]) {
    const mock = mockNamecheap({ readResult });
    const outcome = await applyNamecheapRecords(baseInput, mock.fetcher);
    assert.equal(outcome.ok, false, JSON.stringify(readResult));
    if (!outcome.ok) assert.equal(outcome.error.stage, "unreadable");
    assert.equal(
      mock.tools.some((call) => call.name === "dns_records_save"),
      false,
    );
  }
});

test("existing records that would be changed or contradicted refuse the write", async () => {
  const at = (host: string, extra: Record<string, unknown>) => ({ name: host, ...extra });
  const cases: {
    name: string;
    existing: unknown[];
    omitted?: unknown[];
    records: SessionRecord[];
  }[] = [
    {
      name: "a CNAME where the record goes",
      existing: [at("www.app", { type: "CNAME", cname: "other.example.net." })],
      records: [{ type: "TXT", host: "www", value: "x" }],
    },
    {
      name: "a CNAME requested beside another type",
      existing: [at("www.app", { type: "TXT", value: "x" })],
      records: [{ type: "CNAME", host: "www", value: "edge.example.net" }],
    },
    {
      name: "a different CNAME target",
      existing: [at("www.app", { type: "CNAME", cname: "other.example.net." })],
      records: [{ type: "CNAME", host: "www", value: "edge.example.net" }],
    },
    {
      name: "a URL redirect Namecheap omits from items",
      existing: [],
      omitted: [{ type: "URL", name: "app" }],
      records: [{ type: "TXT", host: "@", value: "x" }],
    },
    {
      name: "an ALIAS at the name",
      existing: [at("app", { type: "ALIAS", aliasName: "x.example.net." })],
      records: [{ type: "TXT", host: "@", value: "x" }],
    },
    {
      name: "a second, different SPF policy",
      existing: [at("app", { type: "TXT", value: "v=spf1 include:a.example ~all" })],
      records: [{ type: "TXT", host: "@", value: "v=spf1 include:b.example ~all" }],
    },
    {
      name: "an MX of another exchange",
      existing: [at("app", { type: "MX", exchange: "old.example.net.", preference: 10 })],
      records: [{ type: "MX", host: "@", value: "mx.example.net", priority: 10 }],
    },
  ];
  for (const scenario of cases) {
    const mock = mockNamecheap({
      readResult: zone(
        scenario.existing,
        scenario.omitted
          ? {
              omittedRecords: scenario.omitted,
              total: scenario.existing.length + scenario.omitted.length,
            }
          : {},
      ),
    });
    const outcome = await applyNamecheapRecords(
      { ...baseInput, records: scenario.records },
      mock.fetcher,
    );
    assert.equal(outcome.ok, false, scenario.name);
    if (!outcome.ok) assert.equal(outcome.error.stage, "conflict", scenario.name);
    assert.equal(
      mock.tools.some((call) => call.name === "dns_records_save"),
      false,
      scenario.name,
    );
  }
});

test("a request that contradicts itself refuses before the save, even on an empty zone", () => {
  for (const records of [
    [
      { type: "CNAME", host: "www", value: "a.example.net" },
      { type: "TXT", host: "www", value: "x" },
    ],
    [
      { type: "TXT", host: "@", value: "v=DMARC1; p=none" },
      { type: "TXT", host: "@", value: "v=DMARC1; p=reject" },
    ],
  ] as SessionRecord[][]) {
    assert.throws(
      () => planNamecheapWrite("customer.com", records, "customer.com", []),
      (error: unknown) => error instanceof NamecheapError && error.stage === "conflict",
    );
  }
  // Identical requests are a harmless duplicate, written once.
  const twice: SessionRecord[] = [
    { type: "TXT", host: "@", value: "x" },
    { type: "TXT", host: "@", value: "x" },
  ];
  assert.equal(planNamecheapWrite("customer.com", twice, "customer.com", []).length, 1);
});

for (const scenario of addressWriteCases) {
  test(`namecheap address set: ${scenario.name}`, async () => {
    const mock = mockNamecheap({
      readResult: zone(
        scenario.existing.map((row) => ({
          type: row.type,
          name: row.name,
          [row.type === "CNAME" ? "cname" : row.type === "TXT" ? "value" : "address"]: row.value,
        })),
      ),
    });
    const outcome = await applyNamecheapRecords(
      { ...baseInput, records: scenario.requested },
      mock.fetcher,
    );
    assert.equal(outcome.ok, !scenario.conflict);
    if (!outcome.ok) assert.equal(outcome.error.stage, "conflict");
    assert.equal(
      mock.tools.filter((call) => call.name === "dns_records_save").length,
      scenario.writes,
    );
  });
}

test("Namecheap's documented tool error codes become fixed stages, and no provider text escapes", async () => {
  const cases: [Parameters<typeof mockNamecheap>[0], string][] = [
    [{ toolError: { tool: "dns_records_get", code: "business.notFound" } }, "not_in_account"],
    [
      { toolError: { tool: "dns_records_get", code: "business.invalidArgument" } },
      "not_namecheap_dns",
    ],
    [{ toolError: { tool: "dns_records_get", code: "application.forbidden" } }, "forbidden"],
    [
      { toolError: { tool: "dns_records_get", code: "application.request.tooManyRequests" } },
      "rate_limited",
    ],
    [
      { toolError: { tool: "dns_records_get", code: "infrastructure.serviceUnavailable" } },
      "unavailable",
    ],
    [{ toolError: { tool: "dns_records_get", code: "something.else" } }, "read"],
    [{ toolError: { tool: "dns_records_save", code: "business.conflict" } }, "refused"],
    // KB 10824: an MX while Mail Settings are not Custom MX is refused whole.
    [{ toolError: { tool: "dns_records_save", code: "business.invalidArgument" } }, "refused"],
    // KB 10824: the save's own re-read failed; the records may be written.
    [
      { toolError: { tool: "dns_records_save", code: "infrastructure.serviceUnavailable" } },
      "write",
    ],
    [
      { toolError: { tool: "dns_records_save", code: "application.outgoingRequestTimeout" } },
      "write",
    ],
    [
      { toolError: { tool: "dns_records_get", code: "application.outgoingRequestTimeout" } },
      "unavailable",
    ],
    [{ rpcError: { tool: "dns_records_save", code: -32602 } }, "invalid_params"],
    [{ rpcError: { tool: "dns_records_get", code: -32603 } }, "read"],
    [{ failStage: "exchange" }, "exchange"],
    [{ failStage: "initialize" }, "initialize"],
    [{ failStage: "read", status: 429 }, "rate_limited"],
    [{ failStage: "write", status: 500 }, "write"],
  ];
  for (const [options, stage] of cases) {
    const outcome = await applyNamecheapRecords(baseInput, mockNamecheap(options).fetcher);
    assert.equal(outcome.ok, false, stage);
    if (outcome.ok) continue;
    assert.equal(outcome.error.stage, stage, JSON.stringify(options));
    assert.equal(outcome.error.cause, undefined);
    assert.doesNotMatch(
      `${outcome.error.message} ${outcome.error.stack ?? ""}`,
      /MOCK-NAMECHEAP-TOKEN/,
    );
  }
  const unauthorized = await applyNamecheapRecords(
    baseInput,
    mockNamecheap({ failStage: "read", status: 401 }).fetcher,
  );
  assert.equal(unauthorized.ok, false);
  if (!unauthorized.ok)
    assert.deepEqual([unauthorized.error.stage, unauthorized.error.status], ["read", 401]);
});

test("a token answer that is not a Bearer token is refused before any MCP call", async () => {
  const mock = mockNamecheap();
  const fetcher: typeof fetch = async (url, init) =>
    urlOf(url).href === NAMECHEAP_TOKEN_URL
      ? Response.json({ access_token: mockCredential, token_type: "DPoP" })
      : mock.fetcher(url, init);
  const outcome = await applyNamecheapRecords(baseInput, fetcher);
  assert.equal(outcome.ok, false);
  if (!outcome.ok) assert.equal(outcome.error.stage, "exchange");
  assert.deepEqual(mock.calls, []);
});

test("a session that expired during the read sends no save", async () => {
  const mock = mockNamecheap();
  const outcome = await applyNamecheapRecords(
    { ...baseInput, expiresAt: new Date(Date.now() - 1) },
    mock.fetcher,
  );
  assert.equal(outcome.ok, false);
  if (!outcome.ok) assert.equal(outcome.error.stage, "expired");
  assert.equal(
    mock.tools.some((call) => call.name === "dns_records_save"),
    false,
  );
});

test("omitted records are kept as name-only rows so a write at their name refuses", () => {
  const existing = parseNamecheapZone(
    zone([{ type: "CNAME", name: "www", cname: "parkingpage.namecheap.com." }], {
      total: 2,
      omittedRecords: [{ type: "URL", name: "@" }],
    }),
    "customer.com",
  );
  assert.deepEqual(existing, [
    { name: "www", type: "CNAME", answer: "parkingpage.namecheap.com." },
    { name: "@", type: "URL", answer: null },
  ]);
});

test("MCP messages parse from SSE events and plain JSON, and garbage parses to null", () => {
  assert.deepEqual(
    parseNamecheapMcpMessages("text/event-stream", 'event: message\ndata: {"id":1}\n\n'),
    [{ id: 1 }],
  );
  assert.deepEqual(parseNamecheapMcpMessages("application/json", '[{"id":1},{"id":2}]'), [
    { id: 1 },
    { id: 2 },
  ]);
  assert.equal(parseNamecheapMcpMessages("application/json", "{"), null);
  assert.deepEqual(parseNamecheapMcpMessages("application/json", ""), []);
});

test("Namecheap DNS nameservers detect as Namecheap with high confidence", async () => {
  for (const ns of [
    ["dns1.registrar-servers.com", "dns2.registrar-servers.com"],
    ["pdns1.registrar-servers.com", "pdns2.registrar-servers.com"],
  ]) {
    const match = await detectProvider("customer.com", {
      // MOCK DNS and discovery, no external requests.
      resolveNs: async () => ns,
      parentNs: async () => ns,
      discover: async () => {
        throw new Error("MOCK no Domain Connect");
      },
    });
    assert.equal(match.provider, "namecheap");
    assert.equal(match.confidence, "high");
  }
});

test("the re-read after a save names every row the customer had that is now gone, by name and type only", async () => {
  const before = [
    { type: "A", name: "@", address: "192.0.2.1", ttl: 1800 },
    { type: "TXT", name: "app", value: "v=spf1 include:mock-mail.example ~all", ttl: 1800 },
  ];
  const mock = mockNamecheap({
    readResult: zone(before),
    // MOCK upsert keyed on name+type: the customer's TXT at "app" was replaced.
    rereadResult: zone([before[0]!, { type: "TXT", name: "app", value: "mock-proof", ttl: 300 }]),
  });
  const outcome = await applyNamecheapRecords(
    { ...baseInput, records: [{ type: "TXT", host: "@", value: "mock-proof" }] },
    mock.fetcher,
  );
  assert.deepEqual(outcome, {
    ok: true,
    written: 1,
    afterSave: { kind: "lost", rows: [{ name: "app", type: "TXT" }] },
  });
  assert.deepEqual(
    mock.tools.map((call) => call.name),
    ["dns_records_get", "dns_records_save", "dns_records_get"],
  );
});

test("a re-read that fails after a successful save leaves the write standing but unchecked, and nothing is re-read when nothing was saved", async () => {
  const unreadable = mockNamecheap({
    rereadResult: { structuredContent: { items: [], total: 9 } },
  });
  assert.deepEqual(await applyNamecheapRecords(baseInput, unreadable.fetcher), {
    ok: true,
    written: 1,
    afterSave: { kind: "unchecked", stage: "unreadable" },
  });
  const present = mockNamecheap({
    readResult: zone([{ type: "TXT", name: "app", value: "mock-proof", ttl: 1800 }]),
  });
  assert.deepEqual(
    await applyNamecheapRecords(
      { ...baseInput, records: [{ type: "TXT", host: "@", value: "mock-proof" }] },
      present.fetcher,
    ),
    { ok: true, written: 0, afterSave: { kind: "skipped" } },
  );
  assert.equal(present.tools.length, 1);
});

test("the token response is read through the size cap: an oversized or non-JSON body fails the exchange", async () => {
  for (const tokenBody of [
    JSON.stringify({ access_token: "x".repeat(1_000_001), token_type: "Bearer" }),
    "not json",
  ]) {
    const mock = mockNamecheap({ tokenBody });
    const outcome = await applyNamecheapRecords(baseInput, mock.fetcher);
    assert.equal(outcome.ok, false);
    if (!outcome.ok) assert.equal(outcome.error.stage, "exchange");
    assert.deepEqual(mock.calls, ["exchange"]);
  }
});

test("a token whose granted scope lacks write stops before any MCP call; a scope that includes write, or none echoed, goes on", async () => {
  const readOnly = mockNamecheap({
    tokenBody: JSON.stringify({
      access_token: "mock-read-only-token",
      token_type: "Bearer",
      scope: "mcp.namecheap.com.read",
    }),
  });
  const refused = await applyNamecheapRecords(baseInput, readOnly.fetcher);
  assert.equal(refused.ok, false);
  if (!refused.ok) assert.equal(refused.error.stage, "forbidden");
  assert.deepEqual(readOnly.calls, ["exchange"]);
  for (const scope of ["openid mcp.namecheap.com.write", undefined]) {
    const mock = mockNamecheap({
      tokenBody: JSON.stringify({
        access_token: mockCredential,
        token_type: "Bearer",
        ...(scope === undefined ? {} : { scope }),
      }),
    });
    const outcome = await applyNamecheapRecords(baseInput, mock.fetcher);
    assert.equal(outcome.ok, true);
  }
});
