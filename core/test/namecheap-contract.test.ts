// Contract tests: our Namecheap client driven against Namecheap's own documented
// shapes. Every fixture is copied from, or assembled field by field from,
// Namecheap's published documents, with the URL and the read date beside it.
// Everything Namecheap would answer is a MOCK: no network, no real credential.
//
// Namecheap one-click is NOT live (T-22248): Namecheap's registration endpoint
// hands every registrant one shared public client whose authorize endpoint
// refuses our callback (probed 2026-12-15, core namecheap.ts header). These
// tests keep the adapter honest to the documented API for the day Namecheap
// allow-lists the callback.
//
// Sources, all read 2026-12-15 (unauthenticated GETs):
//   [KB]   https://www.namecheap.com/support/knowledgebase/article.aspx/10824/34/namecheap-mcp/
//          ("Namecheap MCP: Tools Reference", updated 2026-12-07): dns_records_get,
//          dns_records_save, record shapes, the error format and codes, -32602
//   [PRM]  https://mcp.namecheap.com/.well-known/oauth-protected-resource
//   [AS]   https://mcp.namecheap.com/.well-known/oauth-authorization-server
import assert from "node:assert/strict";
import { test } from "node:test";
import { inspect } from "node:util";

import {
  applyNamecheapRecords,
  buildNamecheapAuthorizeUrl,
  namecheapPkce,
  namecheapRecordItems,
  parseNamecheapZone,
  NAMECHEAP_AUTHORIZE_URL,
  NAMECHEAP_ISSUER,
  NAMECHEAP_MCP_RESOURCE,
  NAMECHEAP_MCP_URL,
  NAMECHEAP_SCOPE,
  NAMECHEAP_TOKEN_URL,
  type NamecheapApplyOutcome,
} from "../src/namecheap.ts";
import type { SessionRecord } from "../src/records.ts";

// [PRM] + [AS], verbatim fields.
const PROTECTED_RESOURCE = {
  resource: "https://mcp.namecheap.com/",
  authorization_servers: ["https://www.namecheap.com"],
  scopes_supported: [
    "openid",
    "offline_access",
    "mcp.namecheap.com",
    "mcp.namecheap.com.read",
    "mcp.namecheap.com.write",
  ],
};
const AUTHORIZATION_SERVER = {
  issuer: "https://www.namecheap.com",
  authorization_endpoint: "https://www.namecheap.com/connect/authorize",
  token_endpoint: "https://auth.namecheap.com/connect/token",
  code_challenge_methods_supported: ["S256"],
  token_endpoint_auth_methods_supported: ["none"],
};

// [KB] dns_records_get example, verbatim.
const KB_READ_EXAMPLE = {
  items: [{ type: "CNAME", name: "www", cname: "parkingpage.namecheap.com.", ttl: 1800 }],
  total: 2,
  omittedRecords: [{ type: "URL", name: "@" }],
};

const config = {
  clientId: "mock-client",
  redirectUri: "https://app.dodomain.io/api/v1/namecheap/callback",
};
const MOCK_TOKEN = "MOCK-NAMECHEAP-CONTRACT-TOKEN";
const input = (records: SessionRecord[]) => ({
  config,
  code: "mock-code",
  verifier: "mock-verifier-0000000000000000000000000000000",
  domain: "customer.com",
  records,
  expiresAt: new Date(Date.now() + 3600_000),
});

/** The request body our client sent: always a string (JSON or form-encoded). */
function bodyText(init?: RequestInit): string {
  assert.equal(typeof init?.body, "string");
  return init!.body as string;
}

interface ToolCall {
  name: string;
  arguments: Record<string, unknown>;
}

/** [KB] error format: isError, text `<code>: <detail>`, structuredContent.error. */
function toolError(code: string, detail: string) {
  return {
    isError: true,
    content: [{ type: "text", text: `${code}: ${detail}` }],
    structuredContent: { error: { code, detail } },
  };
}

function mockNamecheap(options: {
  read?: unknown;
  save?: unknown;
  rpcError?: { tool: string; code: number; message: string };
}) {
  const tools: ToolCall[] = [];
  const fetcher: typeof fetch = async (raw, init) => {
    const url = new URL(raw instanceof Request ? raw.url : raw.toString());
    if (url.href === NAMECHEAP_TOKEN_URL) {
      const body = new URLSearchParams(bodyText(init));
      assert.equal(body.get("resource"), PROTECTED_RESOURCE.resource);
      assert.equal(body.has("client_secret"), false);
      return Response.json({
        access_token: MOCK_TOKEN,
        token_type: "Bearer",
        scope: NAMECHEAP_SCOPE,
      });
    }
    assert.equal(url.href, NAMECHEAP_MCP_URL);
    const message = JSON.parse(bodyText(init)) as {
      id?: number;
      method: string;
      params?: Record<string, unknown>;
    };
    const reply = (result: unknown) => Response.json({ jsonrpc: "2.0", id: message.id, result });
    if (message.method === "initialize")
      return reply({
        protocolVersion: "2025-06-18",
        capabilities: {},
        serverInfo: { name: "mock" },
      });
    if (message.method === "notifications/initialized") return new Response(null, { status: 202 });
    const call = message.params as unknown as ToolCall;
    tools.push(call);
    if (options.rpcError?.tool === call.name)
      return Response.json({
        jsonrpc: "2.0",
        id: message.id,
        error: { code: options.rpcError.code, message: options.rpcError.message },
      });
    if (call.name === "dns_records_get")
      return reply(options.read ?? { structuredContent: { items: [], total: 0 }, content: [] });
    return reply(options.save ?? { structuredContent: { saved: 1 }, content: [] });
  };
  return { tools, fetcher };
}

const stageOf = (outcome: NamecheapApplyOutcome) => (outcome.ok ? null : outcome.error.stage);

test("[PRM]/[AS]: our endpoints, resource, issuer and scope are the ones Namecheap publishes", () => {
  assert.equal(NAMECHEAP_MCP_RESOURCE, PROTECTED_RESOURCE.resource);
  assert.equal(NAMECHEAP_ISSUER, AUTHORIZATION_SERVER.issuer);
  assert.deepEqual(PROTECTED_RESOURCE.authorization_servers, [NAMECHEAP_ISSUER]);
  assert.equal(NAMECHEAP_AUTHORIZE_URL, AUTHORIZATION_SERVER.authorization_endpoint);
  assert.equal(NAMECHEAP_TOKEN_URL, AUTHORIZATION_SERVER.token_endpoint);
  assert.ok(PROTECTED_RESOURCE.scopes_supported.includes(NAMECHEAP_SCOPE));
  assert.ok(AUTHORIZATION_SERVER.token_endpoint_auth_methods_supported.includes("none"));
  const { challenge } = namecheapPkce();
  const url = new URL(buildNamecheapAuthorizeUrl(config, "a".repeat(32), challenge));
  assert.ok(
    AUTHORIZATION_SERVER.code_challenge_methods_supported.includes(
      url.searchParams.get("code_challenge_method")!,
    ),
  );
  // [KB] "Write access on its own works as read and write": one scope, no
  // offline_access (no refresh token).
  assert.equal(url.searchParams.get("scope"), "mcp.namecheap.com.write");
});

test("[KB] the documented dns_records_get example reads whole: items plus the omitted URL row", () => {
  const rows = parseNamecheapZone(
    { structuredContent: KB_READ_EXAMPLE, content: [] },
    "customer.com",
  );
  assert.deepEqual(rows, [
    { name: "www", type: "CNAME", answer: "parkingpage.namecheap.com." },
    { name: "@", type: "URL", answer: null },
  ]);
  // [KB] `total` counts omitted records too; a read that accounts for fewer is
  // another page, refused rather than guessed.
  assert.throws(() =>
    parseNamecheapZone(
      { structuredContent: { ...KB_READ_EXAMPLE, total: 3 }, content: [] },
      "customer.com",
    ),
  );
});

test("[KB] record shapes: @ for the apex, address / cname / value / exchange+preference, ttl 60-3600", () => {
  const { zone, items } = namecheapRecordItems("customer.com", [
    { type: "A", host: "@", value: "192.0.2.1", ttl: 30 },
    { type: "CNAME", host: "www", value: "edge.example.net.", ttl: 7200 },
    { type: "TXT", host: "_dodomain-challenge", value: "proof" },
    { type: "MX", host: "bounce", value: "feedback.example.net.", priority: 10, ttl: 1800 },
  ]);
  assert.equal(zone, "customer.com");
  assert.deepEqual(items, [
    { type: "A", name: "@", ttl: 60, address: "192.0.2.1" },
    { type: "CNAME", name: "www", ttl: 3600, cname: "edge.example.net" },
    { type: "TXT", name: "_dodomain-challenge", value: "proof" },
    { type: "MX", name: "bounce", ttl: 1800, exchange: "feedback.example.net", preference: 10 },
  ]);
});

test("[KB] a URL redirect omitted from items still blocks a write at its name", async () => {
  const mock = mockNamecheap({ read: { structuredContent: KB_READ_EXAMPLE, content: [] } });
  const outcome = await applyNamecheapRecords(
    input([{ type: "TXT", host: "@", value: "proof" }]),
    mock.fetcher,
  );
  assert.equal(stageOf(outcome), "conflict");
  assert.deepEqual(
    mock.tools.map((t) => t.name),
    ["dns_records_get"],
  );
});

test("[KB] dns_records_save: one call with domainName and records, never force, answered { saved }", async () => {
  const mock = mockNamecheap({});
  const outcome = await applyNamecheapRecords(
    input([{ type: "TXT", host: "_dodomain-challenge", value: "proof" }]),
    mock.fetcher,
  );
  assert.ok(outcome.ok);
  assert.equal(outcome.written, 1);
  const save = mock.tools.find((t) => t.name === "dns_records_save")!;
  assert.deepEqual(save.arguments, {
    domainName: "customer.com",
    records: [{ type: "TXT", name: "_dodomain-challenge", value: "proof" }],
  });
  assert.equal("force" in save.arguments, false);
  // [KB] take: "Items per page, 1–500".
  assert.deepEqual(mock.tools[0]!.arguments, { domainName: "customer.com", take: 500 });
});

test("[KB] every documented error code becomes a fixed stage, and no provider text escapes", async () => {
  const records: SessionRecord[] = [{ type: "TXT", host: "_dodomain-challenge", value: "proof" }];
  const read = (code: string, detail: string) => ({ read: toolError(code, detail) });
  const save = (code: string, detail: string) => ({ save: toolError(code, detail) });
  const cases: [Parameters<typeof mockNamecheap>[0], string][] = [
    [read("business.notFound", "This domain is not in this account."), "not_in_account"],
    [
      read(
        "business.invalidArgument",
        "The domain does not use Namecheap DNS. Point its nameservers to Namecheap DNS before managing records here.",
      ),
      "not_namecheap_dns",
    ],
    [read("application.forbidden", "Forbidden."), "forbidden"],
    [read("application.request.tooManyRequests", "Too many requests."), "rate_limited"],
    [read("infrastructure.serviceUnavailable", "The service could not be reached."), "unavailable"],
    [read("application.outgoingRequestTimeout", "Timed out."), "unavailable"],
    [read("application.request.badRequest", "Invalid arguments for tool dns_records_get."), "read"],
    [save("business.conflict", "TXT:_dodomain-challenge"), "refused"],
    // [KB] an MX while Mail Settings are not Custom MX: refused whole, nothing written.
    [save("business.invalidArgument", "MX:@ Mail Settings are not Custom MX."), "refused"],
    // [KB] the save's own re-read failed: the records may be written, outcome unknown.
    [
      save(
        "infrastructure.serviceUnavailable",
        "A connected service could not complete the request.",
      ),
      "write",
    ],
    [save("application.outgoingRequestTimeout", "Timed out."), "write"],
    [
      save(
        "infrastructure.unhandled",
        "The request could not be completed because of an internal error.",
      ),
      "write",
    ],
    // [KB] a tool the grant does not cover "is answered as if the tool did not exist".
    [
      {
        rpcError: {
          tool: "dns_records_save",
          code: -32602,
          message: "Tool dns_records_save not found",
        },
      },
      "invalid_params",
    ],
  ];
  for (const [options, stage] of cases) {
    const outcome = await applyNamecheapRecords(input(records), mockNamecheap(options).fetcher);
    assert.equal(stageOf(outcome), stage, JSON.stringify(options));
    const shown = inspect(outcome, { depth: null, showHidden: true });
    assert.equal(shown.includes(MOCK_TOKEN), false);
    assert.equal(shown.includes("Mail Settings"), false);
    assert.equal(shown.includes("not in this account"), false);
  }
});
