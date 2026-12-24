// Contract tests: our Dynadot client driven against Dynadot's own documented
// shapes. We own no Dynadot domain (owner order 2026-12-14: no test domain is
// bought), so every fixture below is copied from, or assembled field by field
// from, Dynadot's published documents, with the URL and the read date beside
// it. Everything Dynadot would answer is a MOCK: no network, no real credential.
//
// Sources, all read 2026-12-15 (unauthenticated GETs):
//   [PRM]  https://mcp.dynadot.com/.well-known/oauth-protected-resource
//   [AS]   https://mcp.dynadot.com/.well-known/oauth-authorization-server
//   [REST] https://www.dynadot.com/domain/api-document (RESTful API v2.0.0,
//          GET_DNS and SET_DNS: GET/POST /restful/v2/domains/{domain_name}/records)
//   [MCP]  https://www.dynadot.com/help/question/enable-mcp (API access and
//          MCP are switched on per account; MCP_NOT_ENABLED otherwise)
//
// Dynadot does NOT publish the MCP tools' own schemas (get_domain_records /
// set_domain_records); they were read live with a token on 2026-11-10 (core
// dynadot.ts). The MCP tools carry the REST v2 vocabulary ([REST]
// dns_main_list / dns_sub_list rows of record_type, record_value1,
// record_value2, sub_host; a domain-wide ttl; add_dns_to_current_setting), so
// [REST] is the documented contract these fixtures follow.
//
// What user-facing outcome a stage becomes (apps/web/src/lib/dynadot-flow.ts):
// mcp_not_enabled -> "mcp_disabled", domain -> "read", conflict and
// unreadable -> "conflict", email_settings and rate_limited -> their own
// notices; mcp_not_enabled, domain, conflict and email_settings are the
// customer's situation (a Sentry warning), every other stage a fault (a Sentry
// error), all tagged provider=dynadot (lib/one-click-telemetry.ts).
import assert from "node:assert/strict";
import { test } from "node:test";
import { inspect } from "node:util";

import {
  applyDynadotRecords,
  buildDynadotAuthorizeUrl,
  dynadotPkce,
  parseDynadotRecords,
  DYNADOT_AUTHORIZE_URL,
  DYNADOT_MCP_RESOURCE,
  DYNADOT_MCP_URL,
  DYNADOT_TOKEN_URL,
  type DynadotApplyOutcome,
} from "../src/dynadot.ts";
import type { SessionRecord } from "../src/records.ts";

// ---------------------------------------------------------------------------
// [PRM] + [AS], verbatim fields.
const PROTECTED_RESOURCE = {
  resource: "https://mcp.dynadot.com",
  authorization_servers: ["https://oauth.dynadot.com"],
  authorization_endpoint: "https://oauth.dynadot.com/oauth/authorize",
  token_endpoint: "https://oauth.dynadot.com/oauth/token",
  registration_endpoint: "https://oauth.dynadot.com/connect/register",
  token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "none"],
  code_challenge_methods_supported: ["S256"],
};
const AUTHORIZATION_SERVER = {
  issuer: "https://oauth.dynadot.com",
  revocation_endpoint: "https://oauth.dynadot.com/oauth/revoke",
  registration_endpoint: "https://oauth.dynadot.com/connect/register",
  token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "none"],
  grant_types_supported: ["authorization_code", "client_credentials", "refresh_token"],
};

// [REST] GET_DNS: `glue_info` with dns_main_list / dns_sub_list and a
// String ttl, assembled field by field from the GET_DNS result table.
function glueInfo(overrides: Record<string, unknown> = {}) {
  return {
    code: 200,
    message: "Success",
    data: {
      glue_info: {
        glue_type: "dns",
        dns_main_list: [
          { record_type: "A", record_value1: "192.0.2.1" },
          { record_type: "MX", record_value1: "mx1.example.net", record_value2: "10" },
          { record_type: "TXT", record_value1: "v=spf1 include:_spf.example.net ~all" },
        ],
        dns_sub_list: [{ sub_host: "www", record_type: "CNAME", record_value1: "customer.com" }],
        ttl: "3600",
        ...overrides,
      },
    },
  };
}
// [REST] GET_DNS example, verbatim: a parked domain carries no DNS lists.
const PARKED = {
  code: 200,
  message: "Success",
  data: { glue_info: { glue_type: "REGISTRAR_PARKING", with_ads: "Yes" } },
};
// [REST] SET_DNS error texts, verbatim.
const EMAIL_SETTINGS_REFUSAL =
  "Cannot set DNS for customer.com since the domain has existing Email Settings. Please disable Email Settings to set DNS.";
const RATE_LIMIT_REFUSAL =
  "Too many requests. Rate limit exceeded. Please try again after 60 seconds.";

const config = {
  clientId: "dcr_mock0000000000",
  redirectUri: "https://app.dodomain.io/api/v1/dynadot/callback",
};
const MOCK_TOKEN = "MOCK-DYNADOT-CONTRACT-JWT";
const input = (records: SessionRecord[], domain = "customer.com") => ({
  config,
  code: "mock-code",
  verifier: "mock-verifier-0000000000000000000000000000000",
  domain,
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

/** MOCK Dynadot: token endpoint + MCP server, answering in [REST] shapes. */
function mockDynadot(options: {
  read?: unknown;
  readAs?: "text" | "structured";
  toolError?: { tool: string; text: string };
  httpStatus?: { tool: string; status: number };
}) {
  const tools: ToolCall[] = [];
  const fetcher: typeof fetch = async (raw, init) => {
    const url = new URL(raw instanceof Request ? raw.url : raw.toString());
    if (url.href === DYNADOT_TOKEN_URL) {
      const body = new URLSearchParams(bodyText(init));
      // A public client: PKCE, the resource, no secret ([AS] auth method none).
      assert.equal(body.get("client_id"), config.clientId);
      assert.equal(body.get("resource"), PROTECTED_RESOURCE.resource);
      assert.equal(body.has("client_secret"), false);
      return Response.json({ access_token: MOCK_TOKEN, token_type: "Bearer", expires_in: 1799 });
    }
    assert.equal(url.href, DYNADOT_MCP_URL);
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
    if (options.httpStatus?.tool === call.name)
      return new Response("MOCK refused", { status: options.httpStatus.status });
    if (options.toolError?.tool === call.name)
      return reply({ isError: true, content: [{ type: "text", text: options.toolError.text }] });
    if (call.name === "get_domain_records") {
      const read = options.read ?? glueInfo();
      return reply(
        options.readAs === "structured"
          ? { structuredContent: read, content: [] }
          : { content: [{ type: "text", text: JSON.stringify(read) }] },
      );
    }
    return reply({
      content: [{ type: "text", text: JSON.stringify({ code: 200, message: "Success" }) }],
    });
  };
  return { tools, fetcher };
}

function stageOf(outcome: DynadotApplyOutcome): string | null {
  return outcome.ok ? null : outcome.error.stage;
}

// ---------------------------------------------------------------------------

test("[PRM]/[AS]: our endpoints and resource are the ones Dynadot publishes, and a public client is allowed", () => {
  assert.equal(DYNADOT_MCP_RESOURCE, PROTECTED_RESOURCE.resource);
  assert.equal(DYNADOT_AUTHORIZE_URL, PROTECTED_RESOURCE.authorization_endpoint);
  assert.equal(DYNADOT_TOKEN_URL, PROTECTED_RESOURCE.token_endpoint);
  assert.equal(new URL(DYNADOT_MCP_URL).origin, PROTECTED_RESOURCE.resource);
  assert.ok(AUTHORIZATION_SERVER.token_endpoint_auth_methods_supported.includes("none"));
  assert.ok(AUTHORIZATION_SERVER.grant_types_supported.includes("authorization_code"));
  const { challenge } = dynadotPkce();
  const url = new URL(buildDynadotAuthorizeUrl(config, "a".repeat(32), challenge));
  assert.ok(
    PROTECTED_RESOURCE.code_challenge_methods_supported.includes(
      url.searchParams.get("code_challenge_method")!,
    ),
  );
  assert.equal(url.searchParams.get("resource"), PROTECTED_RESOURCE.resource);
});

test("[REST] GET_DNS: the glue_info record lists are read whole, in text or structured content, with the String ttl", () => {
  for (const readAs of ["text", "structured"] as const) {
    const body = glueInfo();
    const result =
      readAs === "text"
        ? { content: [{ type: "text", text: JSON.stringify(body) }] }
        : { structuredContent: body, content: [] };
    const parsed = parseDynadotRecords(result);
    assert.ok(parsed, readAs);
    assert.deepEqual(parsed.main, [
      { name: "@", type: "A", value1: "192.0.2.1", value2: undefined },
      { name: "@", type: "MX", value1: "mx1.example.net", value2: "10" },
      { name: "@", type: "TXT", value1: "v=spf1 include:_spf.example.net ~all", value2: undefined },
    ]);
    assert.deepEqual(parsed.sub, [
      { name: "www", type: "CNAME", value1: "customer.com", value2: undefined },
    ]);
    assert.equal(parsed.ttl, 3600);
  }
});

test("[REST] a parked domain (the documented GET_DNS example) has no DNS lists: unreadable, nothing written", async () => {
  assert.equal(
    parseDynadotRecords({ content: [{ type: "text", text: JSON.stringify(PARKED) }] }),
    null,
  );
  const mock = mockDynadot({ read: PARKED });
  const outcome = await applyDynadotRecords(
    input([{ type: "TXT", host: "_dodomain-challenge", value: "proof" }]),
    mock.fetcher,
  );
  assert.equal(stageOf(outcome), "unreadable");
  assert.deepEqual(
    mock.tools.map((t) => t.name),
    ["get_domain_records"],
  );
});

test("[REST] SET_DNS: one add-mode write, existing apex rows echoed unchanged, new rows split main/sub, the read ttl kept", async () => {
  const mock = mockDynadot({});
  const outcome = await applyDynadotRecords(
    input([
      { type: "TXT", host: "@", value: "dodomain-verify=abc" },
      { type: "CNAME", host: "app", value: "edge.example.net." },
      { type: "TXT", host: "_dodomain-challenge.app", value: "proof" },
    ]),
    mock.fetcher,
  );
  assert.deepEqual(outcome, { ok: true });
  assert.deepEqual(
    mock.tools.map((t) => t.name),
    ["get_domain_records", "set_domain_records"],
  );
  assert.deepEqual(mock.tools[0]!.arguments, { domain_name: "customer.com" });
  assert.deepEqual(mock.tools[1]!.arguments, {
    domain_name: "customer.com",
    dns_main_list: [
      { record_type: "A", record_value1: "192.0.2.1" },
      { record_type: "MX", record_value1: "mx1.example.net", record_value2: "10" },
      { record_type: "TXT", record_value1: "v=spf1 include:_spf.example.net ~all" },
      { record_type: "TXT", record_value1: "dodomain-verify=abc" },
    ],
    dns_sub_list: [
      // [REST] sub rows: sub_host relative to the domain; targets without a dot.
      { sub_host: "app", record_type: "CNAME", record_value1: "edge.example.net" },
      { sub_host: "_dodomain-challenge.app", record_type: "TXT", record_value1: "proof" },
    ],
    // [REST] ttl is a Long on SET_DNS and a String on GET_DNS: the read value, as a number.
    ttl: 3600,
    // [REST] "Add DNS records to current settings, default is false": always true.
    add_dns_to_current_setting: true,
  });
  // TODO(T-16321): [REST] does not say whether echoed apex rows are kept once
  // or duplicated in add mode, nor whether record_type is case-sensitive (the
  // type table spells them lower-case, the MCP tool was read upper-case on
  // 2026-11-10). A wrong guess cannot pass silently: every record is verified
  // at the authoritative nameservers and a mismatch reaches Sentry tagged
  // provider=dynadot stage=verify.
});

test("[REST] an MX is written with its priority in record_value2 (0-65535)", async () => {
  const mock = mockDynadot({ read: glueInfo({ dns_main_list: [], dns_sub_list: [] }) });
  const outcome = await applyDynadotRecords(
    input([{ type: "MX", host: "bounce", value: "feedback-smtp.example.net.", priority: 10 }]),
    mock.fetcher,
  );
  assert.deepEqual(outcome, { ok: true });
  assert.deepEqual(mock.tools[1]!.arguments.dns_sub_list, [
    {
      sub_host: "bounce",
      record_type: "MX",
      record_value1: "feedback-smtp.example.net",
      record_value2: "10",
    },
  ]);
});

test("[REST] main list max 20: a write that would exceed it is refused before anything is sent", async () => {
  const main = Array.from({ length: 20 }, (_, i) => ({
    record_type: "TXT",
    record_value1: `existing-${i}`,
  }));
  const mock = mockDynadot({ read: glueInfo({ dns_main_list: main, dns_sub_list: [] }) });
  const outcome = await applyDynadotRecords(
    input([{ type: "TXT", host: "@", value: "new" }]),
    mock.fetcher,
  );
  assert.equal(stageOf(outcome), "records");
  assert.deepEqual(
    mock.tools.map((t) => t.name),
    ["get_domain_records"],
  );
});

test("[REST] a URL forwarding row at the name we would write refuses; nothing written", async () => {
  // A `forward` row (URL forwarding, [REST] main type table) is not plain DNS.
  const mock = mockDynadot({
    read: glueInfo({
      dns_main_list: [
        { record_type: "forward", record_value1: "https://x.example", record_value2: "301" },
      ],
    }),
  });
  const outcome = await applyDynadotRecords(
    input([{ type: "TXT", host: "@", value: "proof" }]),
    mock.fetcher,
  );
  assert.equal(stageOf(outcome), "conflict");
  assert.equal(
    mock.tools.some((t) => t.name === "set_domain_records"),
    false,
  );
});

test("[REST] the documented SET_DNS refusals become fixed stages and no provider text escapes", async () => {
  const records: SessionRecord[] = [{ type: "TXT", host: "_dodomain-challenge", value: "proof" }];
  const cases: [Parameters<typeof mockDynadot>[0], string][] = [
    [{ toolError: { tool: "set_domain_records", text: EMAIL_SETTINGS_REFUSAL } }, "email_settings"],
    [{ toolError: { tool: "set_domain_records", text: RATE_LIMIT_REFUSAL } }, "rate_limited"],
    [{ toolError: { tool: "get_domain_records", text: RATE_LIMIT_REFUSAL } }, "rate_limited"],
    [{ httpStatus: { tool: "get_domain_records", status: 429 } }, "rate_limited"],
    // [MCP] API access or MCP switched off in the customer's account.
    [
      { toolError: { tool: "get_domain_records", text: "MCP_NOT_ENABLED: MCP is not active" } },
      "mcp_not_enabled",
    ],
    [
      { toolError: { tool: "get_domain_records", text: "Domain not found in this account" } },
      "domain",
    ],
    [{ toolError: { tool: "set_domain_records", text: "Internal error" } }, "write"],
  ];
  for (const [options, stage] of cases) {
    const outcome = await applyDynadotRecords(input(records), mockDynadot(options).fetcher);
    assert.equal(stageOf(outcome), stage, JSON.stringify(options));
    const shown = inspect(outcome, { depth: null, showHidden: true });
    assert.equal(shown.includes("Email Settings"), false);
    assert.equal(shown.includes("Too many requests"), false);
    assert.equal(shown.includes(MOCK_TOKEN), false);
  }
});
