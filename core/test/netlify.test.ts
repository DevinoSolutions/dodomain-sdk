import assert from "node:assert/strict";
import { test } from "node:test";
import { addressWriteCases } from "./address-write-cases.ts";

import {
  applyNetlifyRecords,
  buildNetlifyAuthorizeUrl,
  netlifyRecordBodies,
  netlifyOwnedZone,
  NETLIFY_APPLY_BUDGET_MS,
  NETLIFY_AUTHORIZE_URL,
  NETLIFY_CALLBACK_BUDGET_MS,
  NETLIFY_TOKEN_URL,
  NETLIFY_REVOKE_URL,
  NetlifyError,
} from "../src/netlify.ts";
import { detectProvider } from "../src/detect.ts";
import { RECORD_TYPES, TIER_WRITABLE_TYPES } from "../src/record-capabilities.ts";
import type { SessionRecord } from "../src/records.ts";

const config = {
  clientId: "mock-client-id",
  clientSecret: "MOCK-CLIENT-SECRET-NEVER-LOG",
  redirectUri: "https://dev-app.dodomain.io/api/v1/netlify/callback",
};
const records: SessionRecord[] = [{ type: "TXT", host: "@", value: "mock-proof" }];
const input = {
  config,
  code: "mock-code",
  domain: "app.customer.com",
  records,
  expiresAt: new Date(Date.now() + 3600_000),
};
const mockCredential = "MOCK-CREDENTIAL-NEVER-LOG";
const ZONES_PATH = "/api/v1/dns_zones";
const RECORDS_PATH = "/api/v1/dns_zones/zone-1/dns_records";
function urlOf(input: Parameters<typeof fetch>[0]): URL {
  return new URL(input instanceof Request ? input.url : input.toString());
}
function bodyOf(init?: RequestInit): string {
  assert.equal(typeof init?.body, "string");
  return init!.body as string;
}

// MOCK Netlify HTTP. Every call is confined to these fake responses;
// no real provider, resolver, database, credentials or queue.
function mockNetlify(
  options: {
    existing?: unknown[];
    zones?: unknown[];
    fail?: string;
    status?: number;
  } = {},
) {
  const calls: string[] = [];
  const writes: unknown[] = [];
  const revoked: string[] = [];
  const deleted: string[] = [];
  // MOCK zone state: a create lands here with a fresh id and is returned, a
  // rollback delete removes it, so a re-read sees what really happened.
  const zone: unknown[] = options.existing ?? [];
  let nextId = 0;
  const fetcher: typeof fetch = async (rawUrl, init) => {
    const url = urlOf(rawUrl);
    const stage =
      url.href === NETLIFY_TOKEN_URL
        ? "exchange"
        : url.href === NETLIFY_REVOKE_URL
          ? "revoke"
          : url.pathname === ZONES_PATH
            ? "portfolio"
            : init?.method === "DELETE"
              ? "rollback"
              : init?.method === "POST" || init?.method === "PUT"
                ? "write"
                : "read";
    calls.push(stage);
    assert.equal(init?.cache, "no-store");
    assert.equal(init?.redirect, "error");
    assert.ok(init?.signal);
    assert.notEqual(init?.method, "PUT");
    assert.notEqual(init?.method, "PATCH");
    if (stage === "rollback") {
      // The only delete: one record, by id, under the selected zone.
      assert.match(url.pathname, new RegExp(`^${RECORDS_PATH}/[^/]+$`));
      assert.equal(url.search, "");
    }
    if (stage === "revoke") {
      // Client-authenticated RFC 7009 revoke: never the bearer itself.
      assert.equal(new Headers(init?.headers).get("Authorization"), null);
      const body = new URLSearchParams(bodyOf(init));
      assert.deepEqual([...body.keys()].sort(), ["client_id", "client_secret", "token"]);
      assert.equal(body.get("client_id"), config.clientId);
      assert.equal(body.get("client_secret"), config.clientSecret);
      revoked.push(body.get("token")!);
    }
    if (stage === options.fail)
      return Response.json({ message: mockCredential }, { status: options.status ?? 422 });
    if (stage === "exchange") {
      const body = new URLSearchParams(bodyOf(init));
      // EXACTLY these keys: anything else (a proof-key parameter above all)
      // makes Netlify refuse every exchange.
      assert.deepEqual([...body.keys()].sort(), [
        "client_id",
        "client_secret",
        "code",
        "grant_type",
        "redirect_uri",
      ]);
      assert.equal(body.get("code"), input.code);
      // Netlify drops the PKCE challenge, so a verifier would be refused.
      assert.equal(body.has("code_verifier"), false);
      assert.equal(body.get("grant_type"), "authorization_code");
      assert.equal(body.get("client_secret"), config.clientSecret);
      assert.equal(body.get("redirect_uri"), config.redirectUri);
      return Response.json({
        access_token: mockCredential,
        token_type: "Bearer",
        created_at: 1,
      });
    }
    if (stage === "revoke") return Response.json({});
    assert.equal(new Headers(init?.headers).get("Authorization"), `Bearer ${mockCredential}`);
    assert.equal(url.origin, "https://api.netlify.com");
    if (stage === "portfolio")
      return Response.json(options.zones ?? [{ id: "zone-1", name: "customer.com" }]);
    if (stage === "read") {
      assert.equal(url.pathname, RECORDS_PATH);
      return Response.json(zone);
    }
    if (stage === "rollback") {
      const id = decodeURIComponent(url.pathname.slice(RECORDS_PATH.length + 1));
      const index = zone.findIndex((row) => (row as { id?: unknown }).id === id);
      if (index < 0) return new Response(null, { status: 404 });
      zone.splice(index, 1);
      deleted.push(id);
      return new Response(null, { status: 204 });
    }
    assert.equal(url.pathname, RECORDS_PATH);
    const body = JSON.parse(bodyOf(init)) as Record<string, unknown>;
    writes.push(body);
    const created = { id: `created-${++nextId}`, ...body };
    zone.push(created);
    return Response.json(created, { status: 201 });
  };
  return { calls, writes, revoked, deleted, zone, fetcher };
}

test("Netlify/NS1 nameservers are detected at tier 3 guided with high confidence while lookalikes stay unknown", async () => {
  for (const ns of [
    "dns1.p01.nsone.net",
    "DNS4.P08.NSONE.NET.",
    "dns1.p01.nsone.net.evil.example",
    "dns1.p01.evil-nsone.net",
  ]) {
    const match = await detectProvider("customer.com", {
      // MOCK DNS and discovery, no external requests.
      resolveNs: async () => [ns],
      parentNs: async () => [ns],
      discover: async () => {
        throw new Error("MOCK no Domain Connect");
      },
    });
    assert.equal(match.provider, ns.includes("evil") ? "unknown" : "netlify");
    assert.equal(match.tier, 3);
    assert.equal(match.method, "guided");
    if (!ns.includes("evil")) {
      assert.equal(match.confidence, "high");
      // NS1's own customers share these nameservers: the label names both.
      assert.equal(match.label, "Netlify DNS / NS1");
    }
  }
});

test("authorize uses the code flow with state only, no PKCE, no scope and never the secret", () => {
  const state = "s".repeat(32);
  const url = new URL(buildNetlifyAuthorizeUrl(config, state));
  assert.equal(url.origin + url.pathname, NETLIFY_AUTHORIZE_URL);
  // EXACTLY these keys, each once: no scope, no proof-key challenge.
  assert.deepEqual([...url.searchParams.keys()].sort(), [
    "client_id",
    "redirect_uri",
    "response_type",
    "state",
  ]);
  assert.deepEqual(Object.fromEntries(url.searchParams), {
    client_id: config.clientId,
    redirect_uri: config.redirectUri,
    response_type: "code",
    state,
  });
  assert.equal(url.href.includes(config.clientSecret), false);
  assert.throws(() => buildNetlifyAuthorizeUrl(config, "bad"));
  assert.throws(() => buildNetlifyAuthorizeUrl({ ...config, clientSecret: "" }, state));
});

test("longest owned suffix wins, including delegated zones and label boundaries", () => {
  const rows = [
    null,
    {},
    { id: "no-name" },
    { name: "missing-id.com" },
    { id: "bad", name: "not a domain!" },
    { id: "zone-apex", name: "CUSTOMER.COM." },
    { id: "zone-delegated", name: "app.customer.com" },
  ];
  assert.deepEqual(netlifyOwnedZone("www.app.customer.com", rows), {
    id: "zone-delegated",
    name: "app.customer.com",
  });
  assert.deepEqual(netlifyOwnedZone("shop.customer.com", rows), {
    id: "zone-apex",
    name: "customer.com",
  });
  assert.equal(netlifyOwnedZone("evilcustomer.com", rows), null);
});

test("record bodies use full hostnames, raw unquoted TXT, dotless CNAME and MX targets and separate MX priority", () => {
  assert.deepEqual(
    netlifyRecordBodies(
      "app.customer.com",
      [
        { type: "TXT", host: "@", value: 'Case "Sensitive" \\ proof', ttl: 300 },
        { type: "CNAME", host: "www", value: "Target.example." },
        { type: "MX", host: "mail", value: "mx.example.", priority: 0 },
      ],
      "customer.com",
    ),
    [
      { type: "TXT", hostname: "app.customer.com", value: 'Case "Sensitive" \\ proof', ttl: 300 },
      { type: "CNAME", hostname: "www.app.customer.com", value: "Target.example" },
      { type: "MX", hostname: "mail.app.customer.com", value: "mx.example", priority: 0 },
    ],
  );
  for (const type of RECORD_TYPES.filter((t) => !TIER_WRITABLE_TYPES.netlify_oauth.includes(t))) {
    assert.throws(
      () => netlifyRecordBodies(input.domain, [{ type, host: "@", value: "mock" }]),
      /records failed/,
    );
  }
  assert.throws(
    () => netlifyRecordBodies(input.domain, [{ type: "MX", host: "@", value: "mx.example" }]),
    /records failed/,
  );
});

test("a name DNS cannot hold is refused as records before any request, while 63-octet labels are written", async () => {
  // The prod 422 of 2026-11-21: one 70-character label under nf.mrneon.online.
  const tooLong: SessionRecord[][] = [
    [{ type: "TXT", host: "r".repeat(70), value: "proof" }],
    [{ type: "TXT", host: "r".repeat(64), value: "proof" }],
    [
      {
        type: "TXT",
        host: `${"a".repeat(60)}.${"b".repeat(60)}.${"c".repeat(60)}.${"d".repeat(60)}`,
        value: "p",
      },
    ],
    [{ type: "TXT", host: `${"a".repeat(57)}ü`, value: "proof" }],
    [{ type: "CNAME", host: "www", value: `${"t".repeat(64)}.example.com` }],
    [{ type: "MX", host: "mail", value: `${"t".repeat(64)}.example.com`, priority: 10 }],
  ];
  for (const rows of tooLong) {
    assert.throws(
      () => netlifyRecordBodies("nf.mrneon.online", rows),
      (error: unknown) => {
        assert.ok(error instanceof NetlifyError);
        assert.equal(error.stage, "records");
        return true;
      },
    );
  }
  assert.equal(
    netlifyRecordBodies("nf.mrneon.online", [{ type: "TXT", host: "r".repeat(63), value: "p" }])[0]
      ?.hostname,
    `${"r".repeat(63)}.nf.mrneon.online`,
  );
  const mock = mockNetlify({ zones: [{ id: "zone-1", name: "customer.com" }] });
  const outcome = await applyNetlifyRecords({ ...input, records: tooLong[0]! }, mock.fetcher);
  assert.equal(outcome.ok, false);
  if (!outcome.ok) assert.equal(outcome.error.message, "Netlify records failed");
  assert.deepEqual(mock.writes, []);
});

test("a CNAME at the owned zone's apex is refused before any request, including a delegated zone apex", async () => {
  assert.throws(
    () => netlifyRecordBodies("customer.com", [{ type: "CNAME", host: "@", value: "t.example" }]),
    /records failed/,
  );
  // Fine against the registrable apex, refused once the owned zone is the
  // delegated app.customer.com.
  const cname: SessionRecord[] = [{ type: "CNAME", host: "@", value: "t.example" }];
  assert.equal(netlifyRecordBodies("app.customer.com", cname).length, 1);
  const mock = mockNetlify({ zones: [{ id: "zone-1", name: "app.customer.com" }] });
  const outcome = await applyNetlifyRecords({ ...input, records: cname }, mock.fetcher);
  assert.equal(outcome.ok, false);
  if (!outcome.ok) assert.equal(outcome.error.message, "Netlify records failed");
  assert.deepEqual(mock.writes, []);
  assert.equal(mock.calls.at(-1), "revoke");
});

test("missing records are created then credentials are revoked before returning", async () => {
  const mock = mockNetlify();
  assert.deepEqual(await applyNetlifyRecords(input, mock.fetcher), {
    ok: true,
    revokeFailure: null,
    rollback: "none",
    uncheckedRecords: [],
    grantUnknown: false,
  });
  assert.deepEqual(mock.calls, ["exchange", "portfolio", "read", "write", "revoke"]);
  assert.deepEqual(mock.writes, [
    { type: "TXT", hostname: "app.customer.com", value: "mock-proof" },
  ]);
  assert.deepEqual(mock.revoked, [mockCredential]);
});

test("a domain outside the account's zones fails ownership without reading or writing records", async () => {
  const mock = mockNetlify({ zones: [{ id: "zone-2", name: "other.com" }] });
  const outcome = await applyNetlifyRecords(input, mock.fetcher);
  assert.equal(outcome.ok, false);
  if (!outcome.ok) {
    assert.ok(outcome.error instanceof NetlifyError);
    assert.equal(outcome.error.stage, "ownership");
  }
  assert.deepEqual(mock.calls, ["exchange", "portfolio", "revoke"]);
  assert.deepEqual(mock.writes, []);
});

for (const [label, requested, existing] of [
  ["address", { type: "A", host: "@", value: "192.0.2.1" }, { type: "A", value: "192.0.2.2" }],
  [
    "CNAME value",
    { type: "CNAME", host: "@", value: "new.example" },
    { type: "CNAME", value: "old.example" },
  ],
  [
    "CNAME coexistence",
    { type: "TXT", host: "@", value: "mock" },
    { type: "CNAME", value: "old.example" },
  ],
  [
    "MX",
    { type: "MX", host: "@", value: "new.example", priority: 10 },
    { type: "MX", value: "old.example", priority: 10 },
  ],
  [
    "MX priority",
    { type: "MX", host: "@", value: "mx.example", priority: 10 },
    { type: "MX", value: "mx.example", priority: 20 },
  ],
  [
    "SPF",
    { type: "TXT", host: "@", value: "v=spf1 include:new.example -all" },
    { type: "TXT", value: "v=spf1 include:old.example -all" },
  ],
  [
    "Netlify site record below the apex",
    { type: "TXT", host: "@", value: "mock" },
    { type: "NETLIFY", value: "mock-site.netlify.app" },
  ],
  [
    "Netlify site record against an address",
    { type: "A", host: "@", value: "192.0.2.1" },
    { type: "NETLIFY", value: "mock-site.netlify.app" },
  ],
  [
    "ALIAS against an IPv6 address",
    { type: "AAAA", host: "@", value: "2001:db8::1" },
    { type: "ALIAS", value: "target.example" },
  ],
] as const) {
  test(`Hostinger-compatible ${label} conflict stays untouched, with revocation`, async () => {
    const mock = mockNetlify({
      existing: [{ id: "r1", hostname: "app.customer.com", ...existing }],
    });
    const outcome = await applyNetlifyRecords({ ...input, records: [requested] }, mock.fetcher);
    assert.equal(outcome.ok, false);
    if (!outcome.ok) assert.equal(outcome.error.message, "Netlify conflict failed");
    assert.deepEqual(mock.writes, []);
    assert.equal(mock.calls.at(-1), "revoke");
  });
}

test("a Netlify site record at the zone apex leaves room for a TXT and an MX, never an address", async () => {
  for (const record of [
    { type: "TXT", host: "@", value: "mock-proof" },
    { type: "MX", host: "@", value: "mx.example", priority: 10 },
  ] satisfies SessionRecord[]) {
    const mock = mockNetlify({
      zones: [{ id: "zone-1", name: "customer.com" }],
      existing: [
        { id: "r1", hostname: "customer.com", type: "NETLIFY", value: "site", managed: true },
      ],
    });
    const outcome = await applyNetlifyRecords(
      { ...input, domain: "customer.com", records: [record] },
      mock.fetcher,
    );
    assert.equal(outcome.ok, true);
    assert.equal(mock.writes.length, 1);
  }
  const mock = mockNetlify({
    existing: [{ id: "r1", hostname: "customer.com", type: "NETLIFYv6", value: "site" }],
  });
  const outcome = await applyNetlifyRecords(
    { ...input, domain: "customer.com", records: [{ type: "A", host: "@", value: "192.0.2.1" }] },
    mock.fetcher,
  );
  assert.equal(outcome.ok, false);
  assert.deepEqual(mock.writes, []);
});

test("a delegation (NS) at the requested name is refused before any write", async () => {
  for (const record of [
    { type: "TXT", host: "@", value: "mock-proof" },
    { type: "A", host: "@", value: "192.0.2.1" },
    { type: "MX", host: "@", value: "mx.example", priority: 10 },
  ] satisfies SessionRecord[]) {
    // MOCK zone customer.com delegating `app` to other nameservers.
    const mock = mockNetlify({
      existing: [
        { id: "ns1", hostname: "app.customer.com", type: "NS", value: "ns1.elsewhere.example" },
      ],
    });
    const outcome = await applyNetlifyRecords({ ...input, records: [record] }, mock.fetcher);
    assert.equal(outcome.ok, false);
    if (!outcome.ok) assert.equal(outcome.error.message, "Netlify conflict failed");
    assert.deepEqual(mock.writes, []);
    assert.equal(mock.calls.at(-1), "revoke");
  }
});

test("a delegation (NS) at an ancestor strictly below the zone apex is refused before any write", async () => {
  // MOCK zone customer.com delegating `sub`; the session is for sub.customer.com
  // and its records sit at and below that name, all inside the delegation.
  const mock = mockNetlify({
    existing: [
      { id: "ns1", hostname: "sub.customer.com", type: "NS", value: "ns1.elsewhere.example" },
    ],
  });
  const outcome = await applyNetlifyRecords(
    {
      ...input,
      domain: "deep.sub.customer.com",
      records: [
        { type: "TXT", host: "@", value: "mock-proof" },
        { type: "CNAME", host: "www", value: "target.example" },
      ],
    },
    mock.fetcher,
  );
  assert.equal(outcome.ok, false);
  if (!outcome.ok) assert.equal(outcome.error.message, "Netlify conflict failed");
  assert.deepEqual(mock.writes, []);
  assert.equal(mock.calls.at(-1), "revoke");
  // A sibling outside the delegation (subway.customer.com) is not caught by it.
  const sibling = mockNetlify({
    existing: [
      { id: "ns1", hostname: "sub.customer.com", type: "NS", value: "ns1.elsewhere.example" },
    ],
  });
  assert.equal(
    (await applyNetlifyRecords({ ...input, domain: "subway.customer.com" }, sibling.fetcher)).ok,
    true,
  );
  assert.equal(sibling.writes.length, 1);
});

test("the zone apex's own NS records never block a write", async () => {
  const mock = mockNetlify({
    existing: [
      { id: "ns1", hostname: "customer.com", type: "NS", value: "dns1.p01.nsone.net" },
      { id: "ns2", hostname: "customer.com", type: "NS", value: "dns2.p01.nsone.net" },
    ],
  });
  for (const domain of ["customer.com", "app.customer.com"]) {
    const outcome = await applyNetlifyRecords({ ...input, domain }, mock.fetcher);
    assert.equal(outcome.ok, true);
  }
  assert.equal(mock.writes.length, 2);
});

test("a Unicode (IDN) zone and Unicode record hostnames match their punycode form", async () => {
  // MOCK Netlify returning the zone and its records in Unicode.
  const zones = [{ id: "zone-1", name: "Bücher.example." }];
  const present = mockNetlify({
    zones,
    existing: [{ id: "r1", hostname: "app.bücher.example.", type: "TXT", value: "mock-proof" }],
  });
  const outcome = await applyNetlifyRecords(
    { ...input, domain: "app.bücher.example" },
    present.fetcher,
  );
  assert.equal(outcome.ok, true);
  assert.deepEqual(present.writes, [], "the existing Unicode-named record already satisfies it");
  // A different value at the same Unicode name still conflicts on the
  // punycode name, and a missing one is written with the punycode hostname.
  const conflict = mockNetlify({
    zones,
    existing: [{ id: "r1", hostname: "app.bücher.example", type: "CNAME", value: "x.example" }],
  });
  assert.equal(
    (await applyNetlifyRecords({ ...input, domain: "app.xn--bcher-kva.example" }, conflict.fetcher))
      .ok,
    false,
  );
  assert.deepEqual(conflict.writes, []);
  const missing = mockNetlify({
    zones,
    existing: [{ id: "r1", hostname: "www.bücher.example", type: "TXT", value: "other" }],
  });
  assert.equal(
    (await applyNetlifyRecords({ ...input, domain: "app.bücher.example" }, missing.fetcher)).ok,
    true,
  );
  assert.deepEqual(missing.writes, [
    { type: "TXT", hostname: "app.xn--bcher-kva.example", value: "mock-proof" },
  ]);
});

test("unrelated TXT values coexist; equivalent TXT, CNAME and relative hostnames are not rewritten", async () => {
  const coexist = mockNetlify({
    existing: [{ id: "r1", hostname: "app.customer.com", type: "TXT", value: "v=spf1 -all" }],
  });
  assert.equal((await applyNetlifyRecords(input, coexist.fetcher)).ok, true);
  assert.equal(coexist.writes.length, 1);
  for (const [record, hostname, value] of [
    [{ type: "TXT", host: "@", value: "mock-proof" }, "app.customer.com", '"mock-proof"'],
    [{ type: "CNAME", host: "@", value: "target.example" }, "APP.CUSTOMER.COM.", "target.example."],
    [{ type: "TXT", host: "@", value: "mock-proof" }, "app", "mock-proof"],
  ] as const) {
    const mock = mockNetlify({ existing: [{ id: "r1", hostname, type: record.type, value }] });
    assert.equal(
      (await applyNetlifyRecords({ ...input, records: [record] }, mock.fetcher)).ok,
      true,
    );
    assert.deepEqual(mock.writes, []);
  }
});

test("equivalent records are applied without canonicalization writes or TTL changes", async () => {
  for (const [record, value] of [
    [{ type: "TXT", host: "@", value: "mock-proof", ttl: 300 }, '"mock" "-proof"'],
    [{ type: "CNAME", host: "@", value: "target.example", ttl: 300 }, "TARGET.EXAMPLE"],
  ] as const) {
    const mock = mockNetlify({
      existing: [{ id: "r42", hostname: "app.customer.com", type: record.type, value, ttl: 3600 }],
    });
    const fetcher: typeof fetch = (url, init) => {
      if (urlOf(url).pathname === RECORDS_PATH && init?.method !== undefined) {
        assert.fail("an equivalent customer record must never be written");
      }
      return mock.fetcher(url, init);
    };
    assert.equal((await applyNetlifyRecords({ ...input, records: [record] }, fetcher)).ok, true);
    assert.deepEqual(mock.writes, []);
  }
  const policy = mockNetlify({
    existing: [
      {
        id: "r42",
        hostname: "app.customer.com",
        type: "TXT",
        value: "v=spf1 include:new.example include:old.example -all",
      },
    ],
  });
  assert.equal(
    (
      await applyNetlifyRecords(
        {
          ...input,
          records: [{ type: "TXT", host: "@", value: "v=spf1 include:new.example -all" }],
        },
        policy.fetcher,
      )
    ).ok,
    true,
  );
  assert.deepEqual(policy.writes, []);
  const missingTtl = mockNetlify({
    existing: [{ id: "r42", hostname: "app.customer.com", type: "TXT", value: '"mock" "-proof"' }],
  });
  assert.equal((await applyNetlifyRecords(input, missingTtl.fetcher)).ok, true);
  assert.deepEqual(missingTtl.writes, []);
});

for (const [type, values] of [
  ["MX", ["mx1.example", "mx2.example"]],
  ["A", ["192.0.2.1", "192.0.2.2"]],
  ["AAAA", ["2001:db8::1", "2001:db8::2"]],
  ["TXT", ["mock-proof-one", "mock-proof-two"]],
] as const) {
  test(`a failed second ${type} create rolls back the first by id, and a retry creates the full set`, async () => {
    const requested: SessionRecord[] = values.map((value, index) => ({
      type,
      host: "@",
      value,
      ...(type === "MX" ? { priority: index * 10 } : {}),
    }));
    // MOCK persistent provider zone: the first create lands, the second is
    // refused once (a 422 is Netlify's definite "no": nothing landed for it).
    const mock = mockNetlify({
      existing: [{ id: "keep-1", hostname: "app.customer.com", type: "TXT", value: "unrelated" }],
    });
    let refuseSecond = true;
    const fetcher: typeof fetch = async (url, init) => {
      if (init?.method === "POST" && mock.writes.length === 1 && refuseSecond) {
        refuseSecond = false;
        return Response.json({ message: mockCredential }, { status: 422 });
      }
      return mock.fetcher(url, init);
    };
    const failed = await applyNetlifyRecords({ ...input, records: requested }, fetcher);
    assert.equal(failed.ok, false);
    assert.equal(failed.rollback, "complete");
    assert.deepEqual(mock.deleted, ["created-1"]);
    // Only the pre-existing, unrelated record is left: nothing of ours remains.
    assert.deepEqual(
      mock.zone.map((row) => (row as { id: string }).id),
      ["keep-1"],
    );
    assert.deepEqual(mock.calls, [
      "exchange",
      "portfolio",
      "read",
      "write",
      "read",
      "rollback",
      "revoke",
    ]);
    const retried = await applyNetlifyRecords({ ...input, records: requested }, fetcher);
    assert.equal(retried.ok, true);
    assert.equal(retried.rollback, "none");
    assert.equal(mock.zone.length, 3);
    assert.equal(mock.writes.length, 3);
    assert.equal((await applyNetlifyRecords({ ...input, records: requested }, fetcher)).ok, true);
    assert.equal(mock.writes.length, 3);
    assert.equal(mock.revoked.length, 3);
  });
}

const twoTxt: SessionRecord[] = [
  { type: "TXT", host: "@", value: "mock-proof-one" },
  { type: "TXT", host: "_dd", value: "mock-proof-two" },
];

// T-20432 r3 (M2): only a create whose 2xx response carried its id is ever
// deleted. An ambiguous create (5xx, timeout, 2xx without an id) is never
// deleted and never "settled" by a re-read, whatever the zone shows.
function ambiguousSecondCreate(
  mock: ReturnType<typeof mockNetlify>,
  onSecond: (url: Parameters<typeof fetch>[0], init: RequestInit) => Promise<Response>,
): typeof fetch {
  return async (url, init) => {
    if (urlOf(url).pathname === RECORDS_PATH && init?.method === "POST" && mock.writes.length === 1)
      return onSecond(url, init);
    return mock.fetcher(url, init);
  };
}

test("an ambiguous create that DID land (5xx or timeout) is never deleted; the confirmed-id create is rolled back and the ambiguous one reported to check", async () => {
  for (const failure of ["5xx", "timeout"] as const) {
    const mock = mockNetlify();
    const fetcher = ambiguousSecondCreate(mock, async (url, init) => {
      // MOCK: Netlify stores the second record, then the answer is lost.
      await mock.fetcher(url, init);
      if (failure === "timeout") throw new DOMException("MOCK timeout", "TimeoutError");
      return Response.json({ message: mockCredential }, { status: 502 });
    });
    const outcome = await applyNetlifyRecords({ ...input, records: twoTxt }, fetcher);
    assert.equal(outcome.ok, false);
    assert.equal(outcome.rollback, "incomplete");
    assert.deepEqual(outcome.uncheckedRecords, [1]);
    // created-1 had its id in a 201 body: deleted. created-2 landed, but our
    // answer for it was lost: it is the customer's to check, never ours to delete.
    assert.deepEqual(mock.deleted, ["created-1"]);
    assert.deepEqual(
      mock.zone.map((row) => (row as { id: string }).id),
      ["created-2"],
    );
    assert.equal(JSON.stringify(outcome).includes(mockCredential), false);
  }
});

test("an ambiguous create beside a record the CUSTOMER added meanwhile deletes neither", async () => {
  // Our POST answers 503 without creating anything; the customer adds the very
  // same record by hand in the meantime. Exactly one new matching row exists,
  // the case r2 wrongly claimed as ours and deleted.
  const mock = mockNetlify();
  const fetcher = ambiguousSecondCreate(mock, async (_url, init) => {
    mock.zone.push({ id: "customer-added", ...JSON.parse(bodyOf(init)) });
    return Response.json({}, { status: 503 });
  });
  const outcome = await applyNetlifyRecords({ ...input, records: twoTxt }, fetcher);
  assert.equal(outcome.rollback, "incomplete");
  assert.deepEqual(outcome.uncheckedRecords, [1]);
  assert.deepEqual(mock.deleted, ["created-1"]);
  assert.deepEqual(
    mock.zone.map((row) => (row as { id: string }).id),
    ["customer-added"],
  );
});

test("an ambiguous create with ZERO matches on re-read is still incomplete, and its late commit is never deleted", async () => {
  // The POST times out and nothing is in the zone when the rollback re-reads;
  // Netlify commits it afterwards. Zero matches must not read as "never landed".
  const mock = mockNetlify();
  let lateBody: Record<string, unknown> | null = null;
  const fetcher = ambiguousSecondCreate(mock, async (_url, init) => {
    lateBody = JSON.parse(bodyOf(init)) as Record<string, unknown>;
    throw new DOMException("MOCK timeout", "TimeoutError");
  });
  const outcome = await applyNetlifyRecords({ ...input, records: twoTxt }, fetcher);
  assert.equal(outcome.ok, false);
  assert.equal(outcome.rollback, "incomplete");
  assert.deepEqual(outcome.uncheckedRecords, [1]);
  assert.deepEqual(mock.deleted, ["created-1"]);
  // MOCK late commit, after the whole request (and its revoke) is over.
  mock.zone.push({ id: "late-commit", ...lateBody! });
  assert.deepEqual(mock.deleted, ["created-1"]);
  assert.equal(mock.calls.at(-1), "revoke");
});

test("a FIRST create that is ambiguous deletes nothing and re-reads nothing", async () => {
  const mock = mockNetlify();
  const fetcher: typeof fetch = async (url, init) => {
    if (urlOf(url).pathname === RECORDS_PATH && init?.method === "POST")
      return Response.json({}, { status: 500 });
    return mock.fetcher(url, init);
  };
  const outcome = await applyNetlifyRecords({ ...input, records: twoTxt }, fetcher);
  assert.equal(outcome.rollback, "incomplete");
  assert.deepEqual(outcome.uncheckedRecords, [0]);
  assert.deepEqual(mock.deleted, []);
  assert.deepEqual(mock.calls, ["exchange", "portfolio", "read", "revoke"]);
});

test("a 2xx create without a readable id is ambiguous too when a later create fails", async () => {
  const mock = mockNetlify();
  let posts = 0;
  const fetcher: typeof fetch = async (url, init) => {
    if (urlOf(url).pathname === RECORDS_PATH && init?.method === "POST") {
      posts++;
      if (posts === 1) {
        await mock.fetcher(url, init);
        return new Response("not json", { status: 201 });
      }
      return Response.json({}, { status: 422 });
    }
    return mock.fetcher(url, init);
  };
  const outcome = await applyNetlifyRecords({ ...input, records: twoTxt }, fetcher);
  assert.equal(outcome.rollback, "incomplete");
  assert.deepEqual(outcome.uncheckedRecords, [0]);
  assert.deepEqual(mock.deleted, []);
  assert.equal(mock.zone.length, 1);
});

test("two identical new rows beside an ambiguous create: neither is touched", async () => {
  const mock = mockNetlify();
  const fetcher = ambiguousSecondCreate(mock, async (url, init) => {
    await mock.fetcher(url, init);
    mock.zone.push({ id: "someone-else", ...JSON.parse(bodyOf(init)) });
    return Response.json({}, { status: 500 });
  });
  const outcome = await applyNetlifyRecords({ ...input, records: twoTxt }, fetcher);
  assert.equal(outcome.rollback, "incomplete");
  assert.deepEqual(outcome.uncheckedRecords, [1]);
  assert.deepEqual(mock.deleted, ["created-1"]);
  assert.deepEqual(mock.zone.map((row) => (row as { id: string }).id).sort(), [
    "created-2",
    "someone-else",
  ]);
});

test("a record changed since we created it is left alone, and a failed re-read deletes nothing", async () => {
  const changed = mockNetlify();
  const fetcher: typeof fetch = async (url, init) => {
    if (
      urlOf(url).pathname === RECORDS_PATH &&
      init?.method === "POST" &&
      changed.writes.length === 1
    ) {
      (changed.zone[0] as { value: string }).value = "edited-by-the-customer";
      return Response.json({}, { status: 422 });
    }
    return changed.fetcher(url, init);
  };
  const outcome = await applyNetlifyRecords({ ...input, records: twoTxt }, fetcher);
  assert.equal(outcome.rollback, "incomplete");
  assert.deepEqual(changed.deleted, []);
  assert.equal(changed.zone.length, 1);

  const unreadable = mockNetlify();
  let reads = 0;
  const second = await applyNetlifyRecords({ ...input, records: twoTxt }, async (url, init) => {
    if (
      urlOf(url).pathname === RECORDS_PATH &&
      init?.method === "POST" &&
      unreadable.writes.length === 1
    )
      return Response.json({}, { status: 422 });
    if (urlOf(url).pathname === RECORDS_PATH && init?.method === undefined && reads++ > 0)
      return Response.json({}, { status: 500 });
    return unreadable.fetcher(url, init);
  });
  assert.equal(second.rollback, "incomplete");
  assert.deepEqual(unreadable.deleted, []);
  assert.equal(unreadable.calls.at(-1), "revoke");
});

test("a session that expires between creates rolls back the first and still revokes", async (t) => {
  const mock = mockNetlify();
  const expiresAt = new Date(Date.now() + 60_000);
  const fetcher: typeof fetch = async (url, init) => {
    const response = await mock.fetcher(url, init);
    // MOCK clock: the session expires right after the first create lands.
    if (urlOf(url).pathname === RECORDS_PATH && init?.method === "POST") {
      t.mock.timers.tick(120_000);
    }
    return response;
  };
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
  // The 120 s jump is the session's expiry, not the callback budget's: give the
  // apply a deadline past it so the rollback still runs.
  const outcome = await applyNetlifyRecords({ ...input, records: twoTxt, expiresAt }, fetcher, {
    deadline: Date.now() + 3600_000,
  });
  assert.equal(outcome.ok, false);
  if (!outcome.ok) assert.equal(outcome.error.message, "Netlify write failed");
  assert.equal(outcome.rollback, "complete");
  assert.deepEqual(mock.deleted, ["created-1"]);
  assert.equal(mock.calls.at(-1), "revoke");
});

test("a fully successful apply never deletes anything", async () => {
  const mock = mockNetlify();
  const outcome = await applyNetlifyRecords({ ...input, records: twoTxt }, mock.fetcher);
  assert.equal(outcome.ok, true);
  assert.equal(outcome.rollback, "none");
  assert.deepEqual(mock.deleted, []);
  assert.equal(mock.calls.includes("rollback"), false);
});

for (const requested of [
  [
    { type: "CNAME", host: "www", value: "target.example" },
    { type: "TXT", host: "www.app.customer.com", value: "mock-proof" },
  ],
  [
    { type: "CNAME", host: "www", value: "one.example" },
    { type: "CNAME", host: "www", value: "two.example" },
  ],
  [
    { type: "TXT", host: "@", value: "v=spf1 include:one.example -all" },
    { type: "TXT", host: "@", value: "v=spf1 include:two.example -all" },
  ],
] satisfies SessionRecord[][]) {
  test(`requested ${requested.map((r) => r.type).join("/")} conflicts are refused before any write in either order`, async () => {
    for (const batch of [requested, [...requested].reverse()]) {
      const mock = mockNetlify();
      const outcome = await applyNetlifyRecords(
        { ...input, records: [{ type: "TXT", host: "unrelated", value: "mock-proof" }, ...batch] },
        mock.fetcher,
      );
      assert.equal(outcome.ok, false);
      if (!outcome.ok) assert.equal(outcome.error.message, "Netlify conflict failed");
      assert.deepEqual(mock.writes, []);
      assert.equal(mock.calls.at(-1), "revoke");
    }
  });
}

test("all requested conflicts are checked before any write and duplicate requests create only once", async () => {
  const mock = mockNetlify({
    existing: [{ id: "r1", hostname: "app.customer.com", type: "A", value: "192.0.2.3" }],
  });
  const conflict = await applyNetlifyRecords(
    {
      ...input,
      records: [
        { type: "TXT", host: "new", value: "mock" },
        { type: "A", host: "@", value: "192.0.2.1" },
        { type: "A", host: "@", value: "192.0.2.2" },
      ],
    },
    mock.fetcher,
  );
  assert.equal(conflict.ok, false);
  assert.deepEqual(mock.writes, []);
  const duplicate = mockNetlify();
  assert.equal(
    (await applyNetlifyRecords({ ...input, records: [...records, ...records] }, duplicate.fetcher))
      .ok,
    true,
  );
  assert.equal(duplicate.writes.length, 1);
});

test("an explicitly requested multi-value MX set is created together when the name has no MX", async () => {
  const mock = mockNetlify();
  const outcome = await applyNetlifyRecords(
    {
      ...input,
      records: [
        { type: "MX", host: "@", value: "mx1.example", priority: 10 },
        { type: "MX", host: "@", value: "mx2.example", priority: 20 },
      ],
    },
    mock.fetcher,
  );
  assert.equal(outcome.ok, true);
  assert.equal(mock.writes.length, 2);
});

test("Link-header pages are fetched at our own URLs, the more specific zone wins and a later record page blocks writes", async () => {
  const mock = mockNetlify();
  const zoneUrls: string[] = [];
  const readUrls: string[] = [];
  const next = { Link: '<https://evil.example/steal?page=2>; rel="next"' };
  const fetcher: typeof fetch = (rawUrl, init) => {
    const url = urlOf(rawUrl);
    assert.equal(url.hostname, "api.netlify.com", "the bearer never follows a provider link");
    if (url.pathname === ZONES_PATH) {
      zoneUrls.push(url.href);
      const first = url.searchParams.get("page") === "1";
      return Promise.resolve(
        Response.json(
          [
            first
              ? { id: "zone-apex", name: "customer.com" }
              : { id: "zone-1", name: "app.customer.com" },
          ],
          first ? { headers: next } : {},
        ),
      );
    }
    if (url.pathname === RECORDS_PATH && init?.method !== "POST") {
      readUrls.push(url.href);
      const first = url.searchParams.get("page") === "1";
      return Promise.resolve(
        Response.json(
          first ? [] : [{ id: "r1", hostname: "app.customer.com", type: "CNAME", value: "old" }],
          first ? { headers: next } : {},
        ),
      );
    }
    return mock.fetcher(rawUrl, init);
  };
  const outcome = await applyNetlifyRecords(input, fetcher);
  assert.equal(outcome.ok, false);
  if (!outcome.ok) assert.equal(outcome.error.message, "Netlify conflict failed");
  assert.deepEqual(
    zoneUrls,
    [1, 2].map((p) => `https://api.netlify.com/api/v1/dns_zones?per_page=100&page=${p}`),
  );
  assert.deepEqual(
    readUrls,
    [1, 2].map(
      (p) => `https://api.netlify.com/api/v1/dns_zones/zone-1/dns_records?per_page=100&page=${p}`,
    ),
  );
  assert.deepEqual(mock.writes, []);
  assert.equal(mock.calls.at(-1), "revoke");
});

test("an endless next link fails closed after one hundred pages without writing", async () => {
  const mock = mockNetlify();
  let pages = 0;
  const outcome = await applyNetlifyRecords(input, (rawUrl, init) => {
    if (urlOf(rawUrl).pathname === ZONES_PATH) {
      pages += 1;
      return Promise.resolve(
        Response.json([], { headers: { Link: '<https://api.netlify.com/x>; rel="next"' } }),
      );
    }
    return mock.fetcher(rawUrl, init);
  });
  assert.equal(outcome.ok, false);
  if (!outcome.ok) assert.equal(outcome.error.message, "Netlify portfolio failed");
  assert.equal(pages, 100);
  assert.deepEqual(mock.writes, []);
  assert.equal(mock.calls.at(-1), "revoke");
});

test("unreadable listings and records refuse rather than guess", async () => {
  for (const [path, body] of [
    [ZONES_PATH, { zones: [] }],
    [RECORDS_PATH, { records: [] }],
    [RECORDS_PATH, [{ id: 7, hostname: "app.customer.com", type: "TXT", value: "x" }]],
    [RECORDS_PATH, [{ id: "r1", hostname: "app.customer.com", type: "TXT", value: '"open' }]],
  ] as const) {
    const mock = mockNetlify();
    const outcome = await applyNetlifyRecords(input, (rawUrl, init) =>
      urlOf(rawUrl).pathname === path && init?.method !== "POST"
        ? Promise.resolve(Response.json(body))
        : mock.fetcher(rawUrl, init),
    );
    assert.equal(outcome.ok, false);
    assert.deepEqual(mock.writes, []);
    assert.equal(mock.calls.at(-1), "revoke");
  }
});

for (const stage of ["portfolio", "read", "write"]) {
  for (const status of [401, 403, 422, 429]) {
    test(`Netlify ${stage} HTTP ${status} exposes fixed diagnostics and still revokes`, async () => {
      const mock = mockNetlify({ fail: stage, status });
      const outcome = await applyNetlifyRecords(input, mock.fetcher);
      assert.equal(outcome.ok, false);
      if (!outcome.ok) {
        assert.ok(outcome.error instanceof NetlifyError);
        assert.equal(outcome.error.status, status);
        assert.equal(outcome.error.stage, stage);
        assert.equal(outcome.error.cause, undefined);
      }
      assert.equal(JSON.stringify(outcome).includes(mockCredential), false);
      assert.equal(JSON.stringify(outcome).includes(config.clientSecret), false);
      assert.equal(mock.calls.at(-1), "revoke");
    });
  }
}

test("malformed exchange still revokes issued credentials and retries both after revoke failure", async () => {
  const revoked: string[] = [];
  const outcome = await applyNetlifyRecords(input, async (url, init) => {
    if (urlOf(url).href === NETLIFY_TOKEN_URL)
      return Response.json({ access_token: "", refresh_token: "MOCK-refresh" });
    assert.equal(urlOf(url).href, NETLIFY_REVOKE_URL);
    revoked.push(new URLSearchParams(bodyOf(init)).get("token")!);
    return Response.json({});
  });
  assert.equal(outcome.ok, false);
  assert.deepEqual(revoked, ["MOCK-refresh"]);
  const mock = mockNetlify({ fail: "revoke", status: 503 });
  const pauses: number[] = [];
  const second = await applyNetlifyRecords(
    input,
    (url, init) =>
      urlOf(url).href === NETLIFY_TOKEN_URL
        ? Promise.resolve(
            Response.json({ access_token: mockCredential, refresh_token: "MOCK-refresh" }),
          )
        : mock.fetcher(url, init),
    { sleep: async (ms) => void pauses.push(ms) },
  );
  assert.equal(second.ok, true);
  assert.equal(second.revokeFailure?.status, 503);
  assert.equal(second.revokeFailure?.stage, "revoke");
  // Three attempts per credential, refresh grant first, with backoff between.
  assert.deepEqual(mock.revoked, [
    "MOCK-refresh",
    "MOCK-refresh",
    "MOCK-refresh",
    mockCredential,
    mockCredential,
    mockCredential,
  ]);
  assert.deepEqual(pauses, [500, 1500, 500, 1500]);
});

test("a transient revoke failure is retried until it succeeds; a definite refusal is not retried", async () => {
  let failures = 2;
  const transient = mockNetlify();
  const outcome = await applyNetlifyRecords(
    input,
    (url, init) => {
      if (urlOf(url).href === NETLIFY_REVOKE_URL && failures-- > 0)
        return Promise.reject(new Error(mockCredential));
      return transient.fetcher(url, init);
    },
    { sleep: async () => {} },
  );
  assert.equal(outcome.ok, true);
  assert.equal(outcome.revokeFailure, null);
  assert.equal(transient.calls.filter((call) => call === "revoke").length, 1);
  const refused = mockNetlify({ fail: "revoke", status: 401 });
  const pauses: number[] = [];
  const final = await applyNetlifyRecords(input, refused.fetcher, {
    sleep: async (ms) => void pauses.push(ms),
  });
  assert.equal(final.revokeFailure?.status, 401);
  assert.deepEqual(refused.revoked, [mockCredential]);
  assert.deepEqual(pauses, []);
  assert.equal(JSON.stringify(final).includes(mockCredential), false);
});

test("revoke retries stay inside one wall-clock budget for every credential", async (t) => {
  t.mock.timers.enable({ apis: ["Date"] });
  let attempts = 0;
  const mock = mockNetlify();
  const outcome = await applyNetlifyRecords(
    input,
    async (url, init) => {
      if (urlOf(url).href === NETLIFY_TOKEN_URL)
        return Response.json({ access_token: mockCredential, refresh_token: "MOCK-refresh" });
      if (urlOf(url).href === NETLIFY_REVOKE_URL) {
        attempts++;
        // MOCK a revoke that hangs for 9 seconds, then fails transiently.
        t.mock.timers.tick(9_000);
        return Response.json({}, { status: 503 });
      }
      return mock.fetcher(url, init);
    },
    { sleep: async (ms) => t.mock.timers.tick(ms) },
  );
  assert.equal(outcome.ok, true);
  assert.equal(outcome.revokeFailure?.status, 503);
  // 20 s budget: two attempts for the first credential, one for the second.
  assert.equal(attempts, 3);
});

test("a failed exchange issues nothing to revoke and exposes no provider text", async () => {
  const mock = mockNetlify({ fail: "exchange", status: 401 });
  const outcome = await applyNetlifyRecords(input, mock.fetcher);
  assert.equal(outcome.ok, false);
  if (!outcome.ok) assert.equal(outcome.error.message, "Netlify exchange failed (HTTP 401)");
  assert.deepEqual(mock.calls, ["exchange"]);
  assert.equal(outcome.revokeFailure, null);
});

test("expiry and transport exceptions stop writes and do not prevent revocation", async () => {
  const expired = mockNetlify();
  assert.equal(
    (await applyNetlifyRecords({ ...input, expiresAt: new Date(0) }, expired.fetcher)).ok,
    false,
  );
  assert.deepEqual(expired.writes, []);
  assert.equal(expired.calls.at(-1), "revoke");
  const mock = mockNetlify();
  const outcome = await applyNetlifyRecords(input, (url, init) =>
    urlOf(url).pathname === ZONES_PATH
      ? Promise.reject(new Error(mockCredential))
      : mock.fetcher(url, init),
  );
  assert.equal(outcome.ok, false);
  assert.equal(JSON.stringify(outcome).includes(mockCredential), false);
  assert.equal(mock.calls.at(-1), "revoke");
});

for (const scenario of addressWriteCases) {
  test(`netlify address set: ${scenario.name}`, async () => {
    const mock = mockNetlify({
      existing: scenario.existing.map((row, id) => ({
        id: String(id),
        hostname: `${row.name}.customer.com`,
        type: row.type,
        value: row.value,
      })),
    });
    const outcome = await applyNetlifyRecords(
      { ...input, records: scenario.requested },
      mock.fetcher,
    );
    assert.equal(outcome.ok, !scenario.conflict);
    if (!outcome.ok) {
      assert.ok(outcome.error instanceof NetlifyError);
      assert.equal(outcome.error.stage, "conflict");
    }
    assert.equal(mock.writes.length, scenario.writes);
    assert.equal(mock.calls.at(-1), "revoke");
  });
}

// Wrap follow-up to #915 (reviews L6): ONE wall-clock budget for the callback.
// MOCK clock (Date only) moved by the MOCK Netlify below; no real waiting.
const threeTxt: SessionRecord[] = [
  ...twoTxt,
  { type: "TXT", host: "_dd3", value: "mock-proof-three" },
];

test("a slow Netlify stops writing inside the apply budget, rolls back what it wrote and still revokes, all before the deadline", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_000_000 });
  const start = Date.now();
  const mock = mockNetlify();
  // MOCK: every create takes 10 s; everything else answers at once.
  const fetcher: typeof fetch = async (url, init) => {
    const response = await mock.fetcher(url, init);
    if (urlOf(url).pathname === RECORDS_PATH && init?.method === "POST") t.mock.timers.tick(10_000);
    return response;
  };
  const outcome = await applyNetlifyRecords({ ...input, records: threeTxt }, fetcher);
  assert.equal(outcome.ok, false);
  if (!outcome.ok) assert.equal(outcome.error.message, "Netlify write failed");
  // Two creates fit before the write phase's end (17 s of the 45 s); the third is
  // never sent, so it is not ambiguous and not named to check.
  assert.equal(mock.writes.length, 2);
  assert.equal(outcome.rollback, "complete");
  assert.deepEqual(outcome.uncheckedRecords, []);
  assert.deepEqual(mock.deleted, ["created-2", "created-1"]);
  assert.equal(mock.calls.at(-1), "revoke");
  assert.deepEqual(mock.revoked, [mockCredential]);
  assert.ok(Date.now() - start <= NETLIFY_APPLY_BUDGET_MS);
  assert.ok(NETLIFY_APPLY_BUDGET_MS < NETLIFY_CALLBACK_BUDGET_MS);
});

test("a zone listing that never ends stops at the budget, not after 100 pages, and the grant is still revoked", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_000_000 });
  const start = Date.now();
  const mock = mockNetlify();
  let pages = 0;
  // MOCK: every page of zones takes 2 s and names a next page.
  const fetcher: typeof fetch = async (url, init) => {
    const response = await mock.fetcher(url, init);
    if (urlOf(url).pathname !== ZONES_PATH) return response;
    pages++;
    t.mock.timers.tick(2_000);
    return Response.json([], {
      headers: { link: `<${NETLIFY_REVOKE_URL}?ignored=1>; rel="next"` },
    });
  };
  const outcome = await applyNetlifyRecords(input, fetcher);
  assert.equal(outcome.ok, false);
  assert.ok(pages < 100 && pages > 1, `pages: ${pages}`);
  assert.deepEqual(mock.writes, []);
  assert.equal(mock.calls.at(-1), "revoke");
  assert.ok(Date.now() - start <= NETLIFY_APPLY_BUDGET_MS);
});

test("an apply whose deadline has already passed sends nothing at all, so nothing is issued to revoke", async () => {
  const mock = mockNetlify();
  const outcome = await applyNetlifyRecords(input, mock.fetcher, { deadline: Date.now() });
  assert.equal(outcome.ok, false);
  assert.deepEqual(mock.calls, []);
  assert.equal(outcome.revokeFailure, null);
  assert.equal(outcome.grantUnknown, false, "an exchange never sent issued nothing");
});

test("an exchange sent but cut off (timeout, transport failure, 5xx, unreadable or token-less 2xx) reports the grant unknown; a refusal or a full exchange does not", async () => {
  const cases: Array<[string, () => Promise<Response>, boolean]> = [
    // MOCK token endpoint outcomes, each after the request was sent.
    ["timeout", () => Promise.reject(new DOMException("timed out", "TimeoutError")), true],
    ["transport", () => Promise.reject(new Error(`reset ${mockCredential}`)), true],
    ["502", () => Promise.resolve(Response.json({}, { status: 502 })), true],
    ["unreadable 2xx", () => Promise.resolve(new Response("{not json", { status: 200 })), true],
    ["token-less 2xx", () => Promise.resolve(Response.json({ token_type: "Bearer" })), true],
    ["401", () => Promise.resolve(Response.json({}, { status: 401 })), false],
    ["429", () => Promise.resolve(Response.json({}, { status: 429 })), false],
  ];
  for (const [name, answer, unknown] of cases) {
    const mock = mockNetlify();
    const outcome = await applyNetlifyRecords(input, (url, init) =>
      urlOf(url).href === NETLIFY_TOKEN_URL ? answer() : mock.fetcher(url, init),
    );
    assert.equal(outcome.ok, false, name);
    assert.equal(outcome.grantUnknown, unknown, name);
    assert.equal(outcome.revokeFailure, null, `${name}: nothing came back to revoke`);
    assert.equal(JSON.stringify(outcome).includes(mockCredential), false, name);
  }
  const full = await applyNetlifyRecords(input, mockNetlify().fetcher);
  assert.equal(full.ok, true);
  assert.equal(full.grantUnknown, false, "every issued credential was revoked");
});

test("past its deadline after the exchange, the revoke still gets one full attempt", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_000_000 });
  const mock = mockNetlify();
  // MOCK: the event loop stalls 60 s right after the exchange answered.
  const fetcher: typeof fetch = async (url, init) => {
    const response = await mock.fetcher(url, init);
    if (urlOf(url).href === NETLIFY_TOKEN_URL) t.mock.timers.tick(60_000);
    return response;
  };
  const outcome = await applyNetlifyRecords(input, fetcher);
  assert.equal(outcome.ok, false);
  assert.deepEqual(mock.calls, ["exchange", "revoke"]);
  assert.equal(outcome.revokeFailure, null);
});
