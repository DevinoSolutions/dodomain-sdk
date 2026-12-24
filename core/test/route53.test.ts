// The Route 53 access-key connect, core half: record sets, zone choice by the
// live delegation, the conflict guard, the TXT merge, and the apply against a
// stateful MOCK Route 53 (route53-mock.ts). The documented shapes are pinned
// separately by route53-contract.test.ts. No request leaves the process.
import assert from "node:assert/strict";
import { test } from "node:test";

import type { SessionRecord } from "../src/records.ts";
import {
  Route53Error,
  applyRoute53Records,
  delegationMatches,
  normalizeRoute53Sets,
  planRoute53Write,
  readRoute53ErrorCode,
  readRoute53Name,
  route53Changes,
  route53RecordSets,
  route53StageFor,
  type Route53ApplyOutcome,
  type Route53ExistingSet,
} from "../src/route53.ts";
import {
  DOC_NAME_SERVERS,
  MOCK_CREDENTIALS,
  MOCK_SECRET_ACCESS_KEY,
  errorXml,
  mockRoute53,
  writesOf,
  type MockSet,
  type MockZone,
} from "./route53-mock.ts";

const ZONE_ID = "Z1PA6795UKMFR9";
const inAnHour = () => new Date(Date.now() + 3_600_000);
const liveZone = { zone: "example.com", nameServers: DOC_NAME_SERVERS };
const record = (over: Partial<SessionRecord> & Pick<SessionRecord, "type" | "value">) =>
  ({ host: "@", ...over }) as SessionRecord;

function run(
  records: SessionRecord[],
  mock: ReturnType<typeof mockRoute53>,
  over: { domain?: string; live?: typeof liveZone; expiresAt?: Date; secret?: string } = {},
): Promise<Route53ApplyOutcome> {
  return applyRoute53Records(
    {
      credentials: {
        ...MOCK_CREDENTIALS,
        ...(over.secret ? { secretAccessKey: over.secret } : {}),
      },
      domain: over.domain ?? "example.com",
      records,
      expiresAt: over.expiresAt ?? inAnHour(),
      liveZone: over.live ?? liveZone,
    },
    { fetch: mock.fetcher, sleep: async () => {} },
  );
}

function failure(outcome: Route53ApplyOutcome): Route53Error {
  assert.equal(outcome.ok, false);
  return (outcome as { ok: false; error: Route53Error }).error;
}

const SES = [
  record({ type: "TXT", host: "_amazonses", value: "ses-verification-token" }),
  record({ type: "CNAME", host: "abc._domainkey", value: "abc.dkim.amazonses.com" }),
  record({ type: "CNAME", host: "def._domainkey", value: "def.dkim.amazonses.com" }),
  record({
    type: "MX",
    host: "mail",
    value: "feedback-smtp.us-east-1.amazonses.com",
    priority: 10,
  }),
  record({ type: "TXT", host: "mail", value: "v=spf1 include:amazonses.com ~all" }),
  record({ type: "TXT", host: "_dmarc", value: "v=DMARC1; p=none" }),
];

// ── record sets ─────────────────────────────────────────────────────────────

test("records group into one set per name and type, fully qualified, with a clamped TTL", () => {
  const sets = route53RecordSets(
    "example.com",
    [
      record({ type: "TXT", host: "_x", value: "one", ttl: 5 }),
      record({ type: "TXT", host: "_x", value: "two", ttl: 999_999 }),
      record({ type: "A", value: "192.0.2.1" }),
    ],
    "example.com",
  );
  assert.deepEqual(sets, [
    { name: "_x.example.com.", type: "TXT", ttl: 86400, values: ['"one"', '"two"'] },
    { name: "example.com.", type: "A", ttl: 300, values: ["192.0.2.1"] },
  ]);
});

test("a subdomain session's records are composed against the session domain inside the zone", () => {
  const sets = route53RecordSets(
    "app.example.com",
    [record({ type: "CNAME", host: "@", value: "target.example.net" })],
    "example.com",
  );
  assert.equal(sets[0]!.name, "app.example.com.");
});

test("a CNAME at the zone apex, an unwritable type, a missing MX priority or a name outside the zone is records", () => {
  const refused = (records: SessionRecord[], domain = "example.com") =>
    assert.throws(
      () => route53RecordSets(domain, records, "example.com"),
      (error: unknown) => error instanceof Route53Error && error.stage === "records",
    );
  refused([record({ type: "CNAME", value: "target.example.net" })]);
  refused([record({ type: "SRV", value: "sip.example.com", priority: 1, weight: 1, port: 5060 })]);
  refused([record({ type: "MX", value: "mx.example.com" })]);
  refused([record({ type: "A", host: "www.other.com", value: "192.0.2.1" })], "other.com");
  refused([record({ type: "TXT", value: "x".repeat(5000) })]);
});

// ── names, codes, delegation ────────────────────────────────────────────────

test("Route 53 names are read with escapes undone, lower-cased and without the trailing dot", () => {
  assert.equal(readRoute53Name("Example.COM."), "example.com");
  assert.equal(readRoute53Name("\\052.example.com."), "*.example.com");
  assert.equal(readRoute53Name("_dmarc.example.com."), "_dmarc.example.com");
});

test("refusal codes map to the key, its policy, the rate limit, else the call's own stage", () => {
  assert.equal(readRoute53ErrorCode(errorXml("AccessDenied", "nope")), "AccessDenied");
  assert.equal(
    readRoute53ErrorCode(
      '<?xml version="1.0"?>\n<InvalidChangeBatch xmlns="x"><Messages/></InvalidChangeBatch>',
    ),
    "InvalidChangeBatch",
  );
  assert.equal(route53StageFor(403, "InvalidClientTokenId", "read"), "credentials");
  assert.equal(route53StageFor(403, "SignatureDoesNotMatch", "read"), "credentials");
  assert.equal(route53StageFor(403, "AccessDenied", "write"), "scope");
  assert.equal(route53StageFor(400, "Throttling", "read"), "rate_limited");
  assert.equal(route53StageFor(400, "PriorRequestNotComplete", "write"), "rate_limited");
  assert.equal(route53StageFor(403, null, "read"), "credentials");
  assert.equal(route53StageFor(400, "InvalidChangeBatch", "write"), "write");
  assert.equal(route53StageFor(500, null, "read"), "read");
});

test("a hosted zone matches when every live nameserver is in its delegation set", () => {
  assert.ok(
    delegationMatches(DOC_NAME_SERVERS, ["NS-2048.awsdns-64.com.", "ns-2049.awsdns-65.net"]),
  );
  assert.ok(!delegationMatches(DOC_NAME_SERVERS, ["ns-1.awsdns-01.com"]));
  assert.ok(!delegationMatches(DOC_NAME_SERVERS, []));
});

// ── the conflict guard and the TXT merge ────────────────────────────────────

const simpleSet = (
  fqdn: string,
  type: string,
  values: string[],
  ttl = 300,
): Route53ExistingSet => ({
  fqdn,
  type,
  simple: true,
  raw: { name: `${fqdn}.`, ttl, values },
});

test("present records are skipped; an unrelated TXT coexists; a second SPF, a second A or an alias A is a conflict", () => {
  const existing = (sets: Route53ExistingSet[]) => normalizeRoute53Sets(sets, "example.com");
  const conflict = (records: SessionRecord[], sets: Route53ExistingSet[]) =>
    assert.throws(
      () => planRoute53Write("example.com", records, "example.com", existing(sets)),
      (error: unknown) => error instanceof Route53Error && error.stage === "conflict",
    );
  const txt = record({ type: "TXT", value: "dodomain-verify=abc" });
  assert.deepEqual(
    planRoute53Write(
      "example.com",
      [txt],
      "example.com",
      existing([simpleSet("example.com", "TXT", ['"dodomain-verify=abc"'])]),
    ),
    [],
  );
  assert.deepEqual(
    planRoute53Write(
      "example.com",
      [txt],
      "example.com",
      existing([simpleSet("example.com", "TXT", ['"google-site-verification=x"'])]),
    ),
    [txt],
  );
  conflict(
    [record({ type: "TXT", value: "v=spf1 include:amazonses.com ~all" })],
    [simpleSet("example.com", "TXT", ['"v=spf1 include:_spf.google.com ~all"'])],
  );
  conflict(
    [record({ type: "A", value: "192.0.2.1" })],
    [simpleSet("example.com", "A", ["192.0.2.9"])],
  );
  conflict(
    [record({ type: "A", value: "192.0.2.1" })],
    [
      {
        fqdn: "example.com",
        type: "A",
        simple: false,
        raw: { name: "example.com.", ttl: undefined, values: [] },
      },
    ],
  );
  conflict(
    [record({ type: "TXT", host: "www", value: "x" })],
    [simpleSet("www.example.com", "CNAME", ["lb.example.net"])],
  );
});

test("a value for an existing TXT set is an exact DELETE plus a CREATE keeping every old value and its TTL", () => {
  const old = simpleSet(
    "example.com",
    "TXT",
    ['"google-site-verification=x"', '"v=spf1 -all"'],
    3600,
  );
  const changes = route53Changes(
    route53RecordSets(
      "example.com",
      [record({ type: "TXT", value: "dodomain-verify=abc" })],
      "example.com",
    ),
    [old],
  );
  assert.deepEqual(changes, [
    {
      action: "DELETE",
      set: { name: "example.com.", type: "TXT", ttl: 3600, values: old.raw.values },
    },
    {
      action: "CREATE",
      set: {
        name: "example.com.",
        type: "TXT",
        ttl: 3600,
        values: [...old.raw.values, '"dodomain-verify=abc"'],
      },
    },
  ]);
});

// ── the apply (stateful MOCK) ───────────────────────────────────────────────

test("an Amazon SES set is one atomic batch of creates, then a wait for INSYNC", async () => {
  const mock = mockRoute53({ pendingPolls: 2 });
  const outcome = await run(SES, mock);
  assert.deepEqual(outcome, { ok: true, written: 6, inSync: true });
  const writes = writesOf(mock.calls);
  assert.equal(writes.length, 1);
  assert.equal((writes[0]!.body.match(/<Action>CREATE<\/Action>/g) ?? []).length, 6);
  assert.ok(!/DELETE|UPSERT/.test(writes[0]!.body));
  assert.equal(mock.polls(), 3);
  const names = mock.state[ZONE_ID]!.map((set) => `${set.name} ${set.type}`).sort();
  assert.deepEqual(names, [
    "_amazonses.example.com. TXT",
    "_dmarc.example.com. TXT",
    "abc._domainkey.example.com. CNAME",
    "def._domainkey.example.com. CNAME",
    "mail.example.com. MX",
    "mail.example.com. TXT",
  ]);
});

test("our TXT joins an existing TXT set: every old value and the set's TTL stay", async () => {
  const existing: MockSet = {
    name: "example.com.",
    type: "TXT",
    ttl: 3600,
    values: ['"google-site-verification=x"', '"v=spf1 include:_spf.google.com ~all"'],
  };
  const mock = mockRoute53({ sets: { [ZONE_ID]: [existing] } });
  const outcome = await run([record({ type: "TXT", value: "dodomain-verify=abc" })], mock);
  assert.deepEqual(outcome, { ok: true, written: 2, inSync: true });
  assert.deepEqual(mock.state[ZONE_ID], [
    { ...existing, values: [...existing.values, '"dodomain-verify=abc"'] },
  ]);
});

test("a TXT set changed between our read and our write is refused whole, and nothing is overwritten", async () => {
  const existing: MockSet = { name: "example.com.", type: "TXT", ttl: 300, values: ['"a"'] };
  const mock = mockRoute53({
    sets: { [ZONE_ID]: [existing] },
    override: (call) => {
      // The customer edits the set in the console just before our write.
      if (call.method === "POST") mock.state[ZONE_ID] = [{ ...existing, values: ['"a"', '"b"'] }];
      return undefined;
    },
  });
  const error = failure(await run([record({ type: "TXT", value: "ours" })], mock));
  assert.equal(error.stage, "conflict");
  assert.deepEqual(mock.state[ZONE_ID]![0]!.values, ['"a"', '"b"']);
});

test("records that are all present already send no write", async () => {
  const mock = mockRoute53({
    sets: { [ZONE_ID]: [{ name: "example.com.", type: "A", ttl: 60, values: ["192.0.2.1"] }] },
  });
  assert.deepEqual(await run([record({ type: "A", value: "192.0.2.1" })], mock), {
    ok: true,
    written: 0,
    inSync: true,
  });
  assert.equal(writesOf(mock.calls).length, 0);
});

test("an existing SPF or an alias A at the apex stops the apply before any write", async () => {
  for (const set of [
    {
      name: "example.com.",
      type: "TXT",
      ttl: 300,
      values: ['"v=spf1 include:_spf.google.com ~all"'],
    },
    {
      name: "example.com.",
      type: "A",
      values: [],
      extraXml:
        "\n         <AliasTarget><HostedZoneId>Z2FDTNDATAQYW2</HostedZoneId><DNSName>d111111abcdef8.cloudfront.net.</DNSName><EvaluateTargetHealth>false</EvaluateTargetHealth></AliasTarget>",
    },
  ] satisfies MockSet[]) {
    const mock = mockRoute53({ sets: { [ZONE_ID]: [set] } });
    const wanted =
      set.type === "TXT"
        ? record({ type: "TXT", value: "v=spf1 include:amazonses.com ~all" })
        : record({ type: "A", value: "192.0.2.1" });
    assert.equal(failure(await run([wanted], mock)).stage, "conflict");
    assert.equal(writesOf(mock.calls).length, 0);
  }
});

test("the zone is the public one whose delegation holds the live nameservers; private zones are never touched", async () => {
  const zones: MockZone[] = [
    { id: "ZPRIVATE0001", name: "example.com.", privateZone: true, nameServers: [] },
    {
      id: "ZSTALE00001",
      name: "example.com.",
      privateZone: false,
      nameServers: ["ns-1.awsdns-01.com"],
    },
    { id: ZONE_ID, name: "example.com.", privateZone: false, nameServers: DOC_NAME_SERVERS },
  ];
  const mock = mockRoute53({ zones });
  assert.equal((await run([record({ type: "A", value: "192.0.2.1" })], mock)).ok, true);
  assert.equal(mock.state[ZONE_ID]!.length, 1);
  assert.equal(mock.state.ZSTALE00001!.length, 0);
  assert.equal(mock.state.ZPRIVATE0001!.length, 0);
  assert.ok(!mock.calls.some((call) => call.url.pathname.includes("ZPRIVATE0001")));
});

test("no zone of this key serving the live delegation is ownership; no live nameservers is read", async () => {
  const stale = mockRoute53({
    zones: [
      {
        id: ZONE_ID,
        name: "example.com.",
        privateZone: false,
        nameServers: ["ns-1.awsdns-01.com"],
      },
    ],
  });
  assert.equal(
    failure(await run([record({ type: "A", value: "192.0.2.1" })], stale)).stage,
    "ownership",
  );
  const onlyPrivate = mockRoute53({
    zones: [{ id: ZONE_ID, name: "example.com.", privateZone: true, nameServers: [] }],
  });
  assert.equal(
    failure(await run([record({ type: "A", value: "192.0.2.1" })], onlyPrivate)).stage,
    "ownership",
  );
  const other = mockRoute53({
    zones: [{ id: ZONE_ID, name: "other.com.", privateZone: false, nameServers: DOC_NAME_SERVERS }],
  });
  assert.equal(
    failure(await run([record({ type: "A", value: "192.0.2.1" })], other)).stage,
    "ownership",
  );
  const blind = mockRoute53();
  const error = failure(
    await run([record({ type: "A", value: "192.0.2.1" })], blind, {
      live: { zone: "example.com", nameServers: [] },
    }),
  );
  assert.equal(error.stage, "read");
  assert.equal(blind.calls.length, 0);
});

test("a key AWS does not know is credentials, a policy without the write is scope, a throttle is rate_limited: nothing written", async () => {
  const unknown = mockRoute53();
  const refused = await applyRoute53Records(
    {
      credentials: { accessKeyId: "AKIAUNKNOWNKEY000000", secretAccessKey: "x".repeat(40) },
      domain: "example.com",
      records: [record({ type: "A", value: "192.0.2.1" })],
      expiresAt: inAnHour(),
      liveZone,
    },
    { fetch: unknown.fetcher },
  );
  assert.equal(failure(refused).stage, "credentials");
  assert.equal(failure(refused).status, 403);

  const wrongSecret = mockRoute53();
  assert.equal(
    failure(
      await run([record({ type: "A", value: "192.0.2.1" })], wrongSecret, {
        secret: "y".repeat(40),
      }),
    ).stage,
    "credentials",
  );

  for (const [code, stage] of [
    ["AccessDenied", "scope"],
    ["Throttling", "rate_limited"],
  ] as const) {
    const mock = mockRoute53({
      override: (call) =>
        call.method === "POST"
          ? new Response(errorXml(code, "refused"), { status: code === "AccessDenied" ? 403 : 400 })
          : undefined,
    });
    assert.equal(
      failure(await run([record({ type: "A", value: "192.0.2.1" })], mock)).stage,
      stage,
    );
    assert.equal(mock.state[ZONE_ID]!.length, 0);
  }
});

test("a write that fails in transit or with a 500 is the terminal write stage", async () => {
  for (const override of [
    () => {
      throw new TypeError("socket hang up");
    },
    () => new Response(errorXml("InternalFailure", "oops"), { status: 500 }),
  ]) {
    const mock = mockRoute53({
      override: (call) => (call.method === "POST" ? override() : undefined),
    });
    assert.equal(
      failure(await run([record({ type: "A", value: "192.0.2.1" })], mock)).stage,
      "write",
    );
  }
});

test("a read that fails in transit is read; a body we cannot read is unreadable", async () => {
  const transit = mockRoute53({
    override: (_call, n) => {
      if (n === 1) throw new TypeError("network down");
      return undefined;
    },
  });
  assert.equal(
    failure(await run([record({ type: "A", value: "192.0.2.1" })], transit)).stage,
    "read",
  );
  const garbled = mockRoute53({
    override: (call) =>
      call.url.pathname.endsWith("/hostedzonesbyname")
        ? new Response("<html>oops</html>")
        : undefined,
  });
  assert.equal(
    failure(await run([record({ type: "A", value: "192.0.2.1" })], garbled)).stage,
    "unreadable",
  );
});

test("a GetChange the key may not call ends the wait, never the apply", async () => {
  const mock = mockRoute53({
    override: (call) =>
      call.url.pathname.startsWith("/2013-04-01/change/")
        ? new Response(errorXml("AccessDenied", "no"), { status: 403 })
        : undefined,
  });
  assert.deepEqual(await run([record({ type: "A", value: "192.0.2.1" })], mock), {
    ok: true,
    written: 1,
    inSync: false,
  });
});

test("the wait for INSYNC is bounded", async () => {
  const mock = mockRoute53({ pendingPolls: 1_000 });
  let slept = 0;
  const outcome = await applyRoute53Records(
    {
      credentials: MOCK_CREDENTIALS,
      domain: "example.com",
      records: [record({ type: "A", value: "192.0.2.1" })],
      expiresAt: inAnHour(),
      liveZone,
    },
    {
      fetch: mock.fetcher,
      syncBudgetMs: 6_000,
      sleep: async () => {
        slept++;
      },
    },
  );
  assert.deepEqual(outcome, { ok: true, written: 1, inSync: false });
  assert.ok(slept <= 3, `slept ${slept} times`);
});

test("an expired session sends no write", async () => {
  const mock = mockRoute53();
  const error = failure(
    await run([record({ type: "A", value: "192.0.2.1" })], mock, {
      expiresAt: new Date(Date.now() - 1),
    }),
  );
  assert.equal(error.stage, "expired");
  assert.equal(writesOf(mock.calls).length, 0);
});

test("no error, message or request ever carries the secret, and every request goes to route53.amazonaws.com", async () => {
  const mock = mockRoute53({
    override: (call) =>
      call.method === "POST"
        ? new Response(errorXml("AccessDenied", MOCK_SECRET_ACCESS_KEY), { status: 403 })
        : undefined,
  });
  const outcome = await run(SES, mock);
  const error = failure(outcome);
  assert.ok(
    !JSON.stringify({ message: error.message, stage: error.stage, status: error.status }).includes(
      MOCK_SECRET_ACCESS_KEY,
    ),
  );
  assert.equal((error as Error & { cause?: unknown }).cause, undefined);
  for (const call of mock.calls) {
    assert.equal(call.url.origin, "https://route53.amazonaws.com");
    assert.ok(
      !JSON.stringify({ ...call, url: call.url.toString() }).includes(MOCK_SECRET_ACCESS_KEY),
    );
  }
});
