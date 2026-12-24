// Google Cloud DNS adapter against a stateful MOCK of Google written by us
// (googleclouddns-contract.test.ts holds the client to Google's own documents).
// MOCK: no request leaves the process.
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { test } from "node:test";

import {
  GOOGLE_CLOUD_DNS_API_ORIGIN,
  GOOGLE_TOKEN_URL,
  applyGoogleCloudDnsRecords,
  googleCloudDnsChange,
  googleCloudDnsRecordSets,
  googleCloudDnsTxtRrdata,
  readGoogleCloudDnsTxtRrdata,
  readGoogleServiceAccountKey,
  type GoogleCloudDnsExistingSet,
} from "../src/googleclouddns.ts";
import type { SessionRecord } from "../src/records.ts";

const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const PEM = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
const SECRET_MARK = "do-not-leak-0123456789abcdef";

function keyFile(overrides: Record<string, unknown> = {}): string {
  return JSON.stringify({
    type: "service_account",
    project_id: "acme-dns-prod",
    private_key_id: "0123456789abcdef0123456789abcdef01234567",
    private_key: PEM,
    client_email: "dodomain@acme-dns-prod.iam.gserviceaccount.com",
    client_id: SECRET_MARK,
    token_uri: "https://attacker.invalid/token",
    ...overrides,
  });
}

const NS = [
  "ns-cloud-b1.googledomains.com.",
  "ns-cloud-b2.googledomains.com.",
  "ns-cloud-b3.googledomains.com.",
  "ns-cloud-b4.googledomains.com.",
];
const LIVE = { zone: "example.com", nameServers: NS.map((ns) => ns.replace(/\.$/, "")) };

interface RrSet {
  name: string;
  type: string;
  ttl?: number;
  rrdatas?: string[];
  routingPolicy?: unknown;
}

/** A small Google: one token endpoint and one project with managed zones. */
function google(opts: {
  zones?: { name: string; dnsName: string; visibility: string; nameServers?: string[] }[];
  rrsets?: RrSet[];
  tokenStatus?: number;
  tokenBody?: unknown;
  changeStatus?: number;
  changeBody?: unknown;
  doneAfterPolls?: number;
  rrsetPageSize?: number;
}) {
  const calls: { method: string; url: URL; body: string | undefined; auth: string | undefined }[] =
    [];
  let rrsets = [...(opts.rrsets ?? [])];
  let polls = 0;
  const zones = opts.zones ?? [
    { name: "example-com", dnsName: "example.com.", visibility: "public", nameServers: NS },
  ];
  const fetcher = (async (input: string, init: RequestInit) => {
    const url = new URL(input);
    const headers = init.headers as Record<string, string>;
    const body = typeof init.body === "string" ? init.body : undefined;
    calls.push({ method: init.method ?? "GET", url, body, auth: headers.authorization });
    const json = (status: number, value: unknown) =>
      new Response(JSON.stringify(value), { status });
    if (url.toString() === GOOGLE_TOKEN_URL) {
      if (opts.tokenStatus) return json(opts.tokenStatus, opts.tokenBody ?? {});
      return json(200, { access_token: "ya29.mock-token", token_type: "Bearer", expires_in: 3599 });
    }
    assert.equal(url.origin, GOOGLE_CLOUD_DNS_API_ORIGIN);
    assert.equal(headers.authorization, "Bearer ya29.mock-token");
    const base = "/dns/v1/projects/acme-dns-prod/managedZones";
    if (url.pathname === base) {
      const dnsName = url.searchParams.get("dnsName");
      return json(200, { managedZones: zones.filter((z) => z.dnsName === dnsName) });
    }
    const rr = /^\/dns\/v1\/projects\/acme-dns-prod\/managedZones\/([^/]+)\/rrsets$/.exec(
      url.pathname,
    );
    if (rr) {
      const name = url.searchParams.get("name");
      const all = rrsets.filter((s) => s.name === name);
      const size = opts.rrsetPageSize ?? 100;
      const start = Number(url.searchParams.get("pageToken") ?? 0);
      const page = all.slice(start, start + size);
      return json(200, {
        rrsets: page,
        ...(start + size < all.length ? { nextPageToken: String(start + size) } : {}),
      });
    }
    if (url.pathname.endsWith("/changes") && init.method === "POST") {
      if (opts.changeStatus) return json(opts.changeStatus, opts.changeBody ?? {});
      const change = JSON.parse(body!) as { additions: RrSet[]; deletions?: RrSet[] };
      for (const del of change.deletions ?? []) {
        const i = rrsets.findIndex((s) => s.name === del.name && s.type === del.type);
        assert.ok(i >= 0, "deletion of a set the zone does not hold");
        assert.deepEqual(rrsets[i]!.rrdatas, del.rrdatas);
        rrsets.splice(i, 1);
      }
      for (const add of change.additions) {
        assert.ok(!rrsets.some((s) => s.name === add.name && s.type === add.type), "set exists");
        rrsets.push(add);
      }
      return json(200, {
        kind: "dns#change",
        id: "42",
        status: opts.doneAfterPolls === 0 ? "done" : "pending",
      });
    }
    if (url.pathname.endsWith("/changes/42")) {
      polls++;
      return json(200, {
        kind: "dns#change",
        id: "42",
        status: polls >= (opts.doneAfterPolls ?? 1) ? "done" : "pending",
      });
    }
    return json(404, { error: { code: 404, status: "NOT_FOUND" } });
  }) as typeof fetch;
  return {
    fetcher,
    calls,
    get rrsets() {
      return rrsets;
    },
    set rrsets(next: RrSet[]) {
      rrsets = next;
    },
  };
}

const TXT: SessionRecord = {
  type: "TXT",
  host: "_dodomain-challenge",
  value: "dodomain-verify=abc123",
};
const CNAME: SessionRecord = { type: "CNAME", host: "app", value: "edge.dodomain.io" };

async function apply(g: ReturnType<typeof google>, records: SessionRecord[], extra = {}) {
  return applyGoogleCloudDnsRecords(
    {
      key: keyFile(),
      domain: "example.com",
      records,
      expiresAt: new Date(Date.now() + 60_000),
      liveZone: LIVE,
      ...extra,
    },
    { fetch: g.fetcher, sleep: async () => {}, doneBudgetMs: 10_000 },
  );
}

test("a new TXT and CNAME go out as ONE Change of additions, and the apply waits for done", async () => {
  const g = google({});
  const out = await apply(g, [TXT, CNAME]);
  assert.deepEqual(out, { ok: true, written: 2, done: true });
  const posts = g.calls.filter((c) => c.method === "POST" && c.url.pathname.endsWith("/changes"));
  assert.equal(posts.length, 1);
  const body = JSON.parse(posts[0]!.body!) as { additions: RrSet[]; deletions?: RrSet[] };
  assert.equal(body.deletions, undefined);
  assert.deepEqual(
    body.additions.map((a) => [a.name, a.type, a.rrdatas]),
    [
      ["_dodomain-challenge.example.com.", "TXT", ['"dodomain-verify=abc123"']],
      ["app.example.com.", "CNAME", ["edge.dodomain.io."]],
    ],
  );
  assert.ok(body.additions.every((a) => a.ttl === 300));
});

test("the assertion goes only to the hard-coded token host, never the key file's token_uri", async () => {
  const g = google({});
  await apply(g, [TXT]);
  assert.ok(
    g.calls.every(
      (c) => c.url.host === "oauth2.googleapis.com" || c.url.host === "dns.googleapis.com",
    ),
  );
  assert.equal(g.calls[0]!.url.toString(), GOOGLE_TOKEN_URL);
});

test("a value joining an existing TXT set deletes the exact old set and adds it back with ours appended", async () => {
  const old = {
    name: "_dodomain-challenge.example.com.",
    type: "TXT",
    ttl: 3600,
    rrdatas: ['"other=1"'],
  };
  const g = google({ rrsets: [old] });
  const out = await apply(g, [TXT]);
  assert.equal(out.ok, true);
  const body = JSON.parse(
    g.calls.find((c) => c.method === "POST" && c.url.pathname.endsWith("/changes"))!.body!,
  ) as {
    additions: RrSet[];
    deletions: RrSet[];
  };
  assert.deepEqual(body.deletions, [old]);
  assert.deepEqual(body.additions, [
    { ...old, rrdatas: ['"other=1"', '"dodomain-verify=abc123"'] },
  ]);
  assert.deepEqual(g.rrsets[0]!.rrdatas, ['"other=1"', '"dodomain-verify=abc123"']);
});

test("records already present write nothing and send no Change", async () => {
  const g = google({
    rrsets: [
      {
        name: "_dodomain-challenge.example.com.",
        type: "TXT",
        ttl: 300,
        rrdatas: ['"dodomain-verify=abc123"'],
      },
    ],
  });
  assert.deepEqual(await apply(g, [TXT]), { ok: true, written: 0, done: true });
  assert.ok(!g.calls.some((c) => c.method === "POST" && c.url.host === "dns.googleapis.com"));
});

test("an existing A at a CNAME's name, a different CNAME, or a second SPF is a conflict, and nothing is sent", async () => {
  const cases: [RrSet, SessionRecord][] = [
    [{ name: "app.example.com.", type: "A", ttl: 300, rrdatas: ["192.0.2.1"] }, CNAME],
    [{ name: "app.example.com.", type: "CNAME", ttl: 300, rrdatas: ["other.example.net."] }, CNAME],
    [
      {
        name: "example.com.",
        type: "TXT",
        ttl: 300,
        rrdatas: ['"v=spf1 include:_spf.google.com ~all"'],
      },
      { type: "TXT", host: "@", value: "v=spf1 include:amazonses.com ~all" },
    ],
  ];
  for (const [existing, record] of cases) {
    const g = google({ rrsets: [existing] });
    const out = await apply(g, [record]);
    assert.equal(out.ok, false);
    if (!out.ok) assert.equal(out.error.stage, "conflict");
    assert.ok(!g.calls.some((c) => c.url.pathname.endsWith("/changes")));
  }
});

test("a set with a routingPolicy at a name we write is a conflict, never compared", async () => {
  const g = google({
    rrsets: [{ name: "app.example.com.", type: "CNAME", ttl: 300, routingPolicy: { wrr: {} } }],
  });
  const out = await apply(g, [CNAME]);
  assert.equal(!out.ok && out.error.stage, "conflict");
});

test("only a private zone, or a public zone on other name servers, is not_in_account (ownership)", async () => {
  for (const zones of [
    [{ name: "example-int", dnsName: "example.com.", visibility: "private" }],
    [
      {
        name: "example-old",
        dnsName: "example.com.",
        visibility: "public",
        nameServers: ["ns-cloud-e1.googledomains.com."],
      },
    ],
    [],
  ]) {
    const out = await apply(google({ zones }), [TXT]);
    assert.equal(!out.ok && out.error.stage, "ownership");
  }
});

test("two public zones on the live name servers is unreadable, never a guess", async () => {
  const zones = [
    { name: "a", dnsName: "example.com.", visibility: "public", nameServers: NS },
    { name: "b", dnsName: "example.com.", visibility: "public", nameServers: NS },
  ];
  const out = await apply(google({ zones }), [TXT]);
  assert.equal(!out.ok && out.error.stage, "unreadable");
});

test("the zone named by the live delegation is the one written, beside a private twin", async () => {
  const zones = [
    { name: "example-int", dnsName: "example.com.", visibility: "private", nameServers: NS },
    { name: "example-com", dnsName: "example.com.", visibility: "public", nameServers: NS },
  ];
  const g = google({ zones });
  assert.equal((await apply(g, [TXT])).ok, true);
  assert.ok(g.calls.some((c) => c.url.pathname.includes("/managedZones/example-com/changes")));
  assert.ok(!g.calls.some((c) => c.url.pathname.includes("/managedZones/example-int/")));
});

test("record sets are read across pages before planning", async () => {
  const sets = ["1", "2", "3"].map((v) => ({
    name: "app.example.com.",
    type: v === "3" ? "A" : "TXT",
    ttl: 300,
    rrdatas: v === "3" ? ["192.0.2.3"] : [`"x=${v}"`],
  }));
  const g = google({ rrsets: sets, rrsetPageSize: 1 });
  const out = await apply(g, [CNAME]);
  assert.equal(!out.ok && out.error.stage, "conflict");
  assert.ok(g.calls.some((c) => c.url.searchParams.get("pageToken") === "2"));
});

test("409 and 412 on the Change (a set appeared or changed since the read) are conflict", async () => {
  for (const status of [409, 412]) {
    const out = await apply(
      google({ changeStatus: status, changeBody: { error: { code: status } } }),
      [TXT],
    );
    assert.equal(!out.ok && out.error.stage, "conflict");
    assert.equal(!out.ok && out.error.status, status);
  }
});

test("403 on the Change is scope_missing and stays retryable, 429 rate_limited", async () => {
  const forbidden = await apply(
    google({
      changeStatus: 403,
      changeBody: { error: { code: 403, status: "PERMISSION_DENIED" } },
    }),
    [TXT],
  );
  assert.equal(!forbidden.ok && forbidden.error.stage, "scope");
  const limited = await apply(google({ changeStatus: 429 }), [TXT]);
  assert.equal(!limited.ok && limited.error.stage, "rate_limited");
});

test("a 500 on the Change is write (its fate unknown)", async () => {
  const out = await apply(google({ changeStatus: 500 }), [TXT]);
  assert.equal(!out.ok && out.error.stage, "write");
});

test("Google refusing the key (invalid_grant) is credentials; invalid_scope is scope", async () => {
  const grant = await apply(google({ tokenStatus: 400, tokenBody: { error: "invalid_grant" } }), [
    TXT,
  ]);
  assert.equal(!grant.ok && grant.error.stage, "credentials");
  const scope = await apply(google({ tokenStatus: 400, tokenBody: { error: "invalid_scope" } }), [
    TXT,
  ]);
  assert.equal(!scope.ok && scope.error.stage, "scope");
});

test("a paste that is not a service-account key is credentials before any request", async () => {
  for (const key of [
    "not json",
    keyFile({ type: "authorized_user" }),
    keyFile({ private_key: "nope" }),
    keyFile({ client_email: "me@gmail.com" }),
  ]) {
    const g = google({});
    const out = await applyGoogleCloudDnsRecords(
      {
        key,
        domain: "example.com",
        records: [TXT],
        expiresAt: new Date(Date.now() + 60_000),
        liveZone: LIVE,
      },
      { fetch: g.fetcher },
    );
    assert.equal(!out.ok && out.error.stage, "credentials");
    assert.equal(g.calls.length, 0);
  }
});

test("no error carries any part of the key, and none has a cause", async () => {
  const outs = await Promise.all([
    apply(
      google({
        tokenStatus: 400,
        tokenBody: { error: "invalid_grant", error_description: SECRET_MARK },
      }),
      [TXT],
    ),
    apply(google({ changeStatus: 500, changeBody: { error: { message: SECRET_MARK } } }), [TXT]),
  ]);
  for (const out of outs) {
    assert.equal(out.ok, false);
    if (out.ok) continue;
    const text = [
      out.error.message,
      String(out.error.stack),
      out.error.stage,
      String(out.error.status),
    ].join("|");
    assert.ok(!text.includes(SECRET_MARK));
    assert.ok(!text.includes("BEGIN PRIVATE KEY"));
    assert.equal(out.error.cause, undefined);
  }
});

test("the wait for done is bounded: a Change still pending returns done=false", async () => {
  const g = google({ doneAfterPolls: 1000 });
  const out = await applyGoogleCloudDnsRecords(
    {
      key: keyFile(),
      domain: "example.com",
      records: [TXT],
      expiresAt: new Date(Date.now() + 60_000),
      liveZone: LIVE,
    },
    { fetch: g.fetcher, sleep: async () => {}, doneBudgetMs: 6_000 },
  );
  assert.deepEqual(out, { ok: true, written: 1, done: false });
  assert.ok(g.calls.filter((c) => c.url.pathname.endsWith("/changes/42")).length <= 3);
});

test("an expired session sends no Change", async () => {
  const g = google({});
  const out = await apply(g, [TXT], { expiresAt: new Date(Date.now() - 1) });
  assert.equal(!out.ok && out.error.stage, "expired");
  assert.ok(!g.calls.some((c) => c.url.pathname.endsWith("/changes")));
});

test("no live delegation is read: nothing is sent at all", async () => {
  const g = google({});
  const out = await apply(g, [TXT], { liveZone: { zone: "example.com", nameServers: [] } });
  assert.equal(!out.ok && out.error.stage, "read");
  assert.equal(g.calls.length, 0);
});

test("TXT rrdata is quoted and split into 255-character strings, and reads back whole", () => {
  const long = "a".repeat(300);
  const rrdata = googleCloudDnsTxtRrdata(long)!;
  assert.equal(rrdata, `"${"a".repeat(255)}" "${"a".repeat(45)}"`);
  assert.equal(readGoogleCloudDnsTxtRrdata(rrdata), long);
  assert.equal(readGoogleCloudDnsTxtRrdata('"say \\"hi\\"" "\\065"'), 'say "hi"A');
  assert.equal(googleCloudDnsTxtRrdata("é"), null);
  assert.equal(googleCloudDnsTxtRrdata("a".repeat(1001)), null);
});

test("record sets: MX and CNAME get a trailing dot, an apex CNAME and an outside name are refused", () => {
  const sets = googleCloudDnsRecordSets(
    "example.com",
    [
      { type: "MX", host: "@", value: "mx.example.net", priority: 10 },
      { type: "A", host: "www", value: "192.0.2.7", ttl: 10 },
    ],
    "example.com",
  );
  assert.deepEqual(sets, [
    { name: "example.com.", type: "MX", ttl: 300, rrdatas: ["10 mx.example.net."] },
    { name: "www.example.com.", type: "A", ttl: 60, rrdatas: ["192.0.2.7"] },
  ]);
  assert.throws(() =>
    googleCloudDnsRecordSets(
      "example.com",
      [{ type: "CNAME", host: "@", value: "x.net" }],
      "example.com",
    ),
  );
  assert.throws(() =>
    googleCloudDnsRecordSets("example.com", [{ type: "TXT", host: "@", value: "x" }], "other.com"),
  );
  assert.throws(() =>
    googleCloudDnsRecordSets(
      "example.com",
      [{ type: "SRV", host: "_s._tcp", value: "x" } as never],
      "example.com",
    ),
  );
});

test("the merge keeps every old value in order and never duplicates one", () => {
  const existing: GoogleCloudDnsExistingSet[] = [
    {
      fqdn: "example.com",
      type: "TXT",
      simple: true,
      raw: { name: "example.com.", ttl: 900, rrdatas: ['"a"', '"b"'] },
    },
  ];
  const change = googleCloudDnsChange(
    [{ name: "example.com.", type: "TXT", ttl: 300, rrdatas: ['"b"', '"c"'] }],
    existing,
  );
  assert.deepEqual(change.deletions, [
    { name: "example.com.", type: "TXT", ttl: 900, rrdatas: ['"a"', '"b"'] },
  ]);
  assert.deepEqual(change.additions, [
    { name: "example.com.", type: "TXT", ttl: 900, rrdatas: ['"a"', '"b"', '"c"'] },
  ]);
});

test("the key reader rejects a key file whose project id breaks Google's rules", () => {
  assert.throws(() => readGoogleServiceAccountKey(keyFile({ project_id: "Bad_Project" })));
  assert.equal(readGoogleServiceAccountKey(keyFile()).projectId, "acme-dns-prod");
});
