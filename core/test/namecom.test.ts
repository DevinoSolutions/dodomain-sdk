// name.com API-token connect, core half. Every network answer below comes
// from a MOCK name.com Core API built from the shapes in name.com's own
// OpenAPI document ("name.com Core API" 1.37.0): GetDomain answering a
// `Domain`, ListRecords answering `{ records, totalCount, from, to, nextPage? }`
// with `perPage` up to 1000, CreateRecord taking one `DNSCreateRecordBody` and
// answering 200 with the created `Record`, and errors as `{ message, details }`.
// No request leaves the process and no name.com account exists yet.
import assert from "node:assert/strict";
import { test } from "node:test";

import {
  NAMECOM_API_ORIGIN,
  NamecomError,
  applyNamecomRecords,
  namecomRecordBodies,
  planNamecomWrite,
  readNamecomTxtValue,
  type NamecomExistingRecord,
} from "../src/namecom.ts";
import type { SessionRecord } from "../src/records.ts";

/** MOCK credential: never a real name.com username or token. */
const MOCK_USERNAME = "mock-user-DO-NOT-LOG";
const MOCK_TOKEN = "0123456789abcdef0123456789abcdefMOCKTOKEN";
const credentials = { username: MOCK_USERNAME, token: MOCK_TOKEN };
const inAnHour = () => new Date(Date.now() + 3_600_000);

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
  id: number;
  domainName: string;
  host: string;
  fqdn: string;
  type: string;
  answer: string;
  ttl: number;
  priority?: number;
}

interface MockCall {
  method: string;
  url: URL;
  headers: Record<string, string>;
  body: unknown;
}

/**
 * A stateful MOCK of the three endpoints the adapter may call, for the
 * account that holds `zone`. `perPage` caps a ListRecords page so paging is
 * exercised; `override` answers a call first when it returns a Response.
 */
function mockNamecom(
  initial: Array<Partial<MockRecord> & { host: string; type: string; answer: string }>,
  options: {
    zone?: string;
    perPage?: number;
    override?: (call: MockCall) => Response | undefined;
  } = {},
) {
  const zone = options.zone ?? "customer.com";
  let seq = 0;
  const state: MockRecord[] = initial.map((r) => ({
    id: ++seq,
    domainName: zone,
    fqdn: `${r.host === "" || r.host === "@" ? "" : `${r.host}.`}${zone}.`,
    ttl: 300,
    ...r,
  }));
  const calls: MockCall[] = [];
  const fetcher = async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : input.toString());
    const method = init?.method ?? "GET";
    const body = typeof init?.body === "string" ? (JSON.parse(init.body) as unknown) : undefined;
    const call = { method, url, headers: init?.headers as Record<string, string>, body };
    calls.push(call);
    const override = options.override?.(call);
    if (override) return override;
    const notFound = () =>
      Response.json(
        { message: "Not Found", details: "The requested domain does not exist." },
        { status: 404 },
      );
    const one = /^\/core\/v1\/domains\/([^/]+)\/records\/(\d+)$/.exec(url.pathname);
    if (one && method === "DELETE") {
      // DeleteRecord: 204, or 404 when the domain or record is not there.
      const at = state.findIndex((r) => r.id === Number(one[2]));
      if (decodeURIComponent(one[1]!) !== zone || at < 0) return notFound();
      state.splice(at, 1);
      return new Response(null, { status: 204 });
    }
    const match = /^\/core\/v1\/domains\/([^/]+)(\/records)?$/.exec(url.pathname);
    if (!match || decodeURIComponent(match[1]!) !== zone) return notFound();
    if (!match[2] && method === "GET")
      return Response.json({ domainName: zone, nameservers: ["ns1.name.com", "ns2.name.com"] });
    if (match[2] && method === "GET") {
      const perPage = Math.min(
        Number(url.searchParams.get("perPage") ?? 500),
        options.perPage ?? 1000,
      );
      const page = Number(url.searchParams.get("page") ?? 1);
      const slice = state.slice((page - 1) * perPage, page * perPage);
      const last = Math.max(1, Math.ceil(state.length / perPage));
      return Response.json({
        records: slice,
        totalCount: state.length,
        from: slice.length ? (page - 1) * perPage + 1 : 0,
        to: (page - 1) * perPage + slice.length,
        // The Core API sends defaults explicitly: 0 on the last page.
        nextPage: page < last ? page + 1 : 0,
        lastPage: page < last ? last : 0,
      });
    }
    if (match[2] && method === "POST") {
      const sent = body as {
        host: string;
        type: string;
        answer: string;
        ttl: number;
        priority?: number;
      };
      const created: MockRecord = {
        id: ++seq,
        domainName: zone,
        fqdn: `${sent.host === "@" ? "" : `${sent.host}.`}${zone}.`,
        ...sent,
      };
      state.push(created);
      return Response.json(created);
    }
    return Response.json({ message: "Method Not Allowed" }, { status: 405 });
  };
  return { fetcher, state, calls };
}

function assertNoCredential(...values: unknown[]) {
  const text = values
    .map((value) =>
      value instanceof Error
        ? `${value.message}\n${String(value.stack)}\n${String(value.cause)}`
        : JSON.stringify(value),
    )
    .join("\n");
  assert.equal(text.includes(MOCK_TOKEN), false);
  assert.equal(text.includes(MOCK_USERNAME), false);
  assert.equal(
    text.includes(Buffer.from(`${MOCK_USERNAME}:${MOCK_TOKEN}`).toString("base64")),
    false,
  );
}

const apply = (
  mock: ReturnType<typeof mockNamecom>,
  records: SessionRecord[],
  domain = "customer.com",
) => applyNamecomRecords({ credentials, domain, records, expiresAt: inAnHour() }, mock.fetcher);

test("a subdomain session's records land in the registrable domain's zone with zone-relative hosts", () => {
  assert.deepEqual(
    namecomRecordBodies("app.customer.co.uk", [
      { type: "CNAME", host: "@", value: "target.example.net." },
      { type: "TXT", host: "_dodomain-challenge", value: "dodomain-verify=Abc" },
    ]),
    [
      { host: "app", type: "CNAME", answer: "target.example.net", ttl: 300 },
      { host: "_dodomain-challenge.app", type: "TXT", answer: "dodomain-verify=Abc", ttl: 300 },
    ],
  );
});

test("a record type the adapter does not write, or a value it cannot send, is refused before any request", () => {
  for (const records of [
    [
      {
        type: "SRV",
        host: "_sip._tcp",
        value: "sip.example.net",
        priority: 1,
        weight: 1,
        port: 5061,
      },
    ],
    [{ type: "MX", host: "@", value: "mx.example.net" }],
    [{ type: "TXT", host: "@", value: "café" }],
  ] as SessionRecord[][])
    assert.throws(() => namecomRecordBodies("customer.com", records), { stage: "records" });
});

test("duplicate requested records collapse to one body", () => {
  const record: SessionRecord = { type: "A", host: "@", value: "192.0.2.1" };
  assert.equal(namecomRecordBodies("customer.com", [record, { ...record }]).length, 1);
});

test("a TXT answer stored quoted reads back as its text; a broken quote is unreadable", () => {
  assert.equal(readNamecomTxtValue('"v=spf1 " "-all"'), "v=spf1 -all");
  assert.equal(readNamecomTxtValue("v=spf1 -all"), "v=spf1 -all");
  assert.equal(readNamecomTxtValue('"unterminated'), null);
});

const row = (name: string, type: string, answer: string | null): NamecomExistingRecord => ({
  name,
  type,
  answer,
});

test("the merge plan: present records are skipped, TXT coexists, a second SPF and changed values are conflicts", () => {
  const spf: SessionRecord = { type: "TXT", host: "@", value: "v=spf1 include:amazonses.com ~all" };
  const verify: SessionRecord = { type: "TXT", host: "@", value: "dodomain-verify=abc" };
  // Already there: nothing to write.
  assert.deepEqual(
    planNamecomWrite("customer.com", [verify], "customer.com", [
      row("@", "TXT", "dodomain-verify=abc"),
    ]),
    [],
  );
  // A different TXT value beside ours coexists (each TXT is its own record).
  assert.deepEqual(
    planNamecomWrite("customer.com", [verify], "customer.com", [
      row("@", "TXT", "google-site-verification=x"),
    ]),
    [verify],
  );
  // A second SPF is refused, never merged into or replacing the first.
  assert.throws(
    () =>
      planNamecomWrite("customer.com", [spf], "customer.com", [
        row("@", "TXT", "v=spf1 include:_spf.google.com ~all"),
      ]),
    { stage: "conflict" },
  );
  // A CNAME never shares a name; an A never gains a second, different value.
  assert.throws(
    () =>
      planNamecomWrite(
        "customer.com",
        [{ type: "CNAME", host: "www", value: "t.example.net" }],
        "customer.com",
        [row("www", "A", "192.0.2.1")],
      ),
    { stage: "conflict" },
  );
  assert.throws(
    () =>
      planNamecomWrite(
        "customer.com",
        [{ type: "A", host: "@", value: "192.0.2.9" }],
        "customer.com",
        [row("@", "A", "192.0.2.1")],
      ),
    { stage: "conflict" },
  );
  // An ANAME holds the address types at its name.
  assert.throws(
    () =>
      planNamecomWrite(
        "customer.com",
        [{ type: "A", host: "@", value: "192.0.2.9" }],
        "customer.com",
        [row("@", "ANAME", "lb.example.net")],
      ),
    { stage: "conflict" },
  );
  // A type we never compare (SRV here) is a conflict only when it is the same type.
  assert.deepEqual(
    planNamecomWrite("customer.com", [verify], "customer.com", [row("@", "SRV", null)]),
    [verify],
  );
});

test("a pasted token finds the domain, reads every page and creates only the missing records", async () => {
  const mock = mockNamecom(
    [
      { host: "@", type: "A", answer: "192.0.2.1" },
      { host: "abc1._domainkey", type: "CNAME", answer: "abc1.dkim.amazonses.com" },
      { host: "www", type: "CNAME", answer: "customer.com" },
    ],
    { perPage: 2 },
  );
  const outcome = await apply(mock, SES_SET);
  assert.deepEqual(outcome, { ok: true, written: 6 });
  const lists = mock.calls.filter((c) => c.method === "GET" && c.url.pathname.endsWith("/records"));
  assert.deepEqual(
    lists.map((c) => c.url.searchParams.get("page")),
    ["1", "2"],
  );
  const posts = mock.calls.filter((c) => c.method === "POST");
  assert.equal(posts.length, 6);
  assert.ok(posts.every((c) => !Array.isArray(c.body)));
  assert.deepEqual(posts.find((c) => (c.body as { type: string }).type === "MX")?.body, {
    host: "mail",
    type: "MX",
    answer: "feedback-smtp.eu-west-1.amazonses.com",
    ttl: 300,
    priority: 10,
  });
  // Never an update or a delete, and the existing records are untouched.
  assert.ok(mock.calls.every((c) => c.method === "GET" || c.method === "POST"));
  assert.equal(mock.state.filter((r) => r.host === "@" && r.type === "A").length, 1);
});

test("running the same apply twice writes nothing the second time", async () => {
  const mock = mockNamecom([]);
  assert.deepEqual(await apply(mock, SES_SET), { ok: true, written: 7 });
  assert.deepEqual(await apply(mock, SES_SET), { ok: true, written: 0 });
});

test("a domain outside the account is ownership, and nothing is written", async () => {
  const mock = mockNamecom([], { zone: "someone-else.com" });
  const outcome = await apply(mock, SES_SET);
  assert.equal(outcome.ok, false);
  if (!outcome.ok) assert.equal(outcome.error.stage, "ownership");
  assert.ok(mock.calls.every((c) => c.method === "GET"));
});

test("an existing SPF at the apex stops the whole apply before any write", async () => {
  const mock = mockNamecom([
    { host: "", type: "TXT", answer: "v=spf1 include:_spf.google.com ~all" },
  ]);
  const outcome = await apply(mock, SES_SET);
  assert.equal(outcome.ok, false);
  if (!outcome.ok) assert.equal(outcome.error.stage, "conflict");
  assert.equal(mock.calls.filter((c) => c.method === "POST").length, 0);
});

const deletesOf = (mock: ReturnType<typeof mockNamecom>) =>
  mock.calls.filter((c) => c.method === "DELETE").map((c) => c.url.pathname);

test("a 429 after a write landed deletes it by its id and answers rate_limited, as if nothing was written", async () => {
  let posts = 0;
  const mock = mockNamecom([], {
    override: (call) =>
      call.method === "POST" && ++posts === 2
        ? Response.json({ message: "Rate Limit Exceeded", details: "x" }, { status: 429 })
        : undefined,
  });
  const outcome = await apply(mock, SES_SET);
  assert.equal(outcome.ok, false);
  if (outcome.ok) return;
  // Nothing of ours is left, so the 429 is retryable again.
  assert.equal(outcome.error.stage, "rate_limited");
  assert.equal(outcome.error.status, 429);
  assert.deepEqual(outcome.landed, []);
  // Nothing after the refused create is sent.
  assert.equal(mock.calls.filter((c) => c.method === "POST").length, 2);
  assert.deepEqual(deletesOf(mock), ["/core/v1/domains/customer.com/records/1"]);
  assert.deepEqual(mock.state, []);
});

test("a refused create mid-set is rolled back newest first and reported as a write that changed nothing", async () => {
  let posts = 0;
  const mock = mockNamecom([], {
    override: (call) =>
      call.method === "POST" && ++posts === 4
        ? Response.json({ message: "Bad Request", details: "x" }, { status: 400 })
        : undefined,
  });
  const outcome = await apply(mock, SES_SET);
  assert.equal(outcome.ok, false);
  if (outcome.ok) return;
  assert.deepEqual([outcome.error.stage, outcome.error.status, outcome.landed], ["write", 400, []]);
  assert.deepEqual(deletesOf(mock), [
    "/core/v1/domains/customer.com/records/3",
    "/core/v1/domains/customer.com/records/2",
    "/core/v1/domains/customer.com/records/1",
  ]);
  assert.deepEqual(mock.state, []);
});

test("a rollback delete that fails keeps the terminal write stage and names every record left", async () => {
  let posts = 0;
  const mock = mockNamecom([], {
    override: (call) => {
      if (call.method === "POST" && ++posts === 3)
        return Response.json({ message: "Internal Server Error" }, { status: 500 });
      if (call.method === "DELETE" && call.url.pathname.endsWith("/records/1"))
        return Response.json({ message: "Permission denied" }, { status: 403 });
      return undefined;
    },
  });
  const outcome = await apply(mock, SES_SET);
  assert.equal(outcome.ok, false);
  if (outcome.ok) return;
  assert.deepEqual([outcome.error.stage, outcome.error.status], ["write", 500]);
  // The SPF (index 0) is still in the zone; the first DKIM CNAME was removed.
  assert.deepEqual(outcome.landed, [0]);
  assert.equal(deletesOf(mock).length, 2, "every delete is tried, a failure stops none");
  assert.deepEqual(
    mock.state.map((r) => r.id),
    [1],
  );
  assertNoCredential(outcome);
});

test("the rollback never deletes a record the zone held before the apply, whatever a create answered", async () => {
  const before = [
    { host: "", type: "TXT", answer: "google-site-verification=keep" },
    { host: "www", type: "CNAME", answer: "customer.com" },
  ];
  let posts = 0;
  const mock = mockNamecom(before, {
    override: (call) => {
      if (call.method !== "POST") return undefined;
      posts += 1;
      // The first create lands, but its answer names a record that was already
      // in the zone (id 1); the second lands normally; the third fails.
      if (posts === 1) {
        mock.state.push({
          ...mock.state[0]!,
          id: 900,
          answer: "v=spf1 include:amazonses.com ~all",
        });
        return Response.json({ ...mock.state[0]!, id: 1 });
      }
      if (posts === 3) return Response.json({ message: "Bad Request" }, { status: 400 });
      return undefined;
    },
  });
  const outcome = await apply(mock, SES_SET);
  assert.equal(outcome.ok, false);
  if (outcome.ok) return;
  assert.equal(outcome.error.stage, "write");
  assert.deepEqual(outcome.landed, [0]);
  // Only the second create (id 3, the one name.com returned for it) was deleted.
  assert.deepEqual(deletesOf(mock), ["/core/v1/domains/customer.com/records/3"]);
  assert.deepEqual(
    mock.state.map((r) => r.id),
    [1, 2, 900],
  );
});

test("an existing id the list spells as a string still guards that record from the rollback", async () => {
  let posts = 0;
  const mock = mockNamecom([{ host: "", type: "TXT", answer: "keep" }], {
    override: (call) => {
      if (call.method === "GET" && call.url.pathname.endsWith("/records"))
        return Response.json({
          records: mock.state.map((r) => ({ ...r, id: String(r.id) })),
          totalCount: mock.state.length,
          from: 1,
          to: mock.state.length,
        });
      if (call.method !== "POST") return undefined;
      posts += 1;
      if (posts === 1) {
        mock.state.push({ ...mock.state[0]!, id: 900 });
        // The create's answer names the existing record's id (1) as a number.
        return Response.json({ ...mock.state[0]!, id: 1 });
      }
      return Response.json({ message: "Bad Request" }, { status: 400 });
    },
  });
  const outcome = await apply(mock, SES_SET);
  assert.deepEqual(outcome.ok ? null : [outcome.error.stage, outcome.landed], ["write", [0]]);
  assert.deepEqual(deletesOf(mock), []);
  assert.deepEqual(
    mock.state.map((r) => r.id),
    [1, 900],
  );
});

test("a listed record without an id makes the rollback delete nothing, and two creates sharing an id are never deleted", async () => {
  // A record the list names without an id: any create's id could be that record's.
  let posts = 0;
  const noId = mockNamecom([{ host: "", type: "TXT", answer: "keep" }], {
    override: (call) => {
      if (call.method === "GET" && call.url.pathname.endsWith("/records"))
        return Response.json({
          records: noId.state.map(({ id: _id, ...rest }) => rest),
          totalCount: noId.state.length,
          from: 1,
          to: noId.state.length,
        });
      return call.method === "POST" && ++posts === 2
        ? Response.json({ message: "Bad Request" }, { status: 400 })
        : undefined;
    },
  });
  const a = await apply(noId, SES_SET);
  assert.deepEqual(a.ok ? null : [a.error.stage, a.landed], ["write", [0]]);
  assert.deepEqual(deletesOf(noId), []);

  // Two creates answered with one id: one delete could not remove both.
  let creates = 0;
  const shared = mockNamecom([], {
    override: (call) => {
      if (call.method !== "POST") return undefined;
      creates += 1;
      if (creates === 3) return Response.json({ message: "Bad Request" }, { status: 400 });
      const sent = call.body as { host: string; type: string; answer: string };
      shared.state.push({
        id: 100 + creates,
        domainName: "customer.com",
        fqdn: "x.",
        ttl: 300,
        ...sent,
      });
      return Response.json({ id: 55, domainName: "customer.com", ...sent });
    },
  });
  const b = await apply(shared, SES_SET);
  assert.deepEqual(b.ok ? null : [b.error.stage, b.landed], ["write", [0, 1]]);
  assert.deepEqual(deletesOf(shared), []);
  assert.equal(shared.state.length, 2);
});

test("a create whose answer carries no usable id is never deleted, and is named as left", async () => {
  let posts = 0;
  const mock = mockNamecom([], {
    override: (call) => {
      if (call.method !== "POST") return undefined;
      posts += 1;
      if (posts === 2) {
        mock.state.push({
          id: 77,
          domainName: "customer.com",
          fqdn: "x.customer.com.",
          ttl: 300,
          ...(call.body as { host: string; type: string; answer: string }),
        });
        return Response.json({ domainName: "customer.com" });
      }
      return posts === 3
        ? Response.json({ message: "Rate Limit Exceeded" }, { status: 429 })
        : undefined;
    },
  });
  const outcome = await apply(mock, SES_SET);
  assert.equal(outcome.ok, false);
  if (outcome.ok) return;
  assert.deepEqual(
    [outcome.error.stage, outcome.error.status, outcome.landed],
    ["write", 429, [1]],
  );
  assert.deepEqual(deletesOf(mock), ["/core/v1/domains/customer.com/records/1"]);
  assert.deepEqual(
    mock.state.map((r) => r.id),
    [77],
  );
});

test("an apply that succeeds never sends DeleteRecord or UpdateRecord", async () => {
  const mock = mockNamecom([{ host: "", type: "TXT", answer: "google-site-verification=keep" }]);
  assert.deepEqual(await apply(mock, SES_SET), { ok: true, written: 7 });
  assert.deepEqual([...new Set(mock.calls.map((c) => c.method))].sort(), ["GET", "POST"]);
});

test("a session that expired before the first write sends nothing", async () => {
  const mock = mockNamecom([]);
  const outcome = await applyNamecomRecords(
    { credentials, domain: "customer.com", records: SES_SET, expiresAt: new Date(Date.now() - 1) },
    mock.fetcher,
  );
  assert.equal(outcome.ok, false);
  if (!outcome.ok) assert.equal(outcome.error.stage, "expired");
  assert.equal(mock.calls.filter((c) => c.method === "POST").length, 0);
});

test("a record page that never ends is unreadable, not an endless loop", async () => {
  const mock = mockNamecom([], {
    override: (call) => {
      if (!call.url.pathname.endsWith("/records") || call.method !== "GET") return undefined;
      const page = Number(call.url.searchParams.get("page"));
      return Response.json({ records: [], totalCount: 0, from: 0, to: 0, nextPage: page + 1 });
    },
  });
  const outcome = await apply(mock, SES_SET);
  assert.equal(outcome.ok, false);
  if (!outcome.ok) assert.equal(outcome.error.stage, "unreadable");
});

test("a record in a shape we cannot read refuses the apply instead of guessing", async () => {
  const mock = mockNamecom([], {
    override: (call) =>
      call.method === "GET" && call.url.pathname.endsWith("/records")
        ? Response.json({
            records: [{ host: "@", type: "MX", answer: "mx.example.net" }],
            totalCount: 1,
            from: 1,
            to: 1,
          })
        : undefined,
  });
  const outcome = await apply(mock, SES_SET);
  assert.equal(outcome.ok, false);
  if (!outcome.ok) assert.equal(outcome.error.stage, "unreadable");
});

test("the credential goes to api.name.com only, as Basic auth, and never rides out on an error", async () => {
  const failures = [
    () => Response.json({ message: `echo ${MOCK_TOKEN}`, details: MOCK_USERNAME }, { status: 401 }),
    () => {
      throw new Error(`transport ${MOCK_TOKEN}`);
    },
    () => new Response(`not json ${MOCK_TOKEN}`, { status: 200 }),
  ];
  for (const fail of failures) {
    const mock = mockNamecom([], { override: () => fail() });
    const outcome = await apply(mock, SES_SET);
    assert.equal(outcome.ok, false);
    if (!outcome.ok) {
      assert.ok(outcome.error instanceof NamecomError);
      assertNoCredential(outcome.error, outcome);
    }
    for (const call of mock.calls) {
      assert.equal(call.url.origin, NAMECOM_API_ORIGIN);
      assert.match(call.headers.Authorization!, /^Basic /);
    }
  }
});
