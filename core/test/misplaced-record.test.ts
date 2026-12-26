// Where an "absent" record went instead (src/misplaced-record.ts): no network, a
// fake zone answers every lookup. The hint tells a person to rename or delete a
// record, so half of these tests pin when it must stay SILENT.
import assert from "node:assert/strict";
import { test } from "node:test";

import { findMisplacedRecord, findMisplacedRecords } from "../src/misplaced-record.ts";
import type { DnsResolver, VerifyDeps } from "../src/verify.ts";
import type { ExpectedRecord, MisplacedLookup, MisplacedRecord } from "../src/verify-types.ts";

type Zone = Record<string, Partial<Record<"A" | "AAAA" | "CNAME" | "TXT", string[]>>>;

const PROBE = "dodomain-wildcard-probe";
const CNAME: ExpectedRecord = {
  type: "CNAME",
  fqdn: "shop.example.com",
  expect: "edge.saas.example",
};
const TXT: ExpectedRecord = {
  type: "TXT",
  fqdn: "_verify.shop.example.com",
  expect: "token=AbC123",
};
const A: ExpectedRecord = { type: "A", fqdn: "shop.example.com", expect: "192.0.2.10" };

/** A fake nameserver: what is not in `zone` is ENOTFOUND; a name in `broken` times out. */
function fakeZone(zone: Zone, broken: string[] = [], asked: string[] = []): DnsResolver {
  const read = (type: "A" | "AAAA" | "CNAME" | "TXT") => async (host: string) => {
    asked.push(`${type} ${host}`);
    if (broken.includes(host)) throw Object.assign(new Error("fake timeout"), { code: "ETIMEOUT" });
    const found = zone[host]?.[type];
    if (!found) throw Object.assign(new Error("fake no answer"), { code: "ENOTFOUND" });
    return found;
  };
  const unused = async () => {
    throw new Error("fakeZone: not expected in this test");
  };
  return {
    resolveNs: unused,
    resolve4: read("A"),
    resolve6: read("AAAA"),
    resolveCname: read("CNAME"),
    resolveTxt: async (host) => (await read("TXT")(host)).map((value) => [value]),
    resolveMx: unused,
    resolveCaa: unused,
  };
}

function deps(resolver: DnsResolver): VerifyDeps {
  return {
    zone: "example.com",
    resolver,
    authoritativeResolverFor: async () => ({ kind: "resolver", resolver }),
  };
}

/** The found record; fails the test when there is none. */
function placed(lookup: MisplacedLookup): MisplacedRecord {
  assert.ok(typeof lookup === "object", "expected a found record");
  return lookup;
}

const find = (rec: ExpectedRecord, zone: Zone, broken: string[] = []) =>
  findMisplacedRecord(rec, [], deps(fakeZone(zone, broken)));

test("a name the DNS provider completed a second time is found with its value and its zone", async () => {
  assert.deepEqual(
    await find(CNAME, { "shop.example.com.example.com": { CNAME: ["edge.saas.example"] } }),
    {
      kind: "doubled_name",
      name: "shop.example.com.example.com",
      type: "CNAME",
      value: "edge.saas.example",
      zone: "example.com",
    },
  );
  const txt = placed(
    await find(TXT, {
      "_verify.shop.example.com.example.com": { TXT: ["token=AbC123"] },
    }),
  );
  assert.equal(txt.kind, "doubled_name");
  assert.equal(txt.value, "token=AbC123");
});

test("a doubled name holding somebody else's value is not our record, so nothing is said", async () => {
  assert.equal(
    await find(CNAME, { "shop.example.com.example.com": { CNAME: ["other.example.net"] } }),
    "none",
  );
});

test("a wildcard that answers for the doubled name is not a saved record, so nothing is said", async () => {
  const doubled = "shop.example.com.example.com";
  assert.equal(
    await find(CNAME, {
      [doubled]: { CNAME: ["edge.saas.example"] },
      [`${PROBE}.${doubled}`]: { CNAME: ["edge.saas.example"] },
    }),
    "none",
  );
});

test("the right value saved as a TXT record is named as the wrong type", async () => {
  const found = placed(await find(CNAME, { "shop.example.com": { TXT: ["edge.saas.example"] } }));
  assert.deepEqual([found.kind, found.type], ["wrong_type", "TXT"]);
});

test("an unrelated TXT record at the name is not mistaken for the wanted record", async () => {
  assert.equal(await find(CNAME, { "shop.example.com": { TXT: ["v=spf1 -all"] } }), "none");
});

test("an old address holding the name a CNAME needs is named with its value", async () => {
  const found = placed(await find(CNAME, { "shop.example.com": { A: ["198.51.100.7"] } }));
  assert.deepEqual([found.kind, found.type, found.value], ["name_taken", "A", "198.51.100.7"]);
});

test("an old CNAME holding the name an address needs is named with its value", async () => {
  const found = placed(await find(A, { "shop.example.com": { CNAME: ["old.example.net"] } }));
  assert.deepEqual(
    [found.kind, found.type, found.value],
    ["name_taken", "CNAME", "old.example.net"],
  );
});

test("Cloudflare's own addresses are a proxied record, never an address record to delete", async () => {
  assert.equal(
    await find(CNAME, { "shop.example.com": { A: ["104.16.1.1", "104.16.2.1"] } }),
    "none",
  );
});

test("a provider that publishes the CNAME target's own address is not blamed on the customer", async () => {
  assert.equal(
    await find(CNAME, {
      "shop.example.com": { A: ["203.0.113.5"] },
      "edge.saas.example": { A: ["203.0.113.5"] },
    }),
    "none",
  );
});

test("a wildcard address does not hold the name, so nobody is told to delete it", async () => {
  assert.equal(
    await find(CNAME, {
      "shop.example.com": { A: ["198.51.100.7"] },
      [`${PROBE}.example.com`]: { A: ["198.51.100.7"] },
    }),
    "none",
  );
});

test("a TXT record is never explained by a record in its way: deleting that could stop a live site", async () => {
  assert.equal(
    await find(TXT, { "_verify.shop.example.com": { CNAME: ["other.example.net"] } }),
    "none",
  );
});

test("at the domain's own name only a doubled name is looked for, never a record to delete", async () => {
  assert.equal(
    await find({ ...CNAME, fqdn: "example.com" }, { "example.com": { A: ["198.51.100.7"] } }),
    "none",
  );
});

test("a lookup that does not complete is unknown, never none", async () => {
  const doubled = "shop.example.com.example.com";
  assert.equal(
    await find(CNAME, { [doubled]: { CNAME: ["edge.saas.example"] } }, [`${PROBE}.${doubled}`]),
    "unknown",
  );
  assert.equal(
    await find(CNAME, { "shop.example.com": { A: ["198.51.100.7"] } }, ["edge.saas.example"]),
    "unknown",
  );
  assert.equal(
    await findMisplacedRecord(CNAME, [], {
      zone: "example.com",
      resolver: fakeZone({}),
      authoritativeResolverFor: async () => ({ kind: "ns_error", code: "ETIMEOUT" }),
    }),
    "unknown",
  );
});

test("a found record is said even when the other lookup did not complete", async () => {
  const found = placed(
    await find(CNAME, { "shop.example.com.example.com": { CNAME: ["edge.saas.example"] } }, [
      "shop.example.com",
    ]),
  );
  assert.equal(found.kind, "doubled_name");
});

test("a wrong value at the right name never reports an address that only the wrong CNAME leads to", async () => {
  const resolver = fakeZone({ "shop.example.com": { A: ["198.51.100.7"] } });
  assert.equal(await findMisplacedRecord(CNAME, ["wrong.example.net"], deps(resolver)), "none");
});

test("a name typed in full at the domain's own address is found although other TXT records live there", async () => {
  const rec: ExpectedRecord = { type: "TXT", fqdn: "example.com", expect: "token=AbC123" };
  const resolver = fakeZone({ "example.com.example.com": { TXT: ["token=AbC123"] } });
  const found = placed(await findMisplacedRecord(rec, ["v=spf1 -all"], deps(resolver)));
  assert.deepEqual([found.kind, found.name], ["doubled_name", "example.com.example.com"]);
});

test("only absent records are looked into, and at most five of them per check", async () => {
  const asked: string[] = [];
  const resolver = fakeZone({}, [], asked);
  const absent = { outcome: "absent" as const, authoritativeFound: [] };
  const quiet = await findMisplacedRecords(
    [CNAME, CNAME],
    [
      { outcome: "verified", authoritativeFound: ["edge.saas.example"] },
      { outcome: "indeterminate", authoritativeFound: [] },
    ],
    deps(resolver),
  );
  assert.deepEqual(quiet, [null, null]);
  assert.deepEqual(asked, []);

  const many = await findMisplacedRecords(
    Array<ExpectedRecord>(7).fill(CNAME),
    Array(7).fill(absent),
    deps(resolver),
  );
  assert.deepEqual(many, [...Array(5).fill("none"), "unknown", "unknown"]);
});
