// Offline tests for the DNS lookup / propagation engine. The authoritative
// leg is driven through verify.ts's seams (a canned AuthoritativeResolution),
// the public legs through `publicResolverFor` — no socket anywhere.

import assert from "node:assert/strict";
import { test } from "node:test";

import { lookupRecordAcrossResolvers, PUBLIC_RESOLVERS } from "../src/dns-lookup.ts";
import type { AuthoritativeResolution, DnsResolver } from "../src/verify.ts";

function dnsError(code: string): Error {
  return Object.assign(new Error(code), { code });
}

function fakeResolver(overrides: Partial<DnsResolver>): DnsResolver {
  const notImplemented = (name: string) => async () => {
    throw new Error(`fakeResolver: ${name} not stubbed for this test`);
  };
  return {
    resolveNs: overrides.resolveNs ?? notImplemented("resolveNs"),
    resolve4: overrides.resolve4 ?? notImplemented("resolve4"),
    resolve6: overrides.resolve6 ?? notImplemented("resolve6"),
    resolveCname: overrides.resolveCname ?? notImplemented("resolveCname"),
    resolveMx: overrides.resolveMx ?? notImplemented("resolveMx"),
    resolveTxt: overrides.resolveTxt ?? notImplemented("resolveTxt"),
    resolveCaa: overrides.resolveCaa ?? notImplemented("resolveCaa"),
  };
}

/** Public resolvers keyed by address, each answering CNAME with the given value (or throwing). */
function publicResolvers(byAddress: Record<string, string[] | Error>) {
  const asked: string[] = [];
  return {
    asked,
    publicResolverFor: (address: string): DnsResolver =>
      fakeResolver({
        resolveCname: async () => {
          asked.push(address);
          const value = byAddress[address];
          if (value === undefined) throw dnsError("ENODATA");
          if (value instanceof Error) throw value;
          return value;
        },
      }),
  };
}

const authoritativeAnswering = (answers: string[]): AuthoritativeResolution => ({
  kind: "resolver",
  resolver: fakeResolver({ resolveCname: async () => answers }),
});

test("every view agrees with the authoritative answer → consistent:true, one view per public resolver", async () => {
  const pub = publicResolvers({
    "1.1.1.1": ["edge.integrator.app."],
    "8.8.8.8": ["EDGE.integrator.app"],
    "9.9.9.9": ["edge.integrator.app"],
  });
  const result = await lookupRecordAcrossResolvers("www.customer.com", "CNAME", {
    resolver: fakeResolver({}),
    zone: "customer.com",
    authoritativeResolverFor: async () => authoritativeAnswering(["edge.integrator.app"]),
    publicResolverFor: pub.publicResolverFor,
  });
  assert.equal(result.zone, "customer.com");
  assert.equal(result.authoritative.outcome, "answers");
  assert.deepEqual(result.authoritative.answers, ["edge.integrator.app"]);
  assert.deepEqual(
    result.public.map((v) => [v.resolver, v.address, v.outcome]),
    PUBLIC_RESOLVERS.map((r) => [r.name, r.address, "answers"]),
  );
  // Trailing dot and case are display differences, not disagreement.
  assert.equal(result.consistent, true);
  assert.deepEqual([...pub.asked].sort(), ["1.1.1.1", "8.8.8.8", "9.9.9.9"]);
});

test("a public resolver still serving the OLD value → consistent:false, the stale view named verbatim", async () => {
  const pub = publicResolvers({
    "1.1.1.1": ["edge.integrator.app"],
    "8.8.8.8": ["old-vendor.example.net"],
    "9.9.9.9": ["edge.integrator.app"],
  });
  const result = await lookupRecordAcrossResolvers("www.customer.com", "CNAME", {
    resolver: fakeResolver({}),
    zone: "customer.com",
    authoritativeResolverFor: async () => authoritativeAnswering(["edge.integrator.app"]),
    publicResolverFor: pub.publicResolverFor,
  });
  assert.equal(result.consistent, false);
  const google = result.public.find((v) => v.resolver === "Google");
  assert.deepEqual(google?.answers, ["old-vendor.example.net"]);
});

test("a public resolver whose lookup FAILED is reported as error and neither agrees nor disagrees", async () => {
  const pub = publicResolvers({
    "1.1.1.1": ["edge.integrator.app"],
    "8.8.8.8": dnsError("ETIMEOUT"),
    "9.9.9.9": ["edge.integrator.app"],
  });
  const result = await lookupRecordAcrossResolvers("www.customer.com", "CNAME", {
    resolver: fakeResolver({}),
    zone: "customer.com",
    authoritativeResolverFor: async () => authoritativeAnswering(["edge.integrator.app"]),
    publicResolverFor: pub.publicResolverFor,
  });
  const google = result.public.find((v) => v.resolver === "Google");
  assert.equal(google?.outcome, "error");
  assert.equal(google?.error, "ETIMEOUT");
  // The two views that completed agree, so the verdict is still true — the
  // failed one is visible in its own row, not hidden inside the boolean.
  assert.equal(result.consistent, true);
});

test("an absent authoritative record with public resolvers still caching it → consistent:false (the removal has not propagated)", async () => {
  const pub = publicResolvers({
    "1.1.1.1": ["edge.integrator.app"],
    "8.8.8.8": dnsError("ENODATA"),
    "9.9.9.9": dnsError("ENOTFOUND"),
  });
  const result = await lookupRecordAcrossResolvers("www.customer.com", "CNAME", {
    resolver: fakeResolver({}),
    zone: "customer.com",
    authoritativeResolverFor: async () => ({
      kind: "resolver",
      resolver: fakeResolver({
        resolveCname: async () => {
          throw dnsError("ENODATA");
        },
      }),
    }),
    publicResolverFor: pub.publicResolverFor,
  });
  assert.equal(result.authoritative.outcome, "absent");
  assert.equal(result.consistent, false);
  assert.deepEqual(
    result.public.map((v) => v.outcome),
    ["answers", "absent", "absent"],
  );
});

test("when the zone's nameservers cannot be reached the authoritative view is an error and consistent is null — unknown, not false", async () => {
  const pub = publicResolvers({
    "1.1.1.1": ["edge.integrator.app"],
    "8.8.8.8": ["edge.integrator.app"],
    "9.9.9.9": ["edge.integrator.app"],
  });
  const result = await lookupRecordAcrossResolvers("www.customer.com", "CNAME", {
    resolver: fakeResolver({}),
    zone: "customer.com",
    authoritativeResolverFor: async () => ({ kind: "ns_error", code: "ESERVFAIL" }),
    publicResolverFor: pub.publicResolverFor,
  });
  assert.equal(result.authoritative.outcome, "error");
  assert.equal(result.authoritative.error, "ESERVFAIL");
  assert.equal(result.consistent, null);
});

test("the name is canonicalized (trailing dot, case) before any lookup", async () => {
  const seen: string[] = [];
  const result = await lookupRecordAcrossResolvers("WWW.Customer.com.", "CNAME", {
    resolver: fakeResolver({}),
    zone: "customer.com",
    authoritativeResolverFor: async () => ({
      kind: "resolver",
      resolver: fakeResolver({
        resolveCname: async (host) => {
          seen.push(host);
          return ["edge.integrator.app"];
        },
      }),
    }),
    publicResolverFor: () => fakeResolver({ resolveCname: async () => ["edge.integrator.app"] }),
  });
  assert.equal(result.fqdn, "www.customer.com");
  assert.deepEqual(seen, ["www.customer.com"]);
});

// ——— the fan-out: a dead nameserver costs one budget, not the page ———
//
// 2026-12-14: Glauca HexDNS black-holed ns1/ns2.as207960.net while ns3/ns4
// answered, and the public lookup page took 16-25 s because one resolver
// pinned to every NS address failed over one dead server at a time. These
// cases pin the fix: each nameserver and each public resolver is asked at
// once, and whatever has not answered within the budget is reported as timed
// out while the rest render.

const GLAUCA_SERVERS = [
  { host: "ns1.as207960.net", address: "192.0.2.1" },
  { host: "ns2.as207960.net", address: "192.0.2.2" },
  { host: "ns3.as207960.net", address: "192.0.2.3" },
  { host: "ns4.as207960.net", address: "192.0.2.4" },
];

/** A resolver that never answers: the black-holed nameserver. Settles nothing, holds no timer. */
const neverAnswering = (): DnsResolver =>
  fakeResolver({ resolveCname: () => new Promise<string[]>(() => {}) });

const answering = (answers: string[]): DnsResolver =>
  fakeResolver({ resolveCname: async () => answers });

test("two of four authoritative nameservers never answering: the lookup returns within the budget, marks those two timed out and reads the record from the live two", async () => {
  const budgetMs = 150;
  const dead = new Set(["192.0.2.1", "192.0.2.2"]);
  const started = Date.now();
  const result = await lookupRecordAcrossResolvers("cnametest.dc.mrneon.online", "CNAME", {
    resolver: fakeResolver({}),
    zone: "dc.mrneon.online",
    authoritativeResolverFor: async () => ({
      kind: "resolver",
      // The pinned resolver is never asked when the server list is known.
      resolver: fakeResolver({}),
      servers: GLAUCA_SERVERS,
    }),
    nameserverResolverFor: (address) =>
      dead.has(address) ? neverAnswering() : answering(["status.getuptimely.com"]),
    publicResolverFor: () => answering(["status.getuptimely.com"]),
    fanoutBudgetMs: budgetMs,
  });
  const elapsed = Date.now() - started;

  // About one budget, not one per dead server (and nowhere near 2 x 15 s).
  assert.ok(elapsed >= budgetMs - 20, `waited for the silent servers' budget (${elapsed} ms)`);
  assert.ok(elapsed < budgetMs * 3, `one budget for the whole fan-out, took ${elapsed} ms`);

  assert.deepEqual(
    result.nameservers?.map((v) => [v.resolver, v.address, v.outcome, v.error]),
    [
      ["ns1.as207960.net", "192.0.2.1", "error", "ETIMEOUT"],
      ["ns2.as207960.net", "192.0.2.2", "error", "ETIMEOUT"],
      ["ns3.as207960.net", "192.0.2.3", "answers", undefined],
      ["ns4.as207960.net", "192.0.2.4", "answers", undefined],
    ],
  );
  // The authoritative view is the first nameserver that answered.
  assert.equal(result.authoritative.resolver, "authoritative");
  assert.equal(result.authoritative.outcome, "answers");
  assert.deepEqual(result.authoritative.answers, ["status.getuptimely.com"]);
  assert.deepEqual(
    result.public.map((v) => [v.resolver, v.outcome]),
    PUBLIC_RESOLVERS.map((r) => [r.name, "answers"]),
  );
  assert.equal(result.consistent, true);
});

test("a public resolver that never answers is reported timed out within the budget and is not counted either way", async () => {
  const budgetMs = 100;
  const started = Date.now();
  const result = await lookupRecordAcrossResolvers("www.customer.com", "CNAME", {
    resolver: fakeResolver({}),
    zone: "customer.com",
    authoritativeResolverFor: async () => authoritativeAnswering(["edge.integrator.app"]),
    publicResolverFor: (address) =>
      address === "8.8.8.8" ? neverAnswering() : answering(["edge.integrator.app"]),
    fanoutBudgetMs: budgetMs,
  });
  assert.ok(Date.now() - started < budgetMs * 3);
  const google = result.public.find((v) => v.resolver === "Google");
  assert.equal(google?.outcome, "error");
  assert.equal(google?.error, "ETIMEOUT");
  assert.equal(result.consistent, true);
  // An injected authoritative resolver with no server list is one view, no per-server rows.
  assert.equal(result.nameservers, undefined);
});

test("every nameserver silent: the authoritative view is a timed-out error and consistent is null, never a verdict", async () => {
  const result = await lookupRecordAcrossResolvers("cnametest.dc.mrneon.online", "CNAME", {
    resolver: fakeResolver({}),
    zone: "dc.mrneon.online",
    authoritativeResolverFor: async () => ({
      kind: "resolver",
      resolver: fakeResolver({}),
      servers: GLAUCA_SERVERS,
    }),
    nameserverResolverFor: () => neverAnswering(),
    publicResolverFor: () => answering(["status.getuptimely.com"]),
    fanoutBudgetMs: 50,
  });
  assert.equal(result.authoritative.outcome, "error");
  assert.equal(result.authoritative.error, "ETIMEOUT");
  assert.deepEqual(
    result.nameservers?.map((v) => v.error),
    ["ETIMEOUT", "ETIMEOUT", "ETIMEOUT", "ETIMEOUT"],
  );
  assert.equal(result.consistent, null);
});

test("a nameserver whose address never resolved is its own error row, and the others are still asked", async () => {
  const result = await lookupRecordAcrossResolvers("www.customer.com", "CNAME", {
    resolver: fakeResolver({}),
    zone: "customer.com",
    authoritativeResolverFor: async () => ({
      kind: "resolver",
      resolver: fakeResolver({}),
      servers: [
        { host: "ns1.customer-dns.net", address: null, error: "ETIMEOUT" },
        { host: "ns2.customer-dns.net", address: "192.0.2.20" },
      ],
    }),
    nameserverResolverFor: () => answering(["edge.integrator.app"]),
    publicResolverFor: () => answering(["edge.integrator.app"]),
    fanoutBudgetMs: 50,
  });
  assert.deepEqual(
    result.nameservers?.map((v) => [v.resolver, v.address, v.outcome, v.error]),
    [
      ["ns1.customer-dns.net", null, "error", "ETIMEOUT"],
      ["ns2.customer-dns.net", "192.0.2.20", "answers", undefined],
    ],
  );
  assert.equal(result.authoritative.outcome, "answers");
  assert.equal(result.consistent, true);
});
