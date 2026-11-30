// VerifyDeps.signal: a caller's whole-operation deadline (the Netlify callback,
// apps/web lib/netlify-flow.ts, must answer inside its budget). A per-query bound
// cannot do it, because a verification asks many queries one after another.
// Resolvers core builds for the call are cancelled at the deadline; an INJECTED
// resolver never is (it may be shared: review R1), and nothing past the deadline
// is sent on it. MOCK DNS only: no socket is opened and no query is sent.
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  cancelOnAbort,
  DNS_CANCELLED,
  sharedBoundedResolver,
  udpExchange,
} from "../src/dns-defaults.ts";
import { parentDelegatedNs } from "../src/ns-delegation.ts";
import { detectTlsIssuanceAdvisories } from "../src/tls-issuance-advisories.ts";
import { verifyRecords, type DnsResolver } from "../src/verify.ts";
import type { ExpectedRecord } from "../src/verify-types.ts";

const QUERY_BOUND_MS = 300;

// MOCK resolver for a black-holed nameserver: every query hangs until its own
// per-query bound and then fails ETIMEOUT, like a bounded node:dns Resolver. Its
// cancel() is only counted: an injected resolver must never be cancelled.
function blackHoledResolver() {
  const inFlight = new Set<ReturnType<typeof setTimeout>>();
  const askedAt: number[] = [];
  let cancels = 0;
  const hang = <T>(): Promise<T> => {
    askedAt.push(Date.now());
    return new Promise<T>((_resolve, reject) => {
      const timer = setTimeout(() => {
        inFlight.delete(timer);
        reject(Object.assign(new Error("MOCK query timed out"), { code: "ETIMEOUT" }));
      }, QUERY_BOUND_MS);
      inFlight.add(timer);
    });
  };
  const resolver: DnsResolver & { cancel(): void } = {
    resolveNs: () => hang(),
    resolve4: () => hang(),
    resolve6: () => hang(),
    resolveCname: () => hang(),
    resolveMx: () => hang(),
    resolveTxt: () => hang(),
    resolveCaa: () => hang(),
    cancel: () => {
      cancels += 1;
    },
  };
  return { resolver, inFlight, askedAt, cancels: () => cancels };
}

const records: ExpectedRecord[] = [
  { fqdn: "_dd.app.customer.com", type: "TXT", expect: "mock-proof" },
  { fqdn: "app.customer.com", type: "CNAME", expect: "edge.example.net" },
];

test("verification and its TLS advisories on an injected black-holed resolver end by the deadline plus one query's own bound: nothing is asked late, the resolver is never cancelled, every check is indeterminate", async () => {
  const dns = blackHoledResolver();
  const deadlineMs = 450;
  const startedAt = Date.now();
  const signal = AbortSignal.timeout(deadlineMs);
  const [results, advisories] = await Promise.all([
    verifyRecords(records, { resolver: dns.resolver, signal }),
    detectTlsIssuanceAdvisories(records, null, { resolver: dns.resolver, signal }),
  ]);
  const elapsed = Date.now() - startedAt;
  // Without the deadline the serial chain runs several bounds back to back.
  assert.ok(elapsed < deadlineMs + QUERY_BOUND_MS + 250, `took ${elapsed} ms`);
  assert.ok(dns.askedAt.length > 0);
  for (const at of dns.askedAt)
    assert.ok(at - startedAt <= deadlineMs + 50, `asked ${at - startedAt} ms in`);
  assert.equal(dns.cancels(), 0, "an injected resolver is never cancelled");
  assert.equal(dns.inFlight.size, 0, "every query settled: none raced, none abandoned");
  assert.equal(results.length, records.length);
  for (const result of results) {
    assert.equal(result.outcome, "indeterminate", result.fqdn);
    assert.equal(result.present, false, result.fqdn);
  }
  assert.ok(
    results.some((r) => r.publicError === DNS_CANCELLED || r.authoritativeError === DNS_CANCELLED),
    "the deadline ended the run",
  );
  assert.deepEqual(
    advisories.map((a) => a.code),
    ["tls_issuance_unchecked"],
    "the advisory read says it could not check, never that the zone is clean",
  );
});

test("the shared resolver passed with a deadline is never cancelled, so other requests' queries on it survive", async (t) => {
  const shared = sharedBoundedResolver();
  const cancel = t.mock.method(shared, "cancel");
  // Already aborted: every query is refused before it is sent, so no socket opens.
  const signal = AbortSignal.abort();
  const results = await Promise.all([
    verifyRecords(records, { resolver: shared, signal }),
    detectTlsIssuanceAdvisories(records, null, { resolver: shared, signal }),
  ]);
  assert.equal(cancel.mock.callCount(), 0);
  for (const result of results[0]) assert.equal(result.outcome, "indeterminate", result.fqdn);
});

test("after the deadline no query is asked at all: a run under an aborted signal settles at once without touching the resolver", async () => {
  const dns = blackHoledResolver();
  const results = await verifyRecords(records, {
    resolver: dns.resolver,
    signal: AbortSignal.abort(),
  });
  assert.deepEqual(dns.askedAt, []);
  for (const result of results) assert.equal(result.outcome, "indeterminate", result.fqdn);
});

test("a resolver core builds for the call is cancelled when the deadline fires", () => {
  // MOCK stand-in for the call's own node:dns Resolver: only cancel() is read.
  let cancels = 0;
  const own = { cancel: () => void (cancels += 1) };
  const controller = new AbortController();
  cancelOnAbort(own, controller.signal);
  assert.equal(cancels, 0);
  controller.abort();
  assert.equal(cancels, 1);
  cancelOnAbort(own, controller.signal);
  assert.equal(cancels, 2, "a signal that already fired cancels at once");
});

test("without a signal nothing changes: a resolver that answers is read exactly as before", async () => {
  const answer: DnsResolver = {
    resolveNs: async () => ["ns1.example.net"],
    resolve4: async () => {
      throw Object.assign(new Error("MOCK no address"), { code: "ENODATA" });
    },
    resolve6: async () => [],
    resolveCname: async () => [],
    resolveMx: async () => [],
    resolveTxt: async () => [["mock-proof"]],
    resolveCaa: async () => [],
  };
  const [result] = await verifyRecords([records[0]!], { resolver: answer });
  assert.deepEqual(result!.publicFound, ["mock-proof"]);
  assert.notEqual(result!.publicError, DNS_CANCELLED);
});

test("the parent-delegation lookup and the raw UDP exchange refuse to start past the deadline, without opening a socket", async () => {
  const signal = AbortSignal.abort();
  await assert.rejects(parentDelegatedNs("customer.com", { signal }), { code: DNS_CANCELLED });
  await assert.rejects(udpExchange("192.0.2.1", new Uint8Array(12), 5_000, signal), {
    code: DNS_CANCELLED,
  });
});
