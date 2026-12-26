// The tier-1 apply orchestrator (F-002 — the Critical fix).
//
// Write-then-verify every record a connect session requested, via the user's
// Cloudflare OAuth grant. Extracted out of the cf/callback route so it is
// unit-testable OFFLINE (the route runs under a live-server test harness that
// cannot mock Cloudflare's network calls in-process, and the happy path needs a
// real OAuth grant) — mirrors the DI convention `detectProvider` establishes in
// packages/core/src/detect.ts: the network-touching calls default to the real
// implementations and can be overridden so this is exercised deterministically
// with fake deps in tests.
//
// NO WRITABLE-subset filter: this iterates the ACTUAL requested records, so
// `allLive` is computed over all of them — a session containing a type
// Cloudflare can't write can never silently finalize as "connected" (the exact
// false-success class F-002 removed; see the named regression in
// test/apply.test.ts: "A live + MX/AAAA absent ⇒ allLive is false").
//
// D-001 hardened the gate further: `allLive` now requires every record's VALUE
// to MATCH (verifyRecordViaApi's `.match`, normalized via record-capabilities.ts
// recordValueMatches), not merely to be PRESENT. Presence-only finalize let a
// pre-existing record with the WRONG value read as "connected" — a money-path
// defect. Writes stay non-destructive (an existing record is never overwritten):
// for singleton-valued types (CNAME/A/AAAA/MX) a wrong-valued pre-existing
// record is left in place AND blocks finalize; for TXT — a bag of independent
// tokens by design (record-capabilities.ts allowsCoexistingValues) — our record
// is created BESIDE pre-existing unrelated ones, and the read-back matches ANY
// record's value, so an apex's SPF/site-verification records never block an
// ownership token. See the "D-001" and "TXT coexistence" regressions in
// test/apply.test.ts.
//
// SPF is the ONE record that must NOT coexist with itself (RFC 7208 §3.2: two
// `v=spf1` records at a name are a PermError that fails every sender), so an
// expected SPF TXT is MERGED into the zone's existing record rather than created
// beside it — the tier-1 equivalent of what Domain Connect's SPFM type does for
// us at tier 2, and the same reading the merge-aware verifier already takes
// (email-records.ts). A name that ALREADY carries two SPF records is never
// guessed at: apply writes nothing and reports it the way it reports any record
// it would not write. See the "SPF merge" regressions in test/apply.test.ts.

import { fqdnFor, type SessionRecord } from "../records.ts";
import { isNsAtZoneApex } from "../apex.ts";
import {
  allowsCoexistingValues,
  hasAddressRecordConflict,
  isAddressRecordType,
  expectedAnswerFor,
  isTier1Writable,
  recordValueMatches,
  RECORD_TYPES,
  type RecordType,
} from "../record-capabilities.ts";
import { emailPolicyKindOf, mergeSpfRecordTerms } from "../email-records.ts";
import {
  cloudflareRecordAnswer,
  cloudflareValueFields,
  listRecords,
  createRecord,
  updateRecordContent,
  verifyRecordViaApi,
  type DnsRecordInput,
} from "./dns.ts";

export interface ApplyContext {
  /** Cloudflare OAuth access token from the completed grant. */
  token: string;
  zoneId: string;
  domain: string;
}

export interface RecordApplyResult {
  type: RecordType;
  fqdn: string;
  /** False only for a type outside TIER1_WRITABLE_TYPES — defense-in-depth; the
   * session-creation guard (sessions/route.ts) should already have rejected it. */
  writable: boolean;
  /** verifyRecordViaApi's `.present` — the record EXISTS on Cloudflare (source-of-
   * truth read-back), regardless of value. TELEMETRY only: it distinguishes an
   * ABSENT record from a WRONG-VALUE one on the !allLive path (cf/callback emits
   * WRITTEN vs CONFLICT off this). It does NOT gate finalize — that is `match`. */
  present: boolean;
  /** verifyRecordViaApi's `.match` — the record exists AND its value matches what
   * the session requested (normalized per record-capabilities.ts). D-001: THIS is
   * the finalize gate; finalizing on `.present` let a pre-existing wrong-valued
   * record read as "connected". */
  match: boolean;
  /** The value Cloudflare read back when present (null when absent) — surfaced so
   * cf/callback's CONFLICT notice can name the fqdns whose live value disagrees. */
  actual: string | null;
}

export interface ApplySessionRecordsResult {
  /** True only when there is at least one requested record AND every one of them
   * VALUE-MATCHES (verifyRecordViaApi's `.match`, not merely `.present`) — an
   * empty request can never vacuously finalize, and a present-but-wrong-valued
   * record blocks finalize (D-001). */
  allLive: boolean;
  results: RecordApplyResult[];
}

/** Injectable for tests, mirroring DetectDeps (packages/core/src/detect.ts) —
 * the live Cloudflare API calls can't run in CI (no creds), so tests inject
 * fakes instead of mocking the network. */
export interface ApplySessionRecordsDeps {
  listRecords?: typeof listRecords;
  createRecord?: typeof createRecord;
  updateRecordContent?: typeof updateRecordContent;
  verifyRecordViaApi?: typeof verifyRecordViaApi;
}

export async function applySessionRecords(
  records: SessionRecord[],
  ctx: ApplyContext,
  deps: ApplySessionRecordsDeps = {},
): Promise<ApplySessionRecordsResult> {
  const listRecordsFn = deps.listRecords ?? listRecords;
  const createRecordFn = deps.createRecord ?? createRecord;
  const updateRecordContentFn = deps.updateRecordContent ?? updateRecordContent;
  const verifyRecordViaApiFn = deps.verifyRecordViaApi ?? verifyRecordViaApi;

  const results: RecordApplyResult[] = [];

  // Snapshot what may stand in the way of every requested address or CNAME before
  // ANY write, including a TXT create or SPF merge earlier in the batch: both
  // address families, and the CNAME where an address is requested. Cloudflare
  // refuses a CNAME beside an A/AAAA in either direction
  // (https://developers.cloudflare.com/dns/manage-dns-records/troubleshooting/records-with-same-name/),
  // so without this look the write failed, and so did every retry, with no word
  // about the old record.
  const requested = records.map((rec) => ({
    name: fqdnFor(rec.host, ctx.domain).replace(/\.$/, "").toLowerCase(),
    type: rec.type,
    value: rec.value,
  }));
  const servesTheName = (type: string) => isAddressRecordType(type) || type === "CNAME";
  const servedNames = [
    ...new Set(requested.filter((r) => servesTheName(r.type)).map((r) => r.name)),
  ];
  const snapshot = (
    await Promise.all(
      servedNames.map(async (name) =>
        (
          await Promise.all(
            RECORD_TYPES.filter(
              (type) =>
                isAddressRecordType(type) ||
                // A CNAME over a CNAME is the ordinary same-type case below.
                (type === "CNAME" &&
                  requested.some((r) => r.name === name && isAddressRecordType(r.type))),
            ).map(async (type) =>
              (await listRecordsFn(ctx.token, ctx.zoneId, type, name)).map((r) => ({
                name,
                type,
                value: r.content,
              })),
            ),
          )
        ).flat(),
      ),
    )
  ).flat();
  const inTheWay = (record: (typeof snapshot)[number]) =>
    record.type === "CNAME" ||
    hasAddressRecordConflict(requested, [record]) ||
    requested.some((r) => r.name === record.name && r.type === "CNAME");
  if (snapshot.some(inTheWay)) {
    return {
      allLive: false,
      results: records.map((rec, i) => {
        const wanted = requested[i]!;
        const foreign = servesTheName(rec.type)
          ? snapshot.find((record) => record.name === wanted.name && inTheWay(record))
          : undefined;
        return {
          type: rec.type,
          fqdn: wanted.name,
          writable: isTier1Writable(rec.type),
          present: foreign !== undefined,
          match: false,
          actual: foreign?.value ?? null,
        };
      }),
    };
  }

  for (const rec of records) {
    const fqdn = fqdnFor(rec.host, ctx.domain);

    // An apex NS is never written (apex.ts isNsAtZoneApex): it is refused at
    // session creation, and refused again here so no writer can replace the
    // domain's own delegation.
    if (!isTier1Writable(rec.type) || (rec.type === "NS" && isNsAtZoneApex(fqdn))) {
      // Defense-in-depth only: sessions/route.ts already rejects non-writable
      // types at creation (F-002 step 6). If one somehow reaches here, mark it
      // loudly not-live instead of silently dropping it from `results` — the
      // exact bug class this fix removes.
      results.push({
        type: rec.type,
        fqdn,
        writable: false,
        present: false,
        match: false,
        actual: null,
      });
      continue;
    }

    // Idempotent AND non-destructive (D-001): an existing record is NEVER
    // overwritten. The create decision is VALUE-AWARE over the FULL record list
    // (was: `findRecordId` — presence of ANY record at type+name suppressed the
    // create, which made an apex TXT verification token unwritable whenever the
    // apex already held unrelated TXT records like SPF):
    //   - a record with OUR value already exists ⇒ nothing to create;
    //   - none matches and the name is EMPTY for this type ⇒ create;
    //   - none matches but records exist ⇒ create only for a coexistence type
    //     (TXT — a bag of independent tokens by design). For CNAME/A/AAAA/MX a
    //     differing pre-existing record is left in place and the read-back below
    //     reports match:false, which blocks finalize via the `.match` gate.
    //     (Update-on-mismatch is a deliberate NON-goal here — a pending product
    //     decision, not an adjacent-task call.)
    //
    // SPF is the ONE documented exception to "never edit an existing record",
    // because coexistence is what breaks it: a zone may hold only one `v=spf1`
    // record (RFC 7208 §3.2), and a second one is a PermError that fails EVERY
    // sender for that domain — so the TXT-coexistence create above was writing
    // the outage. An expected SPF record is therefore MERGED into the zone's
    // single existing one (email-records.ts mergeSpfRecordTerms, the same merge
    // Domain Connect's SPFM type performs for us at tier 2, and the same
    // semantics the verifier already reads back with). Three cases, no guessing:
    //   - zero existing SPF records ⇒ create ours, as before;
    //   - exactly one ⇒ PATCH its content to also carry our mechanism(s);
    //   - two or more ⇒ the zone is ALREADY in the RFC-7208 broken state and we
    //     cannot know which record is the live policy: write nothing. The
    //     read-back below then reports present:true/match:false, which is how
    //     apply already surfaces a record it would not write, so cf/callback
    //     raises its CONFLICT notice naming the fqdn and the user consolidates.
    // The record's expected ANSWER: the composite for SRV/CAA, `value` otherwise
    // (record-capabilities.ts expectedAnswerFor) — the same string verify.ts
    // checks DNS against, so the write decision and the read-back agree.
    const expected = expectedAnswerFor(rec);
    const existing = await listRecordsFn(ctx.token, ctx.zoneId, rec.type, fqdn);
    const alreadyMatching = existing.some((r) =>
      recordValueMatches(rec.type, expected, cloudflareRecordAnswer(rec.type, r), {
        expectedPriority: rec.priority,
        actualPriority: r.priority,
      }),
    );
    // Non-empty only when the session's own value is an SPF record — a
    // pre-existing SPF beside an ownership token is unrelated and untouched.
    const existingSpf =
      emailPolicyKindOf(rec.value) === "spf"
        ? existing.filter((r) => emailPolicyKindOf(r.content) === "spf")
        : [];
    const mergeInto = existingSpf.length === 1 ? existingSpf[0]! : null;

    // `alreadyMatching` covers the SPF no-op too: when the zone's record already
    // carries our mechanism, recordValueMatches → spfRecordSatisfies is true and
    // no write of any kind is issued, which is what makes the merge idempotent.
    if (!alreadyMatching) {
      if (mergeInto !== null) {
        const merged = mergeSpfRecordTerms(rec.value, mergeInto.content);
        // null only when a side is not `v=spf1 …`; both were selected by
        // emailPolicyKindOf above, so this is the merged record.
        if (merged !== null) {
          await updateRecordContentFn(ctx.token, ctx.zoneId, mergeInto.id, {
            type: rec.type,
            name: fqdn,
            content: merged,
          });
        }
      } else if (
        existingSpf.length === 0 &&
        (existing.length === 0 || allowsCoexistingValues(rec.type) || isAddressRecordType(rec.type))
      ) {
        // content/priority, or SRV/CAA's structured `data` (cloudflare/dns.ts).
        const input: DnsRecordInput = {
          type: rec.type,
          name: fqdn,
          proxied: false,
          ...cloudflareValueFields(rec),
        };
        await createRecordFn(ctx.token, ctx.zoneId, input);
      }
    }

    // Read back from Cloudflare (source of truth) and compare presence AND value.
    // `rec.priority` is threaded so MX matches on preference too (verifyRecordViaApi
    // computes `.match` via record-capabilities.ts recordValueMatches).
    const v = await verifyRecordViaApiFn(
      ctx.token,
      ctx.zoneId,
      rec.type,
      fqdn,
      expected,
      rec.priority,
    );
    results.push({
      type: rec.type,
      fqdn,
      writable: true,
      present: v.present,
      match: v.match,
      actual: v.value,
    });
  }

  // D-001: gate on `.match` (value-verified), not `.present` (mere existence).
  const allLive = results.length > 0 && results.every((r) => r.match);

  return { allLive, results };
}
