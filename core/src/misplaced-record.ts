// "The record isn't at the name we asked for. Did it go somewhere else?"
//
// verify.ts asks one name and one type, so a record saved ONE step beside that
// reads as plain "absent", and every surface then says "not found yet" and
// tells the person to wait for something that never comes. Three slips are
// provable from the same nameservers, and none of them is fixed by waiting:
//
//   - `doubled_name`  the DNS provider appended the zone to a name that already
//     carried it: `shop.example.com` was saved as `shop.example.com.example.com`.
//   - `wrong_type`    the value sits at the right name as a TXT record instead
//     of the CNAME/A/AAAA we asked for.
//   - `name_taken`    a record of another type holds the name (an old A beside
//     a wanted CNAME, an old CNAME where an address is wanted), and the two
//     cannot share it. It says nothing about whether the person has saved our
//     record yet: an untouched zone answers like this too. Read it apart.
//
// EXPLANATION ONLY. This never changes what counts as verified: it runs after
// the verdict, over records verify already called "absent", and nothing on the
// finalize path reads it.
//
// SILENCE BEATS A WRONG ANSWER. A sentence built from this would tell a person to
// rename or delete something, so a failed lookup is "unknown", and every case
// the answers cannot settle is "none": a wildcard answering in the record's place, a CDN
// proxy's own addresses (a proxied CNAME looks exactly like "an A record is
// here"; the page has its own "DNS only" hint for that), and a provider that
// flattens the CNAME into its target's addresses. `name_taken` is only ever
// said for CNAME/A/AAAA: there the asked-for record REPLACES what is at the
// name, while beside a TXT or MX the record in the way may be a live site.
//
// Server-side like cdn-proxy.ts: it reads DNS through verify.ts's own seams
// (the zone walk, the pinned authoritative nameservers, the bounded resolvers).

import { classifyCdnProxy } from "./cdn-proxy.ts";
import {
  ADDRESS_RECORD_TYPES,
  recordAnswerMatches,
  type RecordType,
} from "./record-capabilities.ts";
import {
  lookupRecordAnswers,
  matches,
  resolveZoneAuthority,
  type DnsResolver,
  type VerifyDeps,
} from "./verify.ts";
import type {
  ExpectedRecord,
  MisplacedLookup,
  MisplacedRecord,
  VerificationResult,
} from "./verify-types.ts";

/** A label no one publishes: only a wildcard record answers for it. */
const WILDCARD_PROBE_LABEL = "dodomain-wildcard-probe";

/** Records looked into per check: each costs its own zone walk and up to ten queries. */
const MAX_LOOKED_INTO = 5;

/** A lookup that did not complete: this record's answer is "unknown", never "none". */
class LookupIncomplete extends Error {}

const bare = (name: string): string => name.replace(/\.$/, "").toLowerCase();

/** The answers at one name and type. Throws LookupIncomplete when DNS gave none. */
async function answersAt(resolver: DnsResolver, name: string, type: RecordType): Promise<string[]> {
  const outcome = await lookupRecordAnswers(resolver, name, type);
  if (outcome.kind === "error") throw new LookupIncomplete(outcome.code);
  return outcome.kind === "records" ? outcome.records : [];
}

/** Does something answer for a name nobody published? */
async function isWildcard(
  resolver: DnsResolver,
  parent: string,
  type: RecordType,
): Promise<boolean> {
  return (await answersAt(resolver, `${WILDCARD_PROBE_LABEL}.${parent}`, type)).length > 0;
}

async function doubledName(
  rec: ExpectedRecord,
  zone: string,
  resolver: DnsResolver,
): Promise<MisplacedRecord | null> {
  const name = `${bare(rec.fqdn)}.${zone}`;
  const found = await answersAt(resolver, name, rec.type);
  if (!matches(found, rec)) return null;
  // `*.<zone>` answers for this name as well. Below a name that really exists
  // it does not (RFC 4592), so the probe goes UNDER the doubled name.
  if (await isWildcard(resolver, name, rec.type)) return null;
  const value = found.find((f) => recordAnswerMatches(rec.type, rec.expect, f, rec.priority));
  return { kind: "doubled_name", name, type: rec.type, value: value ?? rec.expect, zone };
}

async function atTheSameName(
  rec: ExpectedRecord,
  zone: string,
  resolver: DnsResolver,
  publicResolver: DnsResolver,
): Promise<MisplacedRecord | null> {
  const replaces = rec.type === "CNAME" || rec.type === "A" || rec.type === "AAAA";
  const name = bare(rec.fqdn);
  // Not at the zone's own name: an apex always carries unrelated TXT and address
  // records, and a CNAME cannot live there at all.
  if (!replaces || name === zone) return null;
  const parent = name.slice(name.indexOf(".") + 1);

  const txt = await answersAt(resolver, name, "TXT");
  const asTxt = txt.find((value) => recordAnswerMatches(rec.type, rec.expect, value.trim()));
  if (asTxt !== undefined && !(await isWildcard(resolver, parent, "TXT"))) {
    return { kind: "wrong_type", name, type: "TXT", value: asTxt, zone };
  }

  if (rec.type !== "CNAME") {
    const [cname] = await answersAt(resolver, name, "CNAME");
    if (cname === undefined || (await isWildcard(resolver, parent, "CNAME"))) return null;
    return { kind: "name_taken", name, type: "CNAME", value: cname, zone };
  }

  for (const type of ADDRESS_RECORD_TYPES) {
    const found = await answersAt(resolver, name, type);
    if (found.length === 0) continue;
    if (classifyCdnProxy(found) !== null) return null;
    if (await isWildcard(resolver, parent, type)) return null;
    // A provider that flattens a CNAME publishes the target's own addresses. A
    // target whose addresses rotate can still slip through as `name_taken`.
    const target = await answersAt(publicResolver, bare(rec.expect), type);
    if (found.some((address) => target.includes(address))) return null;
    return { kind: "name_taken", name, type, value: found[0]!, zone };
  }
  return null;
}

/**
 * Where one absent record went; "none" when nothing certain can be said, and
 * "unknown" when DNS did not answer. Never throws for a DNS reason (an
 * unreachable nameserver, a timeout and an aborted `deps.signal` included).
 *
 * `atName` is what verify already found at the record's own name. "absent" also
 * covers a wrong value there, which record-diff.ts explains: then only a doubled
 * name is looked for, because an A lookup would follow the wrong CNAME and report
 * an address record that does not exist.
 */
export async function findMisplacedRecord(
  rec: ExpectedRecord,
  atName: readonly string[] = [],
  deps: VerifyDeps = {},
): Promise<MisplacedLookup> {
  const { zone, publicResolver, authoritative } = await resolveZoneAuthority(rec.fqdn, deps);
  if (authoritative.kind !== "resolver") return "unknown";
  const owner = bare(zone);
  const settled = await Promise.allSettled([
    doubledName(rec, owner, authoritative.resolver),
    atName.length > 0
      ? Promise.resolve(null)
      : atTheSameName(rec, owner, authoritative.resolver, publicResolver),
  ]);
  let incomplete = false;
  for (const answer of settled) {
    if (answer.status === "fulfilled") {
      if (answer.value !== null) return answer.value;
    } else if (answer.reason instanceof LookupIncomplete) incomplete = true;
    else throw answer.reason;
  }
  return incomplete ? "unknown" : "none";
}

/**
 * `findMisplacedRecord` for a whole verify pass, index-aligned with `expected`
 * (as `results` is). null = verify did not call that record "absent", so there
 * was nothing to look for. Past MAX_LOOKED_INTO absent records: "unknown".
 */
export async function findMisplacedRecords(
  expected: readonly ExpectedRecord[],
  results: readonly Pick<VerificationResult, "outcome" | "authoritativeFound">[],
  deps: VerifyDeps = {},
): Promise<(MisplacedLookup | null)[]> {
  let lookedInto = 0;
  return Promise.all(
    expected.map((rec, i) => {
      const result = results[i];
      if (result?.outcome !== "absent") return Promise.resolve(null);
      lookedInto += 1;
      return lookedInto > MAX_LOOKED_INTO
        ? Promise.resolve("unknown" as const)
        : findMisplacedRecord(rec, result.authoritativeFound, deps);
    }),
  );
}
