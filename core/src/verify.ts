// Authoritative-DNS verification.
//
// A successful redirect/callback is NOT proof that records were applied. After the
// flow returns, we verify the expected records against the *authoritative*
// nameservers (resolved fresh, bypassing recursive caches), and separately against
// a public resolver for propagation UX.

import { NODATA, NOTFOUND } from "node:dns";
import {
  boundedResolver,
  cancelOnAbort,
  DEFAULT_DNS_TIMEOUT_MS,
  DEFAULT_DNS_TRIES,
  dnsCancelledError,
  type DnsTtlResolver,
} from "./dns-defaults.ts";
import {
  emailPolicyKindOf,
  spfmIndirectionHost,
  spfRecordSatisfiesThrough,
} from "./email-records.ts";
import {
  caaAnswer,
  hasAddressRecordConflict,
  isAddressRecordType,
  recordAnswerMatches,
  srvAnswer,
  type AddressRecordType,
  type LookupRecordType,
} from "./record-capabilities.ts";
import type { AddressRecordValue, ExpectedRecord, VerificationResult } from "./verify-types.ts";
import { defaultParentNs, nearestZoneCut, zoneNameServers, type ZoneNsDeps } from "./zone-walk.ts";

// The bounded DNS defaults applied to BOTH resolvers built below (the public
// recursive resolver AND the authoritative-NS-pinned one) now live in
// dns-defaults.ts, which is also what the zone walk and Domain Connect
// discovery use — one pair of numbers for the whole package.

/**
 * The subset of `node:dns/promises` verify.ts needs, as an injectable seam —
 * mirrors `DiscoveryDeps` (discovery.ts) / `DetectDeps` (detect.ts): the
 * repo's one way to make DNS-touching code testable offline (F-011). Both
 * the "public" resolver AND the resolver used inside the authoritative NS→A
 * walk are this shape, so a fake can drive either path deterministically —
 * no network call in a core unit test (a network call in a core unit test
 * would hang CI; that is the enforcing check for this convention).
 */
export interface DnsResolver {
  /** Only A/AAAA expose TTL through Node's typed resolver. Optional for existing
   * injected resolvers; missing metadata is reported as unknown, never zero. */
  resolveWithTtl?: DnsTtlResolver["resolveWithTtl"];
  resolveNs(host: string): Promise<string[]>;
  resolve4(host: string): Promise<string[]>;
  resolve6(host: string): Promise<string[]>;
  resolveCname(host: string): Promise<string[]>;
  resolveMx(host: string): Promise<Array<{ exchange: string; priority: number }>>;
  resolveTxt(host: string): Promise<string[][]>;
  /**
   * CAA (RFC 8659) — read ONLY by the TLS-issuance advisories
   * (tls-issuance-advisories.ts), never by record verification. Node's
   * Resolver surfaces each record's tag as a keyed field (`issue`, `issuewild`,
   * `iodef`, …) beside the `critical` flag; a tag c-ares does not know is
   * dropped before it reaches us, which is why the advisories can't honour
   * RFC 8659 §4.2's "critical unknown tag ⇒ must not issue" clause.
   */
  resolveCaa(host: string): Promise<CaaAnswer[]>;
  /**
   * SRV (RFC 2782), read by record verification and the DNS tools. Optional so
   * the existing injected fakes stay valid; an injected resolver WITHOUT it
   * makes an SRV lookup an `error` (indeterminate), never `absent` or a match.
   * node:dns's Resolver always has it.
   */
  resolveSrv?(
    host: string,
  ): Promise<Array<{ priority: number; weight: number; port: number; name: string }>>;
}

/** One CAA RR as `node:dns` reports it: the flag byte plus the tag it carried, keyed by tag name. */
export interface CaaAnswer {
  critical: number;
  issue?: string;
  issuewild?: string;
  iodef?: string;
  contactemail?: string;
  contactphone?: string;
}

// Node 24 may also include transport metadata such as type:"CAA". Only actual
// CAA properties belong in a DNS presentation-format answer.
const CAA_VALUE_TAGS = [
  "issue",
  "issuewild",
  "iodef",
  "contactemail",
  "contactphone",
] as const satisfies readonly (keyof Omit<CaaAnswer, "critical">)[];

// Builds the "public" recursive resolver — a node:dns/promises Resolver bound to
// the system's configured nameservers (identical servers to the bare
// dns/promises free functions this replaced) PLUS a bounded per-query
// timeout/tries so a stalled server can't hang the request. Constructed only
// when no `deps.resolver` is injected, so unit tests (which always inject a
// fake) never open a real DNS channel. The promises Resolver structurally
// satisfies DnsResolver (all resolve* methods return promises), so it is
// returned directly — same as the authoritative resolver below.
function makeBoundedResolver(timeoutMs: number, tries: number): DnsResolver {
  return boundedResolver(timeoutMs, tries);
}

// Resolvers already bound to a signal, so a resolver handed down a call chain
// (verifyRecords -> resolveZoneAuthority) gets one listener, not one per hop.
const deadlineBound = new WeakSet<DnsResolver>();

/**
 * `resolver` bound to the caller's whole-operation deadline (VerifyDeps.signal,
 * dns-defaults.ts "a caller's whole-operation deadline"): every query asked after
 * the signal aborts fails at once with ECANCELLED, which lookupRecordAnswers and
 * the NS paths classify as a failed check. Without a signal the resolver is
 * returned unchanged.
 *
 * In-flight queries are cancelled (Resolver#cancel) ONLY on a resolver this call
 * built itself (`owned`). `cancel()` ends every query on that channel, so on an
 * INJECTED resolver it could reach other callers' queries (passed
 * sharedBoundedResolver(), it would cancel every concurrent request's lookups):
 * an injected resolver's in-flight query instead runs to its own per-query bound
 * (the injector's, or dns-defaults.ts's ~15 s), and nothing after the deadline is
 * sent on it.
 */
function withDeadline(
  resolver: DnsResolver,
  signal: AbortSignal | undefined,
  owned: boolean,
): DnsResolver {
  if (!signal || deadlineBound.has(resolver)) return resolver;
  if (owned) cancelOnAbort(resolver, signal);
  const ask = <T>(run: () => Promise<T>): Promise<T> =>
    signal.aborted ? Promise.reject(dnsCancelledError()) : run();
  // Delegated explicitly rather than spread: a node:dns Resolver's methods live
  // on its prototype and would not survive `...`.
  const bound: DnsResolver = {
    resolveNs: (host) => ask(() => resolver.resolveNs(host)),
    resolve4: (host) => ask(() => resolver.resolve4(host)),
    resolve6: (host) => ask(() => resolver.resolve6(host)),
    resolveCname: (host) => ask(() => resolver.resolveCname(host)),
    resolveMx: (host) => ask(() => resolver.resolveMx(host)),
    resolveTxt: (host) => ask(() => resolver.resolveTxt(host)),
    resolveCaa: (host) => ask(() => resolver.resolveCaa(host)),
    ...(resolver.resolveSrv
      ? { resolveSrv: (host: string) => ask(() => resolver.resolveSrv!(host)) }
      : {}),
    ...(resolver.resolveWithTtl
      ? {
          resolveWithTtl: (host: string, type: Parameters<DnsTtlResolver["resolveWithTtl"]>[1]) =>
            ask(() => resolver.resolveWithTtl!(host, type)),
        }
      : {}),
  };
  deadlineBound.add(bound);
  return bound;
}

/**
 * Why the zone's authoritative resolver could (or couldn't) be built. This
 * used to be a bare `DnsResolver | null`, which threw the reason away: an apex
 * NS query answering NXDOMAIN ("this domain isn't registered") was
 * indistinguishable from the NS query itself breaking ("we couldn't check
 * right now"), so a user who typo'd their domain was told "we'll retry"
 * forever. verifyRecord() below reads `ns_absent` — corroborated by the public
 * resolver also finding nothing — to answer `domain_not_found` instead.
 */
export type AuthoritativeResolution =
  /** the zone's nameservers were resolved; record queries go straight to them. */
  | {
      kind: "resolver";
      resolver: DnsResolver;
      /**
       * Every NS name considered, in NS order, with its address (or the code of
       * the address lookup that failed). Filled by the default builder; an
       * injected builder may leave it out. The DNS lookup tool (dns-lookup.ts)
       * reads it to ask each nameserver separately and in parallel, so one dead
       * server costs one bounded budget instead of stalling the failover.
       */
      servers?: AuthoritativeServer[];
    }
  /**
   * the apex NS query was ANSWERED and the zone has no nameservers: NXDOMAIN /
   * NODATA, or an empty answer (some resolvers return one instead of throwing,
   * which is the NODATA condition by another name). `code` is the `node:dns`
   * error code that said so.
   */
  | { kind: "ns_absent"; code: string }
  /** the apex NS query itself failed (SERVFAIL/timeout/refused/…) — we learned nothing. */
  | { kind: "ns_error"; code: string }
  /** nameservers exist by name, but none of them resolved to an address. */
  | { kind: "ns_unresolvable" };

/** One of a zone's nameservers: its NS name and first IPv4 address, or the code of the failed address lookup. */
interface AuthoritativeServer {
  host: string;
  address: string | null;
  error?: string;
}

/** How many NS names verification pins its authoritative resolver to (the first ones, in NS order). */
const VERIFY_NS_LIMIT = 3;

// Resolve `zone`'s authoritative nameservers (via the injected `resolver`, so
// tests can pin the NS→A walk deterministically), then build a DnsResolver
// pinned to those nameservers' own IPs — bypassing recursive-resolver caches.
// The pinned resolver carries the SAME bounded timeout/tries as the public one
// (a black-holed authoritative NS is the primary stall vector this closes).
//
// The NS set itself comes from zone-walk.ts zoneNameServers (T-10301): the
// zone's PARENT delegation when it can be read, the recursive answer as the
// reported fallback. Pinning to a stale recursive NS set is how read-back
// asked Vercel's servers for a zone that had moved to Porkbun (2026-10-29).
async function authoritativeResolverFor(
  zone: string,
  resolver: DnsResolver,
  timeoutMs: number,
  tries: number,
  nsDeps: Pick<ZoneNsDeps, "parentNs" | "onNsTrace"> = {},
  nsLimit: number = VERIFY_NS_LIMIT,
): Promise<AuthoritativeResolution> {
  let ns: string[];
  try {
    ({ nameServers: ns } = await zoneNameServers(zone, {
      resolveNs: (host) => resolver.resolveNs(host),
      ...nsDeps,
    }));
  } catch (e) {
    // Same classification as lookup() below: ENOTFOUND/ENODATA is an ANSWER
    // ("no nameservers here"), anything else is the query failing.
    const code = (e as NodeJS.ErrnoException)?.code ?? "UNKNOWN";
    return code === NOTFOUND || code === NODATA
      ? { kind: "ns_absent", code }
      : { kind: "ns_error", code };
  }
  if (!ns.length) return { kind: "ns_absent", code: NODATA };
  // The address lookups run in PARALLEL (they used to run one after another,
  // so each slow NS name added a whole bounded query: on 2026-12-14 the A
  // lookups for two of Glauca's four NS names took ~4 s each through a
  // recursive resolver). Same names, same order, same addresses as before;
  // only the wall time changes.
  const servers: AuthoritativeServer[] = await Promise.all(
    ns.slice(0, Math.max(nsLimit, VERIFY_NS_LIMIT)).map(async (host) => {
      try {
        const a = await resolver.resolve4(host);
        return a[0] ? { host, address: a[0] } : { host, address: null, error: NODATA };
      } catch (e) {
        // One unresolvable NS name doesn't sink the zone — the others may still
        // answer. "None of them resolved" is reported as ns_unresolvable below,
        // so the failure never disappears silently.
        return { host, address: null, error: (e as NodeJS.ErrnoException)?.code ?? "UNKNOWN" };
      }
    }),
  );
  // The pinned resolver keeps verification's set: the first VERIFY_NS_LIMIT
  // names that resolved. A caller asking for more names (the lookup tool) still
  // gets every one in `servers`, and the pin falls back to those only when none
  // of the first names resolved.
  const pinned = servers.slice(0, VERIFY_NS_LIMIT).flatMap((s) => (s.address ? [s.address] : []));
  const ips = pinned.length
    ? pinned
    : servers.flatMap((s) => (s.address ? [s.address] : [])).slice(0, VERIFY_NS_LIMIT);
  if (!ips.length) return { kind: "ns_unresolvable" };
  const r = boundedResolver(timeoutMs, tries);
  r.setServers(ips);
  return { kind: "resolver", resolver: r, servers: servers.slice(0, nsLimit) };
}

export interface VerifyDeps {
  /** the "public" recursive resolver. default: a bounded node:dns/promises Resolver. */
  resolver?: DnsResolver;
  /** builds a resolver pinned to a zone's authoritative NS. default: authoritativeResolverFor() above. */
  authoritativeResolverFor?: (
    zone: string,
    resolver: DnsResolver,
  ) => Promise<AuthoritativeResolution>;
  /**
   * DNS query timeout (ms) applied to BOTH default resolvers so a black-holed
   * nameserver can't hang the request thread. Default 5000. Ignored for an
   * injected `resolver`/`authoritativeResolverFor` (an injected resolver owns
   * its own timing).
   */
  dnsTimeoutMs?: number;
  /** DNS retry count before giving up on a nameserver (both default resolvers). Default 2. */
  dnsTries?: number;
  /**
   * How many of the zone's NS names the default authoritative builder resolves
   * and reports in `servers`. Default 3 (VERIFY_NS_LIMIT), which is also the
   * set verification's pinned resolver uses whatever this says; the DNS lookup
   * tool raises it so it can ask every nameserver. Ignored by an injected
   * `authoritativeResolverFor`.
   */
  authoritativeNsLimit?: number;
  /**
   * The caller's whole-operation deadline. `dnsTimeoutMs`/`dnsTries` bound ONE
   * query, and a run asks many one after another, so a caller that must answer
   * by a fixed time (the Netlify callback, below the edge's timeout) passes a
   * signal: when it aborts, every query in flight is cancelled and every later
   * one fails at once, all as ECANCELLED, so the run ends promptly with those
   * checks `indeterminate`, never an answer. Applies to the public and the
   * authoritative resolvers and the default parent lookup. Only resolvers this
   * call builds are cancelled: an INJECTED resolver is never (it may be shared,
   * and Resolver#cancel would end other callers' queries), so its in-flight query
   * runs to its own per-query bound and nothing after the deadline is sent on it.
   * An injected `parentNs` is the injector's to bound.
   */
  signal?: AbortSignal;
  /**
   * The zone's NS as its parent delegates them (zone-walk.ts zoneNameServers).
   * Default: the real parent lookup when `resolver` is NOT injected; none when
   * it is, so an offline fixture never opens a socket. Ignored by an injected
   * `authoritativeResolverFor`.
   */
  parentNs?: ZoneNsDeps["parentNs"];
  /** Sink for NS disagreements / parent fallbacks. Default: one structured console.warn line (zone-walk.ts reportNsTrace). */
  onNsTrace?: ZoneNsDeps["onNsTrace"];
  /**
   * The zone whose authoritative nameservers to interrogate, when the caller
   * already resolved it. `verifyRecords` below sets this once per distinct zone
   * so a multi-record run pays the walk once; omit it and each call resolves
   * its own owning zone.
   */
  zone?: string;
}

/**
 * The zone that OWNS `fqdn` — the nearest delegation cut, floored at the
 * registrable apex (zone-walk.ts).
 *
 * This is NOT `apexOf(fqdn)`, and the difference is the whole bug. Verification
 * queries a zone's nameservers DIRECTLY, bypassing recursive caches — that is
 * the point of it. A direct query is not a recursive one: ask the apex's
 * nameservers for a name that lives in a subzone delegated away from them and
 * they answer with a referral, which c-ares surfaces as ENOTFOUND, which read
 * as "the record is absent". Live on 2026-08-06 a TXT that was demonstrably
 * present on all four of the delegated zone's nameservers and on three public
 * resolvers was reported absent five times running, because
 * `apexOf("_dodomain-challenge.dc.mrneon.online")` is mrneon.online (Cloudflare)
 * while the record lives in dc.mrneon.online (as207960).
 *
 * The walk floors at the registrable apex, so a host with no delegated subzone
 * resolves to exactly the zone `apexOf` returned — unchanged behaviour,
 * including the apex-NXDOMAIN path that reports `domain_not_found`.
 */
async function owningZoneOf(fqdn: string, resolver: DnsResolver): Promise<string> {
  const { zone } = await nearestZoneCut(fqdn, {
    resolveNs: (host) => resolver.resolveNs(host),
    resolveCname: (host) => resolver.resolveCname(host),
  });
  return zone;
}

// F-011: a lookup either finds records, finds the authoritative resolver
// genuinely has none (absent), or the check itself failed (error) — the
// three used to collapse into a single `[]`, making a SERVFAIL/timeout
// indistinguishable from a real absence. `NS_RESOLUTION_FAILED` is not a
// `node:dns` error code — it is a synthetic marker verifyRecord() uses below
// for "the zone's authoritative nameservers themselves could not be
// resolved" (a distinct failure mode from a DNS error answering the
// *record* query). Both fold into outcome:"indeterminate" — an
// unconfirmable check must never read as "absent" (PLAN-F-011 §2c).
export type LookupOutcome =
  | { kind: "records"; records: string[]; ttls?: number[] }
  | { kind: "absent" }
  | { kind: "error"; code: string };

const NS_RESOLUTION_FAILED = "NS_RESOLUTION_FAILED";

// MX answers are encoded as "${priority} ${exchange}" here so a resolver's
// per-record priority is preserved through to matches() below (which splits the
// pair back apart and compares BOTH fields via record-capabilities.ts's shared
// recordValueMatches) — a record applied with the wrong preference no longer
// "verifies" (F-002 hop 2: the old code mapped MX answers to `exchange` alone,
// silently dropping `priority`). The encoded string is also what surfaces in
// VerificationResult.authoritativeFound/publicFound for logs + the verify route.
// Exported (2026-09, public tools) so the DNS-lookup tool (dns-lookup.ts) reads
// records through the SAME per-type dispatch and error classification the
// verify engine uses — a second copy of "which resolver call for which type"
// is how the two would drift.
export async function lookupRecordAnswers(
  resolver: DnsResolver,
  fqdn: string,
  type: LookupRecordType,
  includeTtl = false,
): Promise<LookupOutcome> {
  try {
    if (includeTtl && (type === "A" || type === "AAAA") && resolver.resolveWithTtl) {
      const answers = await resolver.resolveWithTtl(fqdn, type);
      return {
        kind: "records",
        records: answers.map((a) => a.address),
        ttls: answers.map((a) => a.ttl),
      };
    }
    let records: string[];
    if (type === "CNAME") records = await resolver.resolveCname(fqdn);
    else if (type === "A") records = await resolver.resolve4(fqdn);
    else if (type === "AAAA") records = await resolver.resolve6(fqdn);
    else if (type === "NS") {
      // A below-apex NS record is a DELEGATION, and node:dns cannot read the
      // parent's side of one: asked directly, the parent's servers answer with
      // a referral (NS in the AUTHORITY section), which c-ares parses as
      // ENODATA (measured 2026-10-29 against a.gtld-servers.net for an NS
      // query on google.com). So verification reads the delegation as it
      // resolves: once it exists, the zone walk (owningZoneOf) places a cut AT
      // this name and the delegated servers' own NS answer is what is compared;
      // before it exists the parent answers NODATA (absent). A lame delegation
      // (delegated servers not serving the zone) errors (indeterminate). No
      // path reads a match without the delegated servers confirming it.
      records = await resolver.resolveNs(fqdn);
    } else if (type === "SRV") {
      if (!resolver.resolveSrv) {
        throw Object.assign(new Error("resolver has no resolveSrv"), {
          code: "ESRVUNSUPPORTED",
        });
      }
      const srv = await resolver.resolveSrv(fqdn);
      records = srv.map((s) =>
        srvAnswer({ priority: s.priority, weight: s.weight, port: s.port, target: s.name }),
      );
    } else if (type === "CAA") {
      const caa = await resolver.resolveCaa(fqdn);
      records = caa.flatMap((answer) =>
        CAA_VALUE_TAGS.flatMap((tag) => {
          const value = answer[tag];
          return value === undefined ? [] : [caaAnswer({ flags: answer.critical, tag, value })];
        }),
      );
    } else if (type === "MX") {
      const mx = await resolver.resolveMx(fqdn);
      records = mx.map((m) => `${m.priority} ${m.exchange}`);
    } else {
      // TXT
      const txt = await resolver.resolveTxt(fqdn);
      records = txt.map((parts) => parts.join(""));
    }
    return { kind: "records", records };
  } catch (e) {
    // Classify by DNS error code instead of collapsing every failure to
    // `[]`: ENOTFOUND/ENODATA mean the resolver authoritatively answered
    // "no such record" (absent); anything else (SERVFAIL/timeout/refused/…)
    // means the check itself is indeterminate, not a confirmed absence.
    const code = (e as NodeJS.ErrnoException)?.code ?? "UNKNOWN";
    if (code === NOTFOUND || code === NODATA) return { kind: "absent" };
    return { kind: "error", code };
  }
}

/**
 * Exported for a deterministic unit test (test/verify.test.ts) — no DNS/network.
 * Delegates the comparison to record-capabilities.ts's recordAnswerMatches,
 * which sits on the ONE home for record-value normalization (TXT
 * exact/case-sensitive, host-like trailing-dot+case-insensitive, MX
 * exchange+priority) so this DNS path and the tier-1 Cloudflare apply path can
 * never drift (D-001).
 */
export function matches(found: string[], rec: ExpectedRecord): boolean {
  // Delegates per answer to record-capabilities.ts's recordAnswerMatches, which
  // owns the "priority exchange" MX wire split this function used to do with an
  // inline regex. Behaviour is unchanged (same split, same legacy
  // no-expected-priority fallback); the extraction exists because record-diff.ts
  // must apply the IDENTICAL comparison to classify a near miss, and a second
  // copy of the encoding is how the two would drift apart.
  return found.some((f) => recordAnswerMatches(rec.type, rec.expect, f, rec.priority));
}

/**
 * An expected SPF record satisfied ACROSS a provider's SPFM indirection
 * (email-records.ts `spfmIndirectionHost`): GoDaddy publishes the merged terms
 * at `<id>._spfm.<zone>` and points the apex SPF record at it with one
 * `include:` (live 2026-11-04 on dodomain.site), so `matches()` on the apex
 * record alone never sees the include the session asked for.
 *
 * Bounded on purpose: only for an expected SPF TXT, only a `_spfm` include that
 * is a strict subdomain of the zone being verified, only the first published
 * record that has one, exactly one hop, asked of the SAME resolver the caller
 * read the published record from (the zone's authoritative NS, or the public
 * resolver for the propagation side). A failed lookup of the included record
 * is fail-closed: it never reads as a match.
 */
async function matchesThroughSpfm(
  found: string[],
  rec: ExpectedRecord,
  zone: string,
  resolver: DnsResolver,
): Promise<boolean> {
  if (rec.type !== "TXT" || emailPolicyKindOf(rec.expect) !== "spf") return false;
  for (const published of found) {
    const host = spfmIndirectionHost(published, zone);
    if (host === null) continue;
    const included = await lookupRecordAnswers(resolver, host, "TXT");
    if (included.kind !== "records") return false;
    return included.records.some((via) => spfRecordSatisfiesThrough(rec.expect, published, via));
  }
  return false;
}

/**
 * Everything a DNS check needs to know about WHERE to ask for one name: the
 * zone that owns it, the public recursive resolver, and the zone's
 * authoritative resolution (or the reason one could not be built).
 *
 * Exported because the TLS-issuance advisories (tls-issuance-advisories.ts)
 * must read CAA and `_acme-challenge` records through the SAME path record
 * verification uses — the zone walk, the NS→A pin, the bounded timeouts, the
 * injectable seams — rather than through a second resolver construction that
 * would drift from this one. `verifyRecord` below is the first caller; its
 * behaviour is unchanged (this is the extraction of its opening lines).
 */
export interface ZoneAuthority {
  zone: string;
  /** The public recursive resolver (injected, or the bounded default). */
  publicResolver: DnsResolver;
  authoritative: AuthoritativeResolution;
}

export async function resolveZoneAuthority(
  fqdn: string,
  deps: VerifyDeps = {},
): Promise<ZoneAuthority> {
  const timeoutMs = deps.dnsTimeoutMs ?? DEFAULT_DNS_TIMEOUT_MS;
  const tries = deps.dnsTries ?? DEFAULT_DNS_TRIES;
  const publicResolver = withDeadline(
    deps.resolver ?? makeBoundedResolver(timeoutMs, tries),
    deps.signal,
    deps.resolver === undefined,
  );
  const parentNs =
    deps.parentNs ??
    defaultParentNs(deps.resolver !== undefined, {
      dnsTimeoutMs: timeoutMs,
      dnsTries: tries,
      signal: deps.signal,
    });
  const buildAuthoritative =
    deps.authoritativeResolverFor ??
    ((zone, r) =>
      authoritativeResolverFor(
        zone,
        r,
        timeoutMs,
        tries,
        {
          ...(parentNs ? { parentNs } : {}),
          ...(deps.onNsTrace ? { onNsTrace: deps.onNsTrace } : {}),
        },
        deps.authoritativeNsLimit,
      ));
  const zone = deps.zone ?? (await owningZoneOf(fqdn, publicResolver));
  const built = await buildAuthoritative(zone, publicResolver);
  // The zone-pinned resolver answers to the same deadline; only one core built
  // itself (no injected builder) is ever cancelled.
  const authoritative: AuthoritativeResolution =
    built.kind === "resolver"
      ? {
          ...built,
          resolver: withDeadline(
            built.resolver,
            deps.signal,
            deps.authoritativeResolverFor === undefined,
          ),
        }
      : built;
  return { zone, publicResolver, authoritative };
}

export async function verifyRecord(
  rec: ExpectedRecord,
  deps: VerifyDeps = {},
): Promise<VerificationResult> {
  return verifyRecordInBatch(rec, [rec], deps);
}

async function verifyRecordInBatch(
  rec: ExpectedRecord,
  requested: readonly ExpectedRecord[],
  deps: VerifyDeps,
): Promise<VerificationResult> {
  const {
    zone,
    publicResolver: resolver,
    authoritative: auth,
  } = await resolveZoneAuthority(rec.fqdn, deps);

  // Anything but a built resolver means the zone's own nameservers were never
  // reached, so the record check couldn't run — grouped with a genuine lookup
  // error (both are "the check itself failed", not "the record is absent").
  // NS_RESOLUTION_FAILED stays the reported code for every such case; the
  // apex-NXDOMAIN one keeps its real DNS code separately (nsAbsentCode) for
  // the domain_not_found branch below.
  const authOutcome: LookupOutcome =
    auth.kind === "resolver"
      ? await lookupRecordAnswers(auth.resolver, rec.fqdn, rec.type)
      : { kind: "error", code: NS_RESOLUTION_FAILED };
  const nsAbsentCode = auth.kind === "ns_absent" ? auth.code : undefined;
  const publicOutcome = await lookupRecordAnswers(resolver, rec.fqdn, rec.type);

  const authoritativeFound = authOutcome.kind === "records" ? authOutcome.records : [];
  const publicFound = publicOutcome.kind === "records" ? publicOutcome.records : [];

  // FAIL-CLOSED (PM-007): `present` is true ONLY on an actual authoritative
  // match. matches() against an empty `authoritativeFound` is always false,
  // so the error path and the absent path both leave present:false
  // identically — an indeterminate lookup can NEVER set present:true.
  // `outcome` below is what tells the two apart.
  // An SPF record a provider published through its SPFM indirection counts on
  // each side only when that side's own resolver also serves the included
  // record (matchesThroughSpfm above).
  let onAuth =
    matches(authoritativeFound, rec) ||
    (auth.kind === "resolver" &&
      (await matchesThroughSpfm(authoritativeFound, rec, zone, auth.resolver)));
  let onPublic =
    matches(publicFound, rec) || (await matchesThroughSpfm(publicFound, rec, zone, resolver));

  let publicError = publicOutcome.kind === "error" ? publicOutcome.code : undefined;
  let addressConflict = false;
  let conflictingAddresses: AddressRecordValue[] = [];
  let addressCheckError: string | undefined;
  if (isAddressRecordType(rec.type) && onAuth && auth.kind === "resolver") {
    const family: AddressRecordType = rec.type;
    const otherType: AddressRecordType = family === "A" ? "AAAA" : "A";
    const [otherAuth, otherPublic] = await Promise.all([
      lookupRecordAnswers(auth.resolver, rec.fqdn, otherType),
      lookupRecordAnswers(resolver, rec.fqdn, otherType),
    ]);
    const name = rec.fqdn.replace(/\.$/, "").toLowerCase();
    const wanted = requested.map((r) => ({
      name: r.fqdn.replace(/\.$/, "").toLowerCase(),
      type: r.type,
      value: r.expect,
    }));
    const conflicts = (same: string[], other: LookupOutcome) =>
      hasAddressRecordConflict(wanted, [
        ...same.map((value) => ({ name, type: rec.type, value })),
        ...(other.kind === "records" ? other.records : []).map((value) => ({
          name,
          type: otherType,
          value,
        })),
      ]);
    addressConflict = conflicts(authoritativeFound, otherAuth);
    // The unrequested members themselves, read off the zone's OWN nameservers:
    // what the person has to delete (typically a registrar parking address or
    // a previous host), so the page can name it instead of saying "retry".
    if (addressConflict) {
      const published: AddressRecordValue[] = [
        ...authoritativeFound.map((value) => ({ type: family, value })),
        ...(otherAuth.kind === "records" ? otherAuth.records : []).map((value) => ({
          type: otherType,
          value,
        })),
      ];
      conflictingAddresses = published.filter((p) =>
        hasAddressRecordConflict(wanted, [{ name, type: p.type, value: p.value }]),
      );
    }
    addressCheckError = otherAuth.kind === "error" ? otherAuth.code : undefined;
    onAuth = !addressConflict && addressCheckError === undefined;
    onPublic = onPublic && otherPublic.kind !== "error" && !conflicts(publicFound, otherPublic);
    if (otherPublic.kind === "error") publicError = otherPublic.code;
  }

  let outcome: VerificationResult["outcome"];
  let note: string;
  let authoritativeError: string | undefined;

  if (addressConflict) {
    outcome = "address_conflict";
    note =
      "An unrequested A or AAAA address is published at this name. Remove the conflicting address or include it in the requested record set";
  } else if (addressCheckError !== undefined) {
    outcome = "indeterminate";
    authoritativeError = addressCheckError;
    note = "Could not check the other address family for conflicting A or AAAA records. Retry";
  } else if (onAuth && onPublic) {
    outcome = "verified";
    note = "verified on authoritative and public DNS";
  } else if (onAuth && !onPublic) {
    outcome = "propagating";
    note = "on authoritative DNS; public resolvers still propagating";
  } else if (authOutcome.kind === "error") {
    // The domain itself doesn't exist: the apex NS query ANSWERED "no
    // nameservers" AND the public recursive resolver also answered "no such
    // record". Two independent NXDOMAIN-class answers are the discriminator
    // between an unregistered/misspelled domain and our own check breaking —
    // without it this fell into "indeterminate" and the caller retried a
    // domain that can never resolve. A single answer is not enough: if the
    // public side errored or (impossibly) found records, we don't know, so
    // the honest indeterminate below still applies.
    if (nsAbsentCode !== undefined && publicOutcome.kind === "absent") {
      outcome = "domain_not_found";
      authoritativeError = nsAbsentCode;
      note = "domain does not resolve. It may be unregistered, misspelled, or have no nameservers";
    } else {
      outcome = "indeterminate";
      authoritativeError = authOutcome.code;
      note =
        authOutcome.code === NS_RESOLUTION_FAILED
          ? "could not resolve authoritative nameservers; public-only check"
          : `authoritative DNS check failed (${authOutcome.code}); could not confirm. Retry`;
    }
  } else {
    outcome = "absent";
    note = "not found on authoritative DNS yet";
  }

  return {
    fqdn: rec.fqdn,
    type: rec.type,
    present: onAuth,
    authoritativeFound,
    publicFound,
    note,
    outcome,
    ...(authoritativeError !== undefined ? { authoritativeError } : {}),
    ...(publicError !== undefined ? { publicError } : {}),
    ...(conflictingAddresses.length > 0 ? { conflictingAddresses } : {}),
  };
}

/**
 * Verify every record of one session in a single run.
 *
 * The reason this exists rather than a bare `Promise.all(recs.map(verifyRecord))`:
 * resolving which zone owns a record is a DNS walk, and a session's records
 * almost always share one zone, so the walks overlap almost entirely.
 *
 * The overlap is removed by memoising the NS lookups for the run, NOT by
 * reusing a zone across records. "fqdn2 ends with `.<zone we already found>`,
 * so it lives there too" is unsound: a deeper delegation between that zone and
 * fqdn2 would be silently skipped, which is the exact class of bug this whole
 * change fixes. Every record therefore still gets its own honest walk; the
 * shared part of it is answered from cache and costs no DNS.
 *
 * Address conflicts are checked against the complete requested batch, so an
 * explicitly requested dual-family set is allowed.
 */
export async function verifyRecords(
  recs: ExpectedRecord[],
  deps: VerifyDeps = {},
): Promise<VerificationResult[]> {
  if (deps.zone !== undefined)
    return Promise.all(recs.map((r) => verifyRecordInBatch(r, recs, deps)));

  const timeoutMs = deps.dnsTimeoutMs ?? DEFAULT_DNS_TIMEOUT_MS;
  const tries = deps.dnsTries ?? DEFAULT_DNS_TRIES;
  // Decided BEFORE `resolver` is defaulted below: every verifyRecord call gets
  // that resolver passed explicitly, which would read as "injected" and turn
  // the parent lookup off. Memoised per zone, like the NS cache, so a session's
  // records pay one parent lookup for their shared zone.
  const realParentNs =
    deps.parentNs ??
    defaultParentNs(deps.resolver !== undefined, {
      dnsTimeoutMs: timeoutMs,
      dnsTries: tries,
      signal: deps.signal,
    });
  const parentCache = new Map<string, Promise<string[]>>();
  const parentNs = realParentNs
    ? (zone: string): Promise<string[]> => {
        let pending = parentCache.get(zone);
        if (!pending) {
          pending = realParentNs(zone);
          parentCache.set(zone, pending);
        }
        return pending;
      }
    : undefined;
  const resolver = withDeadline(
    deps.resolver ?? makeBoundedResolver(timeoutMs, tries),
    deps.signal,
    deps.resolver === undefined,
  );

  // The promise is cached synchronously, so concurrent walks asking for the
  // same name share one in-flight query instead of racing two. Delegated
  // explicitly rather than spread: `resolver` may be a node:dns Resolver class
  // instance, whose methods live on the prototype and would not survive `...`.
  const nsCache = new Map<string, Promise<string[]>>();
  const walkResolver: DnsResolver = {
    resolveNs: (host) => {
      let pending = nsCache.get(host);
      if (!pending) {
        pending = resolver.resolveNs(host);
        nsCache.set(host, pending);
      }
      return pending;
    },
    resolve4: (host) => resolver.resolve4(host),
    resolve6: (host) => resolver.resolve6(host),
    resolveCname: (host) => resolver.resolveCname(host),
    resolveMx: (host) => resolver.resolveMx(host),
    resolveTxt: (host) => resolver.resolveTxt(host),
    resolveCaa: (host) => resolver.resolveCaa(host),
    ...(resolver.resolveSrv ? { resolveSrv: (host: string) => resolver.resolveSrv!(host) } : {}),
  };

  const zones = await Promise.all(recs.map((rec) => owningZoneOf(rec.fqdn, walkResolver)));
  return Promise.all(
    recs.map((rec, i) =>
      verifyRecordInBatch(rec, recs, {
        ...deps,
        resolver,
        zone: zones[i]!,
        ...(parentNs ? { parentNs } : {}),
      }),
    ),
  );
}
