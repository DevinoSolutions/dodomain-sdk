// DNS lookup / propagation check — the engine behind the public DNS-lookup tool
// (dodomain.io/tools/dns-lookup, OPPORTUNITIES Tier-1 #1).
//
// One name + one record type, read from the zone's own authoritative
// nameservers (found through verify.ts's resolveZoneAuthority, the same zone
// walk and NS list record verification uses) and three public recursive
// resolvers. "Propagated" means every view that answered agrees with
// the authoritative one; the tool never says "propagated" on the strength of a
// public resolver alone, because a public resolver can only tell you what it
// has cached, and the authoritative answer is the thing being propagated.
//
// HONESTY: a resolver whose lookup did not complete is reported as `error`
// with its code — it is never counted as agreeing, and never as disagreeing.
// `consistent` is null when the authoritative view itself is unavailable,
// because there is nothing to be consistent WITH.
//
// FAN-OUT (2026-12-14): every server is asked at once and each gets its own
// wall-clock budget (dns-defaults.ts DNS_FANOUT_BUDGET_MS). The authoritative
// leg asks EACH of the zone's nameservers separately (up to
// DNS_FANOUT_MAX_NAMESERVERS), so a dead nameserver is one row that timed out,
// not a failover that waits out every dead server before reaching a live one.
// Before this, one Resolver pinned to the zone's NS addresses tried them in
// turn, and Glauca's half-dead HexDNS (ns1/ns2 black-holed) held the public
// page for 16-25 s. The authoritative VIEW is the first nameserver, in NS
// order, whose lookup completed; every nameserver's own row is in
// `nameservers`.
//
// Framework-free: the public resolvers are built through `publicResolverFor`
// and the per-nameserver ones through `nameserverResolverFor` (default: a
// bounded node:dns/promises Resolver pinned to one address) so a unit test
// never opens a socket.

import {
  boundedResolver,
  cancelOnAbort,
  DNS_FANOUT_BUDGET_MS,
  DNS_FANOUT_MAX_NAMESERVERS,
} from "./dns-defaults.ts";
import { canonicalDnsAnswer, type LookupRecordType } from "./record-capabilities.ts";
import {
  lookupRecordAnswers,
  resolveZoneAuthority,
  type AuthoritativeResolution,
  type DnsResolver,
  type VerifyDeps,
} from "./verify.ts";

/** The public recursive resolvers the tool asks, in display order. Anycast addresses; stable for a decade. */
export const PUBLIC_RESOLVERS = [
  { name: "Cloudflare", address: "1.1.1.1" },
  { name: "Google", address: "8.8.8.8" },
  { name: "Quad9", address: "9.9.9.9" },
] as const;

export interface DnsLookupDeps extends VerifyDeps {
  /** Total request deadline is owned by the caller. In-flight DNS remains
   * bounded by dns-defaults; an aborted composition schedules no next lookup. */
  signal?: AbortSignal;
  /** Builds the resolver for one public address (default: a bounded Resolver pinned to it). */
  publicResolverFor?: (address: string) => DnsResolver;
  /** Builds the resolver for one authoritative nameserver's address (default: a bounded Resolver pinned to it). */
  nameserverResolverFor?: (address: string) => DnsResolver;
  /** Wall-clock budget per server in the fan-out. Default DNS_FANOUT_BUDGET_MS. */
  fanoutBudgetMs?: number;
}

export interface ResolverView {
  /** "authoritative", or the public resolver's display name. */
  resolver: string;
  /** The address asked, or null for the authoritative view (its addresses are the zone's own NS). */
  address: string | null;
  /** `answers` = records came back; `absent` = the resolver answered "no such record"; `error` = the lookup did not complete. */
  outcome: "answers" | "absent" | "error";
  /** Verbatim answers (MX as `"priority exchange"`), empty unless `answers`. */
  answers: string[];
  /** Per-answer metadata. TTL is available only for A/AAAA with a capable resolver. */
  records?: Array<{ value: string; ttl: number | null }>;
  /** The `node:dns` error code behind `error`. */
  error?: string;
}

export interface DnsLookupResult {
  fqdn: string;
  type: LookupRecordType;
  /** The zone that owns the name — the nearest delegation cut, floored at the registrable apex. */
  zone: string;
  /** The first nameserver, in NS order, whose lookup completed; `error` when none did. */
  authoritative: ResolverView;
  /**
   * Each of the zone's nameservers asked on its own (resolver = its NS name,
   * address = the address asked). A server that did not answer within the
   * budget is `error` with ETIMEOUT. Absent when the zone's nameservers were
   * never resolved, or an injected authoritative resolver gave no server list.
   */
  nameservers?: ResolverView[];
  public: ResolverView[];
  /**
   * true  = every view that completed agrees with the authoritative answer set;
   * false = at least one completed public view differs (propagation in flight, or a stale cache);
   * null  = the authoritative view is unavailable, so agreement cannot be judged.
   */
  consistent: boolean | null;
}

function canonicalAnswerSet(type: LookupRecordType, answers: string[]): string {
  return [...new Set(answers.map((a) => canonicalDnsAnswer(type, a)))].sort().join("\n");
}

async function view(
  resolverName: string,
  address: string | null,
  resolver: DnsResolver,
  fqdn: string,
  type: LookupRecordType,
): Promise<ResolverView> {
  const outcome = await lookupRecordAnswers(resolver, fqdn, type, true);
  if (outcome.kind === "records") {
    return {
      resolver: resolverName,
      address,
      outcome: outcome.records.length === 0 ? "absent" : "answers",
      answers: outcome.records,
      records: outcome.records.map((value, index) => ({
        value,
        ttl: outcome.ttls?.[index] ?? null,
      })),
    };
  }
  if (outcome.kind === "absent")
    return { resolver: resolverName, address, outcome: "absent", answers: [] };
  return { resolver: resolverName, address, outcome: "error", answers: [], error: outcome.code };
}

/** node:dns' code for a query that got no answer in time; what a server past its budget is reported as. */
const TIMED_OUT = "ETIMEOUT";

/**
 * `view()` with a wall-clock ceiling. A server still silent at `budgetMs` is
 * reported as ETIMEOUT and nothing more is awaited from it. When `owned` (this
 * call built the resolver for this one server) its in-flight query is
 * cancelled so no socket outlives the request; an injected resolver is never
 * cancelled (dns-defaults.ts: it may carry other queries), its query just
 * settles on its own bound and the result is ignored.
 */
async function viewWithinBudget(
  resolverName: string,
  address: string | null,
  resolver: DnsResolver,
  owned: boolean,
  fqdn: string,
  type: LookupRecordType,
  budgetMs: number,
): Promise<ResolverView> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timedOut = new Promise<ResolverView>((resolve) => {
    timer = setTimeout(() => {
      resolve({ resolver: resolverName, address, outcome: "error", answers: [], error: TIMED_OUT });
      if (owned) (resolver as { cancel?: () => void }).cancel?.();
    }, budgetMs);
  });
  try {
    // Promise.race subscribes to both, so a lookup that settles after the
    // budget is handled (and dropped), never an unhandled rejection.
    return await Promise.race([view(resolverName, address, resolver, fqdn, type), timedOut]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * The authoritative leg. With the zone's server list, every nameserver is asked
 * in parallel; the view is the first one (NS order) that completed, and the
 * error of the first server when none did. Without one (an injected builder),
 * the single pinned resolver is asked, under the same budget.
 */
async function authoritativeViews(
  authoritative: AuthoritativeResolution,
  fqdn: string,
  type: LookupRecordType,
  budgetMs: number,
  resolverFor: (address: string) => { resolver: DnsResolver; owned: boolean },
): Promise<{ view: ResolverView; nameservers?: ResolverView[] }> {
  const unavailable = (error: string): ResolverView => ({
    resolver: "authoritative",
    address: null,
    outcome: "error",
    answers: [],
    error,
  });
  if (authoritative.kind !== "resolver") {
    return {
      view: unavailable(
        authoritative.kind === "ns_unresolvable" ? "NS_UNRESOLVABLE" : authoritative.code,
      ),
    };
  }
  const servers = authoritative.servers;
  if (!servers?.length) {
    const single = await viewWithinBudget(
      "authoritative",
      null,
      authoritative.resolver,
      false,
      fqdn,
      type,
      budgetMs,
    );
    return { view: single };
  }
  const nameservers = await Promise.all(
    servers.map(async (server): Promise<ResolverView> => {
      if (!server.address) {
        return {
          resolver: server.host,
          address: null,
          outcome: "error",
          answers: [],
          error: server.error ?? "NS_UNRESOLVABLE",
        };
      }
      const { resolver, owned } = resolverFor(server.address);
      return viewWithinBudget(server.host, server.address, resolver, owned, fqdn, type, budgetMs);
    }),
  );
  const first = nameservers.find((v) => v.outcome !== "error");
  const view: ResolverView = first
    ? { ...first, resolver: "authoritative", address: null }
    : unavailable(nameservers[0]?.error ?? "NS_UNRESOLVABLE");
  return { view, nameservers };
}

/**
 * Read `type` records at `fqdn` from each of the zone's authoritative
 * nameservers and every PUBLIC_RESOLVERS entry, all concurrently and each
 * within the fan-out budget, and judge whether they agree.
 */
export async function lookupRecordAcrossResolvers(
  fqdn: string,
  type: LookupRecordType,
  deps: DnsLookupDeps = {},
): Promise<DnsLookupResult> {
  deps.signal?.throwIfAborted();
  const name = fqdn.trim().replace(/\.$/, "").toLowerCase();
  const budgetMs = deps.fanoutBudgetMs ?? DNS_FANOUT_BUDGET_MS;
  // One try, timed out at the budget: a retry would land after it (see
  // DNS_FANOUT_BUDGET_MS). Each resolver is this call's own, pinned to one
  // server, so it is cancelled at the budget or at the caller's deadline.
  const ownResolver = (address: string): { resolver: DnsResolver; owned: boolean } => {
    const r = boundedResolver(budgetMs, 1);
    r.setServers([address]);
    if (deps.signal) cancelOnAbort(r, deps.signal);
    return { resolver: r, owned: true };
  };
  const injected =
    (build: ((address: string) => DnsResolver) | undefined) =>
    (address: string): { resolver: DnsResolver; owned: boolean } =>
      build ? { resolver: build(address), owned: false } : ownResolver(address);
  const publicResolverFor = injected(deps.publicResolverFor);
  const nameserverResolverFor = injected(deps.nameserverResolverFor);

  const authorityPromise = resolveZoneAuthority(name, {
    ...deps,
    authoritativeNsLimit: deps.authoritativeNsLimit ?? DNS_FANOUT_MAX_NAMESERVERS,
  }).then(async ({ zone, authoritative }) => {
    deps.signal?.throwIfAborted();
    return {
      zone,
      ...(await authoritativeViews(authoritative, name, type, budgetMs, nameserverResolverFor)),
    };
  });
  const publicPromises = PUBLIC_RESOLVERS.map((r) => {
    const { resolver, owned } = publicResolverFor(r.address);
    return viewWithinBudget(r.name, r.address, resolver, owned, name, type, budgetMs);
  });

  const [authority, ...publicViews] = await Promise.all([authorityPromise, ...publicPromises]);
  deps.signal?.throwIfAborted();

  let consistent: boolean | null = null;
  if (authority.view.outcome !== "error") {
    const reference = canonicalAnswerSet(type, authority.view.answers);
    consistent = publicViews
      .filter((v) => v.outcome !== "error")
      .every((v) => canonicalAnswerSet(type, v.answers) === reference);
  }

  return {
    fqdn: name,
    type,
    zone: authority.zone,
    authoritative: authority.view,
    ...(authority.nameservers ? { nameservers: authority.nameservers } : {}),
    public: publicViews,
    consistent,
  };
}
