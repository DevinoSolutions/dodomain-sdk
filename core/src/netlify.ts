// Netlify DNS one-click: confidential OAuth client (client secret), no proof
// key (RFC 7636): Netlify refuses one, see buildNetlifyAuthorizeUrl.
// Read 2026-11-21:
// https://docs.netlify.com/api-and-cli-guides/api-guides/get-started-with-api/
//   (OAuth2, authorize at app.netlify.com/authorize, Link-header pagination,
//   100 items per page)
// https://open-api.netlify.com/swagger.json (v2.63.1): GET /dns_zones (array
//   of {id, name, ...}), GET|POST /dns_zones/{zone_id}/dns_records (array of
//   {id, hostname, type, value, ttl, priority, managed}; create body
//   dnsRecordCreate {type, hostname, value, ttl, priority, ...}). `hostname` is
//   the FULL name. The spec defines no revoke endpoint.
// The token and revoke endpoints are Netlify's OAuth server (Doorkeeper): an
// unauthenticated probe on 2026-11-21 answered POST /oauth/token with
// `invalid_client` and POST /oauth/revoke with `unauthorized_client`, so the
// RFC 7009 revoke exists, undocumented, and needs our client credentials.
//
// Netlify OAuth has NO scopes: the token is full account access. It is
// therefore used inside the one callback request only (exchange, find the
// zone, read, add the missing records, revoke) and never stored, logged or
// reported. This module never PUTs and never touches a site. Its ONE delete is
// the rollback: when a later step of the same request fails, it removes, by
// the id Netlify returned for our own create, only records that are still
// unchanged; an ambiguous create is never deleted, the customer is told to
// check it (check-netlify-bans.sh pins that shape).
import { setTimeout as wait } from "node:timers/promises";
import { domainToASCII } from "node:url";

import { apexOf } from "./apex.ts";
import { emailPolicyKindOf } from "./email-records.ts";
import {
  allowsCoexistingValues,
  hasAddressRecordConflict,
  tierCanWrite,
  recordValueMatches,
  requiresPriority,
} from "./record-capabilities.ts";
import { fqdnFor, recordNameLengthProblem, zRecords, type SessionRecord } from "./records.ts";
import { z } from "./zod-runtime.ts";

export const NETLIFY_AUTHORIZE_URL = "https://app.netlify.com/authorize";
export const NETLIFY_TOKEN_URL = "https://api.netlify.com/oauth/token";
export const NETLIFY_REVOKE_URL = "https://api.netlify.com/oauth/revoke";
export const NETLIFY_API_BASE = "https://api.netlify.com/api/v1";
export const NETLIFY_CALLBACK_PATH = "/api/v1/netlify/callback";
export const NETLIFY_FLOW_SECONDS = 1800;
// Netlify's documented page cap. Larger per_page values are clamped by Netlify.
const NETLIFY_PAGE_SIZE = 100;
const REQUEST_TIMEOUT_MS = 10_000;
// The revoke is retried: a full-account grant left behind is the worst outcome
// of this flow. Bounded by attempts AND by one wall-clock budget for every
// issued credential together, so the callback request still answers.
const REVOKE_ATTEMPTS = 3;
const REVOKE_BACKOFF_MS = [500, 1500] as const;
const REVOKE_BUDGET_MS = 20_000;

// ONE wall-clock budget for the whole callback request (wrap follow-up to #915,
// reviews L6). The binding limit in front of the app is Cloudflare's: TLS ends at
// its edge (tunnel ingress, RUNBOOK "Hostnames"), and it answers 524 once the
// origin has sent no response for 100 s. Nothing behind it is tighter: the host's
// Traefik has `writeTimeout: 0s` and `responseHeaderTimeout: 600s` (read from the
// Dokploy Traefik config 2026-11-24), and a self-hosted Next/Node server puts no
// limit on a response. 60 s leaves 40 s for a slow edge or a cold container. Without
// it, 100-page listings and sequential writes at 10 s each could outlast the edge:
// the customer saw a gateway error and a reload answered "already used".
export const NETLIFY_CALLBACK_BUDGET_MS = 60_000;
// The part of it applyNetlifyRecords may use, exchange through revoke. The rest is
// for the state lookup, the claim and the browser binding before it, and for the
// liveness check and the DNS verification after it (lib/netlify-flow.ts).
export const NETLIFY_APPLY_BUDGET_MS = 45_000;
// Inside the apply budget, the tail kept back from the exchange-to-write phase: the
// rollback of what was written (a re-read and one delete per record) and the revoke
// (REVOKE_BUDGET_MS). So a slow Netlify stops the writes early enough that both
// still run, the revoke always with its full budget.
const ROLLBACK_RESERVE_MS = 8_000;
// A request that cannot get at least this long is not sent at all: a POST cut off
// after 200 ms would be an ambiguous create the customer has to check by hand.
const MIN_REQUEST_MS = 1_000;

export interface NetlifyConfig {
  clientId: string;
  clientSecret: string;
  redirectUri: string;
}

const zState = z
  .string()
  .max(450)
  .regex(/^[A-Za-z0-9_-]{32}(?:~e(?:\.[A-Za-z0-9_-]+)?)?$/);
export const zNetlifyCallback = z.union([
  z.object({ state: zState, code: z.string().min(1).max(4096), error: z.never().optional() }),
  z.object({
    state: zState,
    error: z.string().regex(/^[a-z0-9_]{1,64}$/),
    code: z.never().optional(),
  }),
]);

/** No `scope`: Netlify has none. No RFC 7636 proof key either: Netlify's
 * authorize endpoint drops the challenge, and its token endpoint then refuses
 * the exchange with `invalid_grant` whenever the proof is sent (proven live
 * 2026-11-21: proof sent = 400, none = 200 for a code authorized WITH a
 * challenge). The code is bound to us by the client secret at the exchange, to
 * this session by the single-use, expiring `state`, and to the browser that
 * started the flow by the web layer's binding cookie (lib/netlify-flow.ts).
 * `check-netlify-proof-key-bans.sh` keeps the proof key out. The query is EXACTLY
 * these four keys (netlify.test.ts asserts the sorted key list). */
export function buildNetlifyAuthorizeUrl(config: NetlifyConfig, state: string): string {
  if (!config.clientId || !config.clientSecret) {
    throw new Error("Netlify: invalid OAuth configuration");
  }
  const url = new URL(NETLIFY_AUTHORIZE_URL);
  url.search = new URLSearchParams({
    client_id: config.clientId,
    redirect_uri: config.redirectUri,
    response_type: "code",
    state: zState.parse(state),
  }).toString();
  return url.toString();
}

type NetlifyStage =
  | "records"
  | "exchange"
  | "portfolio"
  | "ownership"
  | "read"
  | "conflict"
  | "write"
  | "rollback"
  | "revoke";
/** Only fixed stages and HTTP status escape the credential boundary. No response
 * body, transport exception, token, secret or cause is ever attached to this error. */
export class NetlifyError extends Error {
  readonly stage: NetlifyStage;
  readonly status: number | undefined;
  constructor(stage: NetlifyStage, status?: number) {
    super(`Netlify ${stage} failed${status === undefined ? "" : ` (HTTP ${status})`}`);
    this.stage = stage;
    this.status = status;
  }
}

/** The ASCII, lower-case form of a domain, or null when it is not one. */
function parseDomain(domain: string): string | null {
  const normalized = domainToASCII(domain.trim().replace(/\.$/, "")).toLowerCase();
  return normalized && /^[a-z0-9.-]+$/.test(normalized) ? normalized : null;
}

function normalizeDomain(domain: string): string {
  const normalized = parseDomain(domain);
  if (normalized === null) throw new NetlifyError("records");
  return normalized;
}

/** An existing record's full name, in the same ASCII (punycode) form as the
 * zone and our record bodies. Netlify returns full hostnames, possibly in
 * Unicode for an IDN zone; a bare relative label (or "@") is read relative to
 * the zone rather than guessed away. `zone` is already ASCII (parseDomain). */
function existingHostname(raw: string, zone: string): string | null {
  const trimmed = raw.trim().replace(/\.$/, "");
  if (trimmed === "" || trimmed === "@") return zone;
  // ASCII names stay as they are (domainToASCII would reject `*` wildcards or
  // read a numeric last label as an IPv4 address); only Unicode is converted,
  // and a name that will not convert refuses rather than guesses.
  const name = (/^[\x20-\x7e]*$/.test(trimmed) ? trimmed : domainToASCII(trimmed)).toLowerCase();
  if (name === "") return null;
  if (name === zone) return zone;
  const full = name.endsWith(`.${zone}`) ? name : `${name}.${zone}`;
  return /^(?:[a-z0-9_*-]+\.)*[a-z0-9_*-]+$/.test(full) ? full : null;
}

const TXT_STRING = /"((?:[^"\\]|\\["\\])*)"/g;
/** A TXT value as resolvers return it: surrounding quotes removed and split
 * strings ("a" "b") joined. Anything else carrying quotes or escapes is
 * ambiguous and comes back null. */
function existingTxtValue(raw: string): string | null {
  const value = raw.trim();
  if (!/["\\]/.test(value)) return value;
  if (!/^"(?:[^"\\]|\\["\\])*"(?:\s*"(?:[^"\\]|\\["\\])*")*$/.test(value)) return null;
  return [...value.matchAll(TXT_STRING)].map((m) => m[1]!.replace(/\\(["\\])/g, "$1")).join("");
}

/** Netlify's own address types: NETLIFY/NETLIFYv6 point a name at a Netlify
 * site and ALIAS flattens a target. They publish A/AAAA at the apex and act
 * like a CNAME below it, so they own the name's address. */
function isNetlifyAddressType(type: string): boolean {
  return type === "NETLIFY" || type === "NETLIFYV6" || type === "ALIAS";
}

interface NetlifyRecordBody {
  type: SessionRecord["type"];
  hostname: string;
  value: string;
  priority?: number;
  ttl?: number;
}

/** `hostname` is the FULL name inside the selected owned zone (Netlify's API
 * takes the full name, not a zone-relative label). TXT `value` is the raw value,
 * never quoted or escaped (DigitalOcean's lesson, proven there 2026-11-05: a
 * pre-quoted value publishes with literal quote characters). CNAME/MX targets
 * carry no trailing dot, the form Netlify's own UI and API return. A CNAME at
 * the zone apex is refused: Netlify, like DNS, allows none there.
 * Proven on prod 2026-11-21 (nf.mrneon.online): the raw TXT published as one
 * unquoted string and the dotless CNAME target as absolute. */
export function netlifyRecordBodies(
  domain: string,
  records: SessionRecord[],
  zone = apexOf(normalizeDomain(domain)),
): NetlifyRecordBody[] {
  const normalized = normalizeDomain(domain);
  const parsed = zRecords.min(1).safeParse(records);
  if (!parsed.success) throw new NetlifyError("records");
  return parsed.data.map((record) => {
    if (!tierCanWrite("netlify_oauth", record.type)) throw new NetlifyError("records");
    const fqdn = domainToASCII(fqdnFor(record.host, normalized)).toLowerCase();
    if (!fqdn || (fqdn !== zone && !fqdn.endsWith(`.${zone}`))) throw new NetlifyError("records");
    if (record.type === "CNAME" && fqdn === zone) throw new NetlifyError("records");
    // A name DNS cannot hold (a label over 63 octets, a name over 253) is
    // refused here, before any write, not by Netlify's 422 mid-batch (prod
    // 2026-11-21). Session creation refuses it too; this covers older rows.
    if (recordNameLengthProblem(record, normalized) !== null) throw new NetlifyError("records");
    if (
      requiresPriority(record.type) &&
      (record.priority === undefined || record.priority < 0 || record.priority > 65535)
    )
      throw new NetlifyError("records");
    const value =
      record.type === "CNAME" || record.type === "MX"
        ? record.value.replace(/\.$/, "")
        : record.value;
    return {
      type: record.type,
      hostname: fqdn,
      value,
      ...(record.priority === undefined ? {} : { priority: record.priority }),
      ...(record.ttl === undefined ? {} : { ttl: record.ttl }),
    };
  });
}

const zToken = z.object({
  access_token: z.string().min(1),
  refresh_token: z.string().min(1).optional(),
  // Netlify also returns token_type, scope and created_at. Deliberately
  // discarded: the bearer-bound zone list is our ownership proof.
});
const zZone = z.object({ id: z.string().min(1), name: z.string() });
const zRecord = z.object({
  id: z.string().min(1),
  hostname: z.string(),
  type: z.string(),
  value: z.string(),
  priority: z.number().int().nullable().optional(),
  ttl: z.number().int().nullable().optional(),
});

/** Ownership is the longest label-boundary suffix, including delegated zones
 * (Netlify lets a subdomain such as nf.customer.com be its own zone). */
export function netlifyOwnedZone(
  domain: string,
  rows: unknown[],
): { id: string; name: string } | null {
  const normalized = normalizeDomain(domain);
  let best: { id: string; name: string } | null = null;
  for (const row of rows) {
    const parsed = zZone.safeParse(row);
    const name = parsed.success ? parseDomain(parsed.data.name) : null;
    if (
      parsed.success &&
      name !== null &&
      (normalized === name || normalized.endsWith(`.${name}`)) &&
      (best === null || name.length > best.name.length)
    )
      best = { id: parsed.data.id, name };
  }
  return best;
}

function issuedCredentials(body: unknown): string[] {
  if (typeof body !== "object" || body === null) return [];
  const { access_token: access, refresh_token: refresh } = body as Record<string, unknown>;
  return [
    ...new Set([refresh, access].filter((v): v is string => typeof v === "string" && v.length > 0)),
  ];
}

/** True when Netlify's Link header names a next page. Only its presence is
 * read: the bearer never follows a provider-supplied URL. */
function hasNextPage(response: Response): boolean {
  return /<[^>]*>\s*;\s*rel="?next"?/i.test(response.headers.get("link") ?? "");
}

/** HTTP errors carry only fixed stages and statuses. Never expose a body,
 * arbitrary transport exception, credential or cause outside this module. */
/** The request timeout left before `deadline`, capped at REQUEST_TIMEOUT_MS; `null`
 * when less than MIN_REQUEST_MS is left (the request must not be sent). */
function timeoutBefore(deadline: number): number | null {
  const remaining = deadline - Date.now();
  return remaining < MIN_REQUEST_MS ? null : Math.min(REQUEST_TIMEOUT_MS, remaining);
}

async function request(
  fetcher: typeof fetch,
  stage: NetlifyStage,
  url: string,
  init: RequestInit,
  deadline: number,
): Promise<Response> {
  // Out of budget: nothing is sent, so nothing can have landed.
  const timeoutMs = timeoutBefore(deadline);
  if (timeoutMs === null) throw new NetlifyError(stage);
  try {
    const response = await fetcher(url, {
      ...init,
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!response.ok) throw new NetlifyError(stage, response.status);
    return response;
  } catch (error) {
    if (error instanceof NetlifyError) throw error;
    throw new NetlifyError(stage);
  }
}
async function json(stage: NetlifyStage, response: Response): Promise<unknown> {
  try {
    return await response.json();
  } catch {
    throw new NetlifyError(stage);
  }
}

/** Every page of an array listing, at URLs we build ourselves. Bounded
 * pagination fails closed and never yields a partial view. */
async function listAll(
  fetcher: typeof fetch,
  stage: "portfolio" | "read",
  baseUrl: string,
  headers: Record<string, string>,
  deadline: number,
): Promise<unknown[]> {
  const rows: unknown[] = [];
  for (let page = 1; ; page++) {
    if (page > 100) throw new NetlifyError(stage);
    const response = await request(
      fetcher,
      stage,
      `${baseUrl}?per_page=${NETLIFY_PAGE_SIZE}&page=${page}`,
      { headers },
      deadline,
    );
    const parsed = z.array(z.unknown()).safeParse(await json(stage, response));
    if (!parsed.success) throw new NetlifyError(stage);
    rows.push(...parsed.data);
    if (!hasNextPage(response)) return rows;
  }
}

/** What became of the records this request created when a later step failed.
 * `none`: nothing to undo (no create landed, or every step succeeded).
 * `complete`: every record this request created is gone again.
 * `incomplete`: at least one may remain (an ambiguous create, a record changed
 * since we wrote it, or a delete or re-read that failed); the web layer reports
 * it and tells the customer to check the zone. */
export type NetlifyRollback = "none" | "complete" | "incomplete";

export type NetlifyApplyOutcome = {
  revokeFailure: NetlifyError | null;
  rollback: NetlifyRollback;
  /** Indices into the requested `records` whose create was AMBIGUOUS (a 5xx, a
   * transport error or timeout, or a 2xx without a readable id) when a later
   * step failed. Such a create may have landed, may land later (a timed-out
   * POST can still commit), or the customer may have added the same record
   * meanwhile: nothing proves which row is ours, so the rollback never deletes
   * one and the customer is asked to check exactly these records
   * (T-20432 r3). Empty unless `rollback` is `incomplete`. */
  uncheckedRecords: number[];
  /** The exchange was SENT but gave back no credential this request could
   * revoke: the transport failed or timed out (the deadline's abort included),
   * Netlify answered 5xx, or a 2xx body was unreadable or carried no token.
   * Netlify may still have issued the full-account grant, so whether one remains
   * is unknown; the web layer treats this exactly like a failed revoke (the
   * credential-free cleanup status and steps). A 4xx/429 refusal, or an exchange
   * never sent, issued nothing and leaves this false. */
  grantUnknown: boolean;
} & ({ ok: true } | { ok: false; error: Error });

/** Test seam for the revoke backoff; production waits for real. `deadline`
 * (epoch ms) ends the whole apply, exchange through revoke; it defaults to
 * NETLIFY_APPLY_BUDGET_MS from the call. */
export interface NetlifyApplyTiming {
  sleep?: (ms: number) => Promise<void>;
  deadline?: number;
}

const zCreated = z.object({ id: z.string().min(1) });

interface ExistingRecord {
  id: string;
  hostname: string;
  type: string;
  value: string;
  priority?: number | null;
}

interface PlannedWrite {
  body: NetlifyRecordBody;
  record: SessionRecord;
  /** The record's index in the requested list, for `uncheckedRecords`. */
  index: number;
}

/** True when a zone row is exactly the record this request asked Netlify to
 * create: same full name, type, value (the shared equivalence rules) and MX
 * priority. Used to confirm a record Netlify returned the id of is still
 * unchanged before the rollback deletes it. */
function isPlannedRecord(row: ExistingRecord, write: PlannedWrite): boolean {
  return (
    row.hostname === write.body.hostname &&
    row.type === write.body.type &&
    recordValueMatches(write.record.type, write.record.value, row.value, {
      expectedPriority: write.record.priority,
      actualPriority: row.priority ?? undefined,
    })
  );
}

function retryableRevoke(error: NetlifyError): boolean {
  return error.status === undefined || error.status === 429 || error.status >= 500;
}

/** One request owns the entire credential lifetime. All pages and all requested
 * records are checked before the first write. No PUTs, no refresh, no storage,
 * no telemetry. A failure after a create rolls back what this request created
 * (by id, only while unchanged). Every issued credential gets bounded revoke
 * retries before returning. */
export async function applyNetlifyRecords(
  input: {
    config: NetlifyConfig;
    code: string;
    domain: string;
    records: SessionRecord[];
    expiresAt: Date;
  },
  fetcher: typeof fetch = fetch,
  timing: NetlifyApplyTiming = {},
): Promise<NetlifyApplyOutcome> {
  const sleep = timing.sleep ?? ((ms: number) => wait(ms));
  // The phases share one deadline, latest first: the revoke may run to its end,
  // the rollback must leave the revoke its whole REVOKE_BUDGET_MS, and the
  // exchange-to-write phase must leave the rollback ROLLBACK_RESERVE_MS too. A
  // phase out of time stops (no request sent) and the next one runs.
  const deadline = timing.deadline ?? Date.now() + NETLIFY_APPLY_BUDGET_MS;
  const rollbackDeadline = deadline - REVOKE_BUDGET_MS;
  const operateDeadline = rollbackDeadline - ROLLBACK_RESERVE_MS;
  let credentials: string[] = [];
  let rollback: NetlifyRollback = "none";
  let uncheckedRecords: number[] = [];
  let exchangeSent = false;
  let grantUnknown = false;
  async function operate(): Promise<void> {
    let exchanged: unknown;
    try {
      exchanged = await json(
        "exchange",
        await request(
          // request() calls the fetcher only when the exchange fits the deadline.
          (url, init) => {
            exchangeSent = true;
            return fetcher(url, init);
          },
          "exchange",
          NETLIFY_TOKEN_URL,
          {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            // EXACTLY these five keys (netlify.test.ts asserts the sorted list).
            body: new URLSearchParams({
              grant_type: "authorization_code",
              client_id: input.config.clientId,
              client_secret: input.config.clientSecret,
              redirect_uri: input.config.redirectUri,
              code: input.code,
            }).toString(),
          },
          operateDeadline,
        ),
      );
    } catch (error) {
      // Sent, and no refusal Netlify itself answered (a 4xx or 429 issues no
      // grant): the transport failed, the deadline cut it off, a 5xx, or an
      // unreadable 2xx. A grant may exist that nothing here can revoke.
      const status = error instanceof NetlifyError ? error.status : undefined;
      if (exchangeSent && (status === undefined || status >= 500)) grantUnknown = true;
      throw error;
    }
    credentials = issuedCredentials(exchanged);
    // A 2xx that carried no credential at all: the same unknown.
    if (credentials.length === 0) grantUnknown = true;
    const token = zToken.safeParse(exchanged);
    if (!token.success) throw new NetlifyError("exchange");
    const headers = {
      Authorization: `Bearer ${token.data.access_token}`,
      "Content-Type": "application/json",
    };
    const zone = netlifyOwnedZone(
      input.domain,
      await listAll(
        fetcher,
        "portfolio",
        `${NETLIFY_API_BASE}/dns_zones`,
        headers,
        operateDeadline,
      ),
    );
    if (zone === null) throw new NetlifyError("ownership");
    const desired = netlifyRecordBodies(input.domain, input.records, zone.name);
    const recordsUrl = `${NETLIFY_API_BASE}/dns_zones/${encodeURIComponent(zone.id)}/dns_records`;
    const readRecords = async (until: number): Promise<ExistingRecord[]> =>
      (await listAll(fetcher, "read", recordsUrl, headers, until)).map((row) => {
        const record = zRecord.safeParse(row);
        if (!record.success) throw new NetlifyError("read");
        const hostname = existingHostname(record.data.hostname, zone.name);
        const type = record.data.type.trim().toUpperCase();
        const value =
          type === "TXT" ? existingTxtValue(record.data.value) : record.data.value.trim();
        if (hostname === null || value === null || !/^[A-Z0-9]+$/.test(type))
          throw new NetlifyError("conflict");
        return { ...record.data, hostname, type, value };
      });
    const existing = await readRecords(operateDeadline);
    if (
      hasAddressRecordConflict(
        desired.map((body) => ({ name: body.hostname, type: body.type, value: body.value })),
        existing.map((row) => ({ name: row.hostname, type: row.type, value: row.value })),
      )
    )
      throw new NetlifyError("conflict");
    // Validate the entire requested batch before any write, including names
    // absent from the snapshot. Identical requests are harmless duplicates.
    for (const [index, body] of desired.entries()) {
      for (const [otherIndex, other] of desired.slice(0, index).entries()) {
        if (body.hostname !== other.hostname) continue;
        if (body.type === "CNAME" || other.type === "CNAME") {
          if (
            body.type !== other.type ||
            !recordValueMatches(
              body.type,
              input.records[index]!.value,
              input.records[otherIndex]!.value,
            )
          )
            throw new NetlifyError("conflict");
        }
        const policy = body.type === "TXT" ? emailPolicyKindOf(input.records[index]!.value) : null;
        if (
          policy !== null &&
          other.type === "TXT" &&
          emailPolicyKindOf(input.records[otherIndex]!.value) === policy &&
          input.records[index]!.value !== input.records[otherIndex]!.value
        )
          throw new NetlifyError("conflict");
      }
    }
    // A delegation (NS) at the requested name, or at any ancestor strictly
    // below the zone apex, hands that name to other nameservers: a record we
    // added here would never resolve and would sit in this zone as junk. The
    // apex's own NS rows are the zone's, never a delegation.
    for (const body of desired) {
      for (const row of existing) {
        if (
          row.type === "NS" &&
          row.hostname !== zone.name &&
          (body.hostname === row.hostname || body.hostname.endsWith(`.${row.hostname}`))
        )
          throw new NetlifyError("conflict");
      }
    }
    const writes: PlannedWrite[] = [];
    for (const [index, body] of desired.entries()) {
      const record = input.records[index]!;
      const matches = (value: string, priority?: number | null) =>
        recordValueMatches(record.type, record.value, value, {
          expectedPriority: record.priority,
          actualPriority: priority ?? undefined,
        });
      const policy = record.type === "TXT" ? emailPolicyKindOf(record.value) : null;
      let present = false;
      for (const row of existing) {
        if (row.hostname !== body.hostname) continue;
        if (row.type !== body.type) {
          if (row.type === "CNAME" || body.type === "CNAME") throw new NetlifyError("conflict");
          // A site record owns the address: never add A/AAAA beside it, and
          // below the apex (where it acts like a CNAME) never add anything.
          if (
            isNetlifyAddressType(row.type) &&
            (body.type === "A" || body.type === "AAAA" || body.hostname !== zone.name)
          )
            throw new NetlifyError("conflict");
          continue;
        }
        const same = matches(row.value, row.priority);
        present ||= same;
        // An existing member can satisfy any requested value in this RRset.
        // Values outside that set still follow the shared conflict policy.
        const requested = desired.some((candidate, candidateIndex) => {
          if (candidate.hostname !== body.hostname || candidate.type !== body.type) return false;
          const expected = input.records[candidateIndex]!;
          return recordValueMatches(expected.type, expected.value, row.value, {
            expectedPriority: expected.priority,
            actualPriority: row.priority ?? undefined,
          });
        });
        if (
          !requested &&
          (!allowsCoexistingValues(body.type) ||
            (policy !== null && emailPolicyKindOf(row.value) === policy))
        )
          throw new NetlifyError("conflict");
      }
      if (
        !present &&
        !writes.some(
          ({ body: write }) =>
            write.hostname === body.hostname &&
            write.type === body.type &&
            write.value === body.value &&
            write.priority === body.priority,
        )
      ) {
        writes.push({ body, record, index });
      }
    }

    // Every create is tracked so a later failure can undo exactly what THIS
    // request added. `created`: the ids Netlify returned in a 2xx body for our
    // creates, the ONLY records the rollback may delete. `unsettled`: creates
    // that may or may not have landed (a 5xx, a transport error or timeout, or
    // a 2xx without a readable id); never deleted, reported back as
    // `uncheckedRecords` instead. A 4xx or 429 is Netlify refusing that create,
    // so nothing landed for it.
    const created: Array<PlannedWrite & { id: string }> = [];
    const unsettled: PlannedWrite[] = [];
    try {
      for (const write of writes) {
        if (input.expiresAt.getTime() <= Date.now()) throw new NetlifyError("write");
        // Out of budget before this create: it is never sent, so it is not
        // ambiguous; the ones already sent are rolled back below as usual.
        if (timeoutBefore(operateDeadline) === null) throw new NetlifyError("write");
        let response: Response;
        try {
          response = await request(
            fetcher,
            "write",
            recordsUrl,
            { method: "POST", headers, body: JSON.stringify(write.body) },
            operateDeadline,
          );
        } catch (error) {
          const status = error instanceof NetlifyError ? error.status : undefined;
          if (status === undefined || status >= 500) unsettled.push(write);
          throw error;
        }
        let returned: unknown = null;
        try {
          returned = await response.json();
        } catch {
          // A 2xx without a readable body: the record landed, its id is unknown.
        }
        const parsed = zCreated.safeParse(returned);
        if (parsed.success) created.push({ ...write, id: parsed.data.id });
        else unsettled.push(write);
      }
    } catch (error) {
      if (unsettled.length > 0) {
        uncheckedRecords = unsettled.map((write) => write.index).sort((a, b) => a - b);
      }
      if (created.length > 0 || unsettled.length > 0) {
        rollback = await undoCreates(readRecords, created, unsettled, recordsUrl, headers);
      }
      throw error;
    }
  }

  /** The rollback. Deletes, by the id Netlify returned in its 2xx response,
   * each record this request created that a fresh re-read shows still exactly
   * what we wrote. An ambiguous create is NEVER deleted and never counts as
   * settled, whatever the re-read shows (T-20432 r3): a matching new row may
   * be the customer's own (added meanwhile), and no matching row proves
   * nothing (a timed-out POST can commit after the read). So any ambiguous
   * create makes the rollback `incomplete`, and the web layer names it to the
   * customer as a record to check. A record changed since we wrote it is never
   * deleted either. */
  async function undoCreates(
    readRecords: (until: number) => Promise<ExistingRecord[]>,
    created: Array<PlannedWrite & { id: string }>,
    unsettled: PlannedWrite[],
    recordsUrl: string,
    headers: Record<string, string>,
  ): Promise<"complete" | "incomplete"> {
    let complete = unsettled.length === 0;
    if (created.length === 0) return complete ? "complete" : "incomplete";
    let current: ExistingRecord[];
    try {
      current = await readRecords(rollbackDeadline);
    } catch {
      return "incomplete";
    }
    for (const mine of [...created].reverse()) {
      const row = current.find((candidate) => candidate.id === mine.id);
      if (row === undefined) continue;
      if (!isPlannedRecord(row, mine)) {
        complete = false;
        continue;
      }
      try {
        await request(
          fetcher,
          "rollback",
          `${recordsUrl}/${encodeURIComponent(mine.id)}`,
          { method: "DELETE", headers },
          rollbackDeadline,
        );
      } catch (error) {
        // Already gone between the re-read and the delete is the goal reached.
        if (!(error instanceof NetlifyError && error.status === 404)) complete = false;
      }
    }
    return complete ? "complete" : "incomplete";
  }

  let settled: { ok: true } | { ok: false; error: Error };
  try {
    await operate();
    settled = { ok: true };
  } catch (error) {
    settled = {
      ok: false,
      error: error instanceof NetlifyError ? error : new NetlifyError("write"),
    };
  }
  let revokeFailure: NetlifyError | null = null;
  // RFC 7009 revoke with our client credentials, refresh grant first. Even a
  // malformed exchange gets revocation attempts for whatever it issued.
  // The endpoint is undocumented; proven 2026-11-21: 200 for our own token,
  // which then answers 401 (and its refresh token invalid_grant), and the prod
  // connect left nothing under the account's Authorized applications.
  // Transport errors, timeouts, 429 and 5xx are retried with backoff, within
  // REVOKE_ATTEMPTS per credential and REVOKE_BUDGET_MS for all of them; any
  // other refusal is final. The web layer persists a credential-free "cleanup
  // unconfirmed" status and tells the customer how to revoke by hand.
  // Inside the apply deadline (the earlier phases left it REVOKE_BUDGET_MS), but
  // never less than one full attempt: a full-account grant left behind is the
  // worst outcome of this flow, worth up to REQUEST_TIMEOUT_MS of the edge margin
  // on the one path where the deadline is already gone (a stalled event loop).
  const revokeStart = Date.now();
  const revokeDeadline = Math.min(
    revokeStart + REVOKE_BUDGET_MS,
    Math.max(deadline, revokeStart + REQUEST_TIMEOUT_MS),
  );
  for (const credential of credentials) {
    let failure: NetlifyError | null = new NetlifyError("revoke");
    for (let attempt = 0; attempt < REVOKE_ATTEMPTS; attempt++) {
      if (attempt > 0) {
        const pause = REVOKE_BACKOFF_MS[attempt - 1] ?? REVOKE_BACKOFF_MS[1];
        if (revokeDeadline - Date.now() <= pause) break;
        await sleep(pause);
      }
      if (timeoutBefore(revokeDeadline) === null) break;
      try {
        await request(
          fetcher,
          "revoke",
          NETLIFY_REVOKE_URL,
          {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({
              token: credential,
              client_id: input.config.clientId,
              client_secret: input.config.clientSecret,
            }).toString(),
          },
          revokeDeadline,
        );
        failure = null;
        break;
      } catch (error) {
        failure = error instanceof NetlifyError ? error : new NetlifyError("revoke");
        if (!retryableRevoke(failure)) break;
      }
    }
    revokeFailure ??= failure;
  }
  return { ...settled, revokeFailure, rollback, uncheckedRecords, grantUnknown };
}
