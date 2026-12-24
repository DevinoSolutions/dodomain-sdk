// Infomaniak DNS REST API (developer.infomaniak.com/docs/api), read on
// 2026-12-12. Base server: https://api.infomaniak.com, authenticated by
// `Authorization: Bearer <API token>`. The end user creates the token in
// Infomaniak's Manager with the `dns:write` scope, pastes it into the hosted
// connect page, and this module uses it for ONE request (T-26867).
//
// The credential boundary: the token enters `applyInfomaniakRecords` and leaves
// only as the Authorization header to api.infomaniak.com. It is never returned,
// never put on an error (InfomaniakError carries a fixed stage and an HTTP
// status, nothing else, and never a cause), and never written anywhere: this
// file may not import persistence, logging or telemetry
// (scripts/check-infomaniak-bans.sh).
//
// The no-clobber write: Infomaniak keys records one by one (`id`), and this
// module only ever CREATES one (`POST /2/zones/{zone}/records`). It never sends
// a PUT (`PUT /2/zones/{zone}/records/{record_id}` rewrites a customer's record)
// and never a DELETE, so a record already in the zone keeps its value and TTL.
// `dns_record_already_exists` is read as success only when a fresh read shows
// our exact value; any other answer is a conflict the customer sees.
import { domainToASCII } from "node:url";

import { apexOf } from "./apex.ts";
import { emailPolicyKindOf } from "./email-records.ts";
import {
  allowsCoexistingValues,
  hasAddressRecordConflict,
  isInfomaniakWritable,
  recordAnswerMatches,
  requiresPriority,
  writtenTtl,
} from "./record-capabilities.ts";
import { fqdnFor, zoneRelativeName, zRecords, type SessionRecord } from "./records.ts";
import { z } from "./zod-runtime.ts";

/** The ONE host a pasted Infomaniak token is ever sent to. Hard-coded, never
 * configurable: no deployment setting can point a customer's token elsewhere,
 * and every request URL is checked against it before it is sent. */
export const INFOMANIAK_API_ORIGIN = "https://api.infomaniak.com";

/** The pasted credential, as the apply route receives it. Shape only: whether
 * Infomaniak accepts it is decided by Infomaniak. */
export interface InfomaniakCredentials {
  token: string;
}

// The record write's TTL bounds live in record-capabilities.ts TIER_TTL_RULES,
// so the record approval shows the TTL this writer sends (writtenTtl).
// GET /2/zones/{zone}/records may page its answer (`page`, `per_page`, and a
// `pages` count on the envelope); a zone we cannot read whole is refused.
const INFOMANIAK_PAGE_SIZE = 100;
const INFOMANIAK_MAX_PAGES = 20;
const REQUEST_TIMEOUT_MS = 10_000;
// Every `target` this module sends is printable ASCII.
// TODO(scope): T-26867: the reference (read 2026-12-14) states no maximum for
// `target`; 4096 is a conservative bound, not a published one.
const TARGET_VALUE = /^[\x20-\x7E]{1,4096}$/;
// The create body's `ttl` is `required: true` (min 60, max 86400) in the
// reference (developer.infomaniak.com/docs/api/post/2/zones/{zone}/records,
// read 2026-12-14), whose own example sends 3600. A record with no requested
// TTL is therefore created with the example's 3600, never without one: that
// value is TIER_TTL_RULES.infomaniak_api_key.unrequested, which writtenTtl
// returns, so the approval panel names the same number this writer sends.

/** Infomaniak error codes this module reads (the `error.code` of an
 * `{ result: "error", error: { code, ... } }` body). Any other code falls back
 * to the HTTP status. */
const CODE_NOT_AUTHORIZED = "not_authorized";
const CODE_ALREADY_EXISTS = "dns_record_already_exists";
const CODE_MUTUAL_EXCLUSION = "dns_record_mutual_exclusion";

/**
 * Where an Infomaniak apply stopped. The same stages as the Spaceship connect:
 *
 * - `records`      the session's records cannot be written through this API.
 * - `credentials`  Infomaniak answered 401, or the `not_authorized` error code.
 * - `scope`        Infomaniak answered 403: the token lacks `dns:write`, or the
 *                  zone belongs to an account the token does not reach.
 * - `ownership`    the zone is not one this token reaches (404 on the zone read).
 * - `rate_limited` Infomaniak answered 429.
 * - `read`         a read failed in transit or with a server error. Nothing was written.
 * - `unreadable`   the zone answered, but not in a shape we can read with confidence.
 * - `conflict`     existing records would be changed or contradicted, or
 *                  Infomaniak refused a create as `dns_record_mutual_exclusion`
 *                  or as `dns_record_already_exists` with a different value.
 * - `expired`      the session expired before the first write was sent.
 * - `write`        a write failed in transit, with a server error, or after an
 *                  earlier write had landed. The zone may have been partly updated.
 */
export type InfomaniakStage =
  | "records"
  | "credentials"
  | "scope"
  | "ownership"
  | "rate_limited"
  | "read"
  | "unreadable"
  | "conflict"
  | "expired"
  | "write";

/** Only a fixed stage and an HTTP status cross the credential boundary. No
 * response body, transport exception, header, credential or cause is ever
 * attached to this error. */
export class InfomaniakError extends Error {
  readonly stage: InfomaniakStage;
  readonly status: number | undefined;
  constructor(stage: InfomaniakStage, status?: number) {
    super(`Infomaniak ${stage} failed${status === undefined ? "" : ` (HTTP ${status})`}`);
    this.name = "InfomaniakError";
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
  if (normalized === null) throw new InfomaniakError("records");
  return normalized;
}

/** writtenTtl never returns null for this tier (its rule carries `unrequested`);
 * a null here means that rule lost it, which must fail loudly, never send a
 * body the API refuses. */
function requiredTtl(written: number | null): number {
  if (written === null)
    throw new Error("infomaniak: TIER_TTL_RULES.infomaniak_api_key lost its unrequested TTL");
  return written;
}

/** One record a write creates: `source` relative to the zone ("." for the
 * apex), the record type, the `target` (MX as "<priority> <exchange>", the
 * priority inline), and the TTL (the requested one, clamped, else the
 * documented example's 3600: the API requires one). */
export interface InfomaniakRecordBody {
  source: string;
  type: string;
  target: string;
  ttl: number;
}

/**
 * The bodies a write sends for these session records, one per record, named
 * relative to `zone`. Every record is composed against the SESSION domain
 * before it is made relative to the zone, exactly as verification composes
 * it. A TTL outside the tier's window is moved to the nearest bound (the
 * Spaceship rule): verification compares values, never TTLs. Duplicate
 * requests (same source, type and target) collapse to one body.
 *
 * The documented part (body keys `source`/`type`/`target`/`ttl`, "." for the
 * apex source, the writable type enum, `ttl` required in 60..86400) is pinned
 * by test/infomaniak-contract.test.ts against the reference
 * (developer.infomaniak.com/docs/api/post/2/zones/{zone}/records, read
 * 2026-12-14).
 *
 * TODO(scope): T-26867: the reference's example values are placeholders (its
 * MX example sends the target "1.2.3.4"), so the spelling of CNAME, MX and TXT
 * `target` is not settled by it. CNAME and MX targets go without a trailing dot
 * (MX with the priority inline) and TXT unquoted (the field is the record
 * value, not a master-file line). A live create against a real Infomaniak
 * zone confirms it; until then a wrong spelling cannot pass silently: the flow
 * verifies every record against the authoritative nameservers and a mismatch
 * reaches Sentry tagged provider=infomaniak stage=verify (RUNBOOK.md 5.1).
 */
export function infomaniakRecordBodies(
  domain: string,
  records: SessionRecord[],
  zone = apexOf(normalizeDomain(domain)),
): InfomaniakRecordBody[] {
  const normalized = normalizeDomain(domain);
  const parsed = zRecords.min(1).safeParse(records);
  if (!parsed.success) throw new InfomaniakError("records");
  const bodies: InfomaniakRecordBody[] = [];
  for (const record of parsed.data) {
    if (!isInfomaniakWritable(record.type)) throw new InfomaniakError("records");
    const fqdn = domainToASCII(fqdnFor(record.host, normalized)).toLowerCase();
    if (!fqdn || (fqdn !== zone && !fqdn.endsWith(`.${zone}`)))
      throw new InfomaniakError("records");
    if (record.ttl !== undefined && record.ttl <= 0) throw new InfomaniakError("records");
    const relative = zoneRelativeName(fqdn, zone);
    const source = relative === "@" ? "." : relative;
    const written = writtenTtl("infomaniak_api_key", record.ttl);
    const value = record.value.trim();
    if (!value) throw new InfomaniakError("records");
    let target: string;
    if (requiresPriority(record.type)) {
      if (record.priority === undefined || record.priority < 0 || record.priority > 65535)
        throw new InfomaniakError("records");
      target = `${record.priority} ${value.replace(/\.$/, "")}`;
    } else if (record.type === "CNAME") {
      target = value.replace(/\.$/, "");
    } else if (record.type === "TXT") {
      // TXT goes as the session holds it (case and spacing are the token).
      target = record.value;
    } else {
      target = value;
    }
    if (!TARGET_VALUE.test(target)) throw new InfomaniakError("records");
    const body: InfomaniakRecordBody = {
      source,
      type: record.type,
      target,
      ttl: requiredTtl(written),
    };
    if (
      !bodies.some(
        (seen) => seen.source === source && seen.type === record.type && seen.target === target,
      )
    )
      bodies.push(body);
  }
  return bodies;
}

// GET /2/zones/{zone}/records 200 body: `{ result: "success", data: [...] }`,
// each record `{ id, source, type, target, ttl, ... }`; `pages` when paged.
const zZonePage = z.object({
  result: z.literal("success"),
  data: z.array(z.unknown()),
  pages: z.number().int().positive().optional(),
});
const zExistingRecord = z.object({
  source: z.string(),
  type: z.string(),
  target: z.string(),
});
// Any non-2xx body: `{ result: "error", error: { code: "<code>", ... } }`.
const zErrorBody = z.object({ error: z.object({ code: z.string() }) });

export interface InfomaniakExistingRecord {
  /** Zone-relative, lower-case, "@" for the apex: the form the conflict guard compares. */
  name: string;
  type: string;
  /** The value in resolver-answer form ("10 mx.example.com" for MX, TXT
   * unquoted), or null for a type whose value we never compare (it can only
   * ever conflict by type). */
  answer: string | null;
}

/** A zone record name in the form our own record names take, or null when it
 * cannot be read with confidence. */
function existingName(raw: string, zone: string): string | null {
  const name = raw.trim().toLowerCase().replace(/\.$/, "");
  if (name === "" || name === "@" || name === zone) return "@";
  const relative = name.endsWith(`.${zone}`) ? name.slice(0, -(zone.length + 1)) : name;
  return /^(?:[a-z0-9_*-]+\.)*[a-z0-9_*-]+$/.test(relative) ? relative : null;
}

/** A TXT value as stored: either one or more quoted <character-string>s
 * (joined, escapes undone), or a bare string taken as is. Null when a quoted
 * form does not parse. */
export function readInfomaniakTxtValue(raw: string): string | null {
  const text = raw.trim();
  if (!text.startsWith('"')) return text.length > 0 ? text : null;
  let out = "";
  let i = 0;
  while (i < text.length) {
    if (text[i] !== '"') return null;
    i++;
    let closed = false;
    while (i < text.length) {
      const c = text[i]!;
      if (c === "\\") {
        if (i + 1 >= text.length) return null;
        out += text[i + 1]!;
        i += 2;
        continue;
      }
      i++;
      if (c === '"') {
        closed = true;
        break;
      }
      out += c;
    }
    if (!closed) return null;
    while (text[i] === " ") i++;
  }
  return out;
}

// The zone GET's documented envelope and record keys (`result`, `data[]` of
// `{ id, source, type, ttl, target, updated_at }`, `total`/`page`/`pages`/
// `items_per_page`; reference read 2026-12-14) are pinned by
// test/infomaniak-contract.test.ts. The reference does not show a real apex,
// MX or TXT record, so the apex spelling ("." or "@"), trailing dots and TXT
// quoting are normalized every plausible way, and a name or value that still
// cannot be read refuses the apply ("unreadable", then guided setup) instead of
// guessing (the write side is the open item on the record bodies).
function normalizeExisting(item: unknown, zone: string): InfomaniakExistingRecord {
  const base = zExistingRecord.safeParse(item);
  if (!base.success) throw new InfomaniakError("unreadable");
  const source = base.data.source.trim();
  const name = source === "." ? "@" : existingName(source, zone);
  const type = base.data.type.trim().toUpperCase();
  if (name === null || !/^[A-Z0-9]+$/.test(type)) throw new InfomaniakError("unreadable");
  const raw = base.data.target;
  if (type === "A" || type === "AAAA") {
    const answer = raw.trim();
    if (!answer) throw new InfomaniakError("unreadable");
    return { name, type, answer };
  }
  if (type === "CNAME") {
    const answer = raw.trim().replace(/\.$/, "");
    if (!answer) throw new InfomaniakError("unreadable");
    return { name, type, answer };
  }
  if (type === "TXT") {
    const answer = readInfomaniakTxtValue(raw);
    if (answer === null) throw new InfomaniakError("unreadable");
    return { name, type, answer };
  }
  if (type === "MX") {
    const match = /^(\d{1,5})\s+(\S+)$/.exec(raw.trim());
    if (!match) throw new InfomaniakError("unreadable");
    return { name, type, answer: `${match[1]} ${match[2]!.replace(/\.$/, "")}` };
  }
  return { name, type, answer: null };
}

/** Every record a zone GET returned, in the form the conflict guard compares.
 * Throws `unreadable` on the first record it cannot read with confidence. */
export function normalizeInfomaniakZone(
  records: readonly unknown[],
  zone: string,
): InfomaniakExistingRecord[] {
  return records.map((record) => normalizeExisting(record, zone));
}

/** The status-to-stage reading shared by every call. A status outside the
 * credential/scope/rate classes falls to the call's own failure stage. */
function stageForStatus(status: number, otherwise: InfomaniakStage): InfomaniakStage {
  if (status === 401) return "credentials";
  if (status === 403) return "scope";
  if (status === 429) return "rate_limited";
  return otherwise;
}

const exclusive = (type: string) => type === "CNAME";

function relativeNameOf(record: SessionRecord, domain: string, zone: string): string {
  return zoneRelativeName(domainToASCII(fqdnFor(record.host, domain)).toLowerCase(), zone);
}

/** Which session records still need writing, or (by throwing a `conflict`)
 * whether writing any of them would change or contradict what the zone already
 * holds. The Spaceship rules, unchanged (planSpaceshipWrite): records already
 * present are skipped, a CNAME never shares a name with another type,
 * A/AAAA/MX never gain a second value beside a different one, and TXT
 * coexists unless it is a second, different email policy of one kind (a
 * second SPF is refused, never merged or replaced). */
export function planInfomaniakWrite(
  domain: string,
  records: SessionRecord[],
  zone: string,
  existing: ReadonlyArray<InfomaniakExistingRecord>,
): SessionRecord[] {
  const normalized = normalizeDomain(domain);
  const toWrite: SessionRecord[] = [];
  if (
    hasAddressRecordConflict(
      records.map((record) => ({
        name: relativeNameOf(record, normalized, zone),
        type: record.type,
        value: record.value,
      })),
      existing.map((record) => ({ ...record, value: record.answer })),
    )
  )
    throw new InfomaniakError("conflict");
  for (const record of records) {
    const name = relativeNameOf(record, normalized, zone);
    const policy = record.type === "TXT" ? emailPolicyKindOf(record.value) : null;
    let alreadyPresent = false;
    for (const row of existing) {
      if (row.name !== name) continue;
      if (row.type !== record.type) {
        if (exclusive(row.type) || exclusive(record.type)) throw new InfomaniakError("conflict");
        continue;
      }
      if (row.answer === null) throw new InfomaniakError("conflict");
      if (recordAnswerMatches(record.type, record.value, row.answer, record.priority)) {
        alreadyPresent = true;
        continue;
      }
      if (!allowsCoexistingValues(record.type)) throw new InfomaniakError("conflict");
      if (policy !== null && emailPolicyKindOf(row.answer) === policy)
        throw new InfomaniakError("conflict");
    }
    if (!alreadyPresent) toWrite.push(record);
  }
  return toWrite;
}

/** What the apply did: how many records it created (0 when every record was
 * already present), or the fixed-stage error it stopped on. Never throws. */
export type InfomaniakApplyOutcome =
  { ok: true; written: number } | { ok: false; error: InfomaniakError };

/**
 * Read the zone, refuse a conflict, then create only the missing records
 * without touching any record already there.
 *
 * Endpoints (developer.infomaniak.com/docs/api, 2026-12-14):
 *   - GET  /2/zones/{zone}/records   the zone's records; 404 for a zone the
 *     token does not reach.
 *   - POST /2/zones/{zone}/records   create one record, body `{ source, type,
 *     target, ttl }` (`ttl` is required). `dns_record_already_exists` and
 *     `dns_record_mutual_exclusion` are its refusals.
 * PUT /2/zones/{zone}/records/{record_id} (an update) and DELETE are never called.
 *
 * The zone is the registrable domain (apexOf), and a subdomain session's
 * records are named relative to it.
 *
 * Writes go one record at a time. Once one has landed, any later failure is
 * the terminal `write` stage (the zone may be partly updated), never a
 * retryable one.
 *
 * Every request and response shape here is read from the reference and
 * pinned, with the reference's own example bodies as fixtures, by
 * test/infomaniak-contract.test.ts (MOCK transport). No Infomaniak zone has
 * been written through this function live (no Infomaniak account exists);
 * scripts/provider-smoke/infomaniak.mjs is the opt-in read-only live check.
 *
 * No persistence, logging or telemetry belongs inside this function, and the
 * credential is never retried, refreshed or kept.
 */
export async function applyInfomaniakRecords(
  input: {
    credentials: InfomaniakCredentials;
    domain: string;
    records: SessionRecord[];
    expiresAt: Date;
  },
  fetcher: typeof fetch = fetch,
): Promise<InfomaniakApplyOutcome> {
  const headers = {
    Authorization: `Bearer ${input.credentials.token}`,
    Accept: "application/json",
  };
  /** A non-2xx answer: its stage, and the Infomaniak error code when the body
   * carries one (read for the code only; nothing else of the body is kept). */
  class Refusal extends InfomaniakError {
    readonly code: string | undefined;
    constructor(stage: InfomaniakStage, status: number, code: string | undefined) {
      super(stage, status);
      this.code = code;
    }
  }
  async function request(
    otherwise: InfomaniakStage,
    url: URL,
    init: RequestInit = {},
  ): Promise<Response> {
    // The token never leaves for any host but the one hard-coded above.
    if (url.origin !== INFOMANIAK_API_ORIGIN)
      throw new Error("Infomaniak request URL is not on INFOMANIAK_API_ORIGIN");
    let response: Response;
    try {
      response = await fetcher(url.toString(), {
        ...init,
        headers: { ...headers, ...(init.body ? { "Content-Type": "application/json" } : {}) },
        cache: "no-store",
        redirect: "error",
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
    } catch {
      throw new InfomaniakError(otherwise);
    }
    if (response.ok) return response;
    let code: string | undefined;
    try {
      const body = zErrorBody.safeParse(await response.json());
      code = body.success ? body.data.error.code : undefined;
    } catch {
      code = undefined;
    }
    const stage =
      code === CODE_NOT_AUTHORIZED && response.status !== 403
        ? "credentials"
        : stageForStatus(response.status, otherwise);
    throw new Refusal(stage, response.status, code);
  }
  async function json(stage: InfomaniakStage, response: Response): Promise<unknown> {
    try {
      return await response.json();
    } catch {
      throw new InfomaniakError(stage);
    }
  }
  const recordsUrl = (zone: string) =>
    new URL(`/2/zones/${encodeURIComponent(zone)}/records`, INFOMANIAK_API_ORIGIN);

  async function readZone(zone: string): Promise<InfomaniakExistingRecord[]> {
    const existing: InfomaniakExistingRecord[] = [];
    for (let page = 1; page <= INFOMANIAK_MAX_PAGES; page++) {
      const url = recordsUrl(zone);
      url.searchParams.set("page", String(page));
      url.searchParams.set("per_page", String(INFOMANIAK_PAGE_SIZE));
      let response: Response;
      try {
        response = await request("read", url);
      } catch (error) {
        // A zone this token does not reach: Infomaniak answers 404.
        if (error instanceof InfomaniakError && error.status === 404)
          throw new InfomaniakError("ownership", 404);
        throw error;
      }
      const body = zZonePage.safeParse(await json("unreadable", response));
      if (!body.success) throw new InfomaniakError("unreadable");
      existing.push(...normalizeInfomaniakZone(body.data.data, zone));
      // The reference documents `page`/`per_page` and a `pages` count on the
      // envelope (read 2026-12-14; pinned by test/infomaniak-contract.test.ts).
      // No `pages` on the envelope = the whole zone in one answer.
      if (body.data.pages === undefined || page >= body.data.pages) return existing;
    }
    // More pages than we read: a conflict could hide on a page we never saw.
    throw new InfomaniakError("unreadable");
  }

  try {
    const domain = normalizeDomain(input.domain);
    const zone = apexOf(domain);
    infomaniakRecordBodies(domain, input.records, zone);

    const existing = await readZone(zone);
    const toWrite = planInfomaniakWrite(domain, input.records, zone, existing);
    if (toWrite.length === 0) return { ok: true, written: 0 };
    if (input.expiresAt.getTime() <= Date.now()) throw new InfomaniakError("expired");
    let written = 0;
    const sent: InfomaniakRecordBody[] = [];
    for (const record of toWrite) {
      const body = infomaniakRecordBodies(domain, [record], zone)[0]!;
      // Two requested records that write the same body go out once.
      if (
        sent.some(
          (seen) =>
            seen.source === body.source && seen.type === body.type && seen.target === body.target,
        )
      )
        continue;
      sent.push(body);
      try {
        await request("write", recordsUrl(zone), { method: "POST", body: JSON.stringify(body) });
        written++;
      } catch (error) {
        if (error instanceof Refusal && error.code === CODE_MUTUAL_EXCLUSION)
          throw new InfomaniakError("conflict", error.status);
        if (!(error instanceof Refusal && error.code === CODE_ALREADY_EXISTS)) {
          // After a write has landed, no failure is retryable any more.
          if (written > 0)
            throw new InfomaniakError(
              "write",
              error instanceof InfomaniakError ? error.status : undefined,
            );
          throw error;
        }
        // `dns_record_already_exists`: the record appeared after our read. It
        // is success only when a fresh read shows OUR exact value there; any
        // other value at that name is a conflict, never overwritten.
        const status = error.status;
        let fresh: InfomaniakExistingRecord[];
        try {
          fresh = await readZone(zone);
        } catch {
          throw new InfomaniakError(written > 0 ? "write" : "conflict", status);
        }
        const name = relativeNameOf(record, domain, zone);
        const present = fresh.some(
          (row) =>
            row.name === name &&
            row.type === record.type &&
            row.answer !== null &&
            recordAnswerMatches(record.type, record.value, row.answer, record.priority),
        );
        if (!present) throw new InfomaniakError("conflict", status);
      }
    }
    return { ok: true, written };
  } catch (error) {
    // Every provider failure is already a fixed-stage InfomaniakError. Anything
    // else is a defect in this function; it is replaced, never forwarded, so no
    // exception raised while the credential was in scope leaves here. A
    // Refusal is re-made as a plain InfomaniakError (no error code rides out).
    return {
      ok: false,
      error:
        error instanceof InfomaniakError
          ? new InfomaniakError(error.stage, error.status)
          : new InfomaniakError("write"),
    };
  }
}
