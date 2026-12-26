// name.com Core API (docs.name.com, "name.com Core API" 1.37.0, its OpenAPI
// document at docs.name.com/api/v1/namecom.api.yaml, read 2026-12-15). The
// CORE API succeeds the legacy v4 API ("[Deprecated] name.com v4 API
// Documentation", www.name.com/api-docs, read the same day): the same Record
// model (`host`, `type`, `answer`, `ttl`, `priority`) under `/core/v1` instead
// of `/v4`, with specific HTTP statuses (401, 403, 404, 429) where v4 answered
// 500. Production host: https://api.name.com (the "Production" base URL of the
// Authentication and API Overview guides), authenticated by HTTP Basic with
// the account username and an API token ("Authorization: Basic
// <base64(username:token)>", Authentication guide). The end user creates the
// token under Account Settings > Security > API Tokens, pastes the username
// and token into the hosted connect page, and this module uses them for ONE
// request.
//
// The credential boundary: the username and token enter `applyNamecomRecords`
// and leave only as the Authorization header to api.name.com. They are never
// returned, never put on an error (NamecomError carries a fixed stage and an
// HTTP status, nothing else, and never a cause), and never written anywhere:
// this file may not import persistence, logging or telemetry
// (scripts/check-namecom-bans.sh).
//
// The no-clobber write: name.com keys records one by one (`id`), and this
// module only ever CREATES one (`POST /core/v1/domains/{domainName}/records`).
// It never sends UpdateRecord ("a full overwrite"), so a record already in the
// zone keeps its value and TTL, and a TXT value we add sits beside the ones
// already there as a record of its own. Its ONE DeleteRecord is the rollback:
// when a later create of the same apply fails, it removes, by the id name.com
// returned for it, each record this apply itself created, and never an id the
// zone held before the apply.
import { domainToASCII } from "node:url";

import { apexOf } from "./apex.ts";
import { emailPolicyKindOf } from "./email-records.ts";
import {
  allowsCoexistingValues,
  hasAddressRecordConflict,
  isNamecomWritable,
  recordAnswerMatches,
  requiresPriority,
  writtenTtl,
} from "./record-capabilities.ts";
import { fqdnFor, zoneRelativeName, zRecords, type SessionRecord } from "./records.ts";
import { z } from "./zod-runtime.ts";

/** The ONE host a pasted name.com token is ever sent to. Hard-coded, never
 * configurable: no deployment setting can point a customer's token elsewhere
 * (not even the api.dev.name.com sandbox, whose credentials differ), and every
 * request URL is checked against it before it is sent. */
export const NAMECOM_API_ORIGIN = "https://api.name.com";

/** The Core API's path prefix on that host. */
const NAMECOM_CORE_PATH = "/core/v1";

/** The pasted credential: the account's API username and one of its API
 * tokens. Shape only: whether name.com accepts them is decided by name.com. */
export interface NamecomCredentials {
  username: string;
  token: string;
}

// The record write's TTL bounds live in record-capabilities.ts TIER_TTL_RULES,
// so the record approval shows the TTL this writer sends (writtenTtl).
const REQUEST_TIMEOUT_MS = 10_000;
/** ListRecords' `perPage` maximum (`PerPageLimit`: minimum 1, maximum 1000). */
const RECORDS_PER_PAGE = 1000;
/** Pages read before the zone is called unreadable: 20,000 records, far past
 * any zone a customer connects a product to, and a bound on a `nextPage` loop. */
const MAX_RECORD_PAGES = 20;
// Every `answer` this module sends is printable ASCII.
// TODO(scope): name.com live proof pending: the OpenAPI document gives
// `answer` a minLength of 1 and no maximum; 4096 is a conservative bound, not
// a published one.
const ANSWER_VALUE = /^[\x20-\x7E]{1,4096}$/;

/**
 * Where a name.com apply stopped. The same stages as the IONOS connect:
 *
 * - `records`      the session's records cannot be written through this API.
 * - `credentials`  name.com answered 401: the username or token is wrong,
 *                  incomplete or revoked (or a sandbox token was pasted).
 * - `scope`        name.com answered 403 "Permission denied": the account has
 *                  two-step verification on and "name.com API Access" off
 *                  (Authentication guide), or the user may not do this.
 * - `ownership`    the domain is not in the account these credentials reach
 *                  (GetDomain or ListRecords answered 404).
 * - `rate_limited` name.com answered 429 (20 requests per second, 3,000 per hour).
 * - `read`         a read failed in transit or with a server error. Nothing was written.
 * - `unreadable`   the zone answered, but not in a shape we can read with confidence.
 * - `conflict`     existing records would be changed or contradicted.
 * - `expired`      the session expired before the first write was sent.
 * - `write`        a write failed in transit, was refused or failed with a
 *                  server error, or failed after an earlier write had landed
 *                  and the rollback could not remove every record this apply
 *                  created (the outcome's `landed` names the ones left).
 */
export type NamecomStage =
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
export class NamecomError extends Error {
  readonly stage: NamecomStage;
  readonly status: number | undefined;
  constructor(stage: NamecomStage, status?: number) {
    super(`Name.com ${stage} failed${status === undefined ? "" : ` (HTTP ${status})`}`);
    this.name = "NamecomError";
    this.stage = stage;
    this.status = status;
  }
}

/**
 * The Authorization header value for a username and token: HTTP Basic, the
 * base64 of `<username>:<token>` (Authentication guide: "Using `-u
 * username:token` is equivalent to sending `Authorization: Basic
 * <base64(username:token)>`"). A colon in the username would split it in the
 * wrong place (RFC 7617), so the apply input refuses one before this runs.
 */
export function namecomBasicAuthorization(credentials: NamecomCredentials): string {
  return `Basic ${Buffer.from(`${credentials.username}:${credentials.token}`, "utf8").toString("base64")}`;
}

/** The ASCII, lower-case form of a domain, or null when it is not one. */
function parseDomain(domain: string): string | null {
  const normalized = domainToASCII(domain.trim().replace(/\.$/, "")).toLowerCase();
  return normalized && /^[a-z0-9.-]+$/.test(normalized) ? normalized : null;
}

function normalizeDomain(domain: string): string {
  const normalized = parseDomain(domain);
  if (normalized === null) throw new NamecomError("records");
  return normalized;
}

/** One record a write creates, in the Core API's `DNSCreateRecordBody`:
 * `host` relative to the zone ("@" for the apex), `answer` the bare value (the
 * IP, the target without a trailing dot, the TXT text), `priority` only for
 * MX, and the TTL name.com's 300-second floor allows. */
export interface NamecomRecordBody {
  host: string;
  type: string;
  answer: string;
  ttl: number;
  priority?: number;
}

const sameBody = (a: NamecomRecordBody, b: NamecomRecordBody) =>
  a.host === b.host && a.type === b.type && a.answer === b.answer && a.priority === b.priority;

/**
 * The bodies a write sends for these session records, one per record, inside
 * `zone`. Every record is composed against the SESSION domain, exactly as
 * verification composes it, and must land inside the zone. A TTL outside the
 * tier's window is moved to the nearest bound: verification compares values,
 * never TTLs. Duplicate requests collapse to one body.
 *
 * The documented part (host relative to the zone, "@" or "" for the apex;
 * `answer` the IP, the target or the text; MX priority in its own `priority`
 * field; the 300-second minimum TTL; `type`, `host` and `answer` required) is
 * pinned by test/namecom-contract.test.ts against the OpenAPI document and
 * the v4 reference's own example bodies.
 *
 * TODO(scope): name.com live proof pending: neither document shows an MX,
 * CNAME or TXT example, so whether a CNAME or MX `answer` may carry a trailing
 * dot and whether TXT text is sent quoted is not settled by them. Targets go
 * without the dot and TXT unquoted (the field is the value, "the text for TXT
 * records", not a master-file line). A wrong spelling cannot pass silently:
 * the flow verifies every record against the authoritative nameservers and a
 * mismatch reaches Sentry tagged provider=namecom stage=verify (RUNBOOK.md 5.1).
 */
export function namecomRecordBodies(
  domain: string,
  records: SessionRecord[],
  zone = apexOf(normalizeDomain(domain)),
): NamecomRecordBody[] {
  const normalized = normalizeDomain(domain);
  const parsed = zRecords.min(1).safeParse(records);
  if (!parsed.success) throw new NamecomError("records");
  const bodies: NamecomRecordBody[] = [];
  for (const record of parsed.data) {
    if (!isNamecomWritable(record.type)) throw new NamecomError("records");
    const fqdn = domainToASCII(fqdnFor(record.host, normalized)).toLowerCase();
    if (!fqdn || (fqdn !== zone && !fqdn.endsWith(`.${zone}`))) throw new NamecomError("records");
    if (record.ttl !== undefined && record.ttl <= 0) throw new NamecomError("records");
    const ttl = writtenTtl("namecom_api_key", record.ttl);
    if (ttl === null) throw new NamecomError("records");
    const value = record.value.trim();
    if (!value) throw new NamecomError("records");
    let answer: string;
    let priority: number | undefined;
    if (requiresPriority(record.type)) {
      if (record.priority === undefined || record.priority < 0 || record.priority > 65535)
        throw new NamecomError("records");
      priority = record.priority;
      answer = value.replace(/\.$/, "");
    } else if (record.type === "CNAME") {
      answer = value.replace(/\.$/, "");
    } else if (record.type === "TXT") {
      // TXT goes as the session holds it (case and spacing are the token).
      answer = record.value;
    } else {
      answer = value;
    }
    if (!ANSWER_VALUE.test(answer)) throw new NamecomError("records");
    const host = fqdn === zone ? "@" : fqdn.slice(0, -(zone.length + 1));
    const body: NamecomRecordBody = {
      host,
      type: record.type,
      answer,
      ttl,
      ...(priority === undefined ? {} : { priority }),
    };
    if (!bodies.some((seen) => sameBody(seen, body))) bodies.push(body);
  }
  return bodies;
}

// GET /core/v1/domains/{domainName} 200 body: a `Domain`, whose `domainName`
// is "The punycode-encoded value of the domain name".
const zDomain = z.object({ domainName: z.string().min(1) });

/**
 * The zone name.com hosts for `domain`: name.com DNS serves the domains in the
 * account, so the zone is the domain's registrable name (apexOf), and the
 * GetDomain answer must name exactly that domain. Throws `unreadable` when
 * the answer is not in the documented shape or names another domain.
 */
export function readNamecomDomain(domain: string, body: unknown): string {
  const zone = apexOf(normalizeDomain(domain));
  const parsed = zDomain.safeParse(body);
  if (!parsed.success) throw new NamecomError("unreadable");
  if (parseDomain(parsed.data.domainName) !== zone) throw new NamecomError("unreadable");
  return zone;
}

// GET /core/v1/domains/{domainName}/records 200 body: `ListRecordsResponse`,
// `records` required (an array of `Record`), `nextPage` "only populated if
// there is another page of results after the current page". The Core API
// returns defaults explicitly (migration guide, "Consistent Default Values"),
// so a last page may carry `nextPage: 0`: zero, null and absent all mean done.
const zRecordPage = z.object({
  records: z.array(z.unknown()),
  nextPage: z.number().int().nullable().optional(),
});
// CreateRecord 200 body: the created `Record`, whose `id` is a server-assigned
// int32 ("Unique record id"): the only form the rollback puts into a
// DeleteRecord path.
const zCreatedRecord = z.object({ id: z.number().int().min(1).max(2_147_483_647) });
const zExistingRecord = z.object({
  host: z.string().nullable().optional(),
  fqdn: z.string().optional(),
  type: z.string().nullable(),
  answer: z.string(),
  priority: z.number().int().nullable().optional(),
});

/** One page of ListRecords: its records (not yet read) and the next page, or
 * null when this is the last. Throws `unreadable` off the documented shape. */
export function readNamecomRecordPage(
  body: unknown,
  page: number,
): { records: unknown[]; nextPage: number | null } {
  const parsed = zRecordPage.safeParse(body);
  if (!parsed.success) throw new NamecomError("unreadable");
  const next = parsed.data.nextPage;
  if (next === undefined || next === null || next === 0)
    return { records: parsed.data.records, nextPage: null };
  // A next page that does not move forward would loop: refuse, never guess.
  if (next <= page) throw new NamecomError("unreadable");
  return { records: parsed.data.records, nextPage: next };
}

export interface NamecomExistingRecord {
  /** Zone-relative, lower-case, "@" for the apex: the form the conflict guard compares. */
  name: string;
  type: string;
  /** The value in resolver-answer form ("10 mx.example.com" for MX, TXT
   * unquoted), or null for a type whose value we never compare (it can only
   * ever conflict by type). */
  answer: string | null;
}

/** A record name in the form our own record names take, or null when it
 * cannot be read with confidence. `fqdn` ("always ends in a .") wins when
 * present; otherwise `host` is zone-relative, "" or "@" (or null) the apex. */
function existingName(host: string | null | undefined, fqdn: string | undefined, zone: string) {
  if (fqdn !== undefined && fqdn.trim() !== "") {
    const name = (parseDomain(fqdn) ?? fqdn.trim().toLowerCase()).replace(/\.$/, "");
    if (name === zone) return "@";
    if (!name.endsWith(`.${zone}`)) return null;
    const relative = name.slice(0, -(zone.length + 1));
    return /^(?:[a-z0-9_*-]+\.)*[a-z0-9_*-]+$/.test(relative) ? relative : null;
  }
  const relative = (host ?? "").trim().toLowerCase().replace(/\.$/, "");
  if (relative === "" || relative === "@") return "@";
  return /^(?:[a-z0-9_*-]+\.)*[a-z0-9_*-]+$/.test(relative) ? relative : null;
}

/** A TXT answer as stored: either one or more quoted <character-string>s
 * (joined, escapes undone), or a bare string taken as is. Null when a quoted
 * form does not parse. */
export function readNamecomTxtValue(raw: string): string | null {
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

// The documented `Record` (OpenAPI document read 2026-12-15: `host`
// string|null relative to the zone, read-only `fqdn` ending in ".", `type`
// string|null, `answer` the IP / target / text, `priority` for MX and SRV) is
// pinned by test/namecom-contract.test.ts. The documents show an A record only,
// so trailing dots, TXT quoting and whether an MX `answer` ever carries the
// priority are not settled by them. Every plausible spelling is normalized
// here, and a name or value that still cannot be read refuses the apply
// ("unreadable", then guided setup) instead of guessing.
function normalizeExisting(item: unknown, zone: string): NamecomExistingRecord {
  const base = zExistingRecord.safeParse(item);
  if (!base.success) throw new NamecomError("unreadable");
  const name = existingName(base.data.host, base.data.fqdn, zone);
  const type = (base.data.type ?? "").trim().toUpperCase();
  if (name === null || !/^[A-Z0-9]+$/.test(type)) throw new NamecomError("unreadable");
  const raw = base.data.answer;
  if (type === "A" || type === "AAAA") {
    const answer = raw.trim();
    if (!answer) throw new NamecomError("unreadable");
    return { name, type, answer };
  }
  if (type === "CNAME" || type === "ANAME") {
    const answer = raw.trim().replace(/\.$/, "");
    if (!answer) throw new NamecomError("unreadable");
    return { name, type, answer };
  }
  if (type === "TXT") {
    const answer = readNamecomTxtValue(raw);
    if (answer === null) throw new NamecomError("unreadable");
    return { name, type, answer };
  }
  if (type === "MX") {
    const text = raw.trim();
    const inline = /^(\d{1,5})\s+(\S+)$/.exec(text);
    if (inline) return { name, type, answer: `${inline[1]} ${inline[2]!.replace(/\.$/, "")}` };
    const priority = base.data.priority;
    if (priority === undefined || priority === null || !/^\S+$/.test(text))
      throw new NamecomError("unreadable");
    return { name, type, answer: `${priority} ${text.replace(/\.$/, "")}` };
  }
  return { name, type, answer: null };
}

/** Every record ListRecords returned, in the form the conflict guard compares.
 * Throws `unreadable` on the first record it cannot read with confidence. */
export function normalizeNamecomRecords(
  records: readonly unknown[],
  zone: string,
): NamecomExistingRecord[] {
  return records.map((record) => normalizeExisting(record, zone));
}

/** The status-to-stage reading shared by every call. A status outside the
 * credential/scope/rate classes falls to the call's own failure stage. */
function stageForStatus(status: number, otherwise: NamecomStage): NamecomStage {
  if (status === 401) return "credentials";
  if (status === 403) return "scope";
  if (status === 429) return "rate_limited";
  return otherwise;
}

/** CNAME owns its name; an ANAME (a record type the Core API lists beside
 * CNAME, whose answer is a target host the provider resolves into the name's
 * own A/AAAA answers) owns the address types at its name, so an A or AAAA of
 * ours beside one is a conflict too. */
function excludes(existingType: string, ourType: string): boolean {
  if (existingType === "CNAME" || ourType === "CNAME") return true;
  return existingType === "ANAME" && (ourType === "A" || ourType === "AAAA");
}

function relativeNameOf(record: SessionRecord, domain: string, zone: string): string {
  return zoneRelativeName(domainToASCII(fqdnFor(record.host, domain)).toLowerCase(), zone);
}

/** Which session records still need writing, or (by throwing a `conflict`)
 * whether writing any of them would change or contradict what the zone already
 * holds. The IONOS rules (planIonosWrite): records already present are
 * skipped, a CNAME never shares a name with another type, A/AAAA/MX never gain
 * a second value beside a different one, and TXT coexists unless it is a
 * second, different email policy of one kind (a second SPF is refused, never
 * merged or replaced). One name.com addition: an ANAME holds the address types
 * at its name. */
export function planNamecomWrite(
  domain: string,
  records: SessionRecord[],
  zone: string,
  existing: ReadonlyArray<NamecomExistingRecord>,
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
    throw new NamecomError("conflict");
  for (const record of records) {
    const name = relativeNameOf(record, normalized, zone);
    const policy = record.type === "TXT" ? emailPolicyKindOf(record.value) : null;
    let alreadyPresent = false;
    for (const row of existing) {
      if (row.name !== name) continue;
      if (row.type !== record.type) {
        if (excludes(row.type, record.type)) throw new NamecomError("conflict");
        continue;
      }
      if (row.answer === null) throw new NamecomError("conflict");
      if (recordAnswerMatches(record.type, record.value, row.answer, record.priority)) {
        alreadyPresent = true;
        continue;
      }
      if (!allowsCoexistingValues(record.type)) throw new NamecomError("conflict");
      if (policy !== null && emailPolicyKindOf(row.answer) === policy)
        throw new NamecomError("conflict");
    }
    if (!alreadyPresent) toWrite.push(record);
  }
  return toWrite;
}

/** What the apply did: how many records it created (0 when every record was
 * already present), or the fixed-stage error it stopped on. Never throws.
 *
 * On a failure, `landed` holds the indices (into the requested records) of the
 * records this apply created that are still in the zone: their create landed
 * and the rollback could not remove them (a delete that failed, or a create
 * whose answer carried no id we could use). It is empty when nothing of ours
 * is left, and then the error's stage is the one the failed request itself
 * earned, exactly as if it had been the first write: a 429 is `rate_limited`
 * again, a 401 `credentials`. Only a non-empty `landed` makes it `write`. */
export type NamecomApplyOutcome =
  { ok: true; written: number } | { ok: false; error: NamecomError; landed: number[] };

/**
 * Find the domain, read its records, refuse a conflict, then create only the
 * missing records without touching any record already there.
 *
 * Endpoints (Core API 1.37.0, read 2026-12-15):
 *   - GET  /core/v1/domains/{domainName}          the domain (404 when it is
 *     not in this account).
 *   - GET  /core/v1/domains/{domainName}/records  every record, `perPage` up
 *     to 1000, `page` from 1, `nextPage` while more follow.
 *   - POST /core/v1/domains/{domainName}/records  create ONE record
 *     (`DNSCreateRecordBody`); 200 with the created `Record`.
 *   - DELETE /core/v1/domains/{domainName}/records/{id}  the rollback only
 *     (DeleteRecord, the CreateRecord answer's own `DeleteCreatedRecord`
 *     link); 204.
 * UpdateRecord (PUT) is never called.
 *
 * Writes go one record per request, so a refusal names the record it stopped
 * on and nothing after it is sent. When a create fails after earlier ones
 * landed, those are deleted again by the ids name.com returned for them
 * (newest first), so a failed apply leaves the zone as it found it. An id the
 * zone held before the apply is never deleted, whatever a create answered.
 * Only when a delete fails (or a create answered no usable id) does the apply
 * end in the terminal `write` stage with `landed` naming what is left; a 404
 * on a delete means the record is already gone. A create that failed in
 * transit or with a server error may still have landed with no id we know: it
 * is never deleted, the same as when the first write fails that way. A full
 * Amazon SES set (seven records) costs two reads and seven writes (and, at
 * worst, six deletes), far inside 20 requests a second and 3,000 an hour.
 *
 * Every POST carries `Content-Type: application/json`, which the Core API
 * enforces (415 otherwise). Every request and response shape here is read
 * from the OpenAPI document and pinned, with the documents' own example
 * bodies as fixtures, by test/namecom-contract.test.ts (MOCK transport). No
 * name.com zone has been written through this function live (no name.com
 * account exists); scripts/provider-smoke/namecom.mjs is the opt-in read-only
 * live check.
 *
 * No persistence, logging or telemetry belongs inside this function, and the
 * credential is never retried, refreshed or kept.
 */
export async function applyNamecomRecords(
  input: {
    credentials: NamecomCredentials;
    domain: string;
    records: SessionRecord[];
    expiresAt: Date;
  },
  fetcher: typeof fetch = fetch,
): Promise<NamecomApplyOutcome> {
  const headers = {
    Authorization: namecomBasicAuthorization(input.credentials),
    Accept: "application/json",
  };
  async function request(
    otherwise: NamecomStage,
    url: URL,
    init: RequestInit = {},
  ): Promise<Response> {
    // The credential never leaves for any host but the one hard-coded above.
    if (url.origin !== NAMECOM_API_ORIGIN)
      throw new Error("name.com request URL is not on NAMECOM_API_ORIGIN");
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
      throw new NamecomError(otherwise);
    }
    if (response.ok) return response;
    // The body (`{ message, details }`) is never read: the status alone
    // decides the stage, so no provider text can ride out.
    throw new NamecomError(stageForStatus(response.status, otherwise), response.status);
  }
  async function json(stage: NamecomStage, response: Response): Promise<unknown> {
    try {
      return await response.json();
    } catch {
      throw new NamecomError(stage);
    }
  }
  const domainUrl = (zone: string, suffix = "") =>
    new URL(
      `${NAMECOM_CORE_PATH}/domains/${encodeURIComponent(zone)}${suffix}`,
      NAMECOM_API_ORIGIN,
    );

  /** A 404 on a domain read means the domain is not in this account. */
  async function read(url: URL): Promise<unknown> {
    try {
      return await json("unreadable", await request("read", url));
    } catch (error) {
      if (error instanceof NamecomError && error.status === 404)
        throw new NamecomError("ownership", 404);
      throw error;
    }
  }

  /** Every record id the zone held before this apply wrote anything, as text
   * (a string or a number id alike): the ids the rollback must never delete.
   * `existingIdsKnown` stays true only while every record read carried one;
   * a record without a readable id could be any id, so then the rollback
   * deletes nothing and names every record it created. */
  const existingIds = new Set<string>();
  let existingIdsKnown = true;

  /** The id name.com gave the record a create answered with, or null when the
   * answer does not carry one we can use (the record still landed). */
  async function createdId(response: Response): Promise<number | null> {
    let body: unknown;
    try {
      body = await response.json();
    } catch {
      return null;
    }
    const parsed = zCreatedRecord.safeParse(body);
    return parsed.success ? parsed.data.id : null;
  }

  /** Records this apply created, in order: the requested record's index and
   * the id name.com returned for it. The ONLY records the rollback may delete. */
  const created: Array<{ index: number; id: number | null }> = [];

  /** Whether the rollback may delete this create by its id: the provider
   * answered one we can use, the zone read named every record it held by id,
   * this id is none of those, and no other create of this apply was answered
   * with the same id (two records behind one id cannot both be removed by it,
   * and the second delete's 404 would claim they were). */
  function deletable(record: { id: number | null }): record is { id: number } {
    return (
      record.id !== null &&
      existingIdsKnown &&
      !existingIds.has(String(record.id)) &&
      created.filter((other) => other.id === record.id).length === 1
    );
  }

  /** Delete what this apply created, newest first, by the ids name.com
   * returned. Returns the indices of the records still in the zone, sorted. */
  async function rollback(zone: string): Promise<number[]> {
    const left: number[] = [];
    for (const record of [...created].reverse()) {
      if (!deletable(record)) {
        left.push(record.index);
        continue;
      }
      try {
        await request("write", domainUrl(zone, `/records/${encodeURIComponent(record.id)}`), {
          method: "DELETE",
        });
      } catch (error) {
        // Already gone (removed by hand, or never served): nothing of ours left.
        if (error instanceof NamecomError && error.status === 404) continue;
        left.push(record.index);
      }
    }
    return left.sort((a, b) => a - b);
  }

  let zone: string | null = null;
  try {
    const domain = normalizeDomain(input.domain);
    namecomRecordBodies(domain, input.records);

    zone = readNamecomDomain(domain, await read(domainUrl(apexOf(domain))));
    const rows: unknown[] = [];
    let page: number | null = 1;
    for (let n = 0; page !== null; n++) {
      if (n >= MAX_RECORD_PAGES) throw new NamecomError("unreadable");
      const url = domainUrl(zone, "/records");
      url.searchParams.set("perPage", String(RECORDS_PER_PAGE));
      url.searchParams.set("page", String(page));
      const next = readNamecomRecordPage(await read(url), page);
      rows.push(...next.records);
      page = next.nextPage;
    }
    for (const row of rows) {
      const id = (row as { id?: unknown } | null)?.id;
      if (typeof id === "string" || typeof id === "number") existingIds.add(String(id));
      else existingIdsKnown = false;
    }
    const existing = normalizeNamecomRecords(rows, zone);
    const toWrite = planNamecomWrite(domain, input.records, zone, existing);
    if (toWrite.length === 0) return { ok: true, written: 0 };
    if (input.expiresAt.getTime() <= Date.now()) throw new NamecomError("expired");
    const sent: NamecomRecordBody[] = [];
    for (const record of toWrite) {
      const body = namecomRecordBodies(domain, [record], zone)[0]!;
      // Two requested records that write the same body go out once.
      if (sent.some((seen) => sameBody(seen, body))) continue;
      sent.push(body);
      const response = await request("write", domainUrl(zone, "/records"), {
        method: "POST",
        body: JSON.stringify(body),
      });
      created.push({ index: input.records.indexOf(record), id: await createdId(response) });
    }
    return { ok: true, written: created.length };
  } catch (error) {
    // Every provider failure is already a fixed-stage NamecomError. Anything
    // else is a defect in this function; it is replaced, never forwarded, so
    // no exception raised while the credential was in scope leaves here.
    // Records this apply created are removed again first; only one that stays
    // makes the failure the terminal `write` stage.
    const stage = error instanceof NamecomError ? error.stage : "write";
    const status = error instanceof NamecomError ? error.status : undefined;
    const landed = zone !== null && created.length > 0 ? await rollback(zone) : [];
    return {
      ok: false,
      error: new NamecomError(landed.length > 0 ? "write" : stage, status),
      landed,
    };
  }
}
