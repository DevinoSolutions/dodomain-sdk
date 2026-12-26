// IONOS DNS API (developer.hosting.ionos.com/docs/dns; its OpenAPI document
// "DNS API" 1.0.2 at /assets/kms-swagger-specs/dns.yaml, read on 2026-12-13).
// Server: https://api.hosting.ionos.com/dns, authenticated by the
// `X-API-Key: <publicprefix>.<secret>` header. The end user creates the key in
// IONOS's developer portal (developer.hosting.ionos.com, API Keys), pastes it
// into the hosted connect page, and this module uses it for ONE request
// (T-27105).
//
// The credential boundary: the key enters `applyIonosRecords` and leaves only
// as the X-API-Key header to api.hosting.ionos.com. It is never returned, never
// put on an error (IonosError carries a fixed stage and an HTTP status, nothing
// else, and never a cause), and never written anywhere: this file may not
// import persistence, logging or telemetry (scripts/check-ionos-bans.sh).
//
// The no-clobber write: IONOS keys records one by one (`id`), and this module
// only ever CREATES one (`POST /v1/zones/{zoneId}/records`). It never sends the
// zone PATCH (which "replaces all records of the same name and type"), the zone
// PUT (which "replaces all records in the zone") or a record PUT, so a record
// already in the zone keeps its value and TTL. Its ONE delete is the rollback:
// when a later create of the same apply fails, it removes, by the id IONOS
// returned for it, each record this apply itself created, and never an id the
// zone held before the apply.
import { domainToASCII } from "node:url";

import { apexOf } from "./apex.ts";
import { emailPolicyKindOf } from "./email-records.ts";
import {
  allowsCoexistingValues,
  hasAddressRecordConflict,
  isIonosWritable,
  recordAnswerMatches,
  requiresPriority,
  writtenTtl,
} from "./record-capabilities.ts";
import { fqdnFor, zoneRelativeName, zRecords, type SessionRecord } from "./records.ts";
import { z } from "./zod-runtime.ts";

/** The ONE host a pasted IONOS key is ever sent to. Hard-coded, never
 * configurable: no deployment setting can point a customer's key elsewhere,
 * and every request URL is checked against it before it is sent. */
export const IONOS_API_ORIGIN = "https://api.hosting.ionos.com";

/** The DNS API's path on that host (the OpenAPI `servers` entry plus `/v1`). */
const IONOS_DNS_PATH = "/dns/v1";

/** The pasted credential, as the apply route receives it: the whole
 * `<publicprefix>.<secret>` string IONOS shows once when the key is created.
 * Shape only: whether IONOS accepts it is decided by IONOS. */
export interface IonosCredentials {
  key: string;
}

// The record write's TTL bounds live in record-capabilities.ts TIER_TTL_RULES,
// so the record approval shows the TTL this writer sends (writtenTtl).
const REQUEST_TIMEOUT_MS = 10_000;
// Every `content` this module sends is printable ASCII.
// TODO(scope): T-27105: the OpenAPI document (read 2026-12-14) states no
// maximum for `content`; 4096 is a conservative bound, not a published one.
const CONTENT_VALUE = /^[\x20-\x7E]{1,4096}$/;

/**
 * Where an IONOS apply stopped. The same stages as the Spaceship connect:
 *
 * - `records`      the session's records cannot be written through this API.
 * - `credentials`  IONOS answered 401 (`UNAUTHORIZED`): the key is wrong,
 *                  incomplete, revoked or expired.
 * - `scope`        IONOS answered 403 (`FORBIDDEN_REQUEST`): the key may not
 *                  do this.
 * - `ownership`    no zone this key reaches holds the domain, or the one that
 *                  does is a secondary (`SLAVE`) zone IONOS does not edit.
 * - `rate_limited` IONOS answered 429 (1200 requests per key per hour).
 * - `read`         a read failed in transit or with a server error. Nothing was written.
 * - `unreadable`   the zone answered, but not in a shape we can read with confidence.
 * - `conflict`     existing records would be changed or contradicted.
 * - `expired`      the session expired before the first write was sent.
 * - `write`        a write failed in transit, was refused or failed with a
 *                  server error, or failed after an earlier write had landed
 *                  and the rollback could not remove every record this apply
 *                  created (the outcome's `landed` names the ones left).
 */
export type IonosStage =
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
export class IonosError extends Error {
  readonly stage: IonosStage;
  readonly status: number | undefined;
  constructor(stage: IonosStage, status?: number) {
    super(`IONOS ${stage} failed${status === undefined ? "" : ` (HTTP ${status})`}`);
    this.name = "IonosError";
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
  if (normalized === null) throw new IonosError("records");
  return normalized;
}

/** One record a write creates, in the DNS API's `record` schema: `name` is
 * the FULL name (the zone name itself for the apex), the MX priority goes in
 * `prio` beside a bare exchange, and the TTL only when one was requested. */
export interface IonosRecordBody {
  name: string;
  type: string;
  content: string;
  ttl?: number;
  prio?: number;
}

const sameBody = (a: IonosRecordBody, b: IonosRecordBody) =>
  a.name === b.name && a.type === b.type && a.content === b.content && a.prio === b.prio;

/**
 * The bodies a write sends for these session records, one per record, inside
 * `zone`. Every record is composed against the SESSION domain, exactly as
 * verification composes it, and must land inside the zone. A TTL outside the
 * tier's window is moved to the nearest bound (the Spaceship rule):
 * verification compares values, never TTLs. Duplicate requests collapse to one
 * body.
 *
 * The documented part (the `record` schema's keys name/type/content/ttl/prio,
 * the full record name, MX priority in `prio`, create bodies as an array) is
 * pinned by test/ionos-contract.test.ts against the OpenAPI document's own
 * examples (developer.hosting.ionos.com/assets/kms-swagger-specs/dns.yaml,
 * read 2026-12-14).
 *
 * TODO(scope): T-27105: the document's examples show an A record and a CAA
 * rdata string only, so the spelling of CNAME, MX and TXT `content` is not
 * settled by it. CNAME and MX content goes without a trailing dot and TXT
 * unquoted (the field is the record value, not a master-file line). A live
 * create against a real IONOS zone confirms it; until then a wrong spelling
 * cannot pass silently: the flow verifies every record against the
 * authoritative nameservers and a mismatch reaches Sentry tagged
 * provider=ionos stage=verify (RUNBOOK.md 5.1).
 */
export function ionosRecordBodies(
  domain: string,
  records: SessionRecord[],
  zone = apexOf(normalizeDomain(domain)),
): IonosRecordBody[] {
  const normalized = normalizeDomain(domain);
  const parsed = zRecords.min(1).safeParse(records);
  if (!parsed.success) throw new IonosError("records");
  const bodies: IonosRecordBody[] = [];
  for (const record of parsed.data) {
    if (!isIonosWritable(record.type)) throw new IonosError("records");
    const fqdn = domainToASCII(fqdnFor(record.host, normalized)).toLowerCase();
    if (!fqdn || (fqdn !== zone && !fqdn.endsWith(`.${zone}`))) throw new IonosError("records");
    if (record.ttl !== undefined && record.ttl <= 0) throw new IonosError("records");
    const written = writtenTtl("ionos_api_key", record.ttl);
    const value = record.value.trim();
    if (!value) throw new IonosError("records");
    let content: string;
    let prio: number | undefined;
    if (requiresPriority(record.type)) {
      if (record.priority === undefined || record.priority < 0 || record.priority > 65535)
        throw new IonosError("records");
      prio = record.priority;
      content = value.replace(/\.$/, "");
    } else if (record.type === "CNAME") {
      content = value.replace(/\.$/, "");
    } else if (record.type === "TXT") {
      // TXT goes as the session holds it (case and spacing are the token).
      content = record.value;
    } else {
      content = value;
    }
    if (!CONTENT_VALUE.test(content)) throw new IonosError("records");
    const body: IonosRecordBody = {
      name: fqdn,
      type: record.type,
      content,
      ...(written === null ? {} : { ttl: written }),
      ...(prio === undefined ? {} : { prio }),
    };
    if (!bodies.some((seen) => sameBody(seen, body))) bodies.push(body);
  }
  return bodies;
}

// GET /v1/zones 200 body: an array of `zone` ({ id, name, type }).
const zZoneList = z.array(
  z.object({ id: z.string().min(1), name: z.string().min(1), type: z.string() }),
);
// GET /v1/zones/{zoneId} 200 body: a `customer-zone` whose `records` are
// `record-response`s ({ id, name, rootName, type, content, ttl, prio, disabled, ... }).
const zCustomerZone = z.object({ records: z.array(z.unknown()) });
/** A record id as IONOS hands it out (a UUID in the document's examples):
 * the only form the rollback puts into a DELETE path. */
const IONOS_RECORD_ID = /^[A-Za-z0-9-]{1,64}$/;
// POST /v1/zones/{zoneId}/records 201 body: the created `record-response`s, one
// per record sent (this module sends one).
const zCreatedRecords = z.array(z.object({ id: z.string().regex(IONOS_RECORD_ID) })).length(1);
const zExistingRecord = z.object({
  name: z.string(),
  type: z.string(),
  content: z.string(),
  prio: z.number().int().optional(),
  disabled: z.boolean().optional(),
});

export interface IonosZone {
  id: string;
  /** ASCII, lower-case, no trailing dot. */
  name: string;
}

/**
 * The zone that holds `domain` among the zones a key reaches: the longest
 * zone name equal to the domain or a parent of it, so a subdomain session
 * lands in its registrable domain's zone (or in a delegated subzone, when the
 * account holds one). Throws `ownership` when none does, or when the one that
 * does is a secondary (`SLAVE`) zone, whose records IONOS takes from another
 * server; `unreadable` when the list is not in the documented shape.
 */
export function resolveIonosZone(domain: string, zones: unknown): IonosZone {
  const normalized = normalizeDomain(domain);
  const list = zZoneList.safeParse(zones);
  if (!list.success) throw new IonosError("unreadable");
  let best: { id: string; name: string; type: string } | null = null;
  for (const zone of list.data) {
    const name = parseDomain(zone.name);
    if (name === null) continue;
    if (name !== normalized && !normalized.endsWith(`.${name}`)) continue;
    if (best === null || name.length > best.name.length) best = { ...zone, name };
  }
  if (best === null || best.type.toUpperCase() !== "NATIVE") throw new IonosError("ownership");
  return { id: best.id, name: best.name };
}

export interface IonosExistingRecord {
  /** Zone-relative, lower-case, "@" for the apex: the form the conflict guard compares. */
  name: string;
  type: string;
  /** The value in resolver-answer form ("10 mx.example.com" for MX, TXT
   * unquoted), or null for a type whose value we never compare (it can only
   * ever conflict by type). */
  answer: string | null;
  /** IONOS's `disabled`: the record is in the zone but not served. */
  disabled: boolean;
}

/** A zone record name in the form our own record names take, or null when it
 * cannot be read with confidence. IONOS names records by their full name. */
function existingName(raw: string, zone: string): string | null {
  const name = (parseDomain(raw) ?? raw.trim().toLowerCase()).replace(/\.$/, "");
  if (name === "" || name === "@" || name === zone) return "@";
  const relative = name.endsWith(`.${zone}`) ? name.slice(0, -(zone.length + 1)) : name;
  return /^(?:[a-z0-9_*-]+\.)*[a-z0-9_*-]+$/.test(relative) ? relative : null;
}

/** A TXT value as stored: either one or more quoted <character-string>s
 * (joined, escapes undone), or a bare string taken as is. Null when a quoted
 * form does not parse. */
export function readIonosTxtValue(raw: string): string | null {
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

// The zone GET's documented shape (`customer-zone` and `record-response`,
// OpenAPI document read 2026-12-14: full record names, integer `prio`, boolean
// `disabled`) is pinned by test/ionos-contract.test.ts. The document shows no
// TXT or MX record, so trailing dots, TXT quoting and whether MX `content`
// ever carries the priority are not settled by it (the open item on the record
// bodies). Every plausible spelling is normalized here, and a name or value
// that still cannot be read refuses the apply ("unreadable", then guided
// setup) instead of guessing.
function normalizeExisting(item: unknown, zone: string): IonosExistingRecord {
  const base = zExistingRecord.safeParse(item);
  if (!base.success) throw new IonosError("unreadable");
  const name = existingName(base.data.name, zone);
  const type = base.data.type.trim().toUpperCase();
  if (name === null || !/^[A-Z0-9]+$/.test(type)) throw new IonosError("unreadable");
  const disabled = base.data.disabled === true;
  const raw = base.data.content;
  if (type === "A" || type === "AAAA") {
    const answer = raw.trim();
    if (!answer) throw new IonosError("unreadable");
    return { name, type, answer, disabled };
  }
  if (type === "CNAME") {
    const answer = raw.trim().replace(/\.$/, "");
    if (!answer) throw new IonosError("unreadable");
    return { name, type, answer, disabled };
  }
  if (type === "TXT") {
    const answer = readIonosTxtValue(raw);
    if (answer === null) throw new IonosError("unreadable");
    return { name, type, answer, disabled };
  }
  if (type === "MX") {
    const text = raw.trim();
    const inline = /^(\d{1,5})\s+(\S+)$/.exec(text);
    if (inline)
      return { name, type, answer: `${inline[1]} ${inline[2]!.replace(/\.$/, "")}`, disabled };
    if (base.data.prio === undefined || !/^\S+$/.test(text)) throw new IonosError("unreadable");
    return { name, type, answer: `${base.data.prio} ${text.replace(/\.$/, "")}`, disabled };
  }
  return { name, type, answer: null, disabled };
}

/** Every record a zone GET returned, in the form the conflict guard compares.
 * Throws `unreadable` on the first record it cannot read with confidence. */
export function normalizeIonosZone(
  records: readonly unknown[],
  zone: string,
): IonosExistingRecord[] {
  return records.map((record) => normalizeExisting(record, zone));
}

/** The status-to-stage reading shared by every call. A status outside the
 * credential/scope/rate classes falls to the call's own failure stage. */
function stageForStatus(status: number, otherwise: IonosStage): IonosStage {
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
 * second SPF is refused, never merged or replaced). One IONOS addition: our
 * exact value sitting in the zone DISABLED is a conflict too (it is not
 * served, and turning it on is the customer's call, never ours). */
export function planIonosWrite(
  domain: string,
  records: SessionRecord[],
  zone: string,
  existing: ReadonlyArray<IonosExistingRecord>,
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
    throw new IonosError("conflict");
  for (const record of records) {
    const name = relativeNameOf(record, normalized, zone);
    const policy = record.type === "TXT" ? emailPolicyKindOf(record.value) : null;
    let alreadyPresent = false;
    for (const row of existing) {
      if (row.name !== name) continue;
      if (row.type !== record.type) {
        if (exclusive(row.type) || exclusive(record.type)) throw new IonosError("conflict");
        continue;
      }
      if (row.answer === null) throw new IonosError("conflict");
      if (recordAnswerMatches(record.type, record.value, row.answer, record.priority)) {
        if (row.disabled) throw new IonosError("conflict");
        alreadyPresent = true;
        continue;
      }
      if (!allowsCoexistingValues(record.type)) throw new IonosError("conflict");
      if (policy !== null && emailPolicyKindOf(row.answer) === policy)
        throw new IonosError("conflict");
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
export type IonosApplyOutcome =
  { ok: true; written: number } | { ok: false; error: IonosError; landed: number[] };

/**
 * Find the zone, read it, refuse a conflict, then create only the missing
 * records without touching any record already there.
 *
 * Endpoints (DNS API 1.0.2, 2026-12-13):
 *   - GET  /v1/zones                    the zones this key reaches.
 *   - GET  /v1/zones/{zoneId}           the zone with every record.
 *   - POST /v1/zones/{zoneId}/records   create records, body an array of
 *     `record`; 201 with the created `record-response`s.
 *   - DELETE /v1/zones/{zoneId}/records/{recordId}   the rollback only: 200.
 * The zone PATCH and PUT (both replace records) and the record PUT are never
 * called.
 *
 * Writes go one record per request (an array of one), so a refusal names the
 * record it stopped on and nothing after it is sent. When a create fails after
 * earlier ones landed, those are deleted again by the ids IONOS returned for
 * them (newest first), so a failed apply leaves the zone as it found it. An id
 * the zone held before the apply is never deleted, whatever a create answered.
 * Only when a delete fails (or a create answered no usable id) does the apply
 * end in the terminal `write` stage with `landed` naming what is left; a 404
 * on a delete means the record is already gone. A create that failed in
 * transit or with a server error may still have landed with no id we know:
 * it is never deleted, the same as when the first write fails that way. A full
 * Amazon SES set (seven records) costs two reads and seven writes (and, at
 * worst, six deletes), far inside IONOS's 1200 requests per key per hour.
 *
 * Every request and response shape here is read from the OpenAPI document and
 * pinned, with the document's own example bodies as fixtures, by
 * test/ionos-contract.test.ts (MOCK transport). No IONOS zone has been written
 * through this function live (no IONOS account exists);
 * scripts/provider-smoke/ionos.mjs is the opt-in read-only live check.
 *
 * No persistence, logging or telemetry belongs inside this function, and the
 * credential is never retried, refreshed or kept.
 */
export async function applyIonosRecords(
  input: {
    credentials: IonosCredentials;
    domain: string;
    records: SessionRecord[];
    expiresAt: Date;
  },
  fetcher: typeof fetch = fetch,
): Promise<IonosApplyOutcome> {
  const headers = { "X-API-Key": input.credentials.key, Accept: "application/json" };
  async function request(
    otherwise: IonosStage,
    url: URL,
    init: RequestInit = {},
  ): Promise<Response> {
    // The key never leaves for any host but the one hard-coded above.
    if (url.origin !== IONOS_API_ORIGIN)
      throw new Error("IONOS request URL is not on IONOS_API_ORIGIN");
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
      throw new IonosError(otherwise);
    }
    if (response.ok) return response;
    // The body (an array of `{ code, message }`) is never read: the status
    // alone decides the stage, so no provider text can ride out.
    throw new IonosError(stageForStatus(response.status, otherwise), response.status);
  }
  async function json(stage: IonosStage, response: Response): Promise<unknown> {
    try {
      return await response.json();
    } catch {
      throw new IonosError(stage);
    }
  }
  const url = (path: string) => new URL(`${IONOS_DNS_PATH}${path}`, IONOS_API_ORIGIN);

  /** Every record id the zone held before this apply wrote anything, as text
   * (a string or a number id alike): the ids the rollback must never delete.
   * `existingIdsKnown` stays true only while every record read carried one;
   * a record without a readable id could be any id, so then the rollback
   * deletes nothing and names every record it created. */
  const existingIds = new Set<string>();
  let existingIdsKnown = true;
  async function readZone(zone: IonosZone): Promise<IonosExistingRecord[]> {
    let response: Response;
    try {
      response = await request("read", url(`/zones/${encodeURIComponent(zone.id)}`));
    } catch (error) {
      // A zone that vanished between the list and the read.
      if (error instanceof IonosError && error.status === 404)
        throw new IonosError("ownership", 404);
      throw error;
    }
    const body = zCustomerZone.safeParse(await json("unreadable", response));
    if (!body.success) throw new IonosError("unreadable");
    for (const record of body.data.records) {
      const id = (record as { id?: unknown } | null)?.id;
      if (typeof id === "string" || typeof id === "number") existingIds.add(String(id));
      else existingIdsKnown = false;
    }
    return normalizeIonosZone(body.data.records, zone.name);
  }

  /** The id IONOS gave the one record a create answered with, or null when the
   * answer does not carry one we can use (the record still landed). */
  async function createdId(response: Response): Promise<string | null> {
    let body: unknown;
    try {
      body = await response.json();
    } catch {
      return null;
    }
    const parsed = zCreatedRecords.safeParse(body);
    return parsed.success ? parsed.data[0]!.id : null;
  }

  /** Records this apply created, in order: the requested record's index and
   * the id IONOS returned for it. The ONLY records the rollback may delete. */
  const created: Array<{ index: number; id: string | null }> = [];

  /** Whether the rollback may delete this create by its id: the provider
   * answered one we can use, the zone read named every record it held by id,
   * this id is none of those, and no other create of this apply was answered
   * with the same id (two records behind one id cannot both be removed by it,
   * and the second delete's 404 would claim they were). */
  function deletable(record: { id: string | null }): record is { id: string } {
    return (
      record.id !== null &&
      existingIdsKnown &&
      !existingIds.has(String(record.id)) &&
      created.filter((other) => other.id === record.id).length === 1
    );
  }

  /** Delete what this apply created, newest first, by the ids IONOS returned.
   * Returns the indices of the records still in the zone, sorted. */
  async function rollback(zone: IonosZone): Promise<number[]> {
    const left: number[] = [];
    for (const record of [...created].reverse()) {
      if (!deletable(record)) {
        left.push(record.index);
        continue;
      }
      try {
        await request(
          "write",
          url(`/zones/${encodeURIComponent(zone.id)}/records/${encodeURIComponent(record.id)}`),
          { method: "DELETE" },
        );
      } catch (error) {
        // Already gone (removed by hand, or never served): nothing of ours left.
        if (error instanceof IonosError && error.status === 404) continue;
        left.push(record.index);
      }
    }
    return left.sort((a, b) => a - b);
  }

  let zone: IonosZone | null = null;
  try {
    const domain = normalizeDomain(input.domain);
    ionosRecordBodies(domain, input.records);

    zone = resolveIonosZone(domain, await json("unreadable", await request("read", url("/zones"))));
    ionosRecordBodies(domain, input.records, zone.name);
    const existing = await readZone(zone);
    const toWrite = planIonosWrite(domain, input.records, zone.name, existing);
    if (toWrite.length === 0) return { ok: true, written: 0 };
    if (input.expiresAt.getTime() <= Date.now()) throw new IonosError("expired");
    const sent: IonosRecordBody[] = [];
    for (const record of toWrite) {
      const body = ionosRecordBodies(domain, [record], zone.name)[0]!;
      // Two requested records that write the same body go out once.
      if (sent.some((seen) => sameBody(seen, body))) continue;
      sent.push(body);
      const response = await request(
        "write",
        url(`/zones/${encodeURIComponent(zone.id)}/records`),
        {
          method: "POST",
          body: JSON.stringify([body]),
        },
      );
      created.push({ index: input.records.indexOf(record), id: await createdId(response) });
    }
    return { ok: true, written: created.length };
  } catch (error) {
    // Every provider failure is already a fixed-stage IonosError. Anything else
    // is a defect in this function; it is replaced, never forwarded, so no
    // exception raised while the credential was in scope leaves here. Records
    // this apply created are removed again first; only one that stays makes the
    // failure the terminal `write` stage.
    const stage = error instanceof IonosError ? error.stage : "write";
    const status = error instanceof IonosError ? error.status : undefined;
    const landed = zone !== null && created.length > 0 ? await rollback(zone) : [];
    return {
      ok: false,
      error: new IonosError(landed.length > 0 ? "write" : stage, status),
      landed,
    };
  }
}
