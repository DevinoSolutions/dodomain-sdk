// Gandi LiveDNS REST API (https://api.gandi.net/docs/livedns/), read on
// 2026-12-12. Base server: https://api.gandi.net/v5/livedns, authenticated by
// `Authorization: Bearer <Personal Access Token>` (https://api.gandi.net/docs/
// authentication/: "To consume an access token, the Bearer scheme has to be set
// in the Authorization header"; the `Apikey` scheme "has been deprecated", so it
// is never sent). The end user creates the token in Gandi's admin (Organization
// → Sharing → Create a token) with the permissions they choose, pastes it into
// the hosted connect page, and this module uses it for ONE request (T-26866).
//
// The credential boundary: the token enters `applyGandiRecords` and leaves only
// as the Authorization header to api.gandi.net. It is never returned, never put
// on an error (GandiError carries a fixed stage and an HTTP status, nothing
// else, and never a cause), and never written anywhere: this file may not
// import persistence, logging or telemetry (scripts/check-gandi-bans.sh).
//
// The no-clobber write: LiveDNS keys records by RRset (name + type). This
// module NEVER sends a PUT (the docs' PUTs "Replace" or "Overwrite" a whole
// set) and never a DELETE. A value for a set the zone does not have yet goes
// out as `POST .../records/{name}/{type}`, which "Will raise a 409 conflict if
// the record already exists"; a value for a set the zone already has goes out
// as `PATCH .../records/{name}/{type}` with `add_rrset_values` only ("Add or
// remove some values of a Resource Record set"), so the set's other values and
// its TTL stay exactly as the customer left them.
import { domainToASCII } from "node:url";

import { apexOf } from "./apex.ts";
import { emailPolicyKindOf } from "./email-records.ts";
import {
  allowsCoexistingValues,
  hasAddressRecordConflict,
  isGandiWritable,
  recordAnswerMatches,
  requiresPriority,
  writtenTtl,
} from "./record-capabilities.ts";
import { fqdnFor, zoneRelativeName, zRecords, type SessionRecord } from "./records.ts";
import { z } from "./zod-runtime.ts";

/** The two Gandi API hosts a token may be sent to: production, and the public
 * sandbox (api.sandbox.gandi.net, "a separate environment" whose accounts and
 * tokens are its own; api.gandi.net/docs/sandbox/). A closed list, never a free
 * URL, so a misconfigured deployment cannot send a pasted token to any other
 * host. The web app picks one with GANDI_API_BASE_URL (apps/web/src/env.ts).
 */
export const GANDI_API_ORIGINS = [
  "https://api.gandi.net",
  "https://api.sandbox.gandi.net",
] as const;
export type GandiApiOrigin = (typeof GANDI_API_ORIGINS)[number];
export const GANDI_PRODUCTION_ORIGIN: GandiApiOrigin = "https://api.gandi.net";

export function isGandiApiOrigin(value: unknown): value is GandiApiOrigin {
  return (GANDI_API_ORIGINS as readonly unknown[]).includes(value);
}

/** The LiveDNS v5 base under one of the two hosts. */
export function gandiLiveDnsBase(origin: GandiApiOrigin = GANDI_PRODUCTION_ORIGIN): string {
  // A deployment fault, not the customer's: loud, and before any request.
  if (!isGandiApiOrigin(origin))
    throw new Error("Gandi API origin is not one of GANDI_API_ORIGINS");
  return `${origin}/v5/livedns`;
}

/** The pasted credential, as the apply route receives it. Shape only: whether
 * Gandi accepts it is decided by Gandi. */
export interface GandiCredentials {
  token: string;
}

// The record write's TTL bounds (the docs' `rrset_ttl`, "Minimum : 300,
// Maximum : 2592000", on every record body) live in record-capabilities.ts
// TIER_TTL_RULES, so the record approval shows the TTL this writer sends.
// GET /domains/{fqdn}/records takes `page` (from 1) and `per_page`; a page past
// the last "returns an empty list". A zone we cannot read whole is refused.
const GANDI_PAGE_SIZE = 100;
const GANDI_MAX_PAGES = 20;
const REQUEST_TIMEOUT_MS = 10_000;
// The PATCH body's `add_rrset_values` items: "Maximum length : 16384, Pattern :
// ^[\x20-\x7E]+$". Every value this module sends is held to the same rule.
const RRSET_VALUE = /^[\x20-\x7E]{1,16384}$/;
// One RFC 1035 <character-string> holds at most 255 octets.
const TXT_CHUNK = 255;

/**
 * Where a Gandi apply stopped. The same stages as the Spaceship connect, read
 * from LiveDNS's documented statuses:
 *
 * - `records`      the session's records cannot be written through this API.
 * - `credentials`  Gandi answered 401 ("Bad authentication attempt").
 * - `scope`        Gandi answered 403, which LiveDNS returns when "the bearer
 *                  token has expired, does not have enough permission or does
 *                  not exist" (a made-up PAT got 403 "Access was denied to this
 *                  resource." from api.gandi.net on 2026-12-12; no 401). Nothing
 *                  was written.
 * - `ownership`    the domain is not a LiveDNS domain this token reaches (404,
 *                  or another 4xx outside the classes below, on domain info,
 *                  or a domain info naming another domain).
 * - `rate_limited` Gandi answered 429 (the reference: "1000 requests per minute
 *                  from the same IP address").
 * - `read`         a read (the domain info included) failed in transit, timed
 *                  out or met a server error. Nothing was written.
 * - `unreadable`   the zone answered, but not in a shape we can read with confidence.
 * - `conflict`     existing records would be changed or contradicted, or a set
 *                  appeared between our read and our create (409).
 * - `expired`      the session expired before the first write was sent.
 * - `write`        a write failed in transit, with a server error, or after an
 *                  earlier write had landed. The zone may have been partly updated.
 */
export type GandiStage =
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
export class GandiError extends Error {
  readonly stage: GandiStage;
  readonly status: number | undefined;
  constructor(stage: GandiStage, status?: number) {
    super(`Gandi ${stage} failed${status === undefined ? "" : ` (HTTP ${status})`}`);
    this.name = "GandiError";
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
  if (normalized === null) throw new GandiError("records");
  return normalized;
}

/** A TXT value in RFC 1035 presentation form: one or more double-quoted
 * <character-string>s of at most 255 characters, with `"` and `\` escaped. The
 * docs' own TXT bodies send it this way (`"\"v=spf1 include:_mailcust.gandi.net
 * ?all\""`; api.gandi.net/docs/livedns/, read 2026-12-14), pinned by
 * test/gandi-contract.test.ts. TODO(scope): T-26866: whether LiveDNS also
 * splits a long unquoted value itself is not documented, so we always send the
 * split form (255-octet character-strings). */
export function gandiTxtValue(value: string): string {
  const chunks: string[] = [];
  for (let start = 0; start < value.length; start += TXT_CHUNK)
    chunks.push(value.slice(start, start + TXT_CHUNK));
  return chunks.map((chunk) => `"${chunk.replace(/[\\"]/g, (c) => `\\${c}`)}"`).join(" ");
}

/** One RRset a write carries: zone-relative `name` ("@" for the apex), the
 * record type, its values in LiveDNS's `rrset_values` string form (MX as
 * "<preference> <exchange>.", CNAME/MX targets fully qualified with a trailing
 * dot, TXT quoted), and the TTL a NEW set is created with. */
export interface GandiRrsetWrite {
  name: string;
  type: string;
  values: string[];
  ttl?: number;
}

/**
 * The RRsets a write carries for these session records, grouped by name and
 * type, named relative to `zone`. Every record is composed against the SESSION
 * domain before it is made relative to the zone, exactly as verification
 * composes it. A TTL outside LiveDNS's 300..2592000 window is moved to the
 * nearest bound (the Spaceship rule): verification compares values, never TTLs.
 * Within one set the largest written TTL wins; a set holds one TTL.
 */
export function gandiRrsetWrites(
  domain: string,
  records: SessionRecord[],
  zone = apexOf(normalizeDomain(domain)),
): GandiRrsetWrite[] {
  const normalized = normalizeDomain(domain);
  const parsed = zRecords.min(1).safeParse(records);
  if (!parsed.success) throw new GandiError("records");
  const sets = new Map<string, GandiRrsetWrite>();
  for (const record of parsed.data) {
    if (!isGandiWritable(record.type)) throw new GandiError("records");
    const fqdn = domainToASCII(fqdnFor(record.host, normalized)).toLowerCase();
    if (!fqdn || (fqdn !== zone && !fqdn.endsWith(`.${zone}`))) throw new GandiError("records");
    if (record.ttl !== undefined && record.ttl <= 0) throw new GandiError("records");
    const name = zoneRelativeName(fqdn, zone);
    const written = writtenTtl("gandi_api_key", record.ttl);
    const value = record.value.trim();
    if (!value) throw new GandiError("records");
    let rrsetValue: string;
    if (requiresPriority(record.type)) {
      if (record.priority === undefined || record.priority < 0 || record.priority > 65535)
        throw new GandiError("records");
      rrsetValue = `${record.priority} ${value.replace(/\.$/, "")}.`;
    } else if (record.type === "CNAME") {
      // A target without a trailing dot is relative to the zone in master-file
      // form; the docs' own CNAME values carry the dot ("www.example.org.").
      rrsetValue = `${value.replace(/\.$/, "")}.`;
    } else if (record.type === "TXT") {
      // TXT goes as the session holds it (case and spacing are the token).
      rrsetValue = gandiTxtValue(record.value);
    } else {
      rrsetValue = value;
    }
    if (!RRSET_VALUE.test(rrsetValue)) throw new GandiError("records");
    const key = `${name}\u0000${record.type}`;
    const set = sets.get(key) ?? { name, type: record.type, values: [] };
    if (!set.values.includes(rrsetValue)) set.values.push(rrsetValue);
    if (written !== null) set.ttl = Math.max(set.ttl ?? written, written);
    sets.set(key, set);
  }
  return [...sets.values()];
}

// GET /domains/{fqdn} 200 body: `fqdn` among other fields we do not read.
const zDomainInfo = z.object({ fqdn: z.string() });

// GET /domains/{fqdn}/records 200 body: an array of RRsets, each
// `{ rrset_name, rrset_type, rrset_values: string[], rrset_ttl?, rrset_href }`.
const zZonePage = z.array(z.unknown());
const zExistingRrset = z.object({
  rrset_name: z.string(),
  rrset_type: z.string(),
  rrset_values: z.array(z.string()),
});

export interface GandiExistingRecord {
  /** Zone-relative, lower-case, "@" for the apex: the form gandiRrsetWrites writes. */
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
export function readGandiTxtValue(raw: string): string | null {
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

// The documented zone shape (api.gandi.net/docs/livedns/, read 2026-12-14:
// zone-relative `rrset_name` with "@" for the apex, CNAME and MX values with a
// trailing dot, TXT values as quoted strings) is pinned by
// test/gandi-contract.test.ts against the docs' own list and snapshot examples.
// Any other plausible spelling is normalized here too, and a name or value that
// still cannot be read refuses the apply ("unreadable", then guided setup)
// instead of guessing.
function normalizeExisting(item: unknown, zone: string): GandiExistingRecord[] {
  const base = zExistingRrset.safeParse(item);
  if (!base.success) throw new GandiError("unreadable");
  const name = existingName(base.data.rrset_name, zone);
  const type = base.data.rrset_type.trim().toUpperCase();
  if (name === null || !/^[A-Z0-9]+$/.test(type)) throw new GandiError("unreadable");
  if (base.data.rrset_values.length === 0) throw new GandiError("unreadable");
  return base.data.rrset_values.map((raw) => {
    if (type === "A" || type === "AAAA") {
      const answer = raw.trim();
      if (!answer) throw new GandiError("unreadable");
      return { name, type, answer };
    }
    if (type === "CNAME") {
      const answer = raw.trim().replace(/\.$/, "");
      if (!answer) throw new GandiError("unreadable");
      return { name, type, answer };
    }
    if (type === "TXT") {
      const answer = readGandiTxtValue(raw);
      if (answer === null) throw new GandiError("unreadable");
      return { name, type, answer };
    }
    if (type === "MX") {
      const match = /^(\d{1,5})\s+(\S+)$/.exec(raw.trim());
      if (!match) throw new GandiError("unreadable");
      return { name, type, answer: `${match[1]} ${match[2]!.replace(/\.$/, "")}` };
    }
    return { name, type, answer: null };
  });
}

/** Every record a zone GET returned, one per RRset value, in the form the
 * conflict guard compares. Throws `unreadable` on the first RRset it cannot
 * read with confidence. */
export function normalizeGandiZone(
  rrsets: readonly unknown[],
  zone: string,
): GandiExistingRecord[] {
  return rrsets.flatMap((rrset) => normalizeExisting(rrset, zone));
}

/** The status-to-stage reading shared by every call. A status outside the
 * credential/scope/rate classes falls to the call's own failure stage. */
function stageForStatus(status: number, otherwise: GandiStage): GandiStage {
  if (status === 401) return "credentials";
  if (status === 403) return "scope";
  if (status === 429) return "rate_limited";
  return otherwise;
}

const exclusive = (type: string) => type === "CNAME" || type === "ALIAS";

/** Which session records still need writing, or (by throwing a `conflict`)
 * whether writing any of them would change or contradict what the zone already
 * holds. The Spaceship rules, unchanged (planSpaceshipWrite): records already
 * present are skipped, a CNAME (or ALIAS, Gandi's apex flattening) never shares
 * a name with another type, A/AAAA/MX never gain a second value beside a
 * different one, and TXT coexists unless it is a second, different email
 * policy of one kind (a second SPF is refused, never merged or replaced). */
export function planGandiWrite(
  domain: string,
  records: SessionRecord[],
  zone: string,
  existing: ReadonlyArray<GandiExistingRecord>,
): SessionRecord[] {
  const normalized = normalizeDomain(domain);
  const toWrite: SessionRecord[] = [];
  if (
    hasAddressRecordConflict(
      records.map((record) => ({
        name: zoneRelativeName(domainToASCII(fqdnFor(record.host, normalized)).toLowerCase(), zone),
        type: record.type,
        value: record.value,
      })),
      existing.map((record) => ({ ...record, value: record.answer })),
    )
  )
    throw new GandiError("conflict");
  for (const record of records) {
    const name = zoneRelativeName(
      domainToASCII(fqdnFor(record.host, normalized)).toLowerCase(),
      zone,
    );
    const matches = (answer: string) =>
      recordAnswerMatches(record.type, record.value, answer, record.priority);
    const policy = record.type === "TXT" ? emailPolicyKindOf(record.value) : null;
    let alreadyPresent = false;
    for (const set of existing) {
      if (set.name !== name) continue;
      if (set.type !== record.type) {
        if (exclusive(set.type) || exclusive(record.type)) throw new GandiError("conflict");
        continue;
      }
      if (set.answer === null) throw new GandiError("conflict");
      if (matches(set.answer)) {
        alreadyPresent = true;
        continue;
      }
      if (!allowsCoexistingValues(record.type)) throw new GandiError("conflict");
      if (policy !== null && emailPolicyKindOf(set.answer) === policy)
        throw new GandiError("conflict");
    }
    if (!alreadyPresent) toWrite.push(record);
  }
  return toWrite;
}

/** What the apply did: how many RRsets it sent (0 when every record was already
 * present), or the fixed-stage error it stopped on. Never throws. */
export type GandiApplyOutcome = { ok: true; written: number } | { ok: false; error: GandiError };

/**
 * Prove the domain is a LiveDNS domain this token reaches, read the zone,
 * refuse a conflict, then add only the missing values without touching any
 * value already there.
 *
 * Endpoints (api.gandi.net/docs/livedns/, 2026-12-12):
 *   - GET   /domains/{fqdn}             "Show domain's properties"; 403 for a
 *     token lacking access.
 *   - GET   /domains/{fqdn}/records?page=&per_page=  "List records associated
 *     with a domain", an array of RRsets.
 *   - POST  /domains/{fqdn}/records/{rrset_name}/{rrset_type}  "Create a new
 *     record whose name and type are defined by the path", body `{
 *     rrset_values, rrset_ttl? }`: 201 created, 200 "Same record already
 *     exists. Nothing was changed", 409 "A record with that name / type pair
 *     already exists". Used only for a set our read did not see.
 *   - PATCH /domains/{fqdn}/records/{rrset_name}/{rrset_type}  "Update a
 *     record (RRset)", body `{ add_rrset_values }` (never
 *     `remove_rrset_values`, never `rrset_ttl`): 200 with the merged set. Used
 *     only for a set our read saw.
 * PUT and DELETE are never called.
 *
 * The zone is the registrable domain (apexOf): LiveDNS is keyed by the
 * registered domain, and a subdomain session's records are named relative to it.
 *
 * Writes go one RRset at a time. Once one has landed, any later failure is the
 * terminal `write` stage (the zone may be partly updated), never a retryable one.
 *
 * Every request and response shape here is read from the reference and pinned,
 * with the docs' own example bodies as fixtures, by test/gandi-contract.test.ts
 * (MOCK transport). No sandbox or production LiveDNS zone has been written
 * through this function live (a Gandi sandbox account is an owner step);
 * scripts/provider-smoke/gandi.mjs is the opt-in read-only live check.
 *
 * No persistence, logging or telemetry belongs inside this function, and the
 * credential is never retried, refreshed or kept.
 */
export async function applyGandiRecords(
  input: {
    credentials: GandiCredentials;
    domain: string;
    records: SessionRecord[];
    expiresAt: Date;
    /** Production unless the deployment points at Gandi's sandbox. */
    apiOrigin?: GandiApiOrigin;
  },
  fetcher: typeof fetch = fetch,
): Promise<GandiApplyOutcome> {
  const liveDns = gandiLiveDnsBase(input.apiOrigin);
  const headers = {
    Authorization: `Bearer ${input.credentials.token}`,
    Accept: "application/json",
  };
  async function request(
    otherwise: GandiStage,
    url: string,
    init: RequestInit = {},
  ): Promise<Response> {
    let response: Response;
    try {
      response = await fetcher(url, {
        ...init,
        headers: { ...headers, ...(init.body ? { "Content-Type": "application/json" } : {}) },
        cache: "no-store",
        redirect: "error",
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
    } catch {
      throw new GandiError(otherwise);
    }
    if (!response.ok)
      throw new GandiError(stageForStatus(response.status, otherwise), response.status);
    return response;
  }
  async function json(stage: GandiStage, response: Response): Promise<unknown> {
    try {
      return await response.json();
    } catch (error) {
      // A body that is not JSON is the caller's stage. A body cut off in
      // transit (the timeout firing mid-body, a dropped connection) is a read
      // that failed: retryable, and nothing was written.
      throw new GandiError(error instanceof SyntaxError ? stage : "read");
    }
  }
  const domainUrl = (zone: string) => `${liveDns}/domains/${encodeURIComponent(zone)}`;

  async function readZone(zone: string): Promise<GandiExistingRecord[]> {
    const existing: GandiExistingRecord[] = [];
    for (let page = 1; page <= GANDI_MAX_PAGES; page++) {
      const url = new URL(`${domainUrl(zone)}/records`);
      url.searchParams.set("page", String(page));
      url.searchParams.set("per_page", String(GANDI_PAGE_SIZE));
      const body = zZonePage.safeParse(
        await json("unreadable", await request("read", url.toString())),
      );
      if (!body.success) throw new GandiError("unreadable");
      existing.push(...normalizeGandiZone(body.data, zone));
      if (body.data.length < GANDI_PAGE_SIZE) return existing;
    }
    // More RRsets than we read: a conflict could hide on a page we never saw.
    throw new GandiError("unreadable");
  }

  try {
    const domain = normalizeDomain(input.domain);
    const zone = apexOf(domain);
    gandiRrsetWrites(domain, input.records, zone);

    let infoResponse: Response;
    try {
      infoResponse = await request("read", domainUrl(zone));
    } catch (error) {
      // A 4xx outside the credential/scope/rate classes (LiveDNS documents
      // 404) is a domain this token does not reach. A 5xx, a timeout (a 408
      // or our own) or a network error says nothing about the domain: it
      // stays `read`, so the customer is told Gandi could not be reached, not
      // that it does not manage the domain.
      if (
        error instanceof GandiError &&
        error.stage === "read" &&
        error.status !== undefined &&
        error.status >= 400 &&
        error.status < 500 &&
        error.status !== 408
      )
        throw new GandiError("ownership", error.status);
      throw error;
    }
    const info = zDomainInfo.safeParse(await json("unreadable", infoResponse));
    if (!info.success) throw new GandiError("unreadable");
    if (parseDomain(info.data.fqdn) !== zone) throw new GandiError("ownership");

    const existing = await readZone(zone);
    const toWrite = planGandiWrite(domain, input.records, zone, existing);
    if (toWrite.length === 0) return { ok: true, written: 0 };
    if (input.expiresAt.getTime() <= Date.now()) throw new GandiError("expired");
    const sets = gandiRrsetWrites(domain, toWrite, zone);
    const present = new Set(existing.map((record) => `${record.name}\u0000${record.type}`));
    let written = 0;
    for (const set of sets) {
      const url = `${domainUrl(zone)}/records/${encodeURIComponent(set.name)}/${encodeURIComponent(set.type)}`;
      const isNew = !present.has(`${set.name}\u0000${set.type}`);
      const init: RequestInit = isNew
        ? {
            method: "POST",
            body: JSON.stringify({
              rrset_values: set.values,
              ...(set.ttl === undefined ? {} : { rrset_ttl: set.ttl }),
            }),
          }
        : { method: "PATCH", body: JSON.stringify({ add_rrset_values: set.values }) };
      await request("write", url, init).catch((error: unknown) => {
        // 409 on the create: the set appeared after our read. Nothing was
        // written by this call, and we never overwrite it.
        if (error instanceof GandiError && error.status === 409)
          throw new GandiError("conflict", 409);
        // After a write has landed, no failure is retryable any more.
        if (written > 0)
          throw new GandiError("write", error instanceof GandiError ? error.status : undefined);
        throw error;
      });
      written++;
    }
    return { ok: true, written };
  } catch (error) {
    // Every provider failure is already a fixed-stage GandiError. Anything else
    // is a defect in this function; it is replaced, never forwarded, so no
    // exception raised while the credential was in scope leaves here.
    return {
      ok: false,
      error: error instanceof GandiError ? error : new GandiError("write"),
    };
  }
}
