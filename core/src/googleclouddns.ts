// Google Cloud DNS API v1 (REST reference at cloud.google.com/dns/docs/reference/rest/v1,
// read on 2026-12-15) reached with a pasted service-account key. Auth is the
// documented server-to-server flow ("Using OAuth 2.0 for Server to Server
// Applications", developers.google.com/identity/protocols/oauth2/service-account):
// a JWT {"alg":"RS256","typ":"JWT","kid":<private_key_id>} over the claims
// iss (the service account email), scope, aud "https://oauth2.googleapis.com/token",
// iat and exp (at most one hour later), signed RSASSA-PKCS1-v1_5 SHA-256 with
// the key's private key on node:crypto (no googleapis dependency: the whole
// client is one token exchange and four JSON calls, and a client library would
// add a large dependency tree to the one file that holds a customer secret).
// The JWT is exchanged at the token endpoint (grant_type
// urn:ietf:params:oauth:grant-type:jwt-bearer) for a short-lived bearer token
// used for the DNS calls of this ONE request.
//
// The credential boundary: the pasted key enters `applyGoogleCloudDnsRecords`
// and leaves only as a signature on a JWT sent to oauth2.googleapis.com; the
// bearer token it buys only goes to dns.googleapis.com. Neither is returned,
// put on an error (GoogleCloudDnsError carries a fixed stage and an HTTP
// status, nothing else, and never a cause) or written anywhere: this file may
// not import persistence, logging or telemetry
// (scripts/check-googleclouddns-bans.sh). The key's own `token_uri` and
// `auth_uri` are NEVER used: both hosts are hard-coded here, so a crafted key
// file cannot send the signed assertion elsewhere. An error body is read for
// its fixed `error` code / `status` only and never forwarded.
//
// The no-clobber write: Cloud DNS keys records by record set (name + type) and
// applies a Change "atomically" ("A Change represents a set of
// ResourceRecordSet additions and deletions applied atomically"). This module
// sends ONE Change per apply:
//   - a record set the zone does not have goes out as an addition, which Cloud
//     DNS refuses (the whole Change) if the set appeared meanwhile;
//   - a value added to an existing simple TXT set goes out as the deletion of
//     the set exactly as it was read plus the addition of the same set with
//     every old value, the old TTL, and ours appended. If the set changed
//     between our read and our write, the deletion no longer matches and Cloud
//     DNS refuses the whole Change, so a concurrent edit is never overwritten.
// Nothing else is ever deleted, and an existing A/AAAA/CNAME/MX value is never
// changed (the shared conflict rules below).
import { createPrivateKey, sign as rsaSign, type KeyObject } from "node:crypto";
import { domainToASCII } from "node:url";

import { emailPolicyKindOf } from "./email-records.ts";
import {
  allowsCoexistingValues,
  hasAddressRecordConflict,
  isGoogleCloudDnsWritable,
  recordAnswerMatches,
  requiresPriority,
  writtenTtl,
} from "./record-capabilities.ts";
import { fqdnFor, zoneRelativeName, zRecords, type SessionRecord } from "./records.ts";

/** The ONE host the signed assertion is ever sent to. Hard-coded, never read
 * from the pasted key file (its `token_uri`) or any setting. */
export const GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";
/** The ONE host the bearer token is ever sent to. */
export const GOOGLE_CLOUD_DNS_API_ORIGIN = "https://dns.googleapis.com";
const DNS_API_PATH = "/dns/v1/projects";
/** The narrowest scope every call here accepts (changes.create "Authorization
 * scopes": cloud-platform or ndev.clouddns.readwrite). */
export const GOOGLE_CLOUD_DNS_SCOPE = "https://www.googleapis.com/auth/ndev.clouddns.readwrite";
/** The documented grant type for the JWT bearer exchange. */
export const GOOGLE_JWT_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer";
/** "This value has a maximum of 1 hour after the issued time." We ask for far
 * less: the token is used for one request. */
const ASSERTION_LIFETIME_S = 600;

/**
 * The permissions the connect needs, and nothing else. A custom role with
 * exactly these (or DNS Administrator, roles/dns.admin) works:
 *   - dns.managedZones.list       find the zone (managedZones.list)
 *   - dns.resourceRecordSets.list read the names we write (resourceRecordSets.list)
 *   - dns.changes.create          send the one Change (changes.create)
 *   - dns.resourceRecordSets.create  a new record set in that Change
 *   - dns.resourceRecordSets.update  a TXT set we add a value to
 *   - dns.resourceRecordSets.delete  the exact old copy of that TXT set
 *   - dns.changes.get             wait for the Change to be done (changes.get)
 * (Cloud DNS "Access control with IAM", Permissions table.)
 */
export const GOOGLE_CLOUD_DNS_PERMISSIONS = [
  "dns.managedZones.list",
  "dns.resourceRecordSets.list",
  "dns.changes.create",
  "dns.resourceRecordSets.create",
  "dns.resourceRecordSets.update",
  "dns.resourceRecordSets.delete",
  "dns.changes.get",
] as const;

/** The zone the domain's records live in, as live DNS delegates it (the flow
 * reads it with core zone-walk.ts nearestZoneCut). The managed zone written to
 * is the public one whose Cloud DNS name servers are these. */
export interface GoogleCloudDnsLiveZone {
  zone: string;
  nameServers: readonly string[];
}

const REQUEST_TIMEOUT_MS = 10_000;
/** How long the apply waits for the Change to be `done` ("A status of "done"
 * means that the request to update the authoritative servers has been sent").
 * Bounded so one request never runs long; on timeout the records are accepted
 * and the shared DNS verification decides. */
export const GOOGLE_CLOUD_DNS_DONE_BUDGET_MS = 20_000;
const DONE_INTERVAL_MS = 2_000;
/** "the maximum length of each string is 255 characters"; "Each TXT record has
 * a 1000-character limit" (Cloud DNS, "DNS records overview"). */
const TXT_CHUNK = 255;
const MAX_TXT = 1000;
const MAX_VALUE = 2000;
/** Pages of one name's record sets, and of same-name zones, read before giving up. */
const MAX_PAGES = 3;
const MAX_SAME_NAME_ZONES = 5;
/** An error body is read for its code only, and only this much of it. */
const MAX_ERROR_BODY = 8192;
/** A pasted key file larger than this is not a service-account key. */
export const MAX_SERVICE_ACCOUNT_KEY_LENGTH = 8192;

/**
 * Where a Google Cloud DNS apply stopped. The Route 53 stages:
 *
 * - `records`      the session's records cannot be written through this API.
 * - `credentials`  the pasted file is not a usable service-account key, or
 *                  Google refused it (invalid_grant, invalid_client,
 *                  disabled_client, unauthorized_client, a 401).
 * - `scope`        Google accepted the key but refused the call (403): the
 *                  service account lacks a permission, or the Cloud DNS API is
 *                  not enabled in its project.
 * - `ownership`    no public managed zone in the key's project is the one the
 *                  domain is delegated to, or the project does not exist (404).
 * - `rate_limited` Google answered 429.
 * - `read`         a read failed in transit or with a server error, or the
 *                  live delegation could not be read. Nothing was written.
 * - `unreadable`   Google answered, but not in a shape we can read with confidence.
 * - `conflict`     existing records would be changed or contradicted, or Cloud
 *                  DNS refused the Change because a set appeared or changed (409, 412).
 * - `expired`      the session expired before the write was sent.
 * - `write`        the write failed in transit or with a server error. The
 *                  Change may or may not have been applied.
 */
export type GoogleCloudDnsStage =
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

/** Only a fixed stage and an HTTP status cross the credential boundary. */
export class GoogleCloudDnsError extends Error {
  readonly stage: GoogleCloudDnsStage;
  readonly status: number | undefined;
  constructor(stage: GoogleCloudDnsStage, status?: number) {
    super(`Google Cloud DNS ${stage} failed${status === undefined ? "" : ` (HTTP ${status})`}`);
    this.name = "GoogleCloudDnsError";
    this.stage = stage;
    this.status = status;
  }
}

/** The ASCII, lower-case form of a domain, or null when it is not one. */
function parseDomain(domain: string): string | null {
  const normalized = domainToASCII(domain.trim().replace(/\.$/, "")).toLowerCase();
  return normalized && /^[a-z0-9._-]+$/.test(normalized) ? normalized : null;
}

function normalizeDomain(domain: string): string {
  const normalized = parseDomain(domain);
  if (normalized === null) throw new GoogleCloudDnsError("records");
  return normalized;
}

// ── the key and the token ───────────────────────────────────────────────────

/** What this module takes from a service-account key file. */
export interface GoogleServiceAccountKey {
  projectId: string;
  clientEmail: string;
  privateKeyId: string;
  privateKey: KeyObject;
}

/**
 * The fields of a pasted key file, in the format IAM's "Create and delete
 * service account keys" documents ({"type": "service_account", "project_id",
 * "private_key_id", "private_key", "client_email", ...}). Throws `credentials`
 * for anything else: not JSON, another key type, a project ID outside Google's
 * rules (6 to 30 lower-case letters, digits or hyphens, starting with a
 * letter), an email that is not a service account's, or a private key that is
 * not an RSA key. The `token_uri` and `auth_uri` fields are ignored on purpose.
 */
export function readGoogleServiceAccountKey(pasted: string): GoogleServiceAccountKey {
  if (pasted.length > MAX_SERVICE_ACCOUNT_KEY_LENGTH) throw new GoogleCloudDnsError("credentials");
  let parsed: unknown;
  try {
    parsed = JSON.parse(pasted);
  } catch {
    throw new GoogleCloudDnsError("credentials");
  }
  if (typeof parsed !== "object" || parsed === null) throw new GoogleCloudDnsError("credentials");
  const file = parsed as Record<string, unknown>;
  const text = (field: string) => (typeof file[field] === "string" ? (file[field] as string) : "");
  const projectId = text("project_id");
  const clientEmail = text("client_email").toLowerCase();
  const privateKeyId = text("private_key_id");
  const pem = text("private_key");
  if (
    text("type") !== "service_account" ||
    !/^[a-z][a-z0-9-]{4,28}[a-z0-9]$/.test(projectId) ||
    !/^[a-z0-9-]{1,63}@[a-z0-9.-]{1,200}\.gserviceaccount\.com$/.test(clientEmail) ||
    !/^[0-9a-f]{20,64}$/.test(privateKeyId) ||
    !pem.includes("-----BEGIN PRIVATE KEY-----")
  )
    throw new GoogleCloudDnsError("credentials");
  let privateKey: KeyObject;
  try {
    privateKey = createPrivateKey({ key: pem, format: "pem" });
  } catch {
    throw new GoogleCloudDnsError("credentials");
  }
  if (privateKey.asymmetricKeyType !== "rsa") throw new GoogleCloudDnsError("credentials");
  return { projectId, clientEmail, privateKeyId, privateKey };
}

const base64url = (bytes: Uint8Array | string) =>
  Buffer.from(bytes).toString("base64").replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");

/** RSASSA-PKCS1-v1_5 with SHA-256 over the JWS Signing Input, base64url
 * (RFC 7515 §5.1, "RS256"; the only algorithm Google's token endpoint takes). */
export function rs256Signature(signingInput: string, privateKey: KeyObject): string {
  return base64url(rsaSign("sha256", Buffer.from(signingInput, "ascii"), privateKey));
}

/** The signed JWT the token endpoint takes for this key, issued at `iat`
 * (seconds since the epoch), in the documented header and claim set. */
export function googleJwtAssertion(key: GoogleServiceAccountKey, iat: number): string {
  const header = { alg: "RS256", typ: "JWT", kid: key.privateKeyId };
  const claims = {
    iss: key.clientEmail,
    scope: GOOGLE_CLOUD_DNS_SCOPE,
    aud: GOOGLE_TOKEN_URL,
    exp: iat + ASSERTION_LIFETIME_S,
    iat,
  };
  const input = `${base64url(JSON.stringify(header))}.${base64url(JSON.stringify(claims))}`;
  return `${input}.${rs256Signature(input, key.privateKey)}`;
}

/** The token request body ("The following parameters are required ...
 * grant_type ... assertion"), URL-encoded. */
export function googleTokenRequestBody(assertion: string): string {
  return new URLSearchParams({ grant_type: GOOGLE_JWT_GRANT_TYPE, assertion }).toString();
}

/** The bearer token from a token response ({"access_token", "token_type":
 * "Bearer", "expires_in"}), or `unreadable`. */
export function readGoogleAccessToken(body: unknown): string {
  if (typeof body !== "object" || body === null) throw new GoogleCloudDnsError("unreadable");
  const { access_token: token, token_type: type } = body as Record<string, unknown>;
  if (typeof token !== "string" || !/^[\x21-\x7E]{10,4096}$/.test(token))
    throw new GoogleCloudDnsError("unreadable");
  if (typeof type !== "string" || type.toLowerCase() !== "bearer")
    throw new GoogleCloudDnsError("unreadable");
  return token;
}

// ── record values ───────────────────────────────────────────────────────────

/**
 * A TXT value as one rrdata: printable ASCII only, split into double-quoted
 * strings of at most 255 characters, `"` and `\` escaped ("divide your record
 * into 255-byte strings and enclose each string in quotation marks", Cloud DNS
 * "DNS records overview"). Null when the value cannot be sent as is (a byte
 * outside 0x20..0x7E, or over the 1000-character TXT limit).
 */
export function googleCloudDnsTxtRrdata(value: string): string | null {
  if (!/^[\x20-\x7E]*$/.test(value) || value.length > MAX_TXT) return null;
  const chunks: string[] = [];
  for (let start = 0; start < value.length || start === 0; start += TXT_CHUNK) {
    chunks.push(`"${value.slice(start, start + TXT_CHUNK).replace(/["\\]/g, (c) => `\\${c}`)}"`);
    if (value.length === 0) break;
  }
  return chunks.join(" ");
}

/** A TXT rrdata as the one string a resolver answers: the quoted strings
 * joined, `\X` and `\DDD` (decimal, RFC 1035 §5.1) escapes undone. A bare
 * value is taken as is. Null when a quoted form does not parse. */
export function readGoogleCloudDnsTxtRrdata(raw: string): string | null {
  const text = raw.trim();
  if (!text.startsWith('"')) return text.length > 0 ? text : null;
  const bytes: number[] = [];
  let i = 0;
  while (i < text.length) {
    if (text[i] !== '"') return null;
    i++;
    let closed = false;
    while (i < text.length) {
      const c = text[i]!;
      if (c === "\\") {
        const decimal = /^\d{3}/.exec(text.slice(i + 1, i + 4));
        if (decimal) {
          const byte = Number(decimal[0]);
          if (byte > 255) return null;
          bytes.push(byte);
          i += 4;
          continue;
        }
        if (i + 1 >= text.length) return null;
        bytes.push(...new TextEncoder().encode(text[i + 1]!));
        i += 2;
        continue;
      }
      i++;
      if (c === '"') {
        closed = true;
        break;
      }
      bytes.push(...new TextEncoder().encode(c));
    }
    if (!closed) return null;
    while (text[i] === " ") i++;
  }
  return new TextDecoder().decode(new Uint8Array(bytes));
}

// ── what a write sends ──────────────────────────────────────────────────────

/** One ResourceRecordSet as the API takes it: the FULL name with a trailing
 * dot, the type, the TTL and the rrdatas. */
export interface GoogleCloudDnsRecordSet {
  name: string;
  type: string;
  ttl: number;
  rrdatas: string[];
}

/**
 * The record sets a write carries for these session records, grouped by name
 * and type, inside `zone`. Every record is composed against the SESSION
 * domain, exactly as verification composes it, and must land inside the zone.
 * A CNAME at the zone apex is refused (the apex holds the zone's SOA and NS).
 * A TTL outside the tier's window is moved to the nearest bound; within one
 * set the largest written TTL wins.
 *
 * rrdata forms (RFC 1035 presentation format, as Cloud DNS's own examples):
 * A/AAAA as given, CNAME as an absolute name with its trailing dot, MX as
 * "<priority> <host>." , TXT quoted and split (googleCloudDnsTxtRrdata).
 */
export function googleCloudDnsRecordSets(
  domain: string,
  records: SessionRecord[],
  zone: string,
): GoogleCloudDnsRecordSet[] {
  const normalized = normalizeDomain(domain);
  const parsed = zRecords.min(1).safeParse(records);
  if (!parsed.success) throw new GoogleCloudDnsError("records");
  const sets = new Map<string, GoogleCloudDnsRecordSet>();
  for (const record of parsed.data) {
    if (!isGoogleCloudDnsWritable(record.type)) throw new GoogleCloudDnsError("records");
    const fqdn = domainToASCII(fqdnFor(record.host, normalized)).toLowerCase();
    if (!fqdn || (fqdn !== zone && !fqdn.endsWith(`.${zone}`)))
      throw new GoogleCloudDnsError("records");
    if (!/^[a-z0-9_*-]+(?:\.[a-z0-9_-]+)*$/.test(fqdn)) throw new GoogleCloudDnsError("records");
    if (record.type === "CNAME" && fqdn === zone) throw new GoogleCloudDnsError("records");
    if (record.ttl !== undefined && record.ttl <= 0) throw new GoogleCloudDnsError("records");
    const ttl = writtenTtl("googleclouddns_service_account", record.ttl);
    if (ttl === null) throw new GoogleCloudDnsError("records");
    const value = record.value.trim();
    if (!value) throw new GoogleCloudDnsError("records");
    let rendered: string | null;
    if (requiresPriority(record.type)) {
      if (record.priority === undefined || record.priority < 0 || record.priority > 65535)
        throw new GoogleCloudDnsError("records");
      rendered = `${record.priority} ${value.replace(/\.$/, "")}.`;
    } else if (record.type === "CNAME") {
      rendered = `${value.replace(/\.$/, "")}.`;
    } else if (record.type === "TXT") {
      // TXT goes as the session holds it (case and spacing are the token).
      rendered = googleCloudDnsTxtRrdata(record.value);
    } else {
      rendered = value;
    }
    if (rendered === null || rendered.length > MAX_VALUE || !/^[\x20-\x7E]+$/.test(rendered))
      throw new GoogleCloudDnsError("records");
    const key = `${fqdn}\u0000${record.type}`;
    const set = sets.get(key) ?? { name: `${fqdn}.`, type: record.type, ttl, rrdatas: [] };
    if (!set.rrdatas.includes(rendered)) set.rrdatas.push(rendered);
    set.ttl = Math.max(set.ttl, ttl);
    sets.set(key, set);
  }
  return [...sets.values()];
}

// ── what the zone holds ─────────────────────────────────────────────────────

/** A record set as resourceRecordSets.list returned it. `raw` keeps the exact
 * name, TTL and rrdatas, so a deletion can name the set exactly as it is. */
export interface GoogleCloudDnsExistingSet {
  /** Lower-case, no trailing dot. */
  fqdn: string;
  type: string;
  /** Only name, type, ttl, rrdatas (and `kind`): a set with a routingPolicy
   * (geo, weighted, primary-backup) or DNSSEC signatures is never compared or
   * changed, only refused. */
  simple: boolean;
  raw: { name: string; ttl: number | undefined; rrdatas: string[] };
}

const SIMPLE_SET_FIELDS = new Set(["name", "type", "ttl", "rrdatas", "kind"]);

function readRecordSet(value: unknown): GoogleCloudDnsExistingSet {
  if (typeof value !== "object" || value === null) throw new Error("rrset");
  const set = value as Record<string, unknown>;
  const name = set.name;
  const type = typeof set.type === "string" ? set.type.toUpperCase() : "";
  if (typeof name !== "string" || !/^[\x21-\x7E]+$/.test(name) || !/^[A-Z0-9]+$/.test(type))
    throw new Error("rrset name");
  const ttl = set.ttl === undefined ? undefined : Number(set.ttl);
  if (ttl !== undefined && (!Number.isSafeInteger(ttl) || ttl < 0)) throw new Error("rrset ttl");
  const rrdatas = set.rrdatas === undefined ? [] : set.rrdatas;
  if (!Array.isArray(rrdatas) || !rrdatas.every((r) => typeof r === "string"))
    throw new Error("rrset rrdatas");
  const simple =
    Object.keys(set).every((field) => SIMPLE_SET_FIELDS.has(field)) &&
    ttl !== undefined &&
    rrdatas.length > 0;
  return {
    fqdn: name.replace(/\.$/, "").toLowerCase(),
    type,
    simple,
    raw: { name, ttl, rrdatas: rrdatas as string[] },
  };
}

/** One page of resourceRecordSets.list ({"rrsets": [...], "nextPageToken"}):
 * the sets named exactly `fqdn`, and the token of the next page, if any. */
export function readGoogleCloudDnsRecordSetPage(
  body: unknown,
  fqdn: string,
): { sets: GoogleCloudDnsExistingSet[]; nextPageToken: string | null } {
  try {
    if (typeof body !== "object" || body === null) throw new Error("page");
    const page = body as Record<string, unknown>;
    const rrsets = page.rrsets === undefined ? [] : page.rrsets;
    if (!Array.isArray(rrsets)) throw new Error("rrsets");
    const sets = rrsets.map(readRecordSet).filter((set) => set.fqdn === fqdn);
    const next = page.nextPageToken;
    if (next !== undefined && (typeof next !== "string" || !/^[\x21-\x7E]{0,2048}$/.test(next)))
      throw new Error("token");
    return { sets, nextPageToken: typeof next === "string" && next ? next : null };
  } catch {
    throw new GoogleCloudDnsError("unreadable");
  }
}

/** One existing value at a name, in the form the conflict guard compares. */
export interface GoogleCloudDnsExistingRecord {
  /** Zone-relative, lower-case, "@" for the apex. */
  name: string;
  type: string;
  /** The value in resolver-answer form, or null when it is never compared (a
   * type we do not read, or a set that is not simple). Null can only conflict. */
  answer: string | null;
}

/** Every value of these sets in the form the conflict guard compares. Throws
 * `unreadable` on the first value it cannot read with confidence. */
export function normalizeGoogleCloudDnsSets(
  sets: readonly GoogleCloudDnsExistingSet[],
  zone: string,
): GoogleCloudDnsExistingRecord[] {
  const out: GoogleCloudDnsExistingRecord[] = [];
  for (const set of sets) {
    const name = zoneRelativeName(set.fqdn, zone);
    if (!set.simple) {
      out.push({ name, type: set.type, answer: null });
      continue;
    }
    for (const raw of set.raw.rrdatas) {
      let answer: string | null;
      if (set.type === "A" || set.type === "AAAA") answer = raw.trim() || null;
      else if (set.type === "CNAME") answer = raw.trim().replace(/\.$/, "") || null;
      else if (set.type === "TXT") answer = readGoogleCloudDnsTxtRrdata(raw);
      else if (set.type === "MX") {
        const mx = /^(\d{1,5})\s+(\S+)$/.exec(raw.trim());
        answer = mx ? `${mx[1]} ${mx[2]!.replace(/\.$/, "")}` : null;
      } else {
        out.push({ name, type: set.type, answer: null });
        continue;
      }
      if (answer === null) throw new GoogleCloudDnsError("unreadable");
      out.push({ name, type: set.type, answer });
    }
  }
  return out;
}

const exclusive = (type: string) => type === "CNAME";

function relativeNameOf(record: SessionRecord, domain: string, zone: string): string {
  return zoneRelativeName(domainToASCII(fqdnFor(record.host, domain)).toLowerCase(), zone);
}

/** Which session records still need writing, or (by throwing a `conflict`)
 * whether writing any of them would change or contradict what the zone
 * already holds. The Route 53 / IONOS rules, unchanged: records already
 * present are skipped, a CNAME never shares a name with another type,
 * A/AAAA/MX never gain a second value beside a different one, and TXT
 * coexists unless it is a second, different email policy of one kind (a
 * second SPF is refused, never merged or replaced). A set that is not simple
 * at a name and type we write is a conflict. */
export function planGoogleCloudDnsWrite(
  domain: string,
  records: SessionRecord[],
  zone: string,
  existing: ReadonlyArray<GoogleCloudDnsExistingRecord>,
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
    throw new GoogleCloudDnsError("conflict");
  for (const record of records) {
    const name = relativeNameOf(record, normalized, zone);
    const policy = record.type === "TXT" ? emailPolicyKindOf(record.value) : null;
    let alreadyPresent = false;
    for (const row of existing) {
      if (row.name !== name) continue;
      if (row.type !== record.type) {
        if (exclusive(row.type) || exclusive(record.type))
          throw new GoogleCloudDnsError("conflict");
        continue;
      }
      if (row.answer === null) throw new GoogleCloudDnsError("conflict");
      if (recordAnswerMatches(record.type, record.value, row.answer, record.priority)) {
        alreadyPresent = true;
        continue;
      }
      if (!allowsCoexistingValues(record.type)) throw new GoogleCloudDnsError("conflict");
      if (policy !== null && emailPolicyKindOf(row.answer) === policy)
        throw new GoogleCloudDnsError("conflict");
    }
    if (!alreadyPresent) toWrite.push(record);
  }
  return toWrite;
}

/** The body of changes.create: a `Change` with its additions and deletions. */
export interface GoogleCloudDnsChange {
  additions: GoogleCloudDnsRecordSet[];
  deletions: GoogleCloudDnsRecordSet[];
}

/**
 * The one Change for the record sets still to write, given what the zone
 * holds at those names. A set the zone does not have is an addition. A TXT
 * value for a simple TXT set the zone already has is the deletion of that set
 * exactly as read plus the addition of the set with every old value (in
 * order), the old TTL, and ours appended. Any other existing set at a name and
 * type we write never reaches here (planGoogleCloudDnsWrite refused it).
 */
export function googleCloudDnsChange(
  sets: readonly GoogleCloudDnsRecordSet[],
  existing: readonly GoogleCloudDnsExistingSet[],
): GoogleCloudDnsChange {
  const change: GoogleCloudDnsChange = { additions: [], deletions: [] };
  for (const set of sets) {
    const fqdn = set.name.replace(/\.$/, "");
    const current = existing.find((row) => row.fqdn === fqdn && row.type === set.type);
    if (current === undefined) {
      change.additions.push(set);
      continue;
    }
    if (set.type !== "TXT" || !current.simple || current.raw.ttl === undefined)
      throw new GoogleCloudDnsError("conflict");
    const kept = current.raw.rrdatas;
    const keptAnswers = kept.map((raw) => readGoogleCloudDnsTxtRrdata(raw));
    const added = set.rrdatas.filter(
      (value) => !keptAnswers.includes(readGoogleCloudDnsTxtRrdata(value)) && !kept.includes(value),
    );
    if (added.length === 0) continue;
    const old = { name: current.raw.name, type: current.type, ttl: current.raw.ttl, rrdatas: kept };
    change.deletions.push(old);
    change.additions.push({ ...old, rrdatas: [...kept, ...added] });
  }
  return change;
}

// ── managed zones ───────────────────────────────────────────────────────────

export interface GoogleCloudDnsManagedZone {
  /** The zone's resource name (the `{managedZone}` path parameter). */
  name: string;
  /** Lower-case, no trailing dot. */
  dnsName: string;
  public: boolean;
  /** Lower-case, no trailing dot. */
  nameServers: string[];
}

/** One page of managedZones.list ({"managedZones": [...], "nextPageToken"}).
 * A zone whose visibility is not stated "public" is never taken for public. */
export function readGoogleCloudDnsManagedZones(body: unknown): {
  zones: GoogleCloudDnsManagedZone[];
  nextPageToken: string | null;
} {
  try {
    if (typeof body !== "object" || body === null) throw new Error("page");
    const page = body as Record<string, unknown>;
    const list = page.managedZones === undefined ? [] : page.managedZones;
    if (!Array.isArray(list)) throw new Error("zones");
    const zones = list.map((value: unknown) => {
      if (typeof value !== "object" || value === null) throw new Error("zone");
      const zone = value as Record<string, unknown>;
      const servers = zone.nameServers === undefined ? [] : zone.nameServers;
      if (
        typeof zone.name !== "string" ||
        !/^[a-z][a-z0-9-]{0,62}$/.test(zone.name) ||
        typeof zone.dnsName !== "string" ||
        !Array.isArray(servers) ||
        !servers.every((ns) => typeof ns === "string")
      )
        throw new Error("zone fields");
      return {
        name: zone.name,
        dnsName: zone.dnsName.replace(/\.$/, "").toLowerCase(),
        public: zone.visibility === "public",
        nameServers: (servers as string[]).map((ns) => ns.trim().replace(/\.$/, "").toLowerCase()),
      };
    });
    const next = page.nextPageToken;
    if (next !== undefined && typeof next !== "string") throw new Error("token");
    return { zones, nextPageToken: typeof next === "string" && next ? next : null };
  } catch {
    throw new GoogleCloudDnsError("unreadable");
  }
}

/** True when every live nameserver of the domain's zone is one of this managed
 * zone's name servers: the live DNS answers from this zone. */
export function delegationMatches(
  zoneServers: readonly string[],
  live: readonly string[],
): boolean {
  const own = new Set(zoneServers.map((ns) => ns.trim().replace(/\.$/, "").toLowerCase()));
  const wanted = live.map((ns) => ns.trim().replace(/\.$/, "").toLowerCase()).filter(Boolean);
  return wanted.length > 0 && wanted.every((ns) => own.has(ns));
}

/** A Change's id and status from changes.create or changes.get
 * (status: "pending" or "done"). */
export function readGoogleCloudDnsChangeStatus(body: unknown): {
  id: string;
  status: "pending" | "done";
} {
  if (typeof body !== "object" || body === null) throw new GoogleCloudDnsError("unreadable");
  const { id, status } = body as Record<string, unknown>;
  if (typeof id !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(id))
    throw new GoogleCloudDnsError("unreadable");
  if (status !== "pending" && status !== "done") throw new GoogleCloudDnsError("unreadable");
  return { id, status };
}

// ── refusals ────────────────────────────────────────────────────────────────

/** Token-endpoint `error` codes that mean the key itself was refused (the
 * service-account guide's "JWT error codes" table). */
const CREDENTIAL_CODES = new Set([
  "invalid_grant",
  "invalid_client",
  "unauthorized_client",
  "disabled_client",
  "invalid_request",
]);

/** The fixed code of a Google error body, or null: the token endpoint's
 * `{"error": "invalid_grant"}`, or the API's `{"error": {"status": ...}}`.
 * Only matched against fixed lists; never forwarded. */
export function readGoogleErrorCode(body: string): string | null {
  try {
    const parsed = JSON.parse(body) as unknown;
    if (typeof parsed !== "object" || parsed === null) return null;
    const error = (parsed as Record<string, unknown>).error;
    if (typeof error === "string" && /^[a-z_]{1,64}$/.test(error)) return error;
    if (typeof error === "object" && error !== null) {
      const status = (error as Record<string, unknown>).status;
      if (typeof status === "string" && /^[A-Z_]{1,64}$/.test(status)) return status;
    }
  } catch {
    // not JSON: the status alone decides
  }
  return null;
}

/** The status-and-code reading shared by every call. */
export function googleCloudDnsStageFor(
  status: number,
  code: string | null,
  otherwise: GoogleCloudDnsStage,
): GoogleCloudDnsStage {
  if (code !== null && CREDENTIAL_CODES.has(code)) return "credentials";
  if (code === "invalid_scope") return "scope";
  if (status === 429 || code === "RESOURCE_EXHAUSTED") return "rate_limited";
  if (status === 401 || code === "UNAUTHENTICATED") return "credentials";
  if (status === 403 || code === "PERMISSION_DENIED") return "scope";
  return otherwise;
}

// ── the apply ───────────────────────────────────────────────────────────────

/** What the apply did: how many record sets the Change added (0 when every
 * record was already present), whether Cloud DNS reported it done within the
 * wait, or the fixed-stage error it stopped on. Never throws. */
export type GoogleCloudDnsApplyOutcome =
  { ok: true; written: number; done: boolean } | { ok: false; error: GoogleCloudDnsError };

export interface GoogleCloudDnsApplyDeps {
  fetch?: typeof fetch;
  /** The JWT clock. */
  now?: () => Date;
  /** The pause between changes.get polls. */
  sleep?: (ms: number) => Promise<void>;
  /** How long to wait for `done` (default GOOGLE_CLOUD_DNS_DONE_BUDGET_MS). */
  doneBudgetMs?: number;
}

/**
 * Exchange the pasted key for a bearer token, find the public managed zone
 * the domain is delegated to, read the record sets at every name we write,
 * refuse a conflict, then send ONE Change that only adds (plus the exact
 * old copy of a TXT set it extends), and wait (bounded) for it to be done.
 *
 * Endpoints (read 2026-12-15):
 *   - POST https://oauth2.googleapis.com/token                      (JWT bearer grant)
 *   - GET  /dns/v1/projects/{project}/managedZones?dnsName=<zone>.   (managedZones.list)
 *   - GET  /dns/v1/projects/{project}/managedZones/{zone}/rrsets?name=<fqdn>. (resourceRecordSets.list)
 *   - POST /dns/v1/projects/{project}/managedZones/{zone}/changes   (changes.create)
 *   - GET  /dns/v1/projects/{project}/managedZones/{zone}/changes/{id} (changes.get)
 *
 * The zone is chosen by the live delegation, not by name alone: a project can
 * hold a private zone, or a second public zone, with the domain's name, and
 * only the one whose name servers are the domain's live nameservers is the one
 * resolvers ask. None: `ownership`. More than one: `unreadable`.
 *
 * Every request and response shape is pinned, with the docs' own examples as
 * fixtures, by test/googleclouddns-contract.test.ts (MOCK transport); the
 * signer by RFC 7515's RS256 example. No Cloud DNS zone has been written
 * through this function live (no Google Cloud account holds a test zone);
 * scripts/provider-smoke/googleclouddns.mjs is the opt-in read-only live check.
 */
export async function applyGoogleCloudDnsRecords(
  input: {
    /** The pasted key file, exactly as pasted. */
    key: string;
    domain: string;
    records: SessionRecord[];
    expiresAt: Date;
    liveZone: GoogleCloudDnsLiveZone;
  },
  deps: GoogleCloudDnsApplyDeps = {},
): Promise<GoogleCloudDnsApplyOutcome> {
  const fetcher = deps.fetch ?? fetch;
  const now = deps.now ?? (() => new Date());
  const sleep = deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const doneBudget = deps.doneBudgetMs ?? GOOGLE_CLOUD_DNS_DONE_BUDGET_MS;

  async function send(
    otherwise: GoogleCloudDnsStage,
    url: URL,
    init: { method: "GET" | "POST"; headers: Record<string, string>; body?: string },
  ): Promise<unknown> {
    let response: Response;
    try {
      response = await fetcher(url.toString(), {
        method: init.method,
        headers: init.headers,
        ...(init.body === undefined ? {} : { body: init.body }),
        cache: "no-store",
        redirect: "error",
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
    } catch {
      throw new GoogleCloudDnsError(otherwise);
    }
    let text: string;
    try {
      text = await response.text();
    } catch {
      throw new GoogleCloudDnsError(response.ok ? "unreadable" : otherwise, response.status);
    }
    if (!response.ok) {
      const code = readGoogleErrorCode(text.slice(0, MAX_ERROR_BODY));
      throw new GoogleCloudDnsError(
        googleCloudDnsStageFor(response.status, code, otherwise),
        response.status,
      );
    }
    try {
      return JSON.parse(text) as unknown;
    } catch {
      throw new GoogleCloudDnsError("unreadable", response.status);
    }
  }

  let sent = false;
  try {
    const domain = normalizeDomain(input.domain);
    const zone = parseDomain(input.liveZone.zone);
    if (zone === null || (domain !== zone && !domain.endsWith(`.${zone}`)))
      throw new GoogleCloudDnsError("records");
    const wanted = googleCloudDnsRecordSets(domain, input.records, zone);
    const key = readGoogleServiceAccountKey(input.key);
    // The live delegation could not be read: nothing to match a zone against.
    if (input.liveZone.nameServers.length === 0) throw new GoogleCloudDnsError("read");

    // The assertion goes to the one hard-coded token host, never `token_uri`.
    const tokenUrl = new URL(GOOGLE_TOKEN_URL);
    const accessToken = readGoogleAccessToken(
      await send("read", tokenUrl, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          accept: "application/json",
        },
        body: googleTokenRequestBody(googleJwtAssertion(key, Math.floor(now().getTime() / 1000))),
      }),
    );

    const projectPath = `${DNS_API_PATH}/${encodeURIComponent(key.projectId)}/managedZones`;
    const dns = (
      otherwise: GoogleCloudDnsStage,
      path: string,
      query: Record<string, string> = {},
      body?: unknown,
    ) => {
      const url = new URL(`${projectPath}${path}`, GOOGLE_CLOUD_DNS_API_ORIGIN);
      for (const [name, value] of Object.entries(query)) url.searchParams.set(name, value);
      // The bearer token never goes to any host but the one hard-coded above.
      if (url.origin !== GOOGLE_CLOUD_DNS_API_ORIGIN)
        throw new Error("Cloud DNS request URL is not on GOOGLE_CLOUD_DNS_API_ORIGIN");
      return send(otherwise, url, {
        method: body === undefined ? "GET" : "POST",
        headers: {
          authorization: `Bearer ${accessToken}`,
          accept: "application/json",
          ...(body === undefined ? {} : { "content-type": "application/json" }),
        },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
    };
    // A 404 on a project read: the key's project does not exist (or is not
    // visible to it), so no zone here serves the domain.
    const ownership404 = (error: unknown): never => {
      if (error instanceof GoogleCloudDnsError && error.status === 404)
        throw new GoogleCloudDnsError("ownership", 404);
      throw error;
    };

    const named: GoogleCloudDnsManagedZone[] = [];
    let pageToken: string | null = null;
    for (let page = 0; ; page++) {
      if (page >= MAX_PAGES) throw new GoogleCloudDnsError("unreadable");
      const result = readGoogleCloudDnsManagedZones(
        await dns("read", "", {
          dnsName: `${zone}.`,
          ...(pageToken === null ? {} : { pageToken }),
        }).catch(ownership404),
      );
      named.push(...result.zones.filter((candidate) => candidate.dnsName === zone));
      if (named.length > MAX_SAME_NAME_ZONES) throw new GoogleCloudDnsError("unreadable");
      pageToken = result.nextPageToken;
      if (pageToken === null) break;
    }
    const matching = named.filter(
      (candidate) =>
        candidate.public && delegationMatches(candidate.nameServers, input.liveZone.nameServers),
    );
    if (matching.length === 0) throw new GoogleCloudDnsError("ownership");
    if (matching.length > 1) throw new GoogleCloudDnsError("unreadable");
    const zonePath = `/${encodeURIComponent(matching[0]!.name)}`;

    const existing: GoogleCloudDnsExistingSet[] = [];
    for (const fqdn of new Set(wanted.map((set) => set.name.replace(/\.$/, "")))) {
      let token: string | null = null;
      for (let page = 0; ; page++) {
        if (page >= MAX_PAGES) throw new GoogleCloudDnsError("unreadable");
        const result = readGoogleCloudDnsRecordSetPage(
          await dns("read", `${zonePath}/rrsets`, {
            name: `${fqdn}.`,
            ...(token === null ? {} : { pageToken: token }),
          }).catch(ownership404),
          fqdn,
        );
        existing.push(...result.sets);
        token = result.nextPageToken;
        if (token === null) break;
      }
    }
    const toWrite = planGoogleCloudDnsWrite(
      domain,
      input.records,
      zone,
      normalizeGoogleCloudDnsSets(existing, zone),
    );
    if (toWrite.length === 0) return { ok: true, written: 0, done: true };
    const change = googleCloudDnsChange(googleCloudDnsRecordSets(domain, toWrite, zone), existing);
    if (change.additions.length === 0) return { ok: true, written: 0, done: true };
    if (input.expiresAt.getTime() <= Date.now()) throw new GoogleCloudDnsError("expired");

    sent = true;
    let info: { id: string; status: "pending" | "done" };
    try {
      info = readGoogleCloudDnsChangeStatus(
        await dns(
          "write",
          `${zonePath}/changes`,
          {},
          {
            kind: "dns#change",
            additions: change.additions,
            ...(change.deletions.length === 0 ? {} : { deletions: change.deletions }),
          },
        ),
      );
    } catch (error) {
      if (error instanceof GoogleCloudDnsError) {
        // 409 alreadyExists / 412 conditionNotMet: a set appeared or changed
        // since our read, and the Change was refused whole. A 400 is a Change
        // Cloud DNS rejects outright. Nothing was applied either way, and
        // pasting again cannot change that.
        if (error.stage === "write" && (error.status === 409 || error.status === 412))
          throw new GoogleCloudDnsError("conflict", error.status);
        if (error.stage === "write" && error.status === 400)
          throw new GoogleCloudDnsError("conflict", 400);
        // A refusal before anything was applied stays retryable.
        if (
          error.stage === "credentials" ||
          error.stage === "scope" ||
          error.stage === "rate_limited"
        ) {
          sent = false;
          throw error;
        }
        // An unreadable 200: the Change was accepted.
        if (error.stage === "unreadable")
          return { ok: true, written: change.additions.length, done: false };
      }
      throw error;
    }

    // Wait for `done`, bounded by the clock and by the number of polls. A
    // failed or refused poll (dns.changes.get not granted, say) ends the wait,
    // never the apply: the Change is in.
    const deadline = Date.now() + doneBudget;
    const maxPolls = Math.floor(doneBudget / DONE_INTERVAL_MS);
    let status = info.status;
    for (
      let polls = 0;
      status !== "done" && polls < maxPolls && Date.now() + DONE_INTERVAL_MS <= deadline;
      polls++
    ) {
      await sleep(DONE_INTERVAL_MS);
      try {
        status = readGoogleCloudDnsChangeStatus(
          await dns("read", `${zonePath}/changes/${encodeURIComponent(info.id)}`),
        ).status;
      } catch {
        break;
      }
    }
    return { ok: true, written: change.additions.length, done: status === "done" };
  } catch (error) {
    // Every provider failure is already a fixed-stage GoogleCloudDnsError.
    // Anything else is a defect in this function; it is replaced, never
    // forwarded, so no exception raised while the key was in scope leaves
    // here. Once the Change was sent and its fate is unknown, it is `write`.
    const stage = error instanceof GoogleCloudDnsError ? error.stage : sent ? "write" : "read";
    const status = error instanceof GoogleCloudDnsError ? error.status : undefined;
    return { ok: false, error: new GoogleCloudDnsError(stage, status) };
  }
}
