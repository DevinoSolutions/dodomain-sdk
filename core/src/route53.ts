// Amazon Route 53 API (API version 2013-04-01; the API Reference and the
// Developer Guide at docs.aws.amazon.com/Route53/, read on 2026-12-15). Global
// endpoint https://route53.amazonaws.com, every request signed with AWS
// Signature Version 4 for region us-east-1, service route53 (AWS General
// Reference, "Amazon Route 53 endpoints and quotas": "When you use the Route 53
// API to submit requests, use the same Regions as above to sign requests";
// us-east-1 outside the China Regions). XML bodies. The end user creates an IAM
// access key (access key ID + secret access key) for a least-privilege policy,
// pastes both into the hosted connect page, and this module uses them for ONE
// request.
//
// The credential boundary: the key pair enters `applyRoute53Records` and
// leaves only as a SigV4 signature (core route53-sigv4.ts) on requests to
// route53.amazonaws.com; the secret itself never leaves the process. It is
// never returned, never put on an error (Route53Error carries a fixed stage
// and an HTTP status, nothing else, and never a cause), and never written
// anywhere: this file may not import persistence, logging or telemetry
// (scripts/check-route53-bans.sh). An error body is read for its `<Code>`
// only, matched against fixed lists, and never forwarded.
//
// The no-clobber write: Route 53 keys records by record set (name + type) and
// applies a change batch atomically ("Route 53 validates the changes in the
// request and then either makes all or none of the changes"). This module
// sends ONE batch per apply and never an UPSERT:
//   - a record set the zone does not have goes out as CREATE, which Route 53
//     refuses (the whole batch) if the set appeared meanwhile;
//   - a value added to an existing simple TXT set goes out as DELETE of the
//     set exactly as it was read ("To delete a resource record set, you must
//     specify all the same values that you specified when you created it")
//     plus CREATE of the same set with every old value, the old TTL, and ours
//     appended. If the set changed between our read and our write, the DELETE
//     no longer matches and Route 53 refuses the whole batch, so a concurrent
//     edit is never overwritten: an UPSERT with optimistic concurrency.
// Nothing else is ever deleted, and an existing A/AAAA/CNAME/MX value is never
// changed (the shared conflict rules below).
import { domainToASCII } from "node:url";

import { emailPolicyKindOf } from "./email-records.ts";
import {
  allowsCoexistingValues,
  hasAddressRecordConflict,
  isRoute53Writable,
  recordAnswerMatches,
  requiresPriority,
  writtenTtl,
} from "./record-capabilities.ts";
import { fqdnFor, zoneRelativeName, zRecords, type SessionRecord } from "./records.ts";
import { signSigV4 } from "./route53-sigv4.ts";

/** The ONE host a pasted Route 53 key ever signs a request for. Hard-coded,
 * never configurable: no deployment setting can point a customer's key
 * elsewhere, and every request URL is checked against it before it is sent. */
export const ROUTE53_API_ORIGIN = "https://route53.amazonaws.com";
/** The API version path every request starts with. */
const ROUTE53_API_PATH = "/2013-04-01";
/** SigV4 scope for the global endpoint (AWS General Reference, r53.html). */
const ROUTE53_SIGNING_REGION = "us-east-1";
const ROUTE53_SIGNING_SERVICE = "route53";
/** The request namespace (ChangeResourceRecordSets "Request Syntax"). */
export const ROUTE53_XMLNS = "https://route53.amazonaws.com/doc/2013-04-01/";

/** The pasted credential, as the apply route receives it. Shape only: whether
 * AWS accepts it is decided by AWS. */
export interface Route53Credentials {
  accessKeyId: string;
  secretAccessKey: string;
}

/** The zone the domain's records live in, as live DNS delegates it (the flow
 * reads it with core zone-walk.ts nearestZoneCut): its name and its
 * nameservers. The hosted zone written to is the one whose Route 53
 * delegation set holds these nameservers. */
export interface Route53LiveZone {
  zone: string;
  nameServers: readonly string[];
}

const REQUEST_TIMEOUT_MS = 10_000;
/** How long the apply waits for GetChange to report INSYNC ("Changes generally
 * propagate to all Route 53 name servers managing the hosted zone within 60
 * seconds"). The wait is bounded so one request never runs for a minute: on
 * timeout the records are accepted and the shared DNS verification decides. */
export const ROUTE53_SYNC_BUDGET_MS = 20_000;
const ROUTE53_SYNC_INTERVAL_MS = 2_000;
/** A TXT character-string is at most 255 characters; a Value at most 4,000
 * (Developer Guide, "TXT record type"; API Reference, ResourceRecord). */
const TXT_CHUNK = 255;
const MAX_VALUE = 4000;
/** Pages of one name's record sets read before giving up (100 sets each). */
const MAX_RRSET_PAGES = 3;
/** Hosted zones one name may have in an account before we stop guessing. */
const MAX_SAME_NAME_ZONES = 5;
/** An error body is read for its code only, and only this much of it. */
const MAX_ERROR_BODY = 8192;

/**
 * Where a Route 53 apply stopped. The IONOS/Spaceship stages:
 *
 * - `records`      the session's records cannot be written through this API.
 * - `credentials`  AWS refused the key itself (InvalidClientTokenId,
 *                  SignatureDoesNotMatch, ...): wrong, inactive or deleted.
 * - `scope`        AWS refused the action (AccessDenied): the key's policy
 *                  does not allow it.
 * - `ownership`    no public hosted zone this key reaches is the one the
 *                  domain is delegated to.
 * - `rate_limited` Route 53 answered Throttling or PriorRequestNotComplete.
 * - `read`         a read failed in transit or with a server error, or the
 *                  live delegation could not be read. Nothing was written.
 * - `unreadable`   Route 53 answered, but not in a shape we can read with confidence.
 * - `conflict`     existing records would be changed or contradicted, or
 *                  Route 53 refused the batch (InvalidChangeBatch).
 * - `expired`      the session expired before the write was sent.
 * - `write`        the write failed in transit or with a server error. The
 *                  batch may or may not have been applied.
 */
export type Route53Stage =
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
export class Route53Error extends Error {
  readonly stage: Route53Stage;
  readonly status: number | undefined;
  constructor(stage: Route53Stage, status?: number) {
    super(`Route 53 ${stage} failed${status === undefined ? "" : ` (HTTP ${status})`}`);
    this.name = "Route53Error";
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
  if (normalized === null) throw new Route53Error("records");
  return normalized;
}

// ── XML ─────────────────────────────────────────────────────────────────────
// Route 53 speaks a small, regular XML: elements, attributes (only xmlns),
// text and the five predefined entities. This reader takes exactly that and
// refuses everything else (CDATA, comments, DOCTYPE, processing instructions
// other than the leading declaration), so a body it cannot read with
// confidence becomes `unreadable`, never a guess.

export interface XmlElement {
  name: string;
  children: XmlElement[];
  text: string;
}

const ENTITY: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };

function decodeEntities(raw: string): string {
  return raw.replace(/&(#x[0-9a-fA-F]+|#\d+|[a-z]+);/g, (whole, ref: string) => {
    if (ref.startsWith("#x")) return String.fromCodePoint(Number.parseInt(ref.slice(2), 16));
    if (ref.startsWith("#")) return String.fromCodePoint(Number.parseInt(ref.slice(1), 10));
    const value = ENTITY[ref];
    if (value === undefined) throw new Error("XML: unknown entity");
    return value;
  });
}

/** Parses one XML document into its root element. Throws on anything outside
 * the subset described above. Local names only (a prefix is dropped). */
export function parseRoute53Xml(xml: string): XmlElement {
  let i = 0;
  const s = xml.replace(/^﻿/, "");
  const skipSpace = () => {
    while (i < s.length && /\s/.test(s[i]!)) i++;
  };
  skipSpace();
  if (s.startsWith("<?xml", i)) {
    const end = s.indexOf("?>", i);
    if (end < 0) throw new Error("XML: unterminated declaration");
    i = end + 2;
  }
  const stack: XmlElement[] = [];
  let root: XmlElement | null = null;
  while (i < s.length) {
    if (s[i] === "<") {
      if (s.startsWith("</", i)) {
        const end = s.indexOf(">", i);
        if (end < 0) throw new Error("XML: unterminated end tag");
        const name = s
          .slice(i + 2, end)
          .trim()
          .replace(/^[^:]*:/, "");
        const open = stack.pop();
        if (!open || open.name !== name) throw new Error("XML: mismatched end tag");
        i = end + 1;
        if (stack.length === 0) {
          root = open;
          skipSpace();
          if (i < s.length) throw new Error("XML: content after the root element");
        }
        continue;
      }
      if (s[i + 1] === "!" || s[i + 1] === "?") throw new Error("XML: unsupported markup");
      const end = s.indexOf(">", i);
      if (end < 0) throw new Error("XML: unterminated start tag");
      let inner = s.slice(i + 1, end);
      const selfClosing = inner.endsWith("/");
      if (selfClosing) inner = inner.slice(0, -1);
      const match = /^([A-Za-z_][\w.:-]*)((?:\s+[\w.:-]+\s*=\s*(?:"[^"<]*"|'[^'<]*'))*)\s*$/.exec(
        inner,
      );
      if (!match) throw new Error("XML: malformed start tag");
      const element: XmlElement = {
        name: match[1]!.replace(/^[^:]*:/, ""),
        children: [],
        text: "",
      };
      if (stack.length === 0 && root !== null) throw new Error("XML: two root elements");
      stack.at(-1)?.children.push(element);
      i = end + 1;
      if (selfClosing) {
        if (stack.length === 0) {
          root = element;
          skipSpace();
          if (i < s.length) throw new Error("XML: content after the root element");
        }
      } else {
        stack.push(element);
      }
      continue;
    }
    const next = s.indexOf("<", i);
    const raw = s.slice(i, next < 0 ? s.length : next);
    const open = stack.at(-1);
    if (!open) {
      if (raw.trim()) throw new Error("XML: text outside the root element");
    } else {
      open.text += decodeEntities(raw);
    }
    i = next < 0 ? s.length : next;
  }
  if (stack.length > 0 || root === null) throw new Error("XML: unterminated document");
  return root;
}

const childrenNamed = (el: XmlElement, name: string) =>
  el.children.filter((child) => child.name === name);
function childNamed(el: XmlElement, name: string): XmlElement | undefined {
  const found = childrenNamed(el, name);
  if (found.length > 1) throw new Error(`XML: more than one ${name}`);
  return found[0];
}
const textOf = (el: XmlElement | undefined) => (el === undefined ? undefined : el.text.trim());

function escapeXml(value: string): string {
  return value.replace(
    /[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;" })[c]!,
  );
}

// ── names and values ────────────────────────────────────────────────────────

/** A Route 53 name as the API returns it (fully qualified, trailing dot,
 * anything but a-z 0-9 - _ as a \ooo octal escape; Developer Guide, "DNS
 * domain name format") in our form: escapes undone, lower-case, no trailing
 * dot. Null when it cannot be read with confidence. */
export function readRoute53Name(raw: string): string | null {
  let out = "";
  const text = raw.trim();
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (c !== "\\") {
      out += c;
      continue;
    }
    const octal = /^[0-3][0-7]{2}/.exec(text.slice(i + 1, i + 4));
    if (octal) {
      out += String.fromCharCode(Number.parseInt(octal[0], 8));
      i += 3;
      continue;
    }
    if (i + 1 >= text.length) return null;
    out += text[i + 1];
    i++;
  }
  const name = out.replace(/\.$/, "").toLowerCase();
  return name && /^[\x21-\x7E]+$/.test(name) ? name : null;
}

/**
 * A TXT value in the form the API takes it (Developer Guide, "TXT record
 * type"): one or more double-quoted strings of at most 255 characters in the
 * same Value, `"` and `\` escaped with a backslash, and any byte outside
 * 0x20..0x7E as a \three-digit octal escape. A space stays a space, as in the
 * guide's own example ("v=spf1 ip4:192.168.0.1/16 -all").
 */
export function route53TxtValue(value: string): string {
  const bytes = new TextEncoder().encode(value);
  const chunks: string[] = [];
  for (let start = 0; start < bytes.length || start === 0; start += TXT_CHUNK) {
    let chunk = "";
    for (const byte of bytes.subarray(start, start + TXT_CHUNK)) {
      if (byte === 0x22 || byte === 0x5c) chunk += `\\${String.fromCharCode(byte)}`;
      else if (byte < 0x20 || byte > 0x7e) chunk += `\\${byte.toString(8).padStart(3, "0")}`;
      else chunk += String.fromCharCode(byte);
    }
    chunks.push(`"${chunk}"`);
    if (bytes.length === 0) break;
  }
  return chunks.join(" ");
}

/** A TXT Value as the API returns it, as the one string a resolver answers:
 * the quoted strings joined, escapes undone. A bare (unquoted) value is taken
 * as is. Null when a quoted form does not parse. */
export function readRoute53TxtValue(raw: string): string | null {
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
        const octal = /^[0-3][0-7]{2}/.exec(text.slice(i + 1, i + 4));
        if (octal) {
          bytes.push(Number.parseInt(octal[0], 8));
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

/** One record set a CREATE carries: the FULL name with a trailing dot, the
 * type, its values in the API's Value form, and its TTL (the API requires
 * one on every non-alias set). */
export interface Route53RecordSet {
  name: string;
  type: string;
  ttl: number;
  values: string[];
}

/**
 * The record sets a write carries for these session records, grouped by name
 * and type, inside `zone`. Every record is composed against the SESSION
 * domain, exactly as verification composes it, and must land inside the zone.
 * A CNAME at the zone apex is refused (Developer Guide, "CNAME record type":
 * "You cannot create a CNAME record for example.com"), so the session goes to
 * guided setup instead of a batch Route 53 would refuse. A TTL outside the
 * tier's window is moved to the nearest bound (record-capabilities.ts
 * TIER_TTL_RULES): verification compares values, never TTLs. Within one set
 * the largest written TTL wins; a set holds one TTL.
 *
 * Value forms (Developer Guide, "Supported DNS record types", the API
 * examples): A/AAAA as given ("<Value>192.0.2.1</Value>"), CNAME as a bare
 * host name ("<Value>hostname.example.com</Value>"), MX as "<priority>
 * <host>" ("<Value>10 mail.example.com</Value>"), TXT quoted and split
 * (route53TxtValue).
 */
export function route53RecordSets(
  domain: string,
  records: SessionRecord[],
  zone: string,
): Route53RecordSet[] {
  const normalized = normalizeDomain(domain);
  const parsed = zRecords.min(1).safeParse(records);
  if (!parsed.success) throw new Route53Error("records");
  const sets = new Map<string, Route53RecordSet>();
  for (const record of parsed.data) {
    if (!isRoute53Writable(record.type)) throw new Route53Error("records");
    const fqdn = domainToASCII(fqdnFor(record.host, normalized)).toLowerCase();
    if (!fqdn || (fqdn !== zone && !fqdn.endsWith(`.${zone}`))) throw new Route53Error("records");
    if (!/^[a-z0-9_*-]+(?:\.[a-z0-9_-]+)*$/.test(fqdn)) throw new Route53Error("records");
    if (record.type === "CNAME" && fqdn === zone) throw new Route53Error("records");
    if (record.ttl !== undefined && record.ttl <= 0) throw new Route53Error("records");
    // The API requires a TTL on every non-alias set; TIER_TTL_RULES gives one
    // (`unrequested`) when the record requests none.
    const ttl = writtenTtl("route53_api_key", record.ttl);
    if (ttl === null) throw new Route53Error("records");
    const value = record.value.trim();
    if (!value) throw new Route53Error("records");
    let rendered: string;
    if (requiresPriority(record.type)) {
      if (record.priority === undefined || record.priority < 0 || record.priority > 65535)
        throw new Route53Error("records");
      rendered = `${record.priority} ${value.replace(/\.$/, "")}`;
    } else if (record.type === "CNAME") {
      rendered = value.replace(/\.$/, "");
    } else if (record.type === "TXT") {
      // TXT goes as the session holds it (case and spacing are the token).
      rendered = route53TxtValue(record.value);
    } else {
      rendered = value;
    }
    if (rendered.length > MAX_VALUE || !/^[\x20-\x7E]+$/.test(rendered))
      throw new Route53Error("records");
    const key = `${fqdn}\u0000${record.type}`;
    const set = sets.get(key) ?? { name: `${fqdn}.`, type: record.type, ttl, values: [] };
    if (!set.values.includes(rendered)) set.values.push(rendered);
    set.ttl = Math.max(set.ttl, ttl);
    sets.set(key, set);
  }
  return [...sets.values()];
}

// ── what the zone holds ─────────────────────────────────────────────────────

/** A record set as ListResourceRecordSets returned it. `raw` keeps the exact
 * name, TTL and values, so a DELETE can name the set exactly as it is. */
export interface Route53ExistingSet {
  /** Our form of the name (readRoute53Name). */
  fqdn: string;
  type: string;
  /** A simple set: only Name, Type, TTL and ResourceRecords. Anything else
   * (alias, weighted, latency, failover, geolocation, multivalue, a health
   * check, a traffic policy) is never compared or changed, only refused. */
  simple: boolean;
  raw: { name: string; ttl: number | undefined; values: string[] };
}

const SIMPLE_SET_FIELDS = new Set(["Name", "Type", "TTL", "ResourceRecords"]);

function readRecordSet(el: XmlElement): Route53ExistingSet {
  const rawName = textOf(childNamed(el, "Name"));
  const type = textOf(childNamed(el, "Type"))?.toUpperCase();
  if (rawName === undefined || !type || !/^[A-Z0-9]+$/.test(type)) throw new Error("XML: set");
  const fqdn = readRoute53Name(rawName);
  if (fqdn === null) throw new Error("XML: set name");
  const ttlText = textOf(childNamed(el, "TTL"));
  const ttl = ttlText === undefined ? undefined : Number(ttlText);
  if (ttl !== undefined && (!Number.isSafeInteger(ttl) || ttl < 0)) throw new Error("XML: ttl");
  const records = childNamed(el, "ResourceRecords");
  const values = records
    ? childrenNamed(records, "ResourceRecord").map((rr) => {
        const value = childNamed(rr, "Value")?.text;
        if (value === undefined) throw new Error("XML: value");
        return value;
      })
    : [];
  const simple =
    el.children.every((child) => SIMPLE_SET_FIELDS.has(child.name)) &&
    ttl !== undefined &&
    values.length > 0;
  return { fqdn, type, simple, raw: { name: rawName, ttl, values } };
}

/** One page of ListResourceRecordSets: the sets named exactly `fqdn`, and
 * whether more sets of that name may follow. */
export function readRoute53RecordSetPage(
  xml: string,
  fqdn: string,
): {
  sets: Route53ExistingSet[];
  next: { name: string; type: string; identifier?: string } | null;
} {
  let root: XmlElement;
  try {
    root = parseRoute53Xml(xml);
    if (root.name !== "ListResourceRecordSetsResponse") throw new Error("XML: root");
    const list = childNamed(root, "ResourceRecordSets");
    const all = list ? childrenNamed(list, "ResourceRecordSet").map(readRecordSet) : [];
    const sets = all.filter((set) => set.fqdn === fqdn);
    const truncated = textOf(childNamed(root, "IsTruncated")) === "true";
    const nextName = textOf(childNamed(root, "NextRecordName"));
    const nextType = textOf(childNamed(root, "NextRecordType"));
    const nextIdentifier = textOf(childNamed(root, "NextRecordIdentifier"));
    const continues =
      truncated && nextName !== undefined && nextType !== undefined
        ? readRoute53Name(nextName) === fqdn
        : false;
    return {
      sets,
      next: continues
        ? {
            name: nextName!,
            type: nextType!,
            ...(nextIdentifier === undefined ? {} : { identifier: nextIdentifier }),
          }
        : null,
    };
  } catch {
    throw new Route53Error("unreadable");
  }
}

/** One existing value at a name, in the form the conflict guard compares. */
export interface Route53ExistingRecord {
  /** Zone-relative, lower-case, "@" for the apex. */
  name: string;
  type: string;
  /** The value in resolver-answer form ("10 mx.example.com" for MX, TXT
   * joined and unquoted), or null when it is never compared: a type we do not
   * read, or any value of a set that is not simple (an alias A has no value
   * of its own). Null can only ever conflict. */
  answer: string | null;
}

/** Every value of these sets in the form the conflict guard compares. Throws
 * `unreadable` on the first value it cannot read with confidence. */
export function normalizeRoute53Sets(
  sets: readonly Route53ExistingSet[],
  zone: string,
): Route53ExistingRecord[] {
  const out: Route53ExistingRecord[] = [];
  for (const set of sets) {
    const name = zoneRelativeName(set.fqdn, zone);
    if (!set.simple) {
      out.push({ name, type: set.type, answer: null });
      continue;
    }
    for (const raw of set.raw.values) {
      let answer: string | null;
      if (set.type === "A" || set.type === "AAAA") answer = raw.trim() || null;
      else if (set.type === "CNAME") answer = raw.trim().replace(/\.$/, "") || null;
      else if (set.type === "TXT") answer = readRoute53TxtValue(raw);
      else if (set.type === "MX") {
        const mx = /^(\d{1,5})\s+(\S+)$/.exec(raw.trim());
        answer = mx ? `${mx[1]} ${mx[2]!.replace(/\.$/, "")}` : null;
      } else {
        out.push({ name, type: set.type, answer: null });
        continue;
      }
      if (answer === null) throw new Route53Error("unreadable");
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
 * already holds. The Spaceship/IONOS/Gandi rules, unchanged: records already
 * present are skipped, a CNAME never shares a name with another type,
 * A/AAAA/MX never gain a second value beside a different one, and TXT
 * coexists unless it is a second, different email policy of one kind (a
 * second SPF is refused, never merged or replaced). A set that is not simple
 * (alias, weighted, ...) at a name and type we write is a conflict. */
export function planRoute53Write(
  domain: string,
  records: SessionRecord[],
  zone: string,
  existing: ReadonlyArray<Route53ExistingRecord>,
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
    throw new Route53Error("conflict");
  for (const record of records) {
    const name = relativeNameOf(record, normalized, zone);
    const policy = record.type === "TXT" ? emailPolicyKindOf(record.value) : null;
    let alreadyPresent = false;
    for (const row of existing) {
      if (row.name !== name) continue;
      if (row.type !== record.type) {
        if (exclusive(row.type) || exclusive(record.type)) throw new Route53Error("conflict");
        continue;
      }
      if (row.answer === null) throw new Route53Error("conflict");
      if (recordAnswerMatches(record.type, record.value, row.answer, record.priority)) {
        alreadyPresent = true;
        continue;
      }
      if (!allowsCoexistingValues(record.type)) throw new Route53Error("conflict");
      if (policy !== null && emailPolicyKindOf(row.answer) === policy)
        throw new Route53Error("conflict");
    }
    if (!alreadyPresent) toWrite.push(record);
  }
  return toWrite;
}

/** One change in a batch. */
export type Route53Change =
  | { action: "CREATE"; set: Route53RecordSet }
  | {
      action: "DELETE";
      set: { name: string; type: string; ttl: number; values: string[] };
    };

/**
 * The changes one batch carries for the record sets still to write, given
 * what the zone holds at those names. A set the zone does not have is a
 * CREATE. A TXT value for a simple TXT set the zone already has is DELETE of
 * that set exactly as read, then CREATE with every old value (in order), the
 * old TTL, and ours appended: the set's other values and its TTL stay as the
 * customer left them. Any other existing set at a name and type we write
 * never reaches here (planRoute53Write refused it).
 */
export function route53Changes(
  sets: readonly Route53RecordSet[],
  existing: readonly Route53ExistingSet[],
): Route53Change[] {
  const changes: Route53Change[] = [];
  for (const set of sets) {
    const fqdn = set.name.replace(/\.$/, "");
    const current = existing.find((row) => row.fqdn === fqdn && row.type === set.type);
    if (current === undefined) {
      changes.push({ action: "CREATE", set });
      continue;
    }
    if (set.type !== "TXT" || !current.simple || current.raw.ttl === undefined)
      throw new Route53Error("conflict");
    const kept = current.raw.values;
    const keptAnswers = kept.map((raw) => readRoute53TxtValue(raw));
    const added = set.values.filter(
      (value) => !keptAnswers.includes(readRoute53TxtValue(value)) && !kept.includes(value),
    );
    if (added.length === 0) continue;
    const old = {
      name: current.raw.name,
      type: current.type,
      ttl: current.raw.ttl,
      values: kept,
    };
    changes.push({ action: "DELETE", set: old });
    changes.push({ action: "CREATE", set: { ...old, values: [...kept, ...added] } });
  }
  return changes;
}

/** The ChangeResourceRecordSetsRequest body for these changes, in the element
 * order of the API Reference's "Basic Syntax" example (Name, Type, TTL,
 * ResourceRecords). No Comment is sent. */
export function route53ChangeBatchXml(changes: readonly Route53Change[]): string {
  const change = ({ action, set }: Route53Change) =>
    `<Change><Action>${action}</Action><ResourceRecordSet><Name>${escapeXml(set.name)}</Name><Type>${escapeXml(set.type)}</Type><TTL>${set.ttl}</TTL><ResourceRecords>${set.values
      .map((value) => `<ResourceRecord><Value>${escapeXml(value)}</Value></ResourceRecord>`)
      .join("")}</ResourceRecords></ResourceRecordSet></Change>`;
  return `<?xml version="1.0" encoding="UTF-8"?>\n<ChangeResourceRecordSetsRequest xmlns="${ROUTE53_XMLNS}"><ChangeBatch><Changes>${changes.map(change).join("")}</Changes></ChangeBatch></ChangeResourceRecordSetsRequest>`;
}

// ── hosted zones ────────────────────────────────────────────────────────────

export interface Route53HostedZone {
  /** The bare id ("Z1PA6795UKMFR9"), without the "/hostedzone/" prefix. */
  id: string;
  /** Our form of the zone name (readRoute53Name). */
  name: string;
  privateZone: boolean;
}

const bareId = (raw: string | undefined, prefix: string): string | null => {
  const id = raw?.replace(new RegExp(`^/${prefix}/`), "");
  return id && /^[A-Z0-9]{1,32}$/.test(id) ? id : null;
};

/** The hosted zones a ListHostedZonesByName page lists, and whether it was
 * cut short. */
export function readRoute53HostedZones(xml: string): {
  zones: Route53HostedZone[];
  truncated: boolean;
} {
  try {
    const root = parseRoute53Xml(xml);
    if (root.name !== "ListHostedZonesByNameResponse") throw new Error("XML: root");
    const list = childNamed(root, "HostedZones");
    const zones = (list ? childrenNamed(list, "HostedZone") : []).map((zone) => {
      const id = bareId(textOf(childNamed(zone, "Id")), "hostedzone");
      const rawName = textOf(childNamed(zone, "Name"));
      const name = rawName === undefined ? null : readRoute53Name(rawName);
      const config = childNamed(zone, "Config");
      const privateText = config ? textOf(childNamed(config, "PrivateZone")) : undefined;
      if (id === null || name === null) throw new Error("XML: zone");
      // A zone whose privacy is not stated is never taken for public.
      return { id, name, privateZone: privateText !== "false" };
    });
    return { zones, truncated: textOf(childNamed(root, "IsTruncated")) === "true" };
  } catch {
    throw new Route53Error("unreadable");
  }
}

/** A GetHostedZone answer's delegation set nameservers (lower-case, no
 * trailing dot) and whether the zone is private. */
export function readRoute53Delegation(xml: string): {
  nameServers: string[];
  privateZone: boolean;
} {
  try {
    const root = parseRoute53Xml(xml);
    if (root.name !== "GetHostedZoneResponse") throw new Error("XML: root");
    const zone = childNamed(root, "HostedZone");
    const config = zone ? childNamed(zone, "Config") : undefined;
    const privateText = config ? textOf(childNamed(config, "PrivateZone")) : undefined;
    const delegation = childNamed(root, "DelegationSet");
    const servers = delegation ? childNamed(delegation, "NameServers") : undefined;
    const nameServers = (servers ? childrenNamed(servers, "NameServer") : []).map((ns) =>
      ns.text.trim().replace(/\.$/, "").toLowerCase(),
    );
    return { nameServers, privateZone: privateText !== "false" };
  } catch {
    throw new Route53Error("unreadable");
  }
}

/** True when every live nameserver of the domain's zone is in this hosted
 * zone's delegation set: the live DNS answers from this zone. */
export function delegationMatches(delegation: readonly string[], live: readonly string[]): boolean {
  const own = new Set(delegation.map((ns) => ns.trim().replace(/\.$/, "").toLowerCase()));
  const wanted = live.map((ns) => ns.trim().replace(/\.$/, "").toLowerCase()).filter(Boolean);
  return wanted.length > 0 && wanted.every((ns) => own.has(ns));
}

/** A ChangeInfo's bare id and status from a ChangeResourceRecordSets or
 * GetChange answer. */
export function readRoute53ChangeInfo(
  xml: string,
  root: "ChangeResourceRecordSetsResponse" | "GetChangeResponse",
): { id: string; status: "PENDING" | "INSYNC" } {
  try {
    const doc = parseRoute53Xml(xml);
    if (doc.name !== root) throw new Error("XML: root");
    const info = childNamed(doc, "ChangeInfo");
    const id = bareId(info ? textOf(childNamed(info, "Id")) : undefined, "change");
    const status = info ? textOf(childNamed(info, "Status")) : undefined;
    if (id === null || (status !== "PENDING" && status !== "INSYNC")) throw new Error("XML");
    return { id, status };
  } catch {
    throw new Route53Error("unreadable");
  }
}

// ── refusals ────────────────────────────────────────────────────────────────

/** Codes that mean the key itself was refused (AWS Common Error Types;
 * IAM/STS signing errors). */
const CREDENTIAL_CODES = new Set([
  "InvalidClientTokenId",
  "UnrecognizedClientException",
  "SignatureDoesNotMatch",
  "IncompleteSignature",
  "ExpiredToken",
  "ExpiredTokenException",
  "InvalidAccessKeyId",
  "MissingAuthenticationToken",
]);
/** Codes that mean the key is fine but its policy does not allow the action. */
const SCOPE_CODES = new Set([
  "AccessDenied",
  "AccessDeniedException",
  "NotAuthorized",
  "OptInRequired",
]);
/** Codes that mean "slow down" (Developer Guide, "Quotas": Throttling;
 * ChangeResourceRecordSets: PriorRequestNotComplete). */
const RATE_CODES = new Set(["Throttling", "ThrottlingException", "PriorRequestNotComplete"]);

/** The first `<Code>` of an error body (or the root element's name, for the
 * InvalidChangeBatch shape), or null. Only matched against the fixed lists
 * here; never forwarded. */
export function readRoute53ErrorCode(body: string): string | null {
  const code = /<Code>\s*([A-Za-z.]{1,64})\s*<\/Code>/.exec(body);
  if (code) return code[1]!;
  const root = /^\s*(?:<\?xml[^>]*\?>\s*)?<([A-Za-z]{1,64})[\s>]/.exec(body);
  return root ? root[1]! : null;
}

/** The status-and-code reading shared by every call. A refusal outside the
 * credential/scope/rate classes falls to the call's own failure stage. */
export function route53StageFor(
  status: number,
  code: string | null,
  otherwise: Route53Stage,
): Route53Stage {
  if (code !== null && CREDENTIAL_CODES.has(code)) return "credentials";
  if (code !== null && SCOPE_CODES.has(code)) return "scope";
  if (code !== null && RATE_CODES.has(code)) return "rate_limited";
  if (status === 429) return "rate_limited";
  // A 401/403 whose code we do not know: the key was refused, and pasting a
  // corrected key is the way forward either way.
  if (status === 401 || status === 403) return "credentials";
  return otherwise;
}

// ── the apply ───────────────────────────────────────────────────────────────

/** What the apply did: how many changes the batch carried (0 when every
 * record was already present), whether Route 53 reported them INSYNC within
 * the wait, or the fixed-stage error it stopped on. Never throws. */
export type Route53ApplyOutcome =
  { ok: true; written: number; inSync: boolean } | { ok: false; error: Route53Error };

export interface Route53ApplyDeps {
  fetch?: typeof fetch;
  /** The signing clock. */
  now?: () => Date;
  /** The pause between GetChange polls. */
  sleep?: (ms: number) => Promise<void>;
  /** How long to wait for INSYNC (default ROUTE53_SYNC_BUDGET_MS). */
  syncBudgetMs?: number;
}

/**
 * Find the public hosted zone the domain is delegated to, read the record sets
 * at every name we write, refuse a conflict, then send ONE atomic change batch
 * that only adds, and wait (bounded) for Route 53 to report it INSYNC.
 *
 * Endpoints (API version 2013-04-01, read 2026-12-15):
 *   - GET  /2013-04-01/hostedzonesbyname?dnsname=<zone>&maxitems=<n>
 *   - GET  /2013-04-01/hostedzone/<Id>            (its DelegationSet)
 *   - GET  /2013-04-01/hostedzone/<Id>/rrset?name=<fqdn>&maxitems=100
 *   - POST /2013-04-01/hostedzone/<Id>/rrset/     (ChangeResourceRecordSets)
 *   - GET  /2013-04-01/change/<Id>                (GetChange)
 * UPSERT is never sent, and DELETE only as the first half of an exact
 * read-then-replace of a TXT set we add a value to (route53Changes).
 *
 * The zone is chosen by the live delegation, not by name alone: an account can
 * hold a private zone, or a second public zone, with the domain's name, and
 * only the one whose delegation set holds the domain's live nameservers is
 * the one resolvers ask. None: `ownership` (the key's account does not serve
 * the domain). More than one: `unreadable`.
 *
 * Every request and response shape here is read from the API Reference and
 * pinned, with its own example bodies as fixtures, by
 * test/route53-contract.test.ts (MOCK transport); the signer by
 * test/route53-sigv4.test.ts against AWS's SigV4 test suite. No Route 53 zone
 * has been written through this function live (no AWS account exists);
 * scripts/provider-smoke/route53.mjs is the opt-in read-only live check.
 *
 * No persistence, logging or telemetry belongs inside this function, and the
 * credential is never retried, refreshed or kept.
 */
export async function applyRoute53Records(
  input: {
    credentials: Route53Credentials;
    domain: string;
    records: SessionRecord[];
    expiresAt: Date;
    liveZone: Route53LiveZone;
  },
  deps: Route53ApplyDeps = {},
): Promise<Route53ApplyOutcome> {
  const fetcher = deps.fetch ?? fetch;
  const now = deps.now ?? (() => new Date());
  const sleep = deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const syncBudget = deps.syncBudgetMs ?? ROUTE53_SYNC_BUDGET_MS;

  async function request(
    otherwise: Route53Stage,
    path: string,
    query: Record<string, string> = {},
    body?: string,
  ): Promise<string> {
    const url = new URL(`${ROUTE53_API_PATH}${path}`, ROUTE53_API_ORIGIN);
    for (const [name, value] of Object.entries(query)) url.searchParams.set(name, value);
    // The key never signs a request for any host but the one hard-coded above.
    if (url.origin !== ROUTE53_API_ORIGIN)
      throw new Error("Route 53 request URL is not on ROUTE53_API_ORIGIN");
    const signed = signSigV4({
      method: body === undefined ? "GET" : "POST",
      url,
      headers: body === undefined ? {} : { "content-type": "application/xml" },
      body: body ?? "",
      accessKeyId: input.credentials.accessKeyId,
      secretAccessKey: input.credentials.secretAccessKey,
      region: ROUTE53_SIGNING_REGION,
      service: ROUTE53_SIGNING_SERVICE,
      now: now(),
    });
    let response: Response;
    try {
      response = await fetcher(url.toString(), {
        method: body === undefined ? "GET" : "POST",
        headers: signed.headers,
        ...(body === undefined ? {} : { body }),
        cache: "no-store",
        redirect: "error",
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
    } catch {
      throw new Route53Error(otherwise);
    }
    let text: string;
    try {
      text = await response.text();
    } catch {
      throw new Route53Error(response.ok ? "unreadable" : otherwise, response.status);
    }
    if (response.ok) return text;
    // The body is read for its code only, and only within a bound; its
    // message never rides out.
    const code = readRoute53ErrorCode(text.slice(0, MAX_ERROR_BODY));
    throw new Route53Error(route53StageFor(response.status, code, otherwise), response.status);
  }

  async function findZone(liveZone: string, liveNs: readonly string[]): Promise<string> {
    const { zones, truncated } = readRoute53HostedZones(
      await request("read", "/hostedzonesbyname", {
        dnsname: liveZone,
        maxitems: String(MAX_SAME_NAME_ZONES + 1),
      }),
    );
    const named = zones.filter((zone) => zone.name === liveZone);
    if (named.length > MAX_SAME_NAME_ZONES || (truncated && named.length === zones.length))
      throw new Route53Error("unreadable");
    const matching: string[] = [];
    for (const zone of named.filter((candidate) => !candidate.privateZone)) {
      const delegation = readRoute53Delegation(
        await request("read", `/hostedzone/${zone.id}`).catch((error: unknown) => {
          // A zone deleted between the list and the read.
          if (error instanceof Route53Error && error.status === 404)
            throw new Route53Error("ownership", 404);
          throw error;
        }),
      );
      if (!delegation.privateZone && delegationMatches(delegation.nameServers, liveNs))
        matching.push(zone.id);
    }
    if (matching.length === 0) throw new Route53Error("ownership");
    if (matching.length > 1) throw new Route53Error("unreadable");
    return matching[0]!;
  }

  async function readSetsAt(zoneId: string, fqdn: string): Promise<Route53ExistingSet[]> {
    const sets: Route53ExistingSet[] = [];
    let query: Record<string, string> = { name: `${fqdn}.`, maxitems: "100" };
    for (let page = 0; page < MAX_RRSET_PAGES; page++) {
      const result = readRoute53RecordSetPage(
        await request("read", `/hostedzone/${zoneId}/rrset`, query),
        fqdn,
      );
      sets.push(...result.sets);
      if (result.next === null) return sets;
      query = {
        name: result.next.name,
        type: result.next.type,
        maxitems: "100",
        ...(result.next.identifier === undefined ? {} : { identifier: result.next.identifier }),
      };
    }
    throw new Route53Error("unreadable");
  }

  let sent = false;
  try {
    const domain = normalizeDomain(input.domain);
    const zone = parseDomain(input.liveZone.zone);
    if (zone === null || (domain !== zone && !domain.endsWith(`.${zone}`)))
      throw new Route53Error("records");
    const wanted = route53RecordSets(domain, input.records, zone);
    // The live delegation could not be read: nothing to match a zone against.
    if (input.liveZone.nameServers.length === 0) throw new Route53Error("read");

    const zoneId = await findZone(zone, input.liveZone.nameServers);
    const existing: Route53ExistingSet[] = [];
    for (const name of new Set(wanted.map((set) => set.name.replace(/\.$/, ""))))
      existing.push(...(await readSetsAt(zoneId, name)));
    const toWrite = planRoute53Write(
      domain,
      input.records,
      zone,
      normalizeRoute53Sets(existing, zone),
    );
    if (toWrite.length === 0) return { ok: true, written: 0, inSync: true };
    const changes = route53Changes(route53RecordSets(domain, toWrite, zone), existing);
    if (changes.length === 0) return { ok: true, written: 0, inSync: true };
    if (input.expiresAt.getTime() <= Date.now()) throw new Route53Error("expired");

    sent = true;
    let info: { id: string; status: "PENDING" | "INSYNC" };
    try {
      info = readRoute53ChangeInfo(
        await request("write", `/hostedzone/${zoneId}/rrset/`, {}, route53ChangeBatchXml(changes)),
        "ChangeResourceRecordSetsResponse",
      );
    } catch (error) {
      if (error instanceof Route53Error) {
        // InvalidChangeBatch: the batch was refused whole (a set appeared or
        // changed since our read, or Route 53 rejects a value). Nothing was
        // applied, and pasting again cannot change that.
        if (error.stage === "write" && error.status === 400)
          throw new Route53Error("conflict", 400);
        // A refusal before anything was applied (the key, its policy, the
        // rate limit) stays retryable.
        if (
          error.stage === "credentials" ||
          error.stage === "scope" ||
          error.stage === "rate_limited"
        ) {
          sent = false;
          throw error;
        }
        // An unreadable 200: the batch was accepted.
        if (error.stage === "unreadable")
          return { ok: true, written: changes.length, inSync: false };
      }
      throw error;
    }

    // Wait for INSYNC, bounded. A failed or refused poll (GetChange not in the
    // key's policy, say) ends the wait, never the apply: the batch is in.
    // Bounded twice: by the clock and by the number of polls the budget allows.
    const deadline = Date.now() + syncBudget;
    const maxPolls = Math.floor(syncBudget / ROUTE53_SYNC_INTERVAL_MS);
    let status = info.status;
    for (
      let polls = 0;
      status !== "INSYNC" && polls < maxPolls && Date.now() + ROUTE53_SYNC_INTERVAL_MS <= deadline;
      polls++
    ) {
      await sleep(ROUTE53_SYNC_INTERVAL_MS);
      try {
        status = readRoute53ChangeInfo(
          await request("read", `/change/${info.id}`),
          "GetChangeResponse",
        ).status;
      } catch {
        break;
      }
    }
    return { ok: true, written: changes.length, inSync: status === "INSYNC" };
  } catch (error) {
    // Every provider failure is already a fixed-stage Route53Error. Anything
    // else is a defect in this function; it is replaced, never forwarded, so
    // no exception raised while the credential was in scope leaves here. Once
    // the batch was sent and its fate is unknown, the stage is `write`.
    const stage = error instanceof Route53Error ? error.stage : sent ? "write" : "read";
    const status = error instanceof Route53Error ? error.status : undefined;
    return { ok: false, error: new Route53Error(stage, status) };
  }
}
