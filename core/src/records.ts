// Record helpers shared by the API + connect flow: turn a session's simple
// record list into fully-qualified ExpectedRecords for verification.

import { z } from "./zod-runtime.ts";

import { emailPolicyKindOf } from "./email-records.ts";
import type { ExpectedRecord } from "./verify-types.ts";
import {
  CAA_ISSUER_CRITICAL_FLAG,
  CAA_TAG_MEANINGS,
  CAA_TAGS,
  expectedAnswerFor,
  isRecordType,
  RECORD_PARAMETER_FIELDS,
  RECORD_TYPES,
  TIER_TTL_RULES,
  valueIsHostname,
  writtenTtl,
  type CaaTag,
  type ConnectWriteTier,
  type RecordParameterField,
  type RecordParameterKey,
  type RecordType,
} from "./record-capabilities.ts";

// Re-exported so `@dodomain/core/records` (the client-safe subpath) is the one
// place both the record helpers AND the record-type capability source are
// available from (F-002 §9 — "no second hardcoded DNS record-type list").
export * from "./record-capabilities.ts";
// The expected-vs-published mismatch classifier rides the SAME client-safe
// subpath: the connect flow renders its verdict in a client component, and it is
// pure (no node: builtins) for exactly that reason.
export * from "./record-diff.ts";
// The SPF/DKIM/DMARC policy semantics the TXT comparison dispatches to — same
// client-safe subpath, same reason: the connect flow renders the SPF
// lookup-limit advisory next to a verified record.
export * from "./email-records.ts";

// F-008: the ONE zod schema for the record SHAPE (the RECORD_TYPES enum + fields) —
// replaces the 3 independently hand-copied shapes the finding named (this
// package's own SessionRecord interface, apps/web's RecordSchema, the node
// SDK's DnsRecord). `type` is derived from RECORD_TYPES (not a re-typed
// literal union) so the shape schema can never itself drift from the
// capability source it sits beside in this file. This schema is SHAPE only —
// it does NOT encode "which types are writable" or "MX requires a priority";
// those are F-002's capability call (record-capabilities.ts's
// isTier1Writable/requiresPriority), composed by callers (see
// apps/web/src/app/api/v1/sessions/route.ts), never re-forked here.
export const zRecord = z.object({
  type: z.enum(RECORD_TYPES),
  host: z.string().min(1),
  value: z.string().min(1),
  /** MX preference or SRV priority (record-capabilities.ts requiresPriority). */
  priority: z.number().int().optional(),
  ttl: z.number().int().optional(),
  /** SRV only (RFC 2782): `value` is the target host. */
  weight: z.number().int().min(0).max(65535).optional(),
  /** SRV only (RFC 2782). */
  port: z.number().int().min(0).max(65535).optional(),
  /** CAA only (RFC 8659): the flags byte, 0 or 128 (issuer critical) in practice. */
  flags: z.number().int().min(0).max(255).optional(),
  /** CAA only: the property tag; `value` is the property value. */
  tag: z.enum(CAA_TAGS).optional(),
});

export const zRecords = z.array(zRecord);

/**
 * THE cap on how many records one connect session may carry (T-9466), enforced
 * at CREATION only: `zCreateSessionInput.records` (schemas.ts) applies it, so
 * POST /api/v1/sessions, the MCP `create_connect_session` tool (which posts to
 * that route and takes the same schema as its input) and the node SDK's
 * pre-flight parse all refuse the same request, and the published OpenAPI
 * carries it as `maxItems`. `zRecords` itself stays unbounded on purpose: it
 * also parses rows ALREADY STORED (lib/session-records.ts), and a cap there
 * would turn an old row into a parse failure instead of refusing new input.
 *
 * Why 50: nothing bounded it before, and every record costs work downstream —
 * one authoritative DNS lookup per record on every verify, session poll and
 * connection re-check, and one provider API write per record on a one-click
 * apply. The largest legitimate shapes are far below it: the biggest Domain
 * Connect template (`email-authentication`) is 4 records (SPF + two DKIM shapes
 * + DMARC); a full mail setup (Google Workspace's 5 MX + SPF + DKIM + DMARC +
 * a verification TXT, or SES's 3 DKIM CNAMEs + MX + SPF + DMARC + verify) is
 * about 10; mail plus web plus a few extra selectors stays under 25. 50 leaves
 * twice that headroom while keeping one session's DNS fan-out bounded.
 */
export const MAX_SESSION_RECORDS = 50;

// The exported NAME is preserved (was a hand-written interface) so every
// existing `import type { SessionRecord }` consumer (apply.ts, verify route,
// cf/callback route, the hosted connect page) is unaffected — only its
// definition changed, from a hand-copy to a schema-derived type.
export type SessionRecord = z.infer<typeof zRecord>;

export function fqdnFor(host: string, domain: string): string {
  const h = host.trim();
  if (h === "@" || h === "" || h === domain) return domain;
  if (h.endsWith(`.${domain}`)) return h;
  return `${h}.${domain}`;
}

// ── DNS name length (T-20432) ───────────────────────────────────────────────
// RFC 1035 §2.3.4: a label is at most 63 octets and a name at most 255 octets
// on the wire, which is 253 characters in text form without the trailing root
// dot. Measured in the ASCII (punycode) form, since that is what every
// provider stores. Until this existed, a session record whose host was one
// 70-character label was accepted at creation and only refused by the
// provider mid-apply (Netlify answered 422 on prod, 2026-11-21).

/** Longest DNS label, in octets of its ASCII (punycode) form. */
export const MAX_DNS_LABEL_OCTETS = 63;
/** Longest DNS name in text form, without the trailing root dot. */
export const MAX_DNS_NAME_OCTETS = 253;

const ASCII_LABEL = /^[\x20-\x7e]*$/;
// Characters a URL would read as structure (userinfo, port, path, a dot the
// IDNA mapping produces) rather than as part of one host label.
const URL_STRUCTURE = /[\s@/\\:?#[\]%.]/;

/** Octets of one label after IDNA to-ASCII. Uses WHATWG URL host parsing (the
 * same UTS #46 mapping browsers and node:url apply), so this stays client-safe:
 * this module ships to the browser and must not import node: builtins. A label
 * URL parsing will not convert is measured by its UTF-8 octets instead, which
 * is what would go on the wire if it were sent as is. */
function labelOctets(label: string): number {
  if (ASCII_LABEL.test(label)) return label.length;
  if (!URL_STRUCTURE.test(label)) {
    try {
      const host = new URL(`http://${label}.invalid`).hostname;
      const ascii = host.slice(0, -".invalid".length);
      if (ascii !== "" && !ascii.includes(".")) return ascii.length;
    } catch {
      // Not convertible: measured as UTF-8 below.
    }
  }
  return new TextEncoder().encode(label).length;
}

/**
 * Why `name` cannot exist in DNS because of its length, or null when it can:
 * every label 1 to MAX_DNS_LABEL_OCTETS octets and the whole name at most
 * MAX_DNS_NAME_OCTETS, both measured after IDNA to-ASCII and without one
 * trailing root dot. Wildcard `*` and underscore labels are ordinary labels
 * here. The root itself (an empty name, or "." as in a null MX) is fine.
 * Length only: what characters a label may carry is not this function's call.
 */
export function dnsNameLengthProblem(name: string): string | null {
  const trimmed = name.trim().replace(/\.$/, "");
  if (trimmed === "") return null;
  const labels = trimmed.split(".");
  let total = labels.length - 1;
  for (const label of labels) {
    const octets = labelOctets(label);
    if (octets === 0) return `"${trimmed}" has an empty label (two dots in a row).`;
    if (octets > MAX_DNS_LABEL_OCTETS) {
      return `"${trimmed}" has a label of ${octets} characters; a DNS label is at most ${MAX_DNS_LABEL_OCTETS}.`;
    }
    total += octets;
  }
  if (total > MAX_DNS_NAME_OCTETS) {
    return `"${trimmed}" is ${total} characters long; a DNS name is at most ${MAX_DNS_NAME_OCTETS}.`;
  }
  return null;
}

/**
 * THE length gate for one session record, shared by every layer that must
 * refuse an impossible name (T-20432): session creation
 * (schemas.ts zCreateSessionInput) and the provider body builders right before
 * a write (netlify.ts netlifyRecordBodies), which also covers rows stored
 * before creation refused them. Checks the composed name `fqdnFor(host,
 * domain)` and, for a type whose value is a host name (record-capabilities.ts
 * HOSTNAME_VALUE_TYPES), the value too. Null when both fit.
 */
export function recordNameLengthProblem(
  record: Pick<SessionRecord, "type" | "host" | "value">,
  domain: string,
): { field: "host" | "value"; message: string } | null {
  const nameProblem = dnsNameLengthProblem(fqdnFor(record.host, domain));
  if (nameProblem !== null) return { field: "host", message: nameProblem };
  if (valueIsHostname(record.type)) {
    const valueProblem = dnsNameLengthProblem(record.value);
    if (valueProblem !== null) return { field: "value", message: valueProblem };
  }
  return null;
}

// Inverse of fqdnFor over the registrable ZONE (issue #41): the name a user
// types in their DNS provider's Name/Host field, given the fully-qualified
// name verification checks. "@" = the zone apex; a fqdn outside the zone has
// no relative form and comes back unchanged (fully qualified). The hosted
// connect flow renders record names through this so the display can never
// drift from what POST /verify checks — session hosts are relative to the
// SESSION domain (fqdnFor above), but provider DNS UIs operate on the zone:
// fqdn "status-e2e.devino.ca" in zone "devino.ca" → "status-e2e", never "@"
// (which at the provider would mis-target the ZONE apex).
export function zoneRelativeName(fqdn: string, zone: string): string {
  const f = fqdn.trim().replace(/\.$/, "");
  if (f === zone) return "@";
  if (f.endsWith(`.${zone}`)) return f.slice(0, -(zone.length + 1));
  return f;
}

// ── Create-time record composition (F3, BioFlow live-E2E 2026-08-12) ────────
// Until this existed, the fqdn a session would actually be verified at was
// computed NOWHERE the integrator could see it: POST /sessions echoed only the
// token, and `fqdnFor` first ran at verify time. An integrator who sent
// `domain: "links.acme.com"` together with `host: "links"` got a 200, a working
// connect link, and only discovered `links.links.acme.com` when verification
// failed against a record they had correctly created at `links.acme.com`. Both
// helpers below are pure and compose `fqdnFor` — they never re-derive the
// composition rule, so what the create response promises and what verify checks
// cannot drift.

/** One requested record paired with the fully-qualified name verification will
 * check for it. `host` is echoed verbatim (what the caller sent) so the mapping
 * from their input to our composed name is legible in one object. */
export interface ComposedRecord {
  type: SessionRecord["type"];
  host: string;
  fqdn: string;
}

/** The composed view of a session's records — what DoDomain will monitor. */
export function composeRecords(records: SessionRecord[], domain: string): ComposedRecord[] {
  return records.map((r) => ({ type: r.type, host: r.host, fqdn: fqdnFor(r.host, domain) }));
}

/** A non-fatal advisory about a record the API accepted. Additive by
 * construction: `code` is the field to branch on, `message` is prose for a log. */
export interface RecordHostWarning {
  code: "duplicate_host_label";
  message: string;
  host: string;
  fqdn: string;
}

/**
 * True when composing `host` under `domain` REPEATS a label — the host's
 * trailing label (the one that ends up adjacent to the domain) equals the
 * domain's leading label, e.g. host "links" under domain "links.acme.com" →
 * "links.links.acme.com".
 *
 * WARN, NOT REJECT (deliberate, see the route): the doubled name is a perfectly
 * legal DNS name and `fqdnFor` has always composed it, so a 422 here would
 * change the meaning of a request shape this API has accepted since day one —
 * on a repo whose merges deploy straight to production, for a live integrator.
 * Nothing in the code or docs distinguishes an intentional
 * "links.links.acme.com" from the mistake, so the honest move is to say what
 * we composed and let the caller decide.
 *
 * Non-composing hosts are never flagged: "@"/""/the domain itself resolve to
 * the apex, and an already-fully-qualified host is returned unchanged — in
 * neither case does a label get repeated.
 */
function duplicatesLeadingLabel(host: string, domain: string): boolean {
  const h = host.trim();
  if (h === "" || h === "@" || h === domain) return false;
  if (h.endsWith(`.${domain}`)) return false;
  const adjacent = h.split(".").at(-1)?.toLowerCase();
  const leading = domain.split(".")[0]?.toLowerCase();
  return adjacent !== undefined && adjacent === leading;
}

/** Advisories for a session's records — empty when nothing is suspicious. */
export function recordHostWarnings(records: SessionRecord[], domain: string): RecordHostWarning[] {
  return records
    .filter((r) => duplicatesLeadingLabel(r.host, domain))
    .map((r) => {
      const fqdn = fqdnFor(r.host, domain);
      return {
        code: "duplicate_host_label" as const,
        message: `host "${r.host}" repeats the leading label of domain "${domain}". This session will be verified at "${fqdn}". Use host "@" if you meant "${domain}".`,
        host: r.host,
        fqdn,
      };
    });
}

// ── The record approval's rows (T-20432 r6, security gate r5 Medium) ────────

/** One labelled row of a record as the customer approves it. `value` is the
 * exact text (the full name for `host`, the number as written for numeric
 * fields); `note` is plain-language context shown beside it, never instead;
 * `setBy` names who chose a value the session did not ask for (a TTL the
 * writer fixes itself), null when the value is the session's own. */
export interface RecordDisplayField {
  key: keyof SessionRecord;
  label: string;
  value: string;
  note: string | null;
  setBy: string | null;
  /** The same row as catalog keys, for a surface that speaks the reader's
   * language (the end-user connect page, T-26865). The strings above stay the
   * English. */
  words: RecordDisplayWords;
}

/** A row's label as a catalog key: the field's own name, `target` for an SRV value. */
export type RecordFieldLabelKey =
  "type" | "name" | "value" | "target" | "priority" | "ttl" | "weight" | "port" | "flags" | "tag";

/** The plain-language notes core writes beside a value. */
export type RecordFieldNoteKey =
  | "caaIssue"
  | "caaIssuewild"
  | "caaIodef"
  | "issuerCritical"
  | "ttlDomainWide"
  | "spfMerges"
  | "seconds"
  | "secondsSpfMerged"
  | "secondsExistingSet";

/**
 * Which words a row says, as keys and ICU params, never sentences: core stays
 * language-free (the "core config → function arguments" rule) and the caller
 * owns the catalog. `value` is set only where the value itself is words
 * ("Unchanged", "Not sent"); `setBy` only where who chose it is a phrase, not a
 * brand ("the template", "your provider"). Brands and numbers stay as they are.
 */
export interface RecordDisplayWords {
  label: RecordFieldLabelKey;
  value: "ttlUnchanged" | "ttlNotSent" | null;
  note: { key: RecordFieldNoteKey; params?: { type: string } } | null;
  setBy: "theTemplate" | "yourProvider" | null;
}

const LABEL_KEYS: Readonly<Record<string, RecordFieldLabelKey>> = {
  Type: "type",
  Name: "name",
  Value: "value",
  Target: "target",
  Priority: "priority",
  TTL: "ttl",
  Weight: "weight",
  Port: "port",
  Flags: "flags",
  Tag: "tag",
};

function labelKeyOf(label: string): RecordFieldLabelKey {
  const key = LABEL_KEYS[label];
  if (key === undefined) throw new Error(`record field label without a catalog key: ${label}`);
  return key;
}

const CAA_TAG_NOTE_KEYS: Readonly<Record<CaaTag, RecordFieldNoteKey>> = {
  issue: "caaIssue",
  issuewild: "caaIssuewild",
  iodef: "caaIodef",
};

function setByWord(setBy: string | null): RecordDisplayWords["setBy"] {
  if (setBy === "the template") return "theTemplate";
  if (setBy === "your provider") return "yourProvider";
  return null;
}

function plainWords(label: string): RecordDisplayWords {
  return { label: labelKeyOf(label), value: null, note: null, setBy: null };
}

/** The label of every field of the record shape. `satisfies` over EVERY key of
 * zRecord: a field added to the schema fails typecheck here until it is named. */
const RECORD_FIELD_LABELS = {
  type: "Type",
  host: "Name",
  value: "Value",
  priority: "Priority",
  ttl: "TTL",
  weight: "Weight",
  port: "Port",
  flags: "Flags",
  tag: "Tag",
} as const satisfies Readonly<Record<keyof SessionRecord, string>>;

// Every field of the record shape beyond type, name and TTL (which every type
// carries and recordDisplayFields renders itself) must be listed for at least
// one type in RECORD_PARAMETER_FIELDS: a field a writer could send but no row
// shows fails typecheck on this line.
type ListedParameterKey = (typeof RECORD_PARAMETER_FIELDS)[RecordType][number]["key"];
type UnshownRecordField = Exclude<
  keyof SessionRecord,
  "type" | "host" | "ttl" | ListedParameterKey
>;
const EVERY_RECORD_FIELD_IS_SHOWN: [UnshownRecordField] extends [never] ? true : never = true;
void EVERY_RECORD_FIELD_IS_SHOWN;

function parameterNote(
  record: SessionRecord,
  key: RecordParameterKey,
): { text: string; key: RecordFieldNoteKey } | null {
  if (record.type !== "CAA") return null;
  if (key === "tag" && record.tag !== undefined)
    return { text: CAA_TAG_MEANINGS[record.tag], key: CAA_TAG_NOTE_KEYS[record.tag] };
  if (key === "flags" && record.flags !== undefined) {
    return (record.flags & CAA_ISSUER_CRITICAL_FLAG) === 0
      ? null
      : { text: "issuer critical", key: "issuerCritical" };
  }
  return null;
}

/**
 * THE rows a record is approved by, for every surface that asks a customer to
 * approve records before a write (the one-click confirm panel and the Spaceship
 * key form, apps/web components/connect/one-click-confirm-panel.ts): type, full
 * name, then every type-specific field from RECORD_PARAMETER_FIELDS, then the
 * TTL when `tier` writes one (record-capabilities.ts writtenTtl: the value
 * shown is the value sent, clamped where the writer clamps). A field the record
 * does not carry is left out (a legacy MX with no priority), never shown blank.
 * Pinned against every writer's body: a field that changes what a writer sends
 * changes these rows, and a TTL row appears exactly when the writer sends it.
 */
export function recordDisplayFields(
  record: SessionRecord,
  domain: string,
  tier: ConnectWriteTier,
): RecordDisplayField[] {
  const rows: RecordDisplayField[] = [
    {
      key: "type",
      label: RECORD_FIELD_LABELS.type,
      value: record.type,
      note: null,
      setBy: null,
      words: plainWords(RECORD_FIELD_LABELS.type),
    },
    {
      key: "host",
      label: RECORD_FIELD_LABELS.host,
      value: fqdnFor(record.host, domain),
      note: null,
      setBy: null,
      words: plainWords(RECORD_FIELD_LABELS.host),
    },
  ];
  const fields: readonly RecordParameterField[] = RECORD_PARAMETER_FIELDS[record.type];
  for (const field of fields) {
    const raw = record[field.key];
    if (raw === undefined) continue;
    const note = parameterNote(record, field.key);
    rows.push({
      key: field.key,
      label: field.label,
      value: String(raw),
      note: note?.text ?? null,
      setBy: null,
      words: { ...plainWords(field.label), note: note === null ? null : { key: note.key } },
    });
  }
  const ttl = ttlRow(record, tier);
  if (ttl !== null) rows.push(ttl);
  return rows;
}

/** The TTL row: the TTL the writer writes and who chose it (record-
 * capabilities.ts TIER_TTL_RULES), or null when the tier sends only a
 * requested TTL and none was requested. */
function ttlRow(record: SessionRecord, tier: ConnectWriteTier): RecordDisplayField | null {
  const rule = TIER_TTL_RULES[tier];
  type Note = { text: string; key: RecordFieldNoteKey; params?: { type: string } };
  const row = (
    value: { text: string; key: RecordDisplayWords["value"] },
    note: Note,
    setBy: string | null,
  ): RecordDisplayField => ({
    key: "ttl",
    label: RECORD_FIELD_LABELS.ttl,
    value: value.text,
    note: note.text,
    setBy,
    words: {
      label: labelKeyOf(RECORD_FIELD_LABELS.ttl),
      value: value.key,
      note: note.params === undefined ? { key: note.key } : { key: note.key, params: note.params },
      setBy: setByWord(setBy),
    },
  });
  const seconds: Note = { text: "seconds", key: "seconds" };
  // Words, not a number, where no number can be named: the panel renders a
  // TTL value that is not digits as text (one-click-confirm-panel.ts).
  if (rule.kind === "domain_wide")
    return row(
      { text: "Unchanged", key: "ttlUnchanged" },
      { text: "one TTL for the whole domain", key: "ttlDomainWide" },
      rule.setBy,
    );
  const spf = record.type === "TXT" && emailPolicyKindOf(record.value) === "spf";
  if (rule.kind === "fixed" && spf && rule.spf === "provider")
    return row(
      { text: "Not sent", key: "ttlNotSent" },
      { text: "the SPF merges into the zone's SPF record", key: "spfMerges" },
      "your provider",
    );
  const ttl = writtenTtl(tier, record.ttl);
  if (ttl === null) return null;
  const number = { text: String(ttl), key: null };
  if (rule.kind === "fixed")
    return row(
      number,
      spf
        ? {
            text: "seconds (an SPF merged into an existing one keeps its own)",
            key: "secondsSpfMerged",
          }
        : seconds,
      rule.setBy,
    );
  return row(
    number,
    (rule.kind === "requested" || rule.kind === "clamped") && rule.existingSetKeepsItsTtl
      ? {
          text: `seconds (a name that already has ${record.type} records keeps its own)`,
          key: "secondsExistingSet",
          params: { type: record.type },
        }
      : seconds,
    null,
  );
}

// FIX(F-002): filters via the single capability source (isRecordType) instead of
// a hand-rolled 5-way `||` — dedups what used to be an independently-drifting
// list. Carries `priority` through to the ExpectedRecord (hop 1 of the MX-priority
// fix) so verify.ts can match on preference, not just exchange.
export function toExpectedRecords(records: SessionRecord[], domain: string): ExpectedRecord[] {
  return records
    .filter((r) => isRecordType(r.type))
    .map((r) => ({
      type: r.type,
      fqdn: fqdnFor(r.host, domain),
      // SRV/CAA verify against their composite answer (record-capabilities.ts
      // expectedAnswerFor), so weight/port/flags/tag are compared, not dropped.
      expect: expectedAnswerFor(r),
      ...(r.priority !== undefined ? { priority: r.priority } : {}),
    }));
}
