// The session-payload + webhook-event zod schemas (F-008) — the ONE home for
// these two cross-package boundary shapes. Client-safe (no `node:` imports),
// so this flows through to client components exactly like records.ts.
//
// NOTE: this file deliberately does not export a bare `CreateSessionInput`
// type alias. Consumers that need the inferred type derive it locally:
// `type X = z.infer<typeof zCreateSessionInput>` (see
// packages/node/src/index.ts) — the schema VALUE (the single source of
// truth) is exported either way.

import { z } from "./zod-runtime.ts";
import { LOCALES } from "./locales.ts";
import { VERIFICATION_OUTCOMES } from "./verify-types.ts";

import { BRAND_COLOR_PATTERN, CONNECT_COPY_MAX_LENGTH, CONNECT_FONT_PRESETS } from "./branding.ts";
import type { DnsLookupResult, ResolverView } from "./dns-lookup.ts";
import type { CnameChainResult, VerifyDiagnoserResult, DnsDiffResult } from "./dns-tools.ts";
import {
  DOMAIN_CONNECT_TEMPLATES,
  type DomainConnectServiceId,
} from "./domain-connect-templates.ts";
import type { ProviderGuide } from "./guides.ts";
import {
  ADDRESS_RECORD_TYPES,
  CONNECT_WRITE_TIERS,
  LOOKUP_RECORD_TYPES,
  missingRecordFields,
  RECORD_TYPES,
} from "./record-capabilities.ts";
import type { CompiledRecipe } from "./recipes.ts";
import { CONNECT_SESSION_MODES } from "./sandbox.ts";
import {
  SPF_ISSUE_CODES,
  SPF_ISSUE_SEVERITIES,
  SPF_MECHANISMS,
  type SpfAnalysis,
  type SpfIssue,
  type SpfTerm,
} from "./spf-types.ts";
import type { ComposedRecord, RecordHostWarning } from "./records.ts";
import {
  DODOMAIN_TEAM_HEADER,
  TEAM_GRANT_SELECTION_FIELD,
  TIER_SCOPES_FIELD,
  type TeamGrantSelection,
} from "./team-grant.ts";
import { MAX_SESSION_RECORDS, recordNameLengthProblem, zRecord, zRecords } from "./records.ts";
import {
  CA_ISSUER_DOMAIN_PATTERN,
  normalizeCaIssuerDomain,
  TLS_ISSUANCE_ADVISORY_CODES,
  TLS_ISSUANCE_ADVISORY_SEVERITIES,
  type TlsIssuanceAdvisory,
} from "./tls-issuance-advisory-types.ts";

// ── POST /api/v1/sessions ───────────────────────────────────────────────────
// Replaces apps/web's local `BodySchema` + the node SDK's hand-typed
// `CreateSessionInput` interface. Every rule a session body must satisfy lives
// HERE, so a single `.safeParse()` is the one gate a caller needs.
//
// A session that parses must be CONNECTABLE. Two shapes used to parse into a
// dead end and are now rejected up front, because 201 + a connectUrl the user
// cannot finish is worse than a 400 the integrator sees in development:
//   • recipe-only. `ConnectSession.requestedTemplateId` (the column behind the
//     wire key `recipe`) is read by nothing — the tier-2 Domain Connect start
//     route compiles a recipe from the session's RECORDS
//     (apps/web/src/lib/domain-connect-config.ts), and the docs already say sending a
//     recipe id does nothing useful today. `records` is therefore required;
//     `recipe` stays accepted (and stored) for wire-compat, but no longer
//     substitutes for records.
//   • no domain. The old `.optional()` let the route store `domain ?? ""`,
//     which renders an empty <h1> on the hosted page and makes detect fail
//     `invalid_request` — a repair that only moved the error somewhere less
//     legible. Required and hostname-shaped instead.
const zDomainName = z
  .string()
  .trim()
  .max(253, { message: "Domain is too long (253 characters max)." })
  // Two-or-more DNS labels, ≤63 chars each, no leading/trailing hyphen. Case
  // is accepted as sent (DNS is case-insensitive) but a TRAILING ROOT DOT is
  // not: the value is stored and compared as-is against verify's fqdns, so one
  // canonical stored spelling is worth more than accepting a rare one. Rejects
  // what the empty-string repair used to swallow — a URL, a host:port, a bare
  // single label.
  .regex(/^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/i, {
    message: "Enter a domain like app.customer.com (no scheme, port, or trailing dot).",
  });

/**
 * Creation-only per-type field rules for the records a NEW session requests
 * (record-capabilities.ts `missingRecordFields`): SRV needs priority, weight and
 * port; CAA needs flags and tag, and its value may not carry a double quote
 * (the CAA presentation format quotes the value, and Porkbun's content string
 * and verify.ts's answer spelling both embed it quoted). MX is deliberately
 * left to the create route's `missing_mx_priority` refusal (legacy stored rows,
 * see `missingRecordFields`). On `zCreateSessionInput` and never on zRecords,
 * for the same reason the record cap is: zRecords also parses stored rows.
 */
/** A code-point scan, not a regex: a C0 character class is exactly what
 * `no-control-regex` flags (same choice as apps/web safe-next-path.ts). */
function hasQuoteOrControlChar(value: string): boolean {
  for (const ch of value) {
    const code = ch.codePointAt(0)!;
    if (ch === '"' || code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

function refineCreateSessionRecordFields(
  records: z.infer<typeof zRecords>,
  ctx: z.RefinementCtx,
): void {
  records.forEach((record, index) => {
    if (record.type === "MX") return;
    const problem = missingRecordFields(record);
    if (problem !== null) {
      for (const field of problem.fields) {
        ctx.addIssue({ code: "custom", path: [index, field], message: problem.message });
      }
    }
    if (record.type === "CAA" && hasQuoteOrControlChar(record.value)) {
      ctx.addIssue({
        code: "custom",
        path: [index, "value"],
        message: "A CAA value may not contain a double quote or a control character",
      });
    }
  });
}

/**
 * Creation-only DNS name-length rule (T-20432): every record's composed name
 * `fqdnFor(host, domain)`, and a host-name value (CNAME/MX/SRV/NS), must fit DNS
 * (records.ts `recordNameLengthProblem`: labels at most 63 octets, names at
 * most 253, after IDNA to-ASCII). It needs `domain`, so it refines the whole
 * body, not `records`. The issue lands at ["records", index, field] like every
 * other record refusal, so the route answers the same invalid_request body.
 * Never on zRecords: that also parses stored rows (the provider body builders
 * re-check those right before a write).
 */
function refineCreateSessionRecordNames(
  body: { domain: string; records: z.infer<typeof zRecords> },
  ctx: z.RefinementCtx,
): void {
  body.records.forEach((record, index) => {
    const problem = recordNameLengthProblem(record, body.domain);
    if (problem !== null) {
      ctx.addIssue({
        code: "custom",
        path: ["records", index, problem.field],
        message: problem.message,
      });
    }
  });
}

/** Longest `customerRef` a session accepts (data moat N6). */
export const CUSTOMER_REF_MAX = 64;

/**
 * The integrator's OWN id for the customer a session is for (data moat N6,
 * T-24645): `cus_123`, `acme-42`, a UUID. Optional on session create, stored on
 * the session, echoed as `data.customerRef` in every webhook about it, and the
 * key the dashboard's Customers directory groups by. OPAQUE by design: letters,
 * digits and `_ . : -` only, 1 to CUSTOMER_REF_MAX, starting with a letter or
 * digit. No `@` and no spaces, so an email address or a person's name cannot be
 * sent as one; the docs say to send an id, never personal data.
 */
export const zCustomerRef = z
  .string()
  .regex(/^[A-Za-z0-9][A-Za-z0-9_.:-]*$/, {
    message:
      "customerRef must be an id: letters, digits and _ . : - only, starting with a letter or digit.",
  })
  .max(CUSTOMER_REF_MAX, {
    message: `customerRef is too long (${CUSTOMER_REF_MAX} characters max).`,
  });

/** Longest `locale` a session accepts: RFC 5646 §4.4.1's recommended 35. */
export const SESSION_LOCALE_MAX = 35;

/**
 * The language the end-user connect pages should speak (T-26865): a BCP 47 tag
 * such as `fr`, `fr-CA` or `pt-BR`. Optional on session create. ANY tag is
 * accepted: the server stores the supported locale it means (`fr-CA` is `fr`,
 * one of @dodomain/core/locales `LOCALES`), or English for a tag it does not
 * know, and the create response echoes what it stored. An unknown language is
 * never an error. Only the length is bounded.
 */
export const zSessionLocale = z.string().max(SESSION_LOCALE_MAX, {
  message: `locale is too long (${SESSION_LOCALE_MAX} characters max).`,
});

/** A locale the server stored for a session: one of LOCALES. */
export const zStoredSessionLocale = z.enum(LOCALES);

// The body's fields without the object-level name refinement: zod 4 refuses
// `.omit()` on a refined object, and the keyless body omits `appId`. Both
// exported schemas below apply refineCreateSessionRecordNames themselves.
const zCreateSessionFields = z.object({
  // W4 MCP: OAuth-token callers are TEAM-scoped (not app-scoped like a
  // dd_sk_ secret key), so they pass appId to pick which app the session
  // belongs to. API-key callers' app is implicit in the key; if an API-key
  // caller sends a mismatching appId the route rejects it — that's route
  // logic, not schema logic.
  appId: z.string().min(1).optional(),
  domain: zDomainName,
  /** Accepted and stored for wire-compat; consumed by nothing (see above). */
  recipe: z.string().optional(),
  /** Bounded at MAX_SESSION_RECORDS (records.ts holds the number and why). */
  records: zRecords
    .max(MAX_SESSION_RECORDS, {
      message: `A session carries at most ${MAX_SESSION_RECORDS} records.`,
    })
    .superRefine(refineCreateSessionRecordFields),
  /**
   * Where the hosted flow offers to send the user back. Rendered as an <a
   * href> on the connect page (connect-flow.tsx) and echoed by the public
   * session GET, so the SCHEME is constrained here rather than left to
   * React's internal blocklist: bare `z.url()` accepts `javascript:`,
   * `data:`, and `vbscript:` (verified against zod 4.4.3), which would make an
   * integrator-supplied string an execution vector on our own origin.
   * Embedded credentials are refused the same way zLogoUrl refuses them.
   */
  returnUrl: z
    .url({ protocol: /^https?$/, message: "returnUrl must be an http:// or https:// URL." })
    .max(2048, { message: "returnUrl is too long (2048 characters max)." })
    .refine((value) => !hasEmbeddedCredentials(value), {
      message: "returnUrl must not contain embedded credentials.",
    })
    .optional(),
  /**
   * ADDITIVE (data moat N6): your own id for the customer this session is for
   * (zCustomerRef). Stored, echoed as `data.customerRef` in every webhook about
   * the session, and used to group the dashboard's Customers directory. An id,
   * never personal data.
   */
  customerRef: zCustomerRef.optional(),
  /**
   * ADDITIVE (T-26865): the language the hosted connect page speaks to your
   * customer (zSessionLocale): `fr`, `fr-CA`, `pt-BR`. Outranks the customer's
   * browser language (the widget's `locale` and the customer's own pick in the
   * page's language menu outrank it). An unknown tag is accepted and stored as
   * English. Omit it to follow the browser.
   */
  locale: zSessionLocale.optional(),
});

export const zCreateSessionInput = zCreateSessionFields.superRefine(refineCreateSessionRecordNames);

/** True when a URL string carries a userinfo component ("https://user:pw@host").
 * Browsers hide it, it travels with the request, and it is never something an
 * integrator needs on a link we render — refused on every URL this file
 * accepts (returnUrl above, zLogoUrl below). Unparseable input answers `true`
 * (refused) so a caller can never reach a permissive default. */
function hasEmbeddedCredentials(value: string): boolean {
  try {
    const url = new URL(value);
    return url.username !== "" || url.password !== "";
  } catch {
    return true;
  }
}

// One requested record paired with the fully-qualified name verification will
// check for it (F3). Derived from zRecord — `type` and `host` are PICKED off the
// one record schema rather than re-declared, so the composed view can never
// disagree with the shape it composes. `satisfies z.ZodType<ComposedRecord>`
// pins it to records.ts's pure composeRecords() output, the zProviderGuide
// idiom: change one without the other and typecheck fails.
export const zComposedRecord = zRecord.pick({ type: true, host: true }).extend({
  /** What POST /verify will look up on authoritative DNS. */
  fqdn: z.string().min(1),
}) satisfies z.ZodType<ComposedRecord>;

/**
 * A non-fatal advisory attached to an ACCEPTED create (F3). Warnings are not
 * errors and never change a status code — the session is created either way.
 * Branch on `code`; the vocabulary is closed (a new code is an additive enum
 * member) so a receiver can switch on it instead of matching prose.
 */
export const zSessionWarning = z.object({
  code: z.enum(["duplicate_host_label"]),
  message: z.string().min(1),
  host: z.string(),
  fqdn: z.string().min(1),
}) satisfies z.ZodType<RecordHostWarning>;

export type SessionWarning = z.infer<typeof zSessionWarning>;

// Replaces the node SDK's hand-typed `Session` interface.
//
// F3 (BioFlow live E2E 2026-08-12): `records` and `warnings` are ADDITIVE
// fields on a response body — every pre-existing field is byte-identical, and
// an integrator that ignores both keeps behaving exactly as before. They exist
// because the composed fqdn — the name we will actually monitor — used to
// appear NOWHERE until verification failed: a caller sending
// `domain: "links.acme.com"` with `host: "links"` got a 200 and discovered
// "links.links.acme.com" only from a failing verify. `records` is required (the
// route always builds it from the same helper verification uses), `warnings` is
// present only when something is worth saying.
/**
 * A session's mode (T-18114). `live` checks real DNS; `sandbox` is a session
 * for one of the reserved sandbox names (`verified.test`, `pending.test`,
 * `slow.test`, `wrong-record.test`, `unsupported.test`, packages/core
 * sandbox.ts): simulated results, no DNS, not counted against any limit. Decided
 * by the server from the domain at creation, never by the caller.
 */
export const zConnectSessionMode = z.enum(CONNECT_SESSION_MODES);

export const zCreateSessionResponse = z.object({
  id: z.string(),
  token: z.string().min(1),
  expiresAt: z.iso.datetime(),
  connectUrl: z.string().min(1),
  /** `live`, or `sandbox` for a reserved sandbox name (zConnectSessionMode). */
  mode: zConnectSessionMode,
  /** The composed names this session will be verified at — one per requested record. */
  records: z.array(zComposedRecord),
  /** Advisories about an accepted request; omitted when there are none. */
  warnings: z.array(zSessionWarning).optional(),
  /**
   * ADDITIVE (T-26865), present only when the request sent `locale`: the
   * supported locale it was stored as (`fr-CA` answers `fr`, a tag DoDomain
   * does not know answers `en`).
   */
  locale: zStoredSessionLocale.optional(),
});

export type CreateSessionResponse = z.infer<typeof zCreateSessionResponse>;

// ── Keyless start (T-18036) ─────────────────────────────────────────────────
// `POST /api/v1/keyless/sessions` creates a connect session with NO account and
// NO API key (or with the `dd_ks_` key the first call returned). The body is
// the normal create body without `appId` (a keyless key IS its app), and the
// response is the normal create response plus a `keyless` block, so an
// integrator that later switches to a `dd_sk_` key keeps the same parsing.

/** Body of `POST /api/v1/keyless/sessions`: the create body minus `appId`. */
/** Bounds of the optional keyless `appName` (T-18036 review, issue 5). */
const KEYLESS_APP_NAME_MAX = 60;

export const zCreateKeylessSessionInput = zCreateSessionFields
  .omit({ appId: true })
  .extend({
    /** The name the end user sees on the hosted connect page ("Connect your
     * domain to <appName>"). Used only by the call that STARTS the keyless app
     * (no Authorization); a call with a keyless key reuses the app as it is and
     * ignores it. Absent: the app is named "Test app". Trimmed, 1 to
     * KEYLESS_APP_NAME_MAX characters. */
    appName: z
      .string()
      .trim()
      .min(1, { message: "appName cannot be empty." })
      .max(KEYLESS_APP_NAME_MAX, {
        message: `appName is too long (${KEYLESS_APP_NAME_MAX} characters max).`,
      })
      .optional(),
  })
  .superRefine(refineCreateSessionRecordNames);

export type CreateKeylessSessionInput = z.infer<typeof zCreateKeylessSessionInput>;

// The keyless proof header's name and nonce bound live in ./keyless-proof.ts,
// zod-free, so browser code can import them without this module (and zod).
export { KEYLESS_PROOF_HEADER, KEYLESS_PROOF_MAX_NONCE_DIGITS } from "./keyless-proof.ts";

/** Where a keyless app stands against its lifetime allowance. `open` counts
 * unfinished sessions that may still become connections. */
export const zKeylessAllowance = z.object({
  limit: z.number().int().nonnegative(),
  used: z.number().int().nonnegative(),
  open: z.number().int().nonnegative(),
  remaining: z.number().int().nonnegative(),
});

export type KeylessAllowance = z.infer<typeof zKeylessAllowance>;

const zKeylessBlock = z.object({
  /** The `dd_ks_` key, present ONLY on the response that started the keyless
   * app (only its hash is stored). Send it as `Authorization: Bearer` on later
   * calls to reuse the same app. */
  key: z.string().min(1).optional(),
  appId: z.string().min(1),
  allowance: zKeylessAllowance,
  /** Open it signed in to adopt this app into an account (its connections
   * come with it). The key rides in the URL fragment, never sent to a server. */
  claimUrl: z.string().min(1),
  /** One sentence on what claiming unlocks. */
  unlock: z.string().min(1),
  /** What to do next, with the claim link in it: give the link to the person
   * the app is for (never to an end customer). Written for an agent to relay. */
  nextStep: z.string().min(1),
  docs: z.string().min(1),
});

/** Response of `POST /api/v1/keyless/sessions`. */
export const zKeylessSessionResponse = zCreateSessionResponse.extend({
  keyless: zKeylessBlock,
});

export type KeylessSessionResponse = z.infer<typeof zKeylessSessionResponse>;

/** Response of `GET /api/v1/keyless`: the allowance and claim state of the
 * keyless app the bearer `dd_ks_` key belongs to. */
export const zKeylessStatusResponse = z.object({
  appId: z.string().min(1),
  allowance: zKeylessAllowance,
  claimUrl: z.string().min(1),
  unlock: z.string().min(1),
  nextStep: z.string().min(1),
  docs: z.string().min(1),
  createdAt: z.iso.datetime(),
  lastUsedAt: z.iso.datetime().nullable(),
});

export type KeylessStatusResponse = z.infer<typeof zKeylessStatusResponse>;

// ── TLS-issuance advisories ─────────────────────────────────────────────────
// The wire shape of one advisory from tls-issuance-advisories.ts (CAA + stale
// `_acme-challenge` detection, Tier-1 #3). Carried ADDITIVELY on every surface
// that reports a verify: the verify response, the integrator session read, and
// the `connection.verified`/`session.completed` webhook payloads. An advisory
// is advice about the integrator's NEXT step (issuing the certificate) and
// never changes `verified`/`present` — a consumer that ignores the field sees
// exactly the pre-advisory contract. `satisfies` binds it to the engine's own
// type so the two cannot drift.
export const zTlsIssuanceAdvisory = z.object({
  code: z.enum(TLS_ISSUANCE_ADVISORY_CODES),
  /** `warning` = plausibly breaks issuance for this integrator; `info` = a fact we could not turn into a verdict. */
  severity: z.enum(TLS_ISSUANCE_ADVISORY_SEVERITIES),
  /** The session record's host the advisory is about. */
  fqdn: z.string(),
  /** Where the evidence was read: the CAA owner name (may be a parent), or `_acme-challenge.<fqdn>`. */
  evidenceFqdn: z.string(),
  /** The published values behind the verdict, verbatim. */
  evidence: z.array(z.string()),
  /** One human-readable sentence. */
  note: z.string(),
}) satisfies z.ZodType<TlsIssuanceAdvisory>;

// ── Connect mechanism (wire vocabulary) ─────────────────────────────────────
// The mechanism that writes a session's records, spelled as the database's
// `ConnectTier` enum (core record-capabilities.ts `CONNECT_WRITE_TIERS`; the
// sessions CSV export's `completed_via` column already publishes the same
// words). It exists BESIDE the integer `tier` because `tier` is the DETECTION
// route, frozen when detect ran (1 Cloudflare, 2 speaks Domain Connect,
// 3 guided), and stays 3 for every provider DoDomain connects through its own
// API: prod 2026-12-17, a Hostinger domain read `tier: 3` on domains/check and
// on the session its Hostinger one-click completed.
const zConnectMechanism = z.enum(CONNECT_WRITE_TIERS);
/** A one-click mechanism: every connect mechanism except `manual`. */
const zOneClickMechanism = zConnectMechanism.exclude(["manual"]);

/**
 * How a VERIFIED session got its records: the automated mechanism that was
 * launched for it and never recorded failing, else `manual`. `null` while the
 * session has not verified. Read off the append-only attempt ledger
 * (apps/web lib/connect-tier.ts `completedConnectMechanism`), the same
 * derivation as the dashboard's "completed with ..." line and the CSV's
 * `completed_via`. Known limit, documented where it is derived: a user who
 * launches a one-click, abandons the provider tab without coming back, and
 * then adds the records by hand reads as that one-click.
 */
const zCompletedVia = zConnectMechanism.nullable();

// ── GET /api/v1/sessions/:token ─────────────────────────────────────────────
// The public session shape — deferred by U1 (PLAN-U1 §9) to F-008. Reserved
// for future SDK status-polling; today the only caller is apps/web's own test
// suite (the route's doc-comment is corrected alongside this in the route
// file itself). `records` is the parsed/typed shape (via
// apps/web/src/lib/session-records.ts's parseSessionRecords over the DB's
// `requestedRecords` JSON column), not a raw passthrough of that column.
export const zPublicSession = z.object({
  id: z.string(),
  domain: z.string(),
  records: zRecords,
  /** @deprecated Inert: echoed from creation, consumed by nothing (stored as `ConnectSession.requestedTemplateId`). */
  recipe: z.string().nullable(),
  status: z.string(),
  /** The DETECTION route (1 Cloudflare, 2 speaks Domain Connect, 3 guided),
   * frozen when detect ran; NOT how the session completed. Read `completedVia`. */
  tier: z.number().int().nullable(),
  detectedProvider: z.string().nullable(),
  returnUrl: z.string().nullable(),
  expiresAt: z.iso.datetime(),
  /** See zCompletedVia. Added 2026-12-19, additive. */
  completedVia: zCompletedVia,
});

export type PublicSession = z.infer<typeof zPublicSession>;

// ── GET /api/v1/sessions/:id (integrator-authed) ────────────────────────────
// The SAME path as zPublicSession above, discriminated by the credential: pass
// the `dd_sess_` token and you get the public shape; pass a `dd_sk_` secret key
// (or an OAuth token with `sessions:read`) and you may address the session by
// its `id` and get THIS shape. Two things only this arm can do, and they are why
// it exists (BioFlow partner gap 2026-08-17 — integrators had no server-side
// session lifecycle at all and were inferring the 24h expiry with client-side
// timestamp math):
//
//   1. It is addressable by the id WEBHOOKS carry. Every payload names
//      `sessionId`, never the token, so a `session.abandoned`/`session.completed`
//      receiver previously had no endpoint to ask "…and what state is it in now?"
//      without having stored the token itself at creation.
//   2. It reads an EXPIRED session. The token route runs getLiveSession, which
//      throws 410 the moment `expiresAt` passes — correct for a capability URL,
//      useless for observability, because the one moment an integrator most
//      wants the final state is after the session died. This arm reports it:
//      `expired` is DERIVED at read (`expiresAt <= now`), so it is true even in
//      the window before the reaper cron persists `status: "expired"`.
//
// `records` is the COMPOSED shape (type/host/fqdn) — the names DoDomain actually
// looks up on authoritative DNS — not the raw request echo `zPublicSession`
// returns. A support conversation is about the fqdn, and this endpoint exists for
// support conversations. It is the identical shape `zCreateSessionResponse.records`
// already returns, built by the same composeRecords helper.
export const zIntegratorSession = z.object({
  id: z.string(),
  /** The app that owns the session — the axis the caller's credential is scoped on. */
  appId: z.string(),
  domain: z.string(),
  /** The composed names this session is verified at (see zComposedRecord). */
  records: z.array(zComposedRecord),
  /** @deprecated Inert: echoed from creation, consumed by nothing (stored as `ConnectSession.requestedTemplateId`). */
  recipe: z.string().nullable(),
  status: z.string(),
  /** The DETECTION route (1 Cloudflare, 2 speaks Domain Connect, 3 guided),
   * frozen when detect ran; NOT how the session completed. Read `completedVia`. */
  tier: z.number().int().nullable(),
  detectedProvider: z.string().nullable(),
  /** See zCompletedVia. Added 2026-12-19, additive. */
  completedVia: zCompletedVia,
  /** DomainConnection.id once the session finalized; null until then. */
  connectionId: z.string().nullable(),
  createdAt: z.iso.datetime(),
  expiresAt: z.iso.datetime(),
  /** DERIVED at read: `expiresAt <= now`. True before the reaper persists `expired`. */
  expired: z.boolean(),
  /**
   * The TLS-issuance advisories the LAST verify pass computed for this
   * session (`ConnectSession.tlsIssuanceAdvisories`) — empty until a verify
   * has run, and a snapshot of DNS at that moment, not a live read.
   */
  tlsIssuanceAdvisories: z.array(zTlsIssuanceAdvisory),
});

export type IntegratorSession = z.infer<typeof zIntegratorSession>;

// ── Webhook event envelope + per-type payloads ──────────────────────────────
// The stable event `id` U2 deferred to this fix (PLAN-U2 §10.3): the
// canonical value is `WebhookDelivery.id` (packages/db/prisma/schema.prisma).
//
// STATUS (D-003, CLOSED 2026-08-06 — the envelope cutover): this ENVELOPE
// schema (`zWebhookEvent`) IS now on the wire. apps/web/src/lib/
// webhook-delivery.ts's `deliverWebhook` POSTs `zWebhookEventWire` (below):
// the canonical `{ id, type, occurredAt, data }` PLUS a deprecated `event`
// alias, and it sets the `x-dodomain-delivery-id` header PLAN-F-008 §9
// specified. `id` is the stable idempotency key (= `WebhookDelivery.id`) that
// U2 deferred; `occurredAt` is that row's `createdAt`, so both are stable
// across every retry of the same delivery.
//
// WHY ADDITIVE RATHER THAN A HARD SWAP: D-003's plan said "swap it while
// external consumers are zero". That premise expired — Uptimely shipped a live
// receiver (`uptimely-app/src/app/api/webhooks/dodomain/route.ts`, 2026-07-21)
// whose zod schema REQUIRES `event`, so a naked swap would have 400'd every
// delivery into the retry ladder and silently frozen its custom-domain state.
// Emitting a superset keeps every existing receiver working untouched while the
// canonical fields become permanent — which is what "before first SDK publish"
// was protecting: the SDK-facing shape is now settled, not pending.
//
// `event` is DEPRECATED and removal is gated on a real check, never a memory:
// scripts/check-webhook-envelope.sh pins the wire keys, and the alias may only
// be dropped once every registered endpoint is confirmed reading `type`.
//
// The per-type payload schemas BELOW are separate: they validate the
// `data`/`payload` object each emitter writes, and ARE wired (Scale foundation
// 2026-07-10, via apps/web/src/lib/webhook-events.ts).
//
// EVENT VOCABULARY (Scale foundation 2026-07-10): all FOUR integrator webhook
// events PLAN.md committed to now have emitters. Two orthogonal axes:
//   • connection.* — DOMAIN-centric: the ongoing DNS health of a connected
//     domain.
//       - `connection.verified`: the DNS connection is live. Emitted by
//         finalizeConnection (connections.ts) on first verify, AND re-emitted
//         with `recovered:true` when a `broken` connection recovers — by the
//         re-verify cron (apps/web/src/worker/jobs/connection-recheck.ts) or by
//         finalizeConnection itself when the end-user restores the records and
//         re-verifies (#49). This is the ONE event that repeats for a live
//         domain; `session.completed` below fires exactly once per session.
//       - `connection.failed`: something went wrong with the connection — a
//         previously-live connection drifted (re-verify cron, reason
//         `dns_drift`), or a connect attempt failed mid-flow (W6, reason
//         `session_failed` — see the note below).
//       - `connection.disconnected` (F3, 2026-07-29): the INTEGRATOR ended the
//         connection through `DELETE /api/v1/connections/:connectionId` — the
//         drift monitor stops sampling it and no further connection.* event can
//         fire for it unless the same session is re-verified. ADDITIVE to this
//         vocabulary: a receiver that doesn't know the type must ignore it (the
//         documented contract on /docs/webhooks), and it can only ever reach an
//         integrator who called the new endpoint themselves.
//   • session.* — FLOW-centric: a single connect session's lifecycle.
//       - `session.completed`: the connect flow reached terminal success —
//         emitted by finalizeConnection in the SAME tx as connection.verified
//         (both fire at finalize; different axis, not a duplicate).
//       - `session.abandoned`: the session expired without completing — emitted
//         by the session-reaper cron (apps/web/src/worker/jobs/session-reaper.ts).
// (Not to be confused with queue.ts's "webhook.delivery_failed" — that's an
// OPERATIONAL Event row for the DLQ terminal state, U2/F-001, never an
// integrator-facing webhook type, and intentionally excluded from this enum.)
//
// connection.failed carries TWO reasons (discriminated union below), one per
// axis — and since #45 each arm also states its axis outright in a `scope`
// field (`connection` for dns_drift, `session` for session_failed) so a
// receiver never has to infer scope from a reason list:
//   - `dns_drift` — the re-verify cron's previously-live-connection break.
//   - `session_failed` (W6) — a connect ATTEMPT failed mid-flow (Cloudflare
//     OAuth denied/expired, the record write errored, or the tier-2 Domain
//     Connect provider hop failed/was denied), emitted by the Cloudflare
//     callback AND the Domain Connect start/callback routes via apps/web's
//     failSessionAndEmitWebhook
//     (lib/connections.ts) in the SAME tx as the "failed" transition. NOTE:
//     `failed` is RETRYABLE (session-state.ts LEGAL_TRANSITIONS) — an
//     integrator may see connection.failed(session_failed) and LATER
//     connection.verified for the same session when the user retries and
//     succeeds; a never-completed session is still covered by
//     session.abandoned at expiry.
export const WEBHOOK_EVENT_TYPES = [
  "connection.verified",
  "connection.failed",
  "connection.disconnected",
  "session.completed",
  "session.abandoned",
] as const;

export const zWebhookEventType = z.enum(WEBHOOK_EVENT_TYPES);

export type WebhookEventType = z.infer<typeof zWebhookEventType>;

export const zWebhookEvent = z.object({
  /** Stable idempotency key. Canonical value = WebhookDelivery.id. */
  id: z.string().min(1),
  type: zWebhookEventType,
  occurredAt: z.iso.datetime(),
  data: z.record(z.string(), z.unknown()),
});

export type WebhookEvent = z.infer<typeof zWebhookEvent>;

// The EXACT body `deliverWebhook` serializes — the canonical envelope above
// plus the legacy alias, so producer and consumer share one schema (the org
// rule) instead of the transport hand-rolling an object literal.
//
// Key order here is the key order on the wire (JSON.stringify follows insertion
// order, and `.extend` appends): id, type, occurredAt, data, event. The
// signature covers the serialized string, so the order must not drift casually
// — scripts/check-webhook-envelope.sh pins it.
export const zWebhookEventWire = zWebhookEvent.extend({
  /**
   * @deprecated Legacy alias for `type`, byte-identical to it. Present only so
   * receivers written against the pre-2026-08-06 `{event,data}` body keep
   * working. New receivers must read `type` and dedupe on `id`.
   */
  event: zWebhookEventType,
});

export type WebhookEventWire = z.infer<typeof zWebhookEventWire>;

// The `data` payload each emitter writes to its Event row + WebhookDelivery
// rows. Validated in-tx (before any row is written) by the emission helper
// (apps/web/src/lib/webhook-events.ts), so a producer bug fails loud rather than
// shipping a malformed webhook. Minimal + honest — only fields an emitter
// actually sets. `sessionId` threads through every payload as the integrator's
// correlation handle (same id returned by POST /api/v1/sessions).
//
// F2 (BioFlow live E2E 2026-08-12): every payload that announces a CONNECTION
// also carries `connectionId` — `DomainConnection.id`, the id
// `DELETE /api/v1/connections/:connectionId` and
// `POST /api/v1/connections/:connectionId/reverify` are keyed by. Without it an
// integrator who received "this domain is live" had to list-and-match by domain
// before it could act on the very resource the event announced. ADDITIVE on the
// wire (a receiver that ignores it is unaffected) and required in the schema
// wherever a connection row provably exists at emit time — the one arm where it
// does not is connection.failed/session_failed, a connect ATTEMPT that never
// created a row (see zConnectionSessionFailedPayload).
export const zConnectionVerifiedPayload = z.object({
  domain: z.string(),
  sessionId: z.string(),
  /** DomainConnection.id — the connections API's key (F2). */
  connectionId: z.string(),
  /** Set on a broken→active recovery — by the re-verify cron, or by a
   * re-finalize that healed the connection (#49); absent on first finalize. */
  recovered: z.boolean().optional(),
  /**
   * ADDITIVE (2026-09, Tier-1 #3): the TLS-issuance advisories the finalizing
   * verify computed — present only when there is at least one, so a receiver
   * that never heard of them sees the exact pre-advisory body. Advice for the
   * integrator's next step (issue the certificate); the connection is live
   * regardless.
   */
  tlsIssuanceAdvisories: z.array(zTlsIssuanceAdvisory).optional(),
  /** ADDITIVE (T-18114): present, and `true`, only on an event for a sandbox
   * session (a reserved `.test` name, simulated, never metered). Absent on
   * every live session's event. */
  sandbox: z.literal(true).optional(),
  /** ADDITIVE (data moat N6): the session's `customerRef` (zCustomerRef), present
   * only when the integrator sent one on session create. */
  customerRef: zCustomerRef.optional(),
});
export type ConnectionVerifiedPayload = z.infer<typeof zConnectionVerifiedPayload>;

/**
 * FIX(#45): the axis a `connection.failed` belongs to, as a machine-readable
 * field rather than something a receiver has to infer from `reason`.
 *
 * The event vocabulary note above frames the whole webhook surface on two
 * orthogonal axes — DOMAIN-centric `connection.*` and FLOW-centric `session.*`
 * — but `connection.failed` straddles them: `dns_drift` is a live connection
 * regressing (domain axis), while `session_failed` is one connect ATTEMPT
 * failing (flow axis, retryable, nothing is "broken" yet). Uptimely had to
 * special-case `reason` parsing to apply session-scoped semantics.
 *
 *   - `connection` — a domain that WAS live is no longer healthy. Act on the
 *                    customer's live domain (alert, mark degraded, re-check).
 *   - `session`    — an in-flight connect attempt failed. Act on the flow
 *                    (offer a retry); the customer may still succeed on the
 *                    same session, and you may later get connection.verified
 *                    for it.
 *
 * ADDITIVE by construction: the issue asked for separate event NAMES, which
 * would have broken every receiver subscribed to `connection.failed` (and
 * double-delivering both shapes is worse). `reason`, the event type, and every
 * existing field are byte-identical; `scope` is a new field a receiver may
 * ignore. It is also the durable axis: a third `reason` on either side gets the
 * right scope without receivers relearning a reason list.
 */
export const zConnectionFailedScope = z.enum(["connection", "session"]);
export type ConnectionFailedScope = z.infer<typeof zConnectionFailedScope>;

/** connection.failed / dns_drift — the re-verify cron found a previously-live
 * connection's records missing or changed on authoritative DNS. */
export const zConnectionDnsDriftPayload = z.object({
  domain: z.string(),
  sessionId: z.string(),
  /** DomainConnection.id — the connections API's key (F2). */
  connectionId: z.string(),
  fqdn: z.string(),
  reason: z.literal("dns_drift"),
  /** Domain axis: a live connection regressed (see zConnectionFailedScope). */
  scope: z.literal("connection"),
  /** The expected records that no longer match on authoritative DNS. */
  records: z.array(z.object({ fqdn: z.string(), type: z.string() })),
  /** ADDITIVE: the id of a newer connection of the same app and domain that asked
   * for other values where the records above were, and whose own records answered
   * when this event was made. Present = this connection is over, the domain is
   * not: leave the domain on. Absent = we cannot tell
   * (apps/web lib/replaced-connection.ts). */
  replacedByConnectionId: z.string().optional(),
  /** ADDITIVE (T-18114): present, and `true`, only on an event for a sandbox
   * session (a reserved `.test` name, simulated, never metered). Absent on
   * every live session's event. */
  sandbox: z.literal(true).optional(),
  /** ADDITIVE (data moat N6): the session's `customerRef` (zCustomerRef), present
   * only when the integrator sent one on session create. */
  customerRef: zCustomerRef.optional(),
});
export type ConnectionDnsDriftPayload = z.infer<typeof zConnectionDnsDriftPayload>;

/** connection.failed / session_failed (W6) — a connect ATTEMPT failed mid-flow.
 * Retryable: the same session may later emit connection.verified (see the
 * WEBHOOK_EVENT_TYPES vocabulary note above).
 *
 * Deliberately WITHOUT the `connectionId` its sibling arms carry (F2): this
 * failure happens before any DomainConnection row exists, so there is no id to
 * name. `sessionId` is the handle here — and when the user retries and
 * succeeds, the resulting connection.verified carries the connectionId for the
 * same session. */
export const zConnectionSessionFailedPayload = z.object({
  domain: z.string(),
  sessionId: z.string(),
  reason: z.literal("session_failed"),
  /** Flow axis: one connect ATTEMPT failed (see zConnectionFailedScope). */
  scope: z.literal("session"),
  /** Which hop failed: the provider OAuth/consent step (for tier-2 Domain
   * Connect, `oauth_authorize` covers the whole provider-hosted
   * discovery/consent/apply hop — consent and apply are ONE step there),
   * or the DNS record write. */
  failedStep: z.enum(["oauth_authorize", "record_write"]),
  /** Best-effort human-readable detail (e.g. the thrown error's message). */
  error: z.string().optional(),
  /** ADDITIVE (T-18114): present, and `true`, only on an event for a sandbox
   * session (a reserved `.test` name, simulated, never metered). Absent on
   * every live session's event. */
  sandbox: z.literal(true).optional(),
  /** ADDITIVE (data moat N6): the session's `customerRef` (zCustomerRef), present
   * only when the integrator sent one on session create. */
  customerRef: zCustomerRef.optional(),
});
export type ConnectionSessionFailedPayload = z.infer<typeof zConnectionSessionFailedPayload>;

export const zConnectionFailedPayload = z.discriminatedUnion("reason", [
  zConnectionDnsDriftPayload,
  zConnectionSessionFailedPayload,
]);
export type ConnectionFailedPayload = z.infer<typeof zConnectionFailedPayload>;

/** connection.disconnected (F3) — the integrator called
 * `DELETE /api/v1/connections/:connectionId`. Terminal for the MONITOR: the
 * hourly re-verify cron stops sampling the connection, so no further
 * `connection.failed(dns_drift)` / `connection.verified(recovered)` can fire
 * for it. NOT terminal for the SESSION: if the same connect session is verified
 * again (the user reconnects before the session expires), finalizeConnection
 * clears the archive and re-emits `connection.verified`. */
export const zConnectionDisconnectedPayload = z.object({
  domain: z.string(),
  sessionId: z.string(),
  /** DomainConnection.id — the id the caller passed to DELETE (F2), echoed so
   * an integrator's OTHER consumers (the ones that didn't make the call) can
   * reconcile without a lookup. */
  connectionId: z.string(),
  fqdn: z.string(),
  disconnectedAt: z.iso.datetime(),
  /** ADDITIVE (T-18114): present, and `true`, only on an event for a sandbox
   * session (a reserved `.test` name, simulated, never metered). Absent on
   * every live session's event. */
  sandbox: z.literal(true).optional(),
  /** ADDITIVE (data moat N6): the session's `customerRef` (zCustomerRef), present
   * only when the integrator sent one on session create. */
  customerRef: zCustomerRef.optional(),
});
export type ConnectionDisconnectedPayload = z.infer<typeof zConnectionDisconnectedPayload>;

/** session.completed — the flow-terminal, exactly-once signal. It carries
 * `connectionId` too (F2): firing once per session makes it the natural hook
 * for "provision this domain", and that handler is precisely the one that later
 * needs the connections API key. */
export const zSessionCompletedPayload = z.object({
  domain: z.string(),
  sessionId: z.string(),
  /** DomainConnection.id — the connections API's key (F2). */
  connectionId: z.string(),
  /** ADDITIVE — same field and same rule as zConnectionVerifiedPayload: present only when non-empty. */
  tlsIssuanceAdvisories: z.array(zTlsIssuanceAdvisory).optional(),
  /** ADDITIVE (T-18114): present, and `true`, only on an event for a sandbox
   * session (a reserved `.test` name, simulated, never metered). Absent on
   * every live session's event. */
  sandbox: z.literal(true).optional(),
  /** ADDITIVE (data moat N6): the session's `customerRef` (zCustomerRef), present
   * only when the integrator sent one on session create. */
  customerRef: zCustomerRef.optional(),
});
export type SessionCompletedPayload = z.infer<typeof zSessionCompletedPayload>;

export const zSessionAbandonedPayload = z.object({
  domain: z.string(),
  sessionId: z.string(),
  /** The session's last status before the reaper persisted `expired`. */
  lastStatus: z.string(),
  expiredAt: z.iso.datetime(),
  /** ADDITIVE (T-18114): present, and `true`, only on an event for a sandbox
   * session (a reserved `.test` name, simulated, never metered). Absent on
   * every live session's event. */
  sandbox: z.literal(true).optional(),
  /** ADDITIVE (data moat N6): the session's `customerRef` (zCustomerRef), present
   * only when the integrator sent one on session create. */
  customerRef: zCustomerRef.optional(),
});
export type SessionAbandonedPayload = z.infer<typeof zSessionAbandonedPayload>;

// Type → payload-schema table (the emission helper's validation map). `satisfies`
// keeps it TOTAL over WebhookEventType — adding an event type to the enum above
// without a payload schema here fails to typecheck.
export const WEBHOOK_EVENT_PAYLOAD_SCHEMAS = {
  "connection.verified": zConnectionVerifiedPayload,
  "connection.failed": zConnectionFailedPayload,
  "connection.disconnected": zConnectionDisconnectedPayload,
  "session.completed": zSessionCompletedPayload,
  "session.abandoned": zSessionAbandonedPayload,
} satisfies Record<WebhookEventType, z.ZodType>;

// ── Provider detection (session detect + public domains/check) ──────────────
// The detect-response boundary shapes. Two consumers of one detection engine:
// POST /api/v1/sessions/:token/detect (the connect flow's own detection) and
// POST /api/v1/domains/check (the integrator-authed pre-flight check). Both
// routes type their response literal against these schemas so a drift between
// what the route builds and what this file promises is a compile error — the
// same producer/consumer discipline as zCreateSessionResponse above.

// Mirror of guides.ts's ProviderGuide. `satisfies z.ZodType<ProviderGuide>`
// binds the two statically: adding/renaming a ProviderGuide field without
// updating this schema fails typecheck (drift can't ship silently).
export const zProviderGuide = z.object({
  provider: z.string(),
  label: z.string(),
  dashboardUrl: z.string().optional(),
  hostFormat: z.string(),
  apexToken: z.enum(["@", "(blank)", "%domain%"]),
  steps: z.array(z.string()),
  notes: z.array(z.string()).optional(),
}) satisfies z.ZodType<ProviderGuide>;

// Building blocks shared by both detect-response schemas — mirrors detect.ts's
// Tier / ProviderMatch["method"] / ProviderMatch["confidence"]. Not exported:
// consumers read them through the response schemas below.
const zDetectionTier = z.union([z.literal(1), z.literal(2), z.literal(3)]);
const zDetectionMethod = z.enum(["oauth", "domain-connect", "guided"]);
const zDetectionConfidence = z.enum(["high", "medium", "low"]);

// ── POST /api/v1/sessions/:token/detect ─────────────────────────────────────
// `zone` is the DNS zone that OWNS the session's records — the zone the user
// must open at their provider, not the subdomain being connected, so the
// connect-flow guide can name it. Normally the registrable apex (eTLD+1):
// "feastables.com" for a session connecting "shop.feastables.com". When a
// subzone is DELEGATED to its own nameservers it is that subzone instead
// ("dc.customer.com" for "status.dc.customer.com"), because those nameservers
// — not the apex's — are what will hold the record. `tier`/`method`/
// `provider`/`nameServers` are all decided against this same zone.
export const zDetectSessionResponse = z.object({
  provider: z.string(),
  label: z.string(),
  zone: z.string(),
  tier: zDetectionTier,
  method: zDetectionMethod,
  confidence: zDetectionConfidence,
  nameServers: z.array(z.string()),
  domainConnect: z.object({ providerId: z.string(), providerName: z.string() }).nullable(),
  /**
   * true ⇒ THIS session can one-click via the tier-2 Domain Connect apply
   * path: the flag is on, the session's records compile to one of the two
   * constrained templates, zone discovery succeeded, AND the DNS provider has
   * onboarded our template. Fail-closed best-effort (a hard-capped probe in
   * the detect route — apps/web/src/lib/domain-connect-config.ts's
   * probeDomainConnectReady): any failure/timeout ⇒ false, so detect never
   * blocks on DC endpoints and the connect flow falls back to manual records.
   * Flag off ⇒ always false (the pre-tier-2 UI, unchanged).
   */
  domainConnectReady: z.boolean(),
  guide: zProviderGuide,
});

export type DetectSessionResponse = z.infer<typeof zDetectSessionResponse>;

// ── POST /api/v1/domains/check ──────────────────────────────────────────────
// Integrator-authed pre-flight: "which provider/tier/flow will this domain
// get?" before ever creating a session (checkDomain parity — available on
// every plan). Input is the bare domain; 253 octets is the DNS name ceiling
// (RFC 1035), so anything longer is rejected as malformed rather than fed to
// a wasted lookup.
export const zCheckDomainInput = z.object({
  domain: z.string().trim().min(1).max(253),
});

export const zCheckDomainResponse = z.object({
  /** The domain as submitted (trimmed). */
  domain: z.string(),
  /** The zone that owns the records (registrable apex, or a delegated subzone
   * when one exists) — see zDetectSessionResponse.zone. */
  zone: z.string(),
  provider: z.string(),
  label: z.string(),
  tier: zDetectionTier,
  method: zDetectionMethod,
  confidence: zDetectionConfidence,
  nameServers: z.array(z.string()),
  /** Domain Connect discovery outcome: `discovered:false` ⇒ no providerId/providerName. */
  domainConnect: z.object({
    discovered: z.boolean(),
    providerId: z.string().optional(),
    providerName: z.string().optional(),
  }),
  guide: zProviderGuide,
  /**
   * true ⇒ this domain's DNS provider offers DoDomain's one-click for at least
   * one typical setup: tier 1 (Cloudflare OAuth); tier 2 where the provider
   * serves at least one of DoDomain's Domain Connect templates (probed live,
   * the same probe the public provider detector runs); or a provider whose own
   * one-click API integration is enabled (Porkbun today, reported at tier 3).
   * `tier: 2` alone only means the provider SPEAKS Domain Connect: a provider
   * that serves none of the templates (IONOS today) answers `false`. Fails
   * closed: a probe that could not finish is `false`. Provider-level only:
   * every plan includes one-click, and a session's records must still fit
   * what that path can write. Verdict: core one-click.ts
   * `oneClickAvailableFor`. Added 2026-10-14, additive — every published SDK
   * ignores unknown fields.
   */
  oneClickAvailable: z.boolean(),
  /**
   * WHICH one-click `oneClickAvailable` means: `null` exactly when it is
   * `false`, else the mechanism (`cloudflare_oauth`, `domain_connect`, or the
   * provider's own integration such as `hostinger_oauth`, `porkbun_dns_connect`,
   * `spaceship_api_key`). `tier`/`method` are the detection route and stay
   * 3/"guided" for an own-API provider, so this is the field that names its
   * one-click. Verdict: core one-click.ts `oneClickMechanismFor`. Added
   * 2026-12-19, additive.
   */
  oneClickVia: zOneClickMechanism.nullable(),
});

export type CheckDomainResponse = z.infer<typeof zCheckDomainResponse>;

// ── Domain preflight (dashboard tool + public provider detector) ────────────
// The detect engine's answer PLUS the two template-support probes the REST
// check route does not run. ONE shape for the dashboard's preflight inspector
// (@dodomain/ui/preflight shapes it for BOTH) and the public provider-detector tool
// (GET /api/public/tools/provider → dodomain.io/tools/provider-detector), so
// the free tool and the signed-in tool can never disagree about a domain.

/**
 * Every Domain Connect template DoDomain ships, DERIVED from the registry
 * (packages/core/src/domain-connect-templates.ts ⇄ docs/domain-connect/templates/)
 * — never a hand-typed list, so a template added to the registry reaches the
 * preflight wire shape and every consumer keyed on it without a second edit.
 * Still pinned to the recipe compiler's own union.
 */
export const zDomainConnectServiceId = z.enum(
  DOMAIN_CONNECT_TEMPLATES.map((template) => template.serviceId) as [
    DomainConnectServiceId,
    ...DomainConnectServiceId[],
  ],
) satisfies z.ZodType<CompiledRecipe["serviceId"]>;

/**
 * What the template-support probe found for ONE template. `probed:false`
 * carries WHY, because "we did not ask" must never render as "not onboarded"
 * (the honesty rule @dodomain/ui/preflight documents).
 */
export const zTemplateProbeOutcome = z.discriminatedUnion("probed", [
  z.object({ probed: z.literal(true), supported: z.boolean() }),
  z.object({
    probed: z.literal(false),
    reason: z.enum(["not_tier_2", "no_discovery", "flag_off", "probe_failed"]),
  }),
]);

export type TemplateProbeOutcome = z.infer<typeof zTemplateProbeOutcome>;

// The raw template outcomes REPLACE the REST route's derived `oneClickAvailable`
// (and its `oneClickVia`) here: both preflight surfaces render a finer verdict from the probes
// themselves (@dodomain/ui/preflight, through the same core one-click.ts), and
// carrying both would let the two disagree on the wire.
export const zDomainPreflightResponse = zCheckDomainResponse
  .omit({ oneClickAvailable: true, oneClickVia: true })
  .extend({
    // One outcome per registry template — zod 4's enum-keyed record is
    // exhaustive, so a template missing from a response fails validation.
    templates: z.record(zDomainConnectServiceId, zTemplateProbeOutcome),
    /**
     * true ⇒ the detected provider's OWN one-click integration (DoDomain
     * writing the records through that provider's API: Porkbun DNS Connect
     * today, Hostinger once configured) serves this domain in THIS deployment.
     * Detection still reports such a provider at tier 3, because the
     * integration is a deployment setting rather than a fact about the zone;
     * this field is what lets both preflight surfaces say one-click anyway, the
     * same input POST /api/v1/domains/check's `oneClickAvailable` reads.
     * Decided only by apps/web lib/own-api-one-click.ts `ownApiOneClickFor`
     * (check-own-api-one-click-bans.sh). Provider-level only: record-level
     * limits stay with the session. Defaults to false so the landing page can
     * still parse a web deployment that predates the field (T-13498).
     */
    ownApiOneClick: z.boolean().default(false),
  });

export type DomainPreflightResponse = z.infer<typeof zDomainPreflightResponse>;

// ── Public domain tools (GET /api/public/tools/*, dodomain.io/tools/*) ──────
// Unauthenticated, per-IP + daily-global rate-limited (apps/web lib/api/
// rate-limit.ts), CORS-pinned to the landing origin. The landing site renders
// these server-side. Every response is a core engine's own output shape,
// pinned with `satisfies` so the wire cannot drift from the engine.

/** `?name=&type=` for the DNS lookup. */
const zDnsToolName = z
  .string()
  .trim()
  .min(1)
  .max(253)
  .regex(/^(?!-)[a-z0-9_-]{1,63}(?<!-)(\.(?!-)[a-z0-9_-]{1,63}(?<!-))+\.?$/i, {
    message: "Enter a fully qualified DNS name without a scheme, path, or port.",
  });

export const zPublicDnsLookupInput = z.object({
  name: zDnsToolName,
  type: z.enum(LOOKUP_RECORD_TYPES),
});

const zResolverView = z.object({
  resolver: z.string(),
  address: z.string().nullable(),
  outcome: z.enum(["answers", "absent", "error"]),
  answers: z.array(z.string()),
  records: z
    .array(z.object({ value: z.string(), ttl: z.number().int().nonnegative().nullable() }))
    .optional(),
  error: z.string().optional(),
}) satisfies z.ZodType<ResolverView>;

export const zPublicDnsLookupResponse = z.object({
  fqdn: z.string(),
  type: z.enum(LOOKUP_RECORD_TYPES),
  zone: z.string(),
  authoritative: zResolverView,
  /** Each of the zone's nameservers asked on its own (resolver = NS name); a silent one is `error` / ETIMEOUT. */
  nameservers: z.array(zResolverView).optional(),
  public: z.array(zResolverView),
  /** true = every completed view agrees with the authoritative answer; false = one differs; null = no authoritative view to judge against. */
  consistent: z.boolean().nullable(),
}) satisfies z.ZodType<DnsLookupResult>;

export type PublicDnsLookupResponse = z.infer<typeof zPublicDnsLookupResponse>;

export const zPublicCnameChainInput = z.object({ name: zDnsToolName });
export const zPublicCnameChainResponse = z.object({
  name: z.string(),
  chain: z.array(z.object({ name: z.string(), target: z.string(), apex: z.boolean() })),
  terminalName: z.string(),
  outcome: z.enum(["complete", "loop", "depth_limit", "error"]),
  maxDepth: z.number().int().positive(),
  apexCname: z.boolean(),
  flattening: z.enum(["suspected", "not_observed", "unknown"]),
  addresses: z.array(z.string()),
  proxyProvider: z.string().nullable(),
  error: z.string().optional(),
}) satisfies z.ZodType<CnameChainResult>;
export type PublicCnameChainResponse = z.infer<typeof zPublicCnameChainResponse>;

export const zPublicVerifyDiagnoserInput = z.object({
  name: zDnsToolName,
  target: z.string().min(1).max(2048),
  type: z.enum(RECORD_TYPES).default("CNAME"),
});
export const zPublicVerifyDiagnoserResponse = z.object({
  name: z.string(),
  target: z.string(),
  type: z.enum(RECORD_TYPES),
  zone: z.string(),
  provider: z.object({ id: z.string(), label: z.string(), fixUrl: z.string() }),
  reason: z.enum([
    "verified",
    "propagation",
    "wrong_host",
    "trailing_dot",
    "proxied",
    "apex",
    "wrong_target",
    "absent",
    "indeterminate",
  ]),
  message: z.string(),
  fixUrl: z.string(),
  lookup: zPublicDnsLookupResponse,
  wrongHost: z.string().nullable(),
  proxyProvider: z.string().nullable(),
}) satisfies z.ZodType<VerifyDiagnoserResult>;
export type PublicVerifyDiagnoserResponse = z.infer<typeof zPublicVerifyDiagnoserResponse>;

const zDnsExpectedRecord = z.object({
  name: zDnsToolName,
  type: z.enum(LOOKUP_RECORD_TYPES),
  value: z.string().min(1).max(2048),
  ttl: z.number().int().nonnegative().max(2147483647).optional(),
});
/** Shared input/query cap: both the boundary and the engine enforce it. */
export const PUBLIC_DNS_DIFF_MAX_RECORDS = 25;
export const zPublicDnsDiffInput = z.object({
  expected: z.array(zDnsExpectedRecord).min(1).max(PUBLIC_DNS_DIFF_MAX_RECORDS),
});
const zDnsSnapshotRecord = zDnsExpectedRecord.extend({
  ttl: z.number().int().nonnegative().nullable(),
});
export const zPublicDnsDiffResponse = z.object({
  expected: z.array(zDnsExpectedRecord),
  snapshots: z.array(zPublicDnsLookupResponse),
  changes: z.array(
    z.object({
      name: z.string(),
      type: z.enum(LOOKUP_RECORD_TYPES),
      kind: z.enum(["added", "removed", "changed", "ttl_only"]),
      expected: zDnsSnapshotRecord.nullable(),
      actual: zDnsSnapshotRecord.nullable(),
    }),
  ),
  unchanged: z.number().int().nonnegative(),
  ttlUnavailable: z.number().int().nonnegative(),
  complete: z.boolean(),
}) satisfies z.ZodType<DnsDiffResult>;
export type PublicDnsDiffResponse = z.infer<typeof zPublicDnsDiffResponse>;

const zSpfQualifier = z.enum(["+", "-", "~", "?"]);

const zSpfTerm = z.discriminatedUnion("kind", [
  z.object({
    kind: z.literal("mechanism"),
    qualifier: zSpfQualifier,
    name: z.enum(SPF_MECHANISMS),
    argument: z.string().nullable(),
    raw: z.string(),
  }),
  z.object({ kind: z.literal("modifier"), name: z.string(), value: z.string(), raw: z.string() }),
  z.object({ kind: z.literal("unknown"), raw: z.string() }),
]) satisfies z.ZodType<SpfTerm>;

const zSpfIssue = z.object({
  code: z.enum(SPF_ISSUE_CODES),
  severity: z.enum(SPF_ISSUE_SEVERITIES),
  domain: z.string(),
  term: z.string().nullable(),
  note: z.string(),
}) satisfies z.ZodType<SpfIssue>;

export const zPublicSpfResponse = z.object({
  domain: z.string(),
  records: z.array(z.string()),
  terms: z.array(zSpfTerm),
  allQualifier: zSpfQualifier.nullable(),
  dnsLookups: z.number().int().nonnegative(),
  complete: z.boolean(),
  visited: z.array(z.string()),
  issues: z.array(zSpfIssue),
}) satisfies z.ZodType<SpfAnalysis>;

export type PublicSpfResponse = z.infer<typeof zPublicSpfResponse>;

// ── POST /api/v1/connections/:connectionId/reverify ─────────────────────────
// 202 body for the on-demand connection re-verify enqueue. `accepted:true` is
// deliberate (not a jobId): the check may coalesce with an already-queued job
// for the same connection, so a per-request job id would over-promise.
export const zReverifyConnectionResponse = z.object({
  accepted: z.literal(true),
});

export type ReverifyConnectionResponse = z.infer<typeof zReverifyConnectionResponse>;

// ── /api/v1 error envelope ──────────────────────────────────────────────────
// The ONE error-body shape apps/web's jsonError (apps/web/src/lib/api/errors.ts)
// produces for every /api/v1 failure: `{ error: <code>, message?, details? }`.
// `error` stays a plain string here (NOT a re-typed enum): the finite 11-code
// vocabulary is OWNED by apps/web's ApiErrorCode, and core cannot import from
// the app — re-declaring the union here would be exactly the producer/consumer
// drift this file exists to prevent. Consumer today: @dodomain/ai-tools' REST
// self-hop helper, which maps non-2xx bodies onto typed tool errors for the
// MCP endpoint.
export const zApiErrorBody = z.object({
  error: z.string(),
  message: z.string().optional(),
  details: z.unknown().optional(),
  // The denial envelope (MCP Parity Contract §3.4), additive to the published
  // {error, message, details}: `code` is the machine vocabulary an agent branches on,
  // `next` the MCP tool to call to recover, `docs` a reference link.
  code: z.string().optional(),
  next: z
    .object({ tool: z.string(), args: z.record(z.string(), z.unknown()).optional() })
    .optional(),
  docs: z.string().optional(),
});

export type ApiErrorBody = z.infer<typeof zApiErrorBody>;

// ── App name ────────────────────────────────────────────────────────────────
// THE single rule for App.name (packages/db/prisma/schema.prisma) — one column
// that is simultaneously the dashboard list/breadcrumb label AND the
// end-user-facing product name on the hosted connect flow (until branding
// overrides nothing: there is no second display-name column). Every writer
// parses THIS: the dashboard's createApp and renameApp server actions.
//
// It used to live inline inside zAppBrandingInput, which made the app's name
// look like a branding-only "Display name" and left issue #37's reporter
// believing the app name was immutable (they delete-and-recreated instead,
// rotating their keys). Extracting it is what lets rename be its own
// discoverable control without a second validation rule drifting from this one.
export const zAppName = z
  .string()
  .trim()
  .min(1, { message: "Name is required." })
  .max(80, { message: "Name is too long (80 characters max)." });

// ── App branding (integrator-supplied, END-USER-facing) ────────────────────
// The write-boundary schema for App.logoUrl / App.brandColor
// (packages/db/prisma/schema.prisma) — consumed by the dashboard's
// updateAppBranding server action. The app's NAME is deliberately NOT here
// (see zAppName above): one column, one editor. logoUrl is UNTRUSTED input
// rendered to END USERS on the hosted connect flow: https-only, no embedded
// credentials, and it is never fetched server-side (client-side <img> only —
// no SSRF surface; see apps/web/src/components/brand-mark.tsx). brandColor
// stays #RRGGBB so branding.ts's contrast clamp can always parse it.
const zLogoUrl = z
  .string()
  .trim()
  .max(600, { message: "Logo URL is too long (600 characters max)." })
  .url({ message: "Logo URL must be a valid URL." })
  .refine(
    (value) => {
      try {
        return new URL(value).protocol === "https:" && !hasEmbeddedCredentials(value);
      } catch {
        return false;
      }
    },
    { message: "Logo URL must be https:// (no embedded credentials)." },
  );

const zBrandColor = z.string().trim().regex(BRAND_COLOR_PATTERN, {
  message: "Brand color must be a 6-digit hex like #0E6B4E.",
});

// White-label connect-flow copy (2026-09-22, Pro and Scale — the plan gate is
// apps/web/src/lib/plan-features.ts, not this schema). Rendered to END USERS as
// plain React text (never HTML), so the only rules are length and "one line":
// a newline or other control character in a headline is always a paste
// accident, and rejecting it beats rendering a layout the integrator never saw
// in the preview.
function zConnectCopy(label: string, max: number) {
  return z
    .string()
    .trim()
    .min(1, { message: `${label} can't be blank. Clear it instead.` })
    .max(max, { message: `${label} is too long (${max} characters max).` })
    .refine((value) => !/\p{Cc}/u.test(value), {
      message: `${label} must be a single line of text.`,
    });
}

// Where the hosted flow's success button goes when the session itself carries
// no `returnUrl` (a per-session returnUrl always wins). Same rules as logoUrl —
// https-only, no embedded credentials — because it is integrator-supplied and
// an end user clicks it.
const zConnectSuccessRedirectUrl = z
  .string()
  .trim()
  .max(2048, { message: "Success redirect URL is too long (2048 characters max)." })
  .url({ message: "Success redirect URL must be a valid URL." })
  .refine(
    (value) => {
      try {
        return new URL(value).protocol === "https:" && !hasEmbeddedCredentials(value);
      } catch {
        return false;
      }
    },
    { message: "Success redirect URL must be https:// (no embedded credentials)." },
  );

// logoUrl + brandColor are free on every plan and always sent. The six
// white-label fields are OPTIONAL: absent = leave the column alone (a free
// team's form never sends them), null/false = clear. The plan verdict refuses a
// non-empty value for a team without `whiteLabelConnectFlow`
// (apps/web/src/lib/plan-features.ts checkWhiteLabelWrite).
export const zAppBrandingInput = z.object({
  logoUrl: zLogoUrl.nullable(),
  brandColor: zBrandColor.nullable(),
  connectHeadline: zConnectCopy("Headline", CONNECT_COPY_MAX_LENGTH.headline).nullable().optional(),
  connectSubheadline: zConnectCopy("Subheadline", CONNECT_COPY_MAX_LENGTH.subheadline)
    .nullable()
    .optional(),
  connectSuccessCtaLabel: zConnectCopy(
    "Success button label",
    CONNECT_COPY_MAX_LENGTH.successCtaLabel,
  )
    .nullable()
    .optional(),
  connectSuccessRedirectUrl: zConnectSuccessRedirectUrl.nullable().optional(),
  connectFontPreset: z
    .enum(CONNECT_FONT_PRESETS, { message: "Pick one of the listed fonts." })
    .nullable()
    .optional(),
  hideConnectFooterHelp: z.boolean().optional(),
});

export type AppBrandingInput = z.infer<typeof zAppBrandingInput>;

// ── App TLS issuer CA (integrator-supplied) ────────────────────────────────
// The write boundary for App.tlsIssuerCa (packages/db/prisma/schema.prisma):
// the CAA issuer-domain of the certificate authority the integrator issues
// end-user certificates with (`letsencrypt.org`, `pki.goog`, `sectigo.com`).
// ONE home for the value, ONE normalization (normalizeCaIssuerDomain — the same
// one the advisory engine compares with). null = not configured: a CAA set is
// then REPORTED (`caa_restricts_issuance`) rather than judged.
export const zCaIssuerDomain = z
  .string()
  .transform((value) => normalizeCaIssuerDomain(value))
  .refine((value) => CA_ISSUER_DOMAIN_PATTERN.test(value), {
    message: "Enter the CA's issuer domain as it appears in CAA records, like letsencrypt.org.",
  });

export const zAppTlsIssuerCaInput = z.object({
  tlsIssuerCa: zCaIssuerDomain.nullable(),
});

export type AppTlsIssuerCaInput = z.infer<typeof zAppTlsIssuerCaInput>;

// ── App allowed origins (integrator-supplied) ───────────────────────────────
// The write-boundary schema for App.allowedOrigins (packages/db/prisma/
// schema.prisma) — consumed by the dashboard's updateAppAllowedOrigins server
// action.
//
// Connect middleware enforces non-empty lists through CSP frame-ancestors;
// an empty list preserves unrestricted embedding. The widget's postMessage
// targetOrigin still comes from its iframe URL, independently of this policy.
//
// An ORIGIN is scheme + host + optional port — RFC 6454's serialization, which
// is exactly what a browser puts in the `Origin` header and what
// `window.location.origin` returns. Anything with a path, query, fragment or
// userinfo is not an origin, and silently truncating one to its origin would
// store something the integrator did not type.
const ORIGIN_MAX_LENGTH = 253 + 16;

// `new URL` is NOT a host validator: for special schemes it happily parses
// "https://*.example.com" and hands back "*.example.com" as the hostname, so a
// wildcard would sail through a parse-only check (caught by
// test/allowed-origins.test.ts). The host must therefore be matched explicitly:
// dot-separated LDH labels (letters/digits/hyphen, no leading or trailing
// hyphen) — which also covers an IPv4 literal — or a bracketed IPv6 literal,
// which `new URL` has already normalized and validated by the time we see it.
const HOSTNAME_PATTERN = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$/;

function isAcceptableHostname(hostname: string): boolean {
  if (hostname.startsWith("[") && hostname.endsWith("]")) return true;
  return HOSTNAME_PATTERN.test(hostname);
}

/**
 * The custom URL schemes native web-view shells serve their pages from:
 * Capacitor and Ionic on iOS (`capacitor://localhost`, `ionic://localhost`),
 * Tauri on macOS/iOS (`tauri://localhost`). A connect flow embedded inside
 * such an app has THAT as its ancestor origin (DODOMAIN-WEB-48: an iOS
 * Capacitor app framing `/connect/<token>` from `capacitor://localhost`), so
 * an app that restricts embedding must be able to list it. Kept equal to
 * `NATIVE_WEBVIEW_SCHEMES` in @dodomain/security-headers, which the connect
 * flow's default policy allows (apps/web/test/
 * a-connect-frame-is-restricted-only-when-its-app-lists-origins.test.ts).
 */
export const NATIVE_WEBVIEW_ORIGIN_SCHEMES = ["capacitor", "ionic", "tauri"] as const;

const NATIVE_WEBVIEW_ORIGIN_PATTERN = new RegExp(
  `^(${NATIVE_WEBVIEW_ORIGIN_SCHEMES.join("|")})://([^/?#@:]+)/?$`,
  "i",
);

/**
 * `scheme://host` for a native web-view origin, null for a malformed one, and
 * undefined when the value does not use a native web-view scheme at all (the
 * caller then applies the web rules). Handled apart from `new URL` because a
 * non-special scheme has an opaque origin there (`.origin === "null"`), while
 * WebKit serializes these shells' origin as `capacitor://localhost`, which is
 * what CSP `frame-ancestors` compares against. No port, path or credentials.
 */
function normalizeNativeWebviewOrigin(value: string): string | null | undefined {
  const scheme = /^([a-z][a-z0-9+.-]*):/i.exec(value)?.[1]?.toLowerCase();
  if (!scheme || !(NATIVE_WEBVIEW_ORIGIN_SCHEMES as readonly string[]).includes(scheme)) {
    return undefined;
  }
  const match = NATIVE_WEBVIEW_ORIGIN_PATTERN.exec(value);
  const host = match?.[2]?.toLowerCase();
  if (!host || !HOSTNAME_PATTERN.test(host)) return null;
  return `${scheme}://${host}`;
}

/**
 * Normalizes one origin to its canonical serialization, or returns null when
 * the input is not a well-formed origin this product accepts.
 *
 * Canonical means: lowercased scheme and host, the DEFAULT port removed (so
 * `https://a.com:443` and `https://a.com` can never both sit in one list and
 * compare unequal), and no trailing slash. `new URL` does all three, which is
 * why the check is written as a parse-and-compare rather than a regex: the
 * value we store is then byte-identical to what a browser would send.
 *
 * Scheme policy: https only, EXCEPT http on a loopback host. An integrator
 * integrates against `http://localhost:3000` before they ever have a
 * certificate, so refusing it would make the field unusable at exactly the
 * moment it is filled in; loopback is not reachable by a third party, so it
 * carries none of the risk plain http carries on a public host.
 *
 * Wildcards (`https://*.example.com`) are deliberately NOT accepted. This list
 * names individual origins, not patterns spanning an integrator's subdomains.
 */
export function normalizeAllowedOrigin(value: string): string | null {
  const trimmed = value.trim();
  if (trimmed === "" || trimmed.length > ORIGIN_MAX_LENGTH) return null;
  const nativeOrigin = normalizeNativeWebviewOrigin(trimmed);
  if (nativeOrigin !== undefined) return nativeOrigin;
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    return null;
  }
  if (url.username !== "" || url.password !== "") return null;
  // `new URL` always yields "/" for a bare origin, so a pathname of anything
  // else means the integrator typed a URL rather than an origin.
  if (url.pathname !== "/" || url.search !== "" || url.hash !== "") return null;
  // A trailing slash IS the empty path, so "https://a.com/" is still an origin;
  // one with a path is not, and the check above already rejected it.
  const isLoopback =
    url.hostname === "localhost" || url.hostname === "127.0.0.1" || url.hostname === "[::1]";
  if (url.protocol !== "https:" && !(url.protocol === "http:" && isLoopback)) return null;
  if (!isAcceptableHostname(url.hostname)) return null;
  return url.origin;
}

/** One origin, normalized on the way in — the value stored is the canonical form. */
export const zAllowedOrigin = z.string().transform((value, ctx) => {
  const normalized = normalizeAllowedOrigin(value);
  if (normalized === null) {
    ctx.addIssue({
      code: "custom",
      message: `“${value.trim()}” is not an origin. Use scheme + host, like https://app.example.com (no path, and https unless it's localhost).`,
    });
    return z.NEVER;
  }
  return normalized;
});

/** How many origins one app may list. Bounded so the column stays a list, not a corpus. */
export const ALLOWED_ORIGINS_MAX = 20;

/**
 * The whole list, normalized and de-duplicated.
 *
 * De-duplication happens AFTER normalization on purpose: `https://a.com` and
 * `https://A.com:443` are the same origin, and a list that shows both reads as
 * two rules when it is one.
 */
export const zAppAllowedOriginsInput = z
  .array(zAllowedOrigin)
  .max(ALLOWED_ORIGINS_MAX, {
    message: `Too many origins (${ALLOWED_ORIGINS_MAX} max).`,
  })
  .transform((origins) => [...new Set(origins)]);

// ── GET /api/v1/apps ────────────────────────────────────────────────────────
// The route (apps/web/src/app/api/v1/apps/route.ts, W4 MCP Phase 2) types its
// response literal against ListAppsResponse — the zCreateSessionResponse
// discipline: drift between route and this contract is a compile error. Lists
// the caller team's apps. Field names verified against the App model
// (packages/db/prisma/schema.prisma); secret material (secretKeyHash) is
// deliberately absent and must never be added.
export const zListAppsResponse = z.object({
  apps: z.array(
    z.object({
      id: z.string(),
      name: z.string(),
      /** The publishable widget key (pk_*) — safe to expose; NEVER the secret key. */
      publicKey: z.string(),
      sandbox: z.boolean(),
      /** Integrator branding (see zAppBrandingInput) — null until configured. */
      logoUrl: z.string().nullable(),
      brandColor: z.string().nullable(),
      /** White-label connect-flow settings (see zAppBrandingInput) — the STORED values, null until
       * configured. They render only while the team's plan includes the white-label connect flow
       * (Pro and Scale); a downgraded team keeps them stored but its end users see the defaults. */
      connectHeadline: z.string().nullable(),
      connectSubheadline: z.string().nullable(),
      connectSuccessCtaLabel: z.string().nullable(),
      connectSuccessRedirectUrl: z.string().nullable(),
      connectFontPreset: z.enum(CONNECT_FONT_PRESETS).nullable(),
      hideConnectFooterHelp: z.boolean(),
      /** The CA issuer-domain end-user certificates are issued with (see zAppTlsIssuerCaInput) — null until configured. */
      tlsIssuerCa: z.string().nullable(),
      createdAt: z.iso.datetime(),
    }),
  ),
});

export type ListAppsResponse = z.infer<typeof zListAppsResponse>;

// App creation exposes exactly the public list item, never a secret or hash.
export const zCreateAppInput = z.object({ name: zAppName });
export const zCreateAppResponse = zListAppsResponse.shape.apps.element;
export type CreateAppResponse = z.infer<typeof zCreateAppResponse>;

// ── Which team an OAuth caller acts on (multi-team grants, 2026-09-27) ──────
// One OAuth approval can cover several of the approving user's teams, or all of
// them (apps/web/src/lib/oauth-team-grant.ts writes it; the kernel,
// apps/web/src/lib/api/principal.ts, resolves the team per call). These are the wire
// pieces the producer (the consent card, the MCP tools) and the consumer (the
// consent route, the kernel) share. The header name, the body field name and
// the selection's type live in the zod-free ./team-grant.ts (the consent card
// imports them without zod) and are re-exported here unchanged. A `dd_sk_`
// secret key is bound to one team, and a header naming any other team is
// refused exactly like an unknown one.
export {
  DODOMAIN_TEAM_HEADER,
  TEAM_GRANT_SELECTION_FIELD,
  TIER_SCOPES_FIELD,
  type TeamGrantSelection,
};

/**
 * The validator for a TeamGrantSelection. `maxTeams` is the app's per-user
 * membership cap (apps/web/src/lib/team.ts MAX_TEAM_MEMBERSHIPS_PER_USER),
 * passed in because core never imports the app. Membership is NOT checked
 * here; the consent hook checks every id against live TeamMember rows before
 * anything is written. The return annotation pins the inferred shape to the
 * hand-written type in ./team-grant.ts — drift fails to typecheck.
 */
export function teamGrantSelectionSchema(maxTeams: number): z.ZodType<TeamGrantSelection> {
  return z.discriminatedUnion("mode", [
    z.object({ mode: z.literal("all") }).strict(),
    z
      .object({
        mode: z.literal("teams"),
        teamIds: z
          .array(z.string().min(1).max(64))
          .min(1, { message: "Choose at least one team." })
          .max(maxTeams)
          .refine((ids) => new Set(ids).size === ids.length, {
            message: "Each team may be listed once.",
          }),
      })
      .strict(),
  ]);
}

// ── GET /api/v1/teams ───────────────────────────────────────────────────────
// The teams the CALLER may act on: for an OAuth token, its grant's teams
// intersected with the user's live memberships; for a `dd_sk_` key, the key's
// one team. Ids are what DODOMAIN_TEAM_HEADER (and the MCP tools' `teamId`)
// take. Nothing else about a team (plan, members, billing) is exposed here.
export const zListTeamsResponse = z.object({
  teams: z.array(
    z.object({
      id: z.string(),
      name: z.string(),
    }),
  ),
});

export type ListTeamsResponse = z.infer<typeof zListTeamsResponse>;

// ── GET /api/v1/connections ─────────────────────────────────────────────────
// The route (apps/web/src/app/api/v1/connections/route.ts, W4 MCP Phase 2)
// types its response literal against ListConnectionsResponse (same discipline
// as zListAppsResponse above).
//
// Query filters are all optional. `limit` is a plain number here on purpose:
// the route coerces its searchParams strings (Number(...)) BEFORE parsing,
// while JSON-shaped callers (the MCP tool layer) pass a number natively — one
// schema, both ingresses.
export const zListConnectionsQuery = z.object({
  appId: z.string().min(1).optional(),
  domain: z.string().min(1).optional(),
  limit: z.number().int().min(1).max(100).default(50),
  /**
   * F3 (2026-07-29): opaque forward cursor — the `nextCursor` a previous page
   * returned. Absent = first page. Without it an integrator with more than 100
   * connections could never ENUMERATE them, which is exactly what the "reconcile
   * after a restore-from-backup" case in the finding needs. Opaque by contract:
   * it happens to be the last row's id today, and callers must not construct one.
   */
  cursor: z.string().min(1).optional(),
  /**
   * F3: include connections the integrator disconnected (`DELETE
   * /api/v1/connections/:connectionId`). Default false — a disconnected
   * connection is gone from the integrator's own product, so the default list
   * is "what is live". Set true to reconcile against the archive.
   */
  includeDisconnected: z.boolean().default(false),
});

export type ListConnectionsQuery = z.infer<typeof zListConnectionsQuery>;

// Mirrors the DomainConnectionStatus Prisma enum (packages/db/prisma/
// schema.prisma): `broken` is an OBSERVED post-connect DNS-drift fact
// (persisted with brokenAt by the re-verify cron), not a derived state.
export const zDomainConnectionStatus = z.enum(["active", "broken"]);

// Caller-safe projection of DomainConnection, plus appId/domain/recordFqdns
// read from its ConnectSession (the connection row itself carries none of the
// three — the route joins, and composes the record names with core's own
// helper).
// `sessionId` is the integrator's correlation handle (the same id webhook
// payloads and POST /api/v1/sessions carry). The three health timestamps are
// nullable straight from the model: verifiedAt/lastCheckedAt are unset until
// the first check, brokenAt only while drifted.
export const zConnectionSummary = z.object({
  id: z.string(),
  appId: z.string(),
  sessionId: z.string(),
  domain: z.string(),
  /**
   * The session's domain again — NOT a record name (prod E2E wave 2,
   * 2026-08-18). `DomainConnection.fqdn` has been written as `session.domain`
   * since the model existed (lib/connections.ts), so a connection verified for
   * the record `status.acme.com` reports `fqdn: "acme.com"`. The name promises
   * more than the value carries, and the value is NOT fixable in place: a
   * session may carry SEVERAL records, so there is no single honest "the"
   * fqdn, and rewriting the column for new rows only would leave one field
   * meaning two different things depending on when the row was written —
   * undetectable to the integrators already reading it (Uptimely, BioFlow).
   *
   * So it stays exactly as it is, and `recordFqdns` below carries the honest
   * answer. Prefer `recordFqdns`; treat this as an alias of `domain`.
   */
  fqdn: z.string(),
  /**
   * The fully-qualified names DoDomain actually monitors for this connection —
   * every record of the owning session composed under its domain, by the SAME
   * `composeRecords`/`fqdnFor` helper POST /verify checks against, so the
   * monitored set and the reported set cannot drift.
   *
   * ADDITIVE (prod E2E wave 2, 2026-08-18): every pre-existing field is
   * byte-identical and a receiver that ignores this keeps behaving exactly as
   * before — the zCreateSessionResponse `records` precedent. Empty only for a
   * session whose records are missing or malformed.
   */
  recordFqdns: z.array(z.string().min(1)),
  status: zDomainConnectionStatus,
  verifiedAt: z.iso.datetime().nullable(),
  lastCheckedAt: z.iso.datetime().nullable(),
  brokenAt: z.iso.datetime().nullable(),
  /**
   * F3 (2026-07-29): set once the integrator disconnected this connection —
   * the drift monitor no longer samples it. `status` keeps the LAST OBSERVED
   * DNS health (active/broken) rather than gaining a third enum value on
   * purpose: an existing integrator parsing `status` against
   * `["active","broken"]` keeps parsing. Read `disconnectedAt !== null` as
   * "monitoring stopped".
   */
  disconnectedAt: z.iso.datetime().nullable(),
  createdAt: z.iso.datetime(),
});

export type ConnectionSummary = z.infer<typeof zConnectionSummary>;

export const zListConnectionsResponse = z.object({
  connections: z.array(zConnectionSummary),
  /** F3: pass back as `?cursor=` for the next page; null on the last page. */
  nextCursor: z.string().nullable(),
});

export type ListConnectionsResponse = z.infer<typeof zListConnectionsResponse>;

// ── DELETE /api/v1/connections/:connectionId ────────────────────────────────
// F3 (Uptimely dogfood 2026-07-21/22, issue #38): the disconnect the API was
// missing. Idempotent by construction — a repeat DELETE returns the ORIGINAL
// disconnectedAt with `alreadyDisconnected: true` and fires no second webhook,
// so an integrator's own retry loop can never double-emit.
export const zDisconnectConnectionResponse = z.object({
  id: z.string(),
  disconnectedAt: z.iso.datetime(),
  /** false = this call performed the disconnect (and emitted
   * `connection.disconnected`); true = it was already disconnected. */
  alreadyDisconnected: z.boolean(),
});

export type DisconnectConnectionResponse = z.infer<typeof zDisconnectConnectionResponse>;

// ── POST /api/v1/sessions/:token/verify ─────────────────────────────────────
// The live-DNS-check response of the verify route (apps/web/src/app/api/v1/
// sessions/[token]/verify/route.ts), which types its response literal against
// VerifySessionResponse (same discipline as zListConnectionsResponse above;
// MCP-3 discharged) — the MCP tool layer validates the same shape it relays.
// `outcome` mirrors VerificationResult["outcome"] (./types.ts) — a re-listed
// literal union would drift, so keep them eye-matched via this comment until
// verify results themselves move behind a schema.
export const zVerifySessionResponse = z.object({
  verified: z.boolean(),
  records: z.array(
    z.object({
      fqdn: z.string(),
      type: z.string(),
      present: z.boolean(),
      note: z.string(),
      outcome: z.enum(VERIFICATION_OUTCOMES),
      /** DNS error code behind an unconfirmed check — "NS_RESOLUTION_FAILED"/the record
       * query's code on "indeterminate", the apex NS query's code on "domain_not_found". */
      authoritativeError: z.string().optional(),
      /**
       * What the zone's OWN nameservers actually answered for this name+type,
       * verbatim (MX entries are `"${priority} ${exchange}"`). Empty both when
       * nothing is published and when the lookup didn't complete — `outcome` is
       * what tells those apart, exactly as it does for `present`.
       *
       * Added 2026-08-26: verify has always computed this (it is what `present`
       * is decided FROM) and every surface discarded it, so an integrator whose
       * user pasted the wrong value could only relay "not found yet" and watch
       * them wait for propagation that was never coming. Feed it to
       * `diffExpectedRecord` (@dodomain/core/records) for the reason, rather than
       * re-deriving a comparison here — that classifier runs the same matcher
       * verification itself uses.
       */
      authoritativeFound: z.array(z.string()),
      /** The same answers from a public recursive resolver. Informational: it
       * never gates `present`, and a set that trails `authoritativeFound` is the
       * ordinary, healthy meaning of `outcome: "propagating"`. */
      publicFound: z.array(z.string()),
      /**
       * Only on `outcome: "address_conflict"`: the A/AAAA answers the zone's
       * own nameservers publish at this name that were NOT requested, across
       * both families, verbatim. These are the records to delete (typically a
       * registrar parking address or a previous host); waiting never clears
       * the conflict. Added 2026-12-16; absent on every other outcome.
       */
      conflictingAddresses: z
        .array(z.object({ type: z.enum(ADDRESS_RECORD_TYPES), value: z.string() }))
        .optional(),
    }),
  ),
  /**
   * TLS-issuance advisories for the TLS-terminating records (A/AAAA/CNAME) of
   * this session, read on the same pass. Empty means "we looked and found
   * nothing"; a check that could not complete is itself an entry
   * (`tls_issuance_unchecked`), never silence. Never an input to `verified`.
   */
  advisories: z.array(zTlsIssuanceAdvisory),
});

export type VerifySessionResponse = z.infer<typeof zVerifySessionResponse>;

// ── POST /api/v1/sessions/:token/shared-setup-link ──────────────────────────
// The shared setup link (Stage 9 wave 2, WS-F): a second, NARROWER capability
// URL onto one session — the exact records plus a Verify button, for the DNS
// admin who did not start the flow. No one-click, no return into the
// integrator. `setupUrl` carries the `dd_sl_` token; re-minting ROTATES it
// (the previous link stops resolving), so there is never more than one live
// link per session. `expiresAt` is the SESSION's expiry: the link lives
// exactly as long as the session and answers 410 with it.
export const zSharedSetupLinkResponse = z.object({
  setupUrl: z.string().min(1),
  expiresAt: z.iso.datetime(),
});

export type SharedSetupLinkResponse = z.infer<typeof zSharedSetupLinkResponse>;

// ── GET /api/v1/sessions/:token/progress ──────────────────────────────────
// What the hosted connect page reads while a provider window it opened is out
// (embed cross-site fix, 2026-11-22). An iframe on a customer's site cannot
// rely on any window link to that popup: our COOP cuts `window.opener`, the
// opener's handle reads `closed` at once, and the iframe's BroadcastChannel is
// partitioned under the customer's site. So the iframe asks the server.
//
// Deliberately small and credential-free. `providerStarts` counts the
// session's one-click starts (one `oauth_authorize`/`started` attempt row per
// start route) so the page can tell "a NEW hop began since I opened the
// window" from a stale status. The `expired` arm exists for the Netlify revoke
// cleanup alone: a session that expired while every revoke of its account-wide
// Netlify grant failed still owes the customer that step. It reveals that
// boolean and, for that cleanup only, the INDICES (into the session's own
// requested records, which the page already holds) of the records an
// incomplete rollback left to check. No token, record value, app, status
// history or provider data.
/** The eight `SessionStatus` values (packages/db schema.prisma), as the progress read reports them. */
export const SESSION_PROGRESS_STATUSES = [
  "pending",
  "detected",
  "authorizing",
  "writing",
  "verifying",
  "verified",
  "failed",
  "expired",
] as const;

export const zSessionProgressResponse = z.discriminatedUnion("state", [
  z.object({
    state: z.literal("live"),
    status: z.enum(SESSION_PROGRESS_STATUSES),
    /** One-click starts recorded on this session so far (monotonic). */
    providerStarts: z.number().int().nonnegative(),
    /** The newest one-click start's approval is still open at the provider:
     * its state is live and no callback has used it. True even when another
     * verify moved `status` meanwhile (T-21041), so a waiting page never
     * reads that verify as the hop's end. */
    providerApprovalOpen: z.boolean(),
    /** Every revoke of DoDomain's Netlify grant failed: the customer must revoke it by hand. */
    netlifyRevokeUnconfirmed: z.boolean(),
  }),
  z.object({
    state: z.literal("expired"),
    /** The session expired with DoDomain's Netlify access unconfirmed removed. */
    netlifyRevokeUnconfirmed: z.boolean(),
    /** With that cleanup only: indices into the session's requested records an
     * incomplete Netlify rollback left to check (sorted, distinct; else empty). */
    netlifyCheckIndices: z.array(z.number().int().nonnegative()),
    /** A Netlify approval was started on this session (T-20432 r7, gate r6
     * M3): what makes the callback redirect's own revoke parameter
     * believable to an open page after the expiry, exactly as a fresh load of
     * that link decides (the row's flag may never have been written). */
    netlifyApprovalStarted: z.boolean(),
  }),
]);

export type SessionProgressResponse = z.infer<typeof zSessionProgressResponse>;

// ── POST /api/v1/sessions/:token/<provider>/confirmation ───────────────────
// The browser-bound token behind the hosted page's one-click confirm form
// (T-20432 r3 for Netlify, r5 for every provider;
// apps/web/src/lib/one-click-confirmation.ts). The same value is set as an
// HttpOnly, SameSite=Strict cookie; the form posts it back to the start route,
// which leaves for the provider only when the two match and the value is
// unspent (it carries the session's start count at mint time).
export const zOneClickConfirmationResponse = z.object({
  confirmation: z.string().min(32).max(128),
});

export type OneClickConfirmationResponse = z.infer<typeof zOneClickConfirmationResponse>;

// ── /api/v1/sessions/:token/spaceship/apply ─────────────────────────────────
// The Spaceship API-key connect (dark until SPACESHIP_KEY_CONNECT_ENABLED). The
// end user pastes a Spaceship API key + secret on the hosted connect page; the
// route uses them for that one request and keeps neither (packages/core
// spaceship.ts, scripts/check-spaceship-bans.sh).
//
// The charset is what can travel as an HTTP header value with no escaping and
// nothing a paste could smuggle (whitespace, control characters, quotes). The
// docs' own sample key is 20 alphanumerics and the sample secret 60 base64url
// characters; the bounds leave room on both sides. Whitespace around a paste is
// trimmed before the check.
//
// A plain object, not strictObject: the published spec never forbids additive
// fields (packages/openapi document.test.ts), and an unknown key is stripped,
// so only apiKey and apiSecret ever reach the route.
const SPACESHIP_CREDENTIAL = /^[A-Za-z0-9._~+/=-]+$/;
export const zSpaceshipApplyInput = z.object({
  apiKey: z.string().trim().min(8).max(256).regex(SPACESHIP_CREDENTIAL),
  apiSecret: z.string().trim().min(16).max(512).regex(SPACESHIP_CREDENTIAL),
});

/**
 * Every outcome the apply route answers 200 with. The route's own gates (dark,
 * rate limit, unknown/expired session, plan) answer the house error shape
 * instead. `connected` / `pending`: records are in the zone (now or already)
 * and verification ran. `records`: these records cannot go through Spaceship's
 * API. `key_refused` / `scope_missing` / `not_in_account` / `rate_limited` /
 * `retry`: nothing was written, and pasting again (a corrected key, another
 * account's key, or the same key a little later) can succeed. `unreadable` /
 * `conflict` / `error`: the session is failed for this path (the integrator
 * gets `connection.failed`) and guided setup is the way forward.
 */
export const SPACESHIP_APPLY_OUTCOMES = [
  "connected",
  "pending",
  "records",
  "key_refused",
  "scope_missing",
  "not_in_account",
  "rate_limited",
  "retry",
  "unreadable",
  "conflict",
  "error",
] as const;
export type SpaceshipApplyOutcomeCode = (typeof SPACESHIP_APPLY_OUTCOMES)[number];
export const zSpaceshipApplyResponse = z.object({ outcome: z.enum(SPACESHIP_APPLY_OUTCOMES) });
export type SpaceshipApplyResponse = z.infer<typeof zSpaceshipApplyResponse>;

// ── /api/v1/sessions/:token/gandi/apply ─────────────────────────────────────
// The Gandi LiveDNS token connect (dark until GANDI_KEY_CONNECT_ENABLED,
// T-26866), the Spaceship connect's twin. The end user pastes a Gandi Personal
// Access Token on the hosted connect page; the route uses it for that one
// request and keeps nothing (packages/core gandi.ts, scripts/check-gandi-bans.sh).
//
// The token travels as `Authorization: Bearer <token>`, so the charset is what
// a header value carries with no escaping and nothing a paste could smuggle
// (whitespace, control characters, quotes). Gandi documents no fixed format
// (its API reference samples `pat_abc-123`, its help centre a 40-hex string),
// so the bounds are generous. Whitespace around a paste is trimmed first.
// A plain object, like zSpaceshipApplyInput: unknown keys are stripped.
const GANDI_CREDENTIAL = /^[A-Za-z0-9._~+/=-]+$/;
export const zGandiApplyInput = z.object({
  token: z.string().trim().min(16).max(512).regex(GANDI_CREDENTIAL),
});

/**
 * Every outcome the Gandi apply route answers 200 with: the same vocabulary as
 * SPACESHIP_APPLY_OUTCOMES, read the same way. `key_refused`: Gandi answered
 * 401. `scope_missing`: Gandi answered 403, which its reference uses for an
 * expired token, a token without the permission, and an unknown token alike.
 * `not_in_account`: the domain is not a LiveDNS domain this token can reach.
 */
export const GANDI_APPLY_OUTCOMES = [
  "connected",
  "pending",
  "records",
  "key_refused",
  "scope_missing",
  "not_in_account",
  "rate_limited",
  "retry",
  "unreadable",
  "conflict",
  "error",
] as const;
export type GandiApplyOutcomeCode = (typeof GANDI_APPLY_OUTCOMES)[number];
export const zGandiApplyResponse = z.object({ outcome: z.enum(GANDI_APPLY_OUTCOMES) });
export type GandiApplyResponse = z.infer<typeof zGandiApplyResponse>;

// ── /api/v1/sessions/:token/infomaniak/apply ────────────────────────────────
// The Infomaniak API-token connect (dark until INFOMANIAK_KEY_CONNECT_ENABLED,
// T-26867), the Spaceship connect's twin. The end user pastes an Infomaniak API
// token (scope `dns:write`) on the hosted connect page; the route uses it for
// that one request and keeps nothing (packages/core infomaniak.ts,
// scripts/check-infomaniak-bans.sh).
//
// The token travels as `Authorization: Bearer <token>`, so the charset is what
// a header value carries with no escaping and nothing a paste could smuggle
// (whitespace, control characters, quotes). Infomaniak documents no fixed
// format, so the bounds are generous. Whitespace around a paste is trimmed
// first. A plain object, like zSpaceshipApplyInput: unknown keys are stripped.
const INFOMANIAK_CREDENTIAL = /^[A-Za-z0-9._~+/=-]+$/;
export const zInfomaniakApplyInput = z.object({
  token: z.string().trim().min(16).max(512).regex(INFOMANIAK_CREDENTIAL),
});

/**
 * Every outcome the Infomaniak apply route answers 200 with: the same
 * vocabulary as SPACESHIP_APPLY_OUTCOMES, read the same way. `key_refused`:
 * Infomaniak answered 401 (`not_authorized`). `scope_missing`: it answered 403,
 * a token without `dns:write` or from another account. `not_in_account`: the
 * zone is not one this token reaches (404).
 */
export const INFOMANIAK_APPLY_OUTCOMES = [
  "connected",
  "pending",
  "records",
  "key_refused",
  "scope_missing",
  "not_in_account",
  "rate_limited",
  "retry",
  "unreadable",
  "conflict",
  "error",
] as const;
export type InfomaniakApplyOutcomeCode = (typeof INFOMANIAK_APPLY_OUTCOMES)[number];
export const zInfomaniakApplyResponse = z.object({ outcome: z.enum(INFOMANIAK_APPLY_OUTCOMES) });
export type InfomaniakApplyResponse = z.infer<typeof zInfomaniakApplyResponse>;

// ── /api/v1/sessions/:token/ionos/apply ─────────────────────────────────────
// The IONOS API-key connect (dark until IONOS_KEY_CONNECT_ENABLED, T-27105),
// the Spaceship connect's twin. The end user creates an IONOS API key in the
// developer portal (developer.hosting.ionos.com) and pastes it on the hosted
// connect page; the route uses it for that one request and keeps nothing
// (packages/core ionos.ts, scripts/check-ionos-bans.sh).
//
// IONOS shows the key once as `<publicprefix>.<secret>` (a hex prefix, a dot,
// a URL-safe secret) and it travels whole as the `X-API-Key` header, so the
// shape is exactly that: one dot, header-safe characters either side, nothing
// a paste could smuggle (whitespace, control characters, quotes). Whitespace
// around a paste is trimmed first. A plain object, like zSpaceshipApplyInput:
// unknown keys are stripped.
const IONOS_CREDENTIAL = /^[A-Za-z0-9]{8,128}\.[A-Za-z0-9_-]{16,384}$/;
export const zIonosApplyInput = z.object({
  key: z.string().trim().min(26).max(512).regex(IONOS_CREDENTIAL),
});

/**
 * Every outcome the IONOS apply route answers 200 with: the same vocabulary as
 * SPACESHIP_APPLY_OUTCOMES, read the same way. `key_refused`: IONOS answered
 * 401. `scope_missing`: it answered 403. `not_in_account`: no zone this key
 * reaches holds the domain (or only a secondary one does). `partial`: a create
 * failed after earlier ones landed and DoDomain could not remove every record
 * it had just added (the response's `landed` names them); when it could, the
 * failure is answered as if nothing had been written.
 */
export const IONOS_APPLY_OUTCOMES = [
  "connected",
  "pending",
  "records",
  "key_refused",
  "scope_missing",
  "not_in_account",
  "rate_limited",
  "retry",
  "unreadable",
  "conflict",
  "error",
  "partial",
] as const;
export type IonosApplyOutcomeCode = (typeof IONOS_APPLY_OUTCOMES)[number];
/** `landed` rides beside `partial` only: the indices, into the session's own
 * requested records, of the records the apply added to the zone and could not
 * remove again, so the page can name them. Indices only, never provider text. */
export const zIonosApplyResponse = z.object({
  outcome: z.enum(IONOS_APPLY_OUTCOMES),
  landed: z.array(z.number().int().min(0).max(999)).max(100).optional(),
});
export type IonosApplyResponse = z.infer<typeof zIonosApplyResponse>;

// ── /api/v1/sessions/:token/route53/apply ───────────────────────────────────
// The Amazon Route 53 access-key connect (behind ROUTE53_KEY_CONNECT_ENABLED),
// the Spaceship connect's twin. The end user creates an IAM user with a
// least-privilege Route 53 policy, creates an access key for it, and pastes
// the access key ID and the secret access key on the hosted connect page; the
// route uses them for that one request and keeps nothing (packages/core
// route53.ts, scripts/check-route53-bans.sh).
//
// IAM's AccessKey type: AccessKeyId "Length Constraints: Minimum length of 16.
// Maximum length of 128. Pattern: [\w]+" (IAM API Reference, AccessKey, read
// 2026-12-15). The secret has no published shape; it is only ever an HMAC key
// (core route53-sigv4.ts), never a header, so any printable non-space ASCII is
// taken, within a bound. Whitespace around a paste is trimmed first. A plain
// object, like zSpaceshipApplyInput: unknown keys are stripped.
export const zRoute53ApplyInput = z.object({
  accessKeyId: z.string().trim().min(16).max(128).regex(/^\w+$/),
  secretAccessKey: z
    .string()
    .trim()
    .min(16)
    .max(256)
    .regex(/^[\x21-\x7E]+$/),
});

/**
 * Every outcome the Route 53 apply route answers 200 with: the same vocabulary
 * as SPACESHIP_APPLY_OUTCOMES, read the same way. `key_refused`: AWS refused
 * the key itself. `scope_missing`: the key's policy does not allow a Route 53
 * action the connect needs. `not_in_account`: no public hosted zone this key
 * reaches is the one the domain is delegated to.
 */
export const ROUTE53_APPLY_OUTCOMES = [
  "connected",
  "pending",
  "records",
  "key_refused",
  "scope_missing",
  "not_in_account",
  "rate_limited",
  "retry",
  "unreadable",
  "conflict",
  "error",
] as const;
export type Route53ApplyOutcomeCode = (typeof ROUTE53_APPLY_OUTCOMES)[number];
export const zRoute53ApplyResponse = z.object({ outcome: z.enum(ROUTE53_APPLY_OUTCOMES) });
export type Route53ApplyResponse = z.infer<typeof zRoute53ApplyResponse>;

// ── /api/v1/sessions/:token/googleclouddns/apply ────────────────────────────
// The Google Cloud DNS service-account connect (behind
// GOOGLECLOUDDNS_KEY_CONNECT_ENABLED), the Route 53 connect's twin. The end
// user creates a service account with the role the connect page shows, adds a
// JSON key to it and pastes the whole key file on the hosted connect page; the
// route uses it for that one request and keeps nothing (packages/core
// googleclouddns.ts, scripts/check-googleclouddns-bans.sh).
//
// The key file is JSON (IAM, "Create and delete service account keys"); the
// adapter reads and checks its fields. Here only its size and alphabet are
// bounded: printable ASCII plus the line breaks and tabs a pasted file holds.
// A plain object: unknown keys are stripped.
export const zGoogleCloudDnsApplyInput = z.object({
  key: z
    .string()
    .trim()
    .min(200)
    .max(8192)
    .regex(/^\{[\x20-\x7E\t\r\n]+\}$/),
});

/**
 * Every outcome the Google Cloud DNS apply route answers 200 with: the same
 * vocabulary as ROUTE53_APPLY_OUTCOMES. `key_refused`: the pasted file is not
 * a usable service-account key, or Google refused it (deleted or disabled
 * key, invalid_grant). `scope_missing`: Google answered 403 (the service
 * account lacks a permission, or the Cloud DNS API is off in its project).
 * `not_in_account`: no public managed zone in the key's project serves the
 * domain.
 */
export const GOOGLECLOUDDNS_APPLY_OUTCOMES = [
  "connected",
  "pending",
  "records",
  "key_refused",
  "scope_missing",
  "not_in_account",
  "rate_limited",
  "retry",
  "unreadable",
  "conflict",
  "error",
] as const;
export type GoogleCloudDnsApplyOutcomeCode = (typeof GOOGLECLOUDDNS_APPLY_OUTCOMES)[number];
export const zGoogleCloudDnsApplyResponse = z.object({
  outcome: z.enum(GOOGLECLOUDDNS_APPLY_OUTCOMES),
});
export type GoogleCloudDnsApplyResponse = z.infer<typeof zGoogleCloudDnsApplyResponse>;

// ── /api/v1/sessions/:token/namecom/apply ───────────────────────────────────
// The name.com API-token connect (behind NAMECOM_KEY_CONNECT_ENABLED), the
// IONOS connect's twin. The end user creates an API token under Account
// Settings > Security > API Tokens and pastes their API username and that
// token on the hosted connect page; the route uses them for that one request
// and keeps nothing (packages/core namecom.ts, scripts/check-namecom-bans.sh).
//
// They travel as HTTP Basic (`<username>:<token>`, name.com Authentication
// guide), so the username may hold no colon (RFC 7617: the first colon ends
// the user-id) and neither may hold a space or a control character. name.com
// publishes no length or alphabet for either; the bounds are ours.
// Whitespace around a paste is trimmed first. A plain object, like
// zSpaceshipApplyInput: unknown keys are stripped.
export const zNamecomApplyInput = z.object({
  username: z
    .string()
    .trim()
    .min(1)
    .max(128)
    .regex(/^[\x21-\x39\x3B-\x7E]+$/),
  token: z
    .string()
    .trim()
    .min(8)
    .max(256)
    .regex(/^[\x21-\x7E]+$/),
});

/**
 * Every outcome the name.com apply route answers 200 with: the same vocabulary
 * as SPACESHIP_APPLY_OUTCOMES, read the same way. `key_refused`: name.com
 * refused the username and token (401). `scope_missing`: name.com answered
 * 403, the account's "name.com API Access" setting is off (two-step
 * verification on). `not_in_account`: the domain is not in the account the
 * token belongs to. `partial`: a create failed after earlier ones landed and
 * DoDomain could not remove every record it had just added (the response's
 * `landed` names them); when it could, the failure is answered as if nothing
 * had been written.
 */
export const NAMECOM_APPLY_OUTCOMES = [
  "connected",
  "pending",
  "records",
  "key_refused",
  "scope_missing",
  "not_in_account",
  "rate_limited",
  "retry",
  "unreadable",
  "conflict",
  "error",
  "partial",
] as const;
export type NamecomApplyOutcomeCode = (typeof NAMECOM_APPLY_OUTCOMES)[number];
/** `landed` rides beside `partial` only: the indices, into the session's own
 * requested records, of the records the apply added to the zone and could not
 * remove again, so the page can name them. Indices only, never provider text. */
export const zNamecomApplyResponse = z.object({
  outcome: z.enum(NAMECOM_APPLY_OUTCOMES),
  landed: z.array(z.number().int().min(0).max(999)).max(100).optional(),
});
export type NamecomApplyResponse = z.infer<typeof zNamecomApplyResponse>;

// ── /api/v1/webhook-endpoints ───────────────────────────────────────────────
// The REST lifecycle for an app's webhook endpoints (2026-08-17): the same set
// the dashboard's Webhooks card manages, so an integrator can drive it from CI/
// IaC instead of clicking. The routes type their response literals against
// these (the zListConnectionsResponse discipline — drift is a compile error).
//
// SHOW-ONCE, exactly like the dashboard: the signing secret is returned by
// CREATE and by ROTATE and never again. That is why the secret lives on its own
// response schema (zWebhookEndpointSecretResponse) and is ABSENT from the
// summary every read surface returns — a `secret` field on the summary would
// make "list your endpoints" a secret-disclosure endpoint.
export const zWebhookEndpointSummary = z.object({
  id: z.string(),
  appId: z.string(),
  /** The NORMALIZED url the row carries (what `validateWebhookUrl` returned),
   * not the raw input string — a trailing-slash variant is stored canonical. */
  url: z.string(),
  createdAt: z.iso.datetime(),
  /** When the endpoint was AUTO-PAUSED (no successful delivery for 7 days AND
   * at least 5 dead-lettered deliveries in that span), or null while it is
   * delivering normally. While paused, new events are recorded as skipped
   * deliveries and never sent; `POST /api/v1/webhook-endpoints/{id}/resume`
   * (or a PATCH that changes the url) resumes it. */
  pausedAt: z.iso.datetime().nullable(),
});

export type WebhookEndpointSummary = z.infer<typeof zWebhookEndpointSummary>;

export const zListWebhookEndpointsResponse = z.object({
  endpoints: z.array(zWebhookEndpointSummary),
});

export type ListWebhookEndpointsResponse = z.infer<typeof zListWebhookEndpointsResponse>;

/**
 * Body of both POST (create) and PATCH (update) — one shape, because the only
 * mutable field an endpoint has is its URL. Deliberately NOT `z.url()`: the URL
 * policy (https-only, no localhost/private literals, normalization) has ONE
 * home in apps/web/src/lib/webhook-url.ts, which the dashboard action and these
 * routes both call; a second, weaker rule here would be the exact drift the
 * boundary-schema convention exists to prevent. This schema only asserts "a
 * non-empty string field named url is present".
 */
export const zWebhookEndpointInput = z.object({
  url: z.string().min(1),
});

export type WebhookEndpointInput = z.infer<typeof zWebhookEndpointInput>;

/** Create + rotate: the summary PLUS the plaintext signing secret, shown once. */
export const zWebhookEndpointSecretResponse = zWebhookEndpointSummary.extend({
  /** `whsec_...` — store it now; no read surface ever returns it again. */
  secret: z.string(),
});

export type WebhookEndpointSecretResponse = z.infer<typeof zWebhookEndpointSecretResponse>;

/** DELETE — 200 with a body (not 204) for the same reason the connection
 * disconnect returns one: a caller can log WHAT it removed. */
export const zDeleteWebhookEndpointResponse = z.object({
  id: z.string(),
  deleted: z.literal(true),
});

export type DeleteWebhookEndpointResponse = z.infer<typeof zDeleteWebhookEndpointResponse>;

// ── POST /api/v1/keys/rotate ────────────────────────────────────────────────
// Self-rotation of the calling app's SECRET key — the automatable half of
// credential lifecycle. The public key is echoed unchanged (it identifies the
// app in the widget and is never rotated here), which is how a CI job can
// assert it rewrote the right app's secret. There is deliberately no create/
// list/delete of keys over the API: see the route's header.

/** The only overlap windows a rotation may request. 0 = immediate cutover (the
 * default, and the kill switch — it also ends any live window); 1 and 24 are
 * the opt-in grace windows during which BOTH keys authenticate. */
export const ROTATION_OVERLAP_HOURS = [0, 1, 24] as const;

export type RotationOverlapHours = (typeof ROTATION_OVERLAP_HOURS)[number];

/** Body of POST /api/v1/keys/rotate — OPTIONAL: an absent/empty body means
 * `overlapHours: 0`, the immediate cutover every pre-window caller already
 * relies on. Exactly ONE previous key is ever kept: rotating again while a
 * window is live replaces the previous slot (key n-1 dies instantly), and a
 * zero-overlap rotate clears it — rotating with the default is how you revoke
 * a previous key early. */
export const zRotateAppSecretKeyInput = z.object({
  /** 0 (default) = the old key dies instantly; 1 | 24 = the old key keeps
   * authenticating for that many hours alongside the new one. */
  overlapHours: z
    .union([z.literal(0), z.literal(1), z.literal(24)])
    .optional()
    .default(0),
});

export type RotateAppSecretKeyInput = z.input<typeof zRotateAppSecretKeyInput>;

export const zRotateAppSecretKeyResponse = z.object({
  appId: z.string(),
  /** Unchanged by rotation — echoed so an automated caller can verify the app. */
  publicKey: z.string(),
  /** The NEW `dd_sk_...`, shown once. With the default `overlapHours: 0` the
   * old key stopped authenticating the moment this response was produced. */
  secretKey: z.string(),
  rotatedAt: z.iso.datetime(),
  /** When the PREVIOUS key stops authenticating — null on a zero-overlap
   * rotation (it already has). Only ever one previous key: a later rotation
   * replaces it. */
  previousKeyExpiresAt: z.iso.datetime().nullable(),
});

export type RotateAppSecretKeyResponse = z.infer<typeof zRotateAppSecretKeyResponse>;

// ── Landing lead: "I want one click for this" (dodomain.io home hero) ──────
// A visitor typed a domain into the home page's lookup, saw where its DNS is
// hosted, and left an email to hear when one click works there (or how to turn
// it on in their app). ONE shape for both hops: the landing's same-origin proxy
// (apps/landing src/app/api/lead/route.ts) refuses a body this rejects before
// any cross-service traffic, and apps/web POST /api/public/landing-lead parses
// it again before it stores anything (lib/landing-leads.ts). Storing a lead
// NEVER sends mail: a person follows up by hand.
//
// Two kinds share the table. An EMAIL lead ("home-hero" under the lookup on a
// guided host, "home-hero-one-click" under the lookup on a one-click host, or
// "home-providers" on a Guided provider tile) carries the visitor's email. A
// LOOKUP lead ("home-hero-lookup") is a domain the visitor typed into the
// lookup, with no email at all (Amin 2026-12-03: the typed domain IS the lead);
// its email is the empty string, so the (email, domain) key still counts a
// repeat instead of duplicating it. No lead row ever holds an IP address.

/** Where on the marketing site a lead was captured. */
export const LANDING_LEAD_SOURCES = [
  "home-hero",
  "home-providers",
  "home-hero-lookup",
  "home-hero-one-click",
] as const;

/** The one source whose leads carry no email: a domain typed into the lookup. */
export const LANDING_LOOKUP_LEAD_SOURCE =
  "home-hero-lookup" satisfies (typeof LANDING_LEAD_SOURCES)[number];

/** The provider grid's "I want one click here" form: the one source whose
 * domain may be empty. */
export const LANDING_PROVIDER_LEAD_SOURCE =
  "home-providers" satisfies (typeof LANDING_LEAD_SOURCES)[number];

/** The hero card's optional email ask on a host where one click already
 * works (Amin audit 2026-12-10, A1(c)): the visitor's own looked-up domain,
 * and an email so a person can write once about connecting it. */
export const LANDING_ONE_CLICK_LEAD_SOURCE =
  "home-hero-one-click" satisfies (typeof LANDING_LEAD_SOURCES)[number];

/** The version of what the page told the visitor about a landing lead. Bump
 * it when those words change, so every stored lead says which promise it was
 * given.
 *
 * 2026-12-10 (Amin audit, R3): the hero field carries no line under it any
 * more (Aladdin 2026-12-07 18:30), so this version records the page as it is
 * now. An EMAIL lead (the provider grid's and the hero card's "Notify me"
 * form, guided-waitlist.tsx) was shown "One email from a person at DoDomain,
 * about <host>. Nothing automated." with the Privacy link, under its email
 * field. A ONE-CLICK email lead (the hero card's optional ask on a host where
 * one click works) was shown "One email from a person at DoDomain, about
 * connecting <domain>. Nothing automated." with the same link. A LOOKUP lead (a typed domain, no email) was promised nothing on the
 * page; the Privacy Policy's "Domain lookups" line, updated the same day,
 * says what is kept. */
export const LANDING_LEAD_CONSENT_VERSION = "2026-12-10";

/** The longest "What do you need? (optional)" answer the provider grid's
 * Notify me form takes (Aladdin 2026-12-19: a platform owner left only an
 * email, and nobody could tell what he wanted). The form's textarea caps at
 * the same number, so only a script ever meets the refusal. */
export const LANDING_LEAD_NEED_MAX = 1000;

/** The words for a need over LANDING_LEAD_NEED_MAX. */
const LANDING_LEAD_NEED_TOO_LONG = "Keep what you need under 1,000 characters.";

/** The one email shape every landing lead form accepts. */
const zLandingLeadEmail = z
  .string()
  .trim()
  .toLowerCase()
  .max(254)
  .regex(/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/, {
    message: "Enter an email like you@yourapp.com.",
  });

export const zLandingLeadInput = z
  .object({
    /** Empty for a lookup lead (LANDING_LOOKUP_LEAD_SOURCE), required otherwise. */
    email: z
      .union([zLandingLeadEmail, z.literal("")])
      .optional()
      .transform((email) => email ?? ""),
    /** Empty only on a provider-tile lead (LANDING_PROVIDER_LEAD_SOURCE):
     * Aladdin's note 11 asks for "the provider's name or the email" there, so
     * the domain is optional on that one form (dev review 2026-12-08). */
    domain: z
      .union([
        z
          .string()
          .trim()
          .toLowerCase()
          .min(4)
          .max(253)
          .regex(/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/, {
            message: "Enter a domain like app.acme.com.",
          }),
        z.literal(""),
      ])
      .optional()
      .transform((domain) => domain ?? ""),
    /** The detect engine's provider id, `unknown` when it matched none. */
    provider: z.string().trim().min(1).max(64),
    /** The provider's name as the visitor saw it. */
    providerLabel: z.string().trim().min(1).max(80),
    /** Whether the page told the visitor one click already works there. */
    oneClick: z.boolean(),
    source: z.enum(LANDING_LEAD_SOURCES),
    /** The visitor ticked nothing extra: sending the email form IS the consent
     * to be emailed about this one provider, and the form says so under its
     * email field. A lookup lead (no email) carries it too, for the page
     * version it was typed on (LANDING_LEAD_CONSENT_VERSION). */
    consentVersion: z.literal(LANDING_LEAD_CONSENT_VERSION),
    /** The first-touch attribution the page read (packages/ui first-touch.ts),
     * re-sanitized by the receiver; absent when the visitor declined cookies. */
    firstTouch: z.unknown().optional(),
    /** What the visitor needs, in their own words: optional, trimmed, capped,
     * plain text (line breaks kept, other control characters refused). The
     * empty string when left out. Never on a lookup lead (no form was shown). */
    need: z
      .string()
      .trim()
      .max(LANDING_LEAD_NEED_MAX, { message: LANDING_LEAD_NEED_TOO_LONG })
      .refine((need) => !/[^\P{Cc}\t\n\r]/u.test(need), { message: "Use plain text." })
      .optional()
      .transform((need) => need ?? ""),
    /** A field people never see. A filled one is a bot: refused, not stored. */
    website: z.string().max(0).optional(),
  })
  .superRefine((lead, ctx) => {
    const lookup = lead.source === LANDING_LOOKUP_LEAD_SOURCE;
    if (lookup && lead.email !== "") {
      ctx.addIssue({ code: "custom", path: ["email"], message: "A lookup lead carries no email." });
    }
    if (lookup && lead.need !== "") {
      ctx.addIssue({ code: "custom", path: ["need"], message: "A lookup lead carries no need." });
    }
    if (!lookup && lead.email === "") {
      ctx.addIssue({
        code: "custom",
        path: ["email"],
        message: "Enter an email like you@yourapp.com.",
      });
    }
    if (lead.domain === "" && lead.source !== LANDING_PROVIDER_LEAD_SOURCE) {
      ctx.addIssue({
        code: "custom",
        path: ["domain"],
        message: "Enter a domain like app.acme.com.",
      });
    }
  });

export type LandingLeadInput = z.infer<typeof zLandingLeadInput>;

// ── Landing volume contact: the Enterprise card's request form ──────────────
// Aladdin 2026-12-09: the home pricing's Enterprise door asked for an email
// ("Email us about volume", a mailto). It is now a short form built into
// DoDomain: name, work email, company, a monthly volume range and an optional
// note. It rides the SAME lead path as the forms above (the landing's
// same-origin proxy, then apps/web POST /api/public/landing-lead), stored as a
// LandingLead row with this source, and the team is told through the worker
// (lib/landing-volume-contact.ts). Spam guards live in the shape itself: hard
// length caps, no control characters in the one-line fields, a honeypot the
// server drops (logged), and the time the form was open, refused under
// LANDING_VOLUME_MIN_FILL_MS.

/** The source of a volume contact request. Not in LANDING_LEAD_SOURCES: its
 * shape is its own (zLandingVolumeContactInput). */
export const LANDING_VOLUME_LEAD_SOURCE = "home-enterprise";

/** The promise the visitor saw above the button. Bump it when that copy changes. */
export const LANDING_VOLUME_CONSENT_VERSION = "2026-12-09";

/** Below this, a form was filled by a script, not a person. The page waits out
 * the rest itself, so a quick person is never refused. */
export const LANDING_VOLUME_MIN_FILL_MS = 3000;

/** The monthly volume choices (domains connected a month), and the words every
 * surface shows for them (the form's select, the team's email, the internal
 * leads list). */
export const LANDING_VOLUME_RANGES = [
  "up-to-10k",
  "10k-50k",
  "50k-250k",
  "over-250k",
  "not-sure",
] as const;
export type LandingVolumeRange = (typeof LANDING_VOLUME_RANGES)[number];
export const LANDING_VOLUME_RANGE_LABELS: Record<LandingVolumeRange, string> = {
  "up-to-10k": "Up to 10,000",
  "10k-50k": "10,000 to 50,000",
  "50k-250k": "50,000 to 250,000",
  "over-250k": "More than 250,000",
  "not-sure": "Not sure yet",
};

/** One line of text: trimmed, capped, and no control characters (a newline in
 * a name would otherwise reach an email subject). */
const oneLine = (max: number, empty: string, long: string) =>
  z
    .string()
    .trim()
    .min(1, { message: empty })
    .max(max, { message: long })
    .regex(/^[^\p{Cc}]*$/u, { message: "Use one line of plain text." });

export const zLandingVolumeContactInput = z.object({
  source: z.literal(LANDING_VOLUME_LEAD_SOURCE),
  name: oneLine(100, "Enter your name.", "Keep your name under 100 characters."),
  email: zLandingLeadEmail,
  company: oneLine(120, "Enter your company.", "Keep the company under 120 characters."),
  volume: z.enum(LANDING_VOLUME_RANGES, { message: "Pick your monthly volume." }),
  message: z
    .string()
    .trim()
    .max(1000, { message: "Keep the note under 1,000 characters." })
    .optional()
    .transform((message) => message ?? ""),
  consentVersion: z.literal(LANDING_VOLUME_CONSENT_VERSION),
  /** How long the form was open before it was sent, in milliseconds. */
  fillMs: z.number().int().min(0).max(86_400_000),
  /** As on zLandingLeadInput: re-sanitized by the receiver. */
  firstTouch: z.unknown().optional(),
  /** A field people never see. Accepted here so the server can drop a filled
   * one quietly (and log it) instead of telling a bot what tripped it. */
  website: z.string().max(500).optional(),
  /** The Cloudflare Turnstile widget's token (apps/web lib/turnstile.ts checks
   * it with siteverify). Absent when the landing has no site key. Cloudflare
   * caps a token at 2,048 characters. */
  turnstileToken: z.string().max(2048).optional(),
});

export type LandingVolumeContactInput = z.infer<typeof zLandingVolumeContactInput>;

// ── Landing open-source request: the pricing page's "Free for open source" ──
// Amin 2026-12-23: every product with an SDK shows a free upgrade for open-source
// projects on its pricing page. The button opens a three-field form (repository
// link, a few words about the project, an email to reply to). It rides the same
// lead path as the Enterprise volume request: the landing's same-origin proxy,
// then apps/web POST /api/public/landing-lead, stored as a LandingLead row with
// this source and mailed to OUR support inbox by the worker
// (lib/landing-volume-contact.ts). Review is by hand; nothing here grants a plan.

/** The source of an open-source plan request. Not in LANDING_LEAD_SOURCES: its
 * shape is its own (zLandingOpenSourceInput). */
export const LANDING_OSS_LEAD_SOURCE = "pricing-open-source";

/** The promise the visitor saw above the button. Bump it when that copy changes. */
export const LANDING_OSS_CONSENT_VERSION = "2026-12-23";

/** The longest "About the project" answer. The form's textarea caps at the same
 * number, so only a script ever meets the refusal. */
export const LANDING_OSS_ABOUT_MAX = 1000;

/** The longest repository link taken. */
export const LANDING_OSS_REPO_URL_MAX = 300;

/** The public code hosts a repository link may point at (the host and its
 * subdomains). A link anywhere else is refused with words that name these. */
export const LANDING_OSS_REPO_HOSTS = [
  "github.com",
  "gitlab.com",
  "bitbucket.org",
  "codeberg.org",
  "sr.ht",
  "gitea.com",
  "sourceforge.net",
] as const;

/** The words for a repository link that is not one of those. */
export const LANDING_OSS_REPO_URL_WORDS =
  "Paste a link to your public repository on GitHub, GitLab, Bitbucket or Codeberg.";

/** True for an http(s) link, with no sign-in details, on one of
 * LANDING_OSS_REPO_HOSTS and naming something below the host (the owner at
 * least). The one rule the form and the server both hold. */
export function isPublicRepoUrl(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed === "" || trimmed.length > LANDING_OSS_REPO_URL_MAX) return false;
  if (/\p{Cc}/u.test(trimmed) || /\s/.test(trimmed)) return false;
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    return false;
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return false;
  if (url.username !== "" || url.password !== "") return false;
  const host = url.hostname.toLowerCase();
  const onKnownHost = LANDING_OSS_REPO_HOSTS.some(
    (known) => host === known || host.endsWith(`.${known}`),
  );
  return onKnownHost && url.pathname.replace(/\//g, "") !== "";
}

export const zLandingOpenSourceInput = z.object({
  source: z.literal(LANDING_OSS_LEAD_SOURCE),
  repoUrl: z
    .string()
    .trim()
    .max(LANDING_OSS_REPO_URL_MAX, { message: "Keep the link under 300 characters." })
    .refine(isPublicRepoUrl, { message: LANDING_OSS_REPO_URL_WORDS }),
  about: z
    .string()
    .trim()
    .max(LANDING_OSS_ABOUT_MAX, { message: "Keep this under 1,000 characters." })
    .refine((about) => !/[^\P{Cc}\t\n\r]/u.test(about), { message: "Use plain text." })
    .optional()
    .transform((about) => about ?? ""),
  email: zLandingLeadEmail,
  consentVersion: z.literal(LANDING_OSS_CONSENT_VERSION),
  /** How long the form was open before it was sent, in milliseconds. */
  fillMs: z.number().int().min(0).max(86_400_000),
  /** As on zLandingLeadInput: re-sanitized by the receiver. */
  firstTouch: z.unknown().optional(),
  /** A field people never see. Accepted here so the server can drop a filled
   * one quietly (and log it) instead of telling a bot what tripped it. */
  website: z.string().max(500).optional(),
  /** The Cloudflare Turnstile widget's token, as on the volume request. */
  turnstileToken: z.string().max(2048).optional(),
});

export type LandingOpenSourceInput = z.infer<typeof zLandingOpenSourceInput>;

/** Everything the landing lead path can carry once parsed. */
export type LandingLeadRequest =
  LandingLeadInput | LandingVolumeContactInput | LandingOpenSourceInput;

/** Parses any body the landing lead path accepts: a volume contact request or
 * an open-source plan request by its source, every other lead with
 * zLandingLeadInput. The proxy and the app route both call this, so the two
 * hops can never disagree. */
export function parseLandingLeadRequest(
  body: unknown,
): { success: true; data: LandingLeadRequest } | { success: false; error: z.ZodError } {
  const parsed = claimsSource(body, LANDING_VOLUME_LEAD_SOURCE)
    ? zLandingVolumeContactInput.safeParse(body)
    : claimsSource(body, LANDING_OSS_LEAD_SOURCE)
      ? zLandingOpenSourceInput.safeParse(body)
      : zLandingLeadInput.safeParse(body);
  return parsed.success
    ? { success: true, data: parsed.data }
    : { success: false, error: parsed.error };
}

function claimsSource(body: unknown, source: string): boolean {
  return (
    typeof body === "object" && body !== null && (body as { source?: unknown }).source === source
  );
}

/** The plain words for a body parseLandingLeadRequest refused. Plain text,
 * never the visitor's input echoed back. */
export function landingLeadRefusalCopy(body: unknown): string {
  if (claimsSource(body, LANDING_VOLUME_LEAD_SOURCE)) return "Check the form and send it again.";
  if (claimsSource(body, LANDING_OSS_LEAD_SOURCE)) {
    return "Check the repository link and the email, then send it again.";
  }
  const need = typeof body === "object" && body !== null ? (body as { need?: unknown }).need : null;
  if (typeof need === "string" && need.trim().length > LANDING_LEAD_NEED_MAX) {
    return LANDING_LEAD_NEED_TOO_LONG;
  }
  return "Check the email and the domain, then send it again.";
}

/** True for a parsed volume contact request. */
export function isLandingVolumeContact(
  lead: LandingLeadRequest,
): lead is LandingVolumeContactInput {
  return lead.source === LANDING_VOLUME_LEAD_SOURCE;
}

/** True for a parsed open-source plan request. */
export function isLandingOpenSourceRequest(
  lead: LandingLeadRequest,
): lead is LandingOpenSourceInput {
  return lead.source === LANDING_OSS_LEAD_SOURCE;
}
