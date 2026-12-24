// The SDK's PUBLISHED type surface — plain TypeScript, zero imports.
//
// Why this file exists (the F-010 "revisit AT publish time" item, discharged
// at publish 2026-07-31): tsup's rollup-dts pass keeps bare
// `from "@dodomain/core/..."` / `from "zod"` imports in dist/index.d.ts
// (noExternal only governs the esbuild JS bundle; dts.resolve corrupts zod's
// types — full history in tsup.config.ts). An external `npm install
// @dodomain/node` consumer cannot resolve those, so the public API is typed
// against THIS import-free module instead and the emitted d.ts is
// self-contained.
//
// F-008 (no hand-typed drift) still holds: these shapes are pinned against
// the core zod schemas by compile-time mutual-assignability assertions in
// schema-parity.check.ts — covered by `pnpm typecheck`, which prepublishOnly
// runs, so a schema change that drifts from this file fails the publish.

/** DNS record types a connect session can carry. NS is accepted below the
 * zone apex only (a subdomain delegation). */
export type DnsRecordType = "A" | "AAAA" | "CNAME" | "TXT" | "MX" | "SRV" | "CAA" | "NS";

/** One DNS record for the end user to create (pin: core zRecord). */
export interface DnsRecord {
  type: DnsRecordType;
  host: string;
  value: string;
  /** Required by the API for MX and SRV records. */
  priority?: number;
  ttl?: number;
  /** SRV only, required (0-65535). For SRV, `value` is the target host. */
  weight?: number;
  /** SRV only, required (0-65535). */
  port?: number;
  /** CAA only, required (0-255). For CAA, `value` is the property value. */
  flags?: number;
  /** CAA only, required. */
  tag?: "issue" | "issuewild" | "iodef";
}

/** Body for sessions.create (pin: core zCreateSessionInput). */
export interface CreateSessionInput {
  /**
   * OAuth-token (team-scoped) callers pass this to pick the app the session
   * belongs to. Secret-key callers omit it — the key already implies the app.
   */
  appId?: string;
  domain: string;
  /** Accepted and stored for wire-compat; consumed by nothing server-side. */
  recipe?: string;
  records: DnsRecord[];
  /** Where the hosted flow offers to send the user back (http/https only). */
  returnUrl?: string;
  /**
   * Your own id for the customer this session is for (`cus_123`): 1 to 64 of
   * letters, digits and `_ . : -`. Echoed as `data.customerRef` in every
   * webhook about the session and used to group the dashboard's Customers
   * page. An id, never personal data (no emails or names).
   */
  customerRef?: string;
  /**
   * The language the hosted connect page speaks to your customer: a BCP 47 tag
   * such as `"fr"`, `"fr-CA"` or `"pt-BR"` (35 characters max). The page
   * speaks English, French, Spanish, German and Brazilian Portuguese. It
   * outranks the customer's browser language (the widget's own `locale`
   * option and the customer's pick in the page's language menu outrank it).
   * A tag DoDomain does not know is accepted and stored as English. Leave it
   * out to follow the customer's browser. The Python SDK takes the same
   * `locale` on session create.
   */
  locale?: string;
}

/** A language a session can be stored with (pin: core LOCALES). */
export type SessionLocale = "en" | "es" | "fr" | "de" | "pt-BR";

/** One requested record paired with the name verification will check for it
 * (pin: core zComposedRecord). */
export interface ComposedDnsRecord {
  type: DnsRecordType;
  /** Echoed exactly as sent. */
  host: string;
  /** What POST /verify will look up on authoritative DNS. */
  fqdn: string;
}

/** A non-fatal advisory about an ACCEPTED create (pin: core zSessionWarning).
 * Branch on `code`; the session exists either way. */
export interface SessionWarning {
  /** `duplicate_host_label`: `host` repeats the leading label of `domain`, so
   * the composed `fqdn` doubles it (e.g. "links" under "links.acme.com"). */
  code: "duplicate_host_label";
  message: string;
  host: string;
  fqdn: string;
}

/** A minted connect session, as `sessions.create` returns it (pin: core
 * zCreateSessionResponse). Named for what it is — the summary of ONE
 * ConnectSession (id, token, expiry, connect URL, composed records) — so it
 * cannot be mistaken for the dashboard auth session or the server-side
 * ConnectSession row, which are different things entirely (naming batch 8,
 * 2026-09-02). */
export interface ConnectSessionSummary {
  id: string;
  token: string;
  /** ISO 8601 datetime. */
  expiresAt: string;
  connectUrl: string;
  /** `live` checks real DNS. `sandbox` is a session for one of the reserved
   * sandbox names (`verified.test`, `pending.test`, `slow.test`,
   * `wrong-record.test`, `unsupported.test`): simulated results, no DNS, never
   * counted against a plan or keyless allowance. The server decides it from
   * the domain; there is no flag to send. */
  mode: "live" | "sandbox";
  /** The composed names this session will be verified at — one per requested
   * record, in the order they were sent. */
  records: ComposedDnsRecord[];
  /** Present only when there is something worth saying about the request. */
  warnings?: SessionWarning[];
  /** Present only when the request sent `locale`: the supported language it
   * was stored as (`fr-CA` answers `"fr"`, a tag DoDomain does not know
   * answers `"en"`). */
  locale?: SessionLocale;
  /** Set on every session a keyless client creates (`new DoDomain({ keyless:
   * true })`), never on a secret-key one: the keyless app's allowance and the
   * link that claims it into an account. */
  keyless?: KeylessSessionInfo;
}

/** Where a keyless app stands against its lifetime allowance (pin: core
 * zKeylessAllowance). `open` counts unfinished sessions, which hold a place
 * until they connect or expire. */
export interface KeylessAllowance {
  limit: number;
  used: number;
  open: number;
  remaining: number;
}

/** The `keyless` block of a keyless create response. */
export interface KeylessSessionInfo {
  /** The `dd_ks_` key, present ONLY on the response that started the keyless
   * app. The client keeps it for its next calls; persist it (`dodomain.keylessKey`)
   * to reuse the same app from another process. */
  key?: string;
  appId: string;
  allowance: KeylessAllowance;
  /** Open it signed in to adopt this app into an account: its connections come
   * with it, and it gets a `dd_sk_` secret key. The key rides in the fragment. */
  claimUrl: string;
  /** One sentence on what claiming unlocks. */
  unlock: string;
  /** What to do next, with the claim link in it: give the link to the person
   * the app is for, never to an end customer. */
  nextStep: string;
  docs: string;
}

/** A session a keyless client created (pin: core zKeylessSessionResponse). */
export type KeylessConnectSessionSummary = ConnectSessionSummary & {
  keyless: KeylessSessionInfo;
};

/** Body for sessions.create on a keyless client: the same body without
 * `appId`, since a keyless key IS its app, plus an optional `appName` (pin:
 * core zCreateKeylessSessionInput). */
export type CreateKeylessSessionInput = Omit<CreateSessionInput, "appId"> & {
  /**
   * The name your end user sees on DoDomain's hosted connect page, next to a
   * "Test app" chip. Only the call that STARTS the keyless app uses it (later
   * calls with the key reuse the app as it is). It is never sent to a DNS
   * provider until the app is claimed. 1 to 60 characters, trimmed; absent,
   * the app is named "Test app".
   */
  appName?: string;
};

/** `keyless.status()`: the keyless app's allowance and claim link (pin: core
 * zKeylessStatusResponse). */
export interface KeylessStatus {
  appId: string;
  allowance: KeylessAllowance;
  claimUrl: string;
  unlock: string;
  nextStep: string;
  docs: string;
  /** ISO 8601 datetime. */
  createdAt: string;
  /** ISO 8601 datetime, or null before the key was used again. */
  lastUsedAt: string | null;
}

/**
 * @deprecated Renamed to {@link ConnectSessionSummary} in 0.5.0 — the same
 * type under a name that says which "session" it is. This alias will be
 * REMOVED in the next major release; switch your imports now.
 */
export type Session = ConnectSessionSummary;

// ── Connections ─────────────────────────────────────────────────────────────
// The `connections` namespace (2026-08-17). Before it, every integrator
// hand-rolled raw fetch against /api/v1/connections and hand-wrote these
// shapes — BioFlow shipped exactly that, with a comment naming this namespace
// as the swap point.

/** Last OBSERVED DNS health of a live connection (pin: core
 * zDomainConnectionStatus). `broken` means the monitor saw the record drift,
 * not that the connection was removed — read `disconnectedAt` for that. */
export type ConnectionStatus = "active" | "broken";

/** One connected domain and its live DNS health (pin: core zConnectionSummary).
 * Identical whether it arrives from `connections.list` or `connections.get`. */
export interface Connection {
  id: string;
  appId: string;
  /** The id `sessions.create` returned — the correlation handle webhook
   * payloads carry too. */
  sessionId: string;
  /** The session's domain. */
  domain: string;
  /**
   * The session's domain AGAIN, not a record name — an alias of `domain` kept
   * for wire compatibility (prod E2E wave 2, 2026-08-18). Read `recordFqdns`
   * for the names DoDomain actually looks up.
   */
  fqdn: string;
  /**
   * The fully-qualified names DoDomain verifies on authoritative DNS — one per
   * record of the session, composed under its domain (host `@` means the
   * domain itself). Empty only if the session's records are missing.
   */
  recordFqdns: string[];
  status: ConnectionStatus;
  /** ISO 8601 datetime, or null before the first successful check. */
  verifiedAt: string | null;
  /** ISO 8601 datetime, or null before the first check of any kind. */
  lastCheckedAt: string | null;
  /** ISO 8601 datetime while the record is drifted; null when healthy. */
  brokenAt: string | null;
  /** ISO 8601 datetime once disconnected — non-null means DoDomain stopped
   * monitoring this connection. */
  disconnectedAt: string | null;
  createdAt: string;
}

/** Filters for connections.list (pin: core zListConnectionsQuery input). All
 * optional; the server applies its own defaults for anything omitted. */
export interface ListConnectionsInput {
  /** Narrow to one app. Secret-key callers may only restate their own app. */
  appId?: string;
  /** Exact match on the session's domain. */
  domain?: string;
  /** 1–100; the server defaults to 50. */
  limit?: number;
  /** The `nextCursor` of a previous page. Opaque — never construct one. */
  cursor?: string;
  /** Include connections you disconnected. Defaults to false ("what is live"). */
  includeDisconnected?: boolean;
}

/** One page of connections (pin: core zListConnectionsResponse). */
export interface ListConnectionsResult {
  connections: Connection[];
  /** Pass back as `cursor` for the next page; null on the last page. */
  nextCursor: string | null;
}

/** Outcome of connections.delete (pin: core zDisconnectConnectionResponse).
 * Idempotent: a repeat returns the ORIGINAL timestamp with
 * `alreadyDisconnected: true` and emits no second webhook. */
export interface DisconnectConnectionResult {
  id: string;
  /** ISO 8601 datetime the connection was archived at. */
  disconnectedAt: string;
  /** false = this call performed the disconnect; true = it was already gone. */
  alreadyDisconnected: boolean;
}

/** Outcome of connections.reverify (pin: core zReverifyConnectionResponse).
 * The recheck runs in DoDomain's worker — the RESULT arrives as a
 * connection.verified / connection.failed webhook, not in this response. */
export interface ReverifyConnectionResult {
  accepted: true;
}

// ── Sessions (read) ─────────────────────────────────────────────────────────

/** A session read back by ID with your credential (pin: core zIntegratorSession).
 *
 * This is the shape `sessions.get` returns — NOT the public token-arm shape.
 * Two things it can do that a token read cannot: it is addressable by the
 * `sessionId` every webhook payload carries (the token never appears in one),
 * and it reads an EXPIRED session instead of refusing it. */
export interface IntegratorSession {
  id: string;
  /** The app that owns the session. */
  appId: string;
  domain: string;
  /** The COMPOSED names DoDomain verifies on authoritative DNS — not the raw
   * record echo. Same shape `sessions.create` returned. */
  records: ComposedDnsRecord[];
  recipe: string | null;
  /** Lifecycle state, e.g. "pending" / "verified" / "expired". Do NOT infer
   * expiry from this — read `expired`. */
  status: string;
  /** The DETECTION route, frozen when detect ran: 1 = Cloudflare, 2 = the
   * provider speaks Domain Connect, 3 = guided. NOT how the session completed: a
   * domain DoDomain connects through the provider's own API (Hostinger,
   * Porkbun, ...) stays 3. Read `completedVia` for that. `null` together with
   * `detectedProvider` means detection has not run yet — never a failure. */
  tier: number | null;
  detectedProvider: string | null;
  /** How a `verified` session got its records: the one-click mechanism that
   * connected it (e.g. `"hostinger_oauth"`, `"cloudflare_oauth"`,
   * `"domain_connect"`), or `"manual"` when none was used. `null` until the
   * session verifies. Read off the attempt log: a user who starts a one-click,
   * abandons the provider's tab and then adds the records by hand reads as that
   * one-click. */
  completedVia: ConnectMechanism | null;
  /** The connection id once the session finalized; null until then. */
  connectionId: string | null;
  createdAt: string;
  expiresAt: string;
  /** DERIVED at read (`expiresAt <= now`), so it is already true in the window
   * before the reaper persists `status: "expired"`. */
  expired: boolean;
  /** The TLS-issuance advisories the LAST verify pass computed — a snapshot,
   * empty until a verify has run. See TlsIssuanceAdvisory. */
  tlsIssuanceAdvisories: TlsIssuanceAdvisory[];
}

/** Why a certificate issuance for a verified name may still fail (pin: core
 * zTlsIssuanceAdvisory). Read on every verify pass from the domain's own
 * nameservers; advice for YOUR next step, never part of the verify verdict.
 * Carried on `connection.verified` / `session.completed` (only when non-empty),
 * `sessions.get` and the verify response. */
export interface TlsIssuanceAdvisory {
  /** `caa_excludes_issuer` — a CAA policy leaves out the CA configured on the app.
   * `caa_restricts_issuance` — a CAA policy exists and no CA is configured to judge it.
   * `stale_acme_challenge` — `_acme-challenge.<fqdn>` already holds a TXT or CNAME.
   * `tls_issuance_unchecked` — the check itself could not complete (unknown ≠ clean). */
  code:
    | "caa_excludes_issuer"
    | "caa_restricts_issuance"
    | "stale_acme_challenge"
    | "tls_issuance_unchecked";
  /** `warning` plausibly breaks issuance; `info` is a fact without a verdict. */
  severity: "warning" | "info";
  /** The name the certificate is for. */
  fqdn: string;
  /** Where the evidence was read — the CAA owner (possibly a parent), or `_acme-challenge.<fqdn>`. */
  evidenceFqdn: string;
  /** The published values, verbatim. */
  evidence: string[];
  /** One human-readable sentence. */
  note: string;
}

// ── Apps ────────────────────────────────────────────────────────────────────

/** One app on the caller's team (pin: an element of core zListAppsResponse).
 * Only the publishable key is ever returned — secret material is absent from
 * this contract by construction. */
export interface App {
  id: string;
  name: string;
  /** The publishable widget key (`pk_*`) — safe to ship to a browser. */
  publicKey: string;
  sandbox: boolean;
  /** Integrator branding; null until configured. */
  logoUrl: string | null;
  brandColor: string | null;
  /** White-label connect-flow settings (Pro and Scale), as stored; null until configured.
   * They render on the hosted connect flow only while your plan includes white-label. */
  connectHeadline: string | null;
  connectSubheadline: string | null;
  connectSuccessCtaLabel: string | null;
  /** Where the success button goes when a session has no `returnUrl` of its own. */
  connectSuccessRedirectUrl: string | null;
  connectFontPreset: "system" | "humanist" | "serif" | "rounded" | null;
  hideConnectFooterHelp: boolean;
  /** The CAA issuer-domain your certificates are issued with (e.g. `letsencrypt.org`);
   * null until configured in the dashboard. Drives `caa_excludes_issuer` advisories. */
  tlsIssuerCa: string | null;
  createdAt: string;
}

/** Result of apps.list (pin: core zListAppsResponse). A secret key sees exactly
 * its OWN app; an OAuth token with `apps:read` sees the whole team. */
export interface ListAppsResult {
  apps: App[];
}

// ── Domains ─────────────────────────────────────────────────────────────────

/** The connect route detection chose for a domain: 1 = Cloudflare (OAuth
 * one-click), 2 = the provider speaks Domain Connect (one-click only where it
 * serves DoDomain's templates), 3 = guided. It is NOT the answer to "is this
 * one-click": a provider DoDomain connects through its own API (Hostinger,
 * Porkbun, Spaceship, ...) is 3. Read `oneClickAvailable` / `oneClickVia`. */
export type DetectionTier = 1 | 2 | 3;

/** A connect mechanism: how records get written. `"manual"` is the user adding
 * them by hand; every other value is a one-click (`"cloudflare_oauth"`,
 * `"domain_connect"`, or a provider's own integration). */
export type ConnectMechanism =
  | "cloudflare_oauth"
  | "porkbun_dns_connect"
  | "digitalocean_oauth"
  | "hostinger_oauth"
  | "spaceship_api_key"
  | "ovh_consent"
  | "dynadot_oauth"
  | "netlify_oauth"
  | "namecheap_oauth"
  | "gandi_api_key"
  | "infomaniak_api_key"
  | "ionos_api_key"
  | "route53_api_key"
  | "googleclouddns_service_account"
  | "namecom_api_key"
  | "domain_connect"
  | "manual";

/** How the connect flow will be driven for the detected provider. */
export type DetectionMethod = "oauth" | "domain-connect" | "guided";

/** How sure detection is of the provider match. */
export type DetectionConfidence = "high" | "medium" | "low";

/** Copy for walking an end user through creating records by hand at their
 * provider (pin: core zProviderGuide). */
export interface ProviderGuide {
  provider: string;
  label: string;
  dashboardUrl?: string;
  /** How this provider wants a record host written, e.g. "subdomain only". */
  hostFormat: string;
  /** What this provider calls the zone apex in its own record editor. */
  apexToken: "@" | "(blank)" | "%domain%";
  steps: string[];
  notes?: string[];
}

/** Body for domains.check (pin: core zCheckDomainInput). */
export interface CheckDomainInput {
  /** The bare domain, at most 253 octets (the DNS name ceiling). */
  domain: string;
}

/** Pre-flight verdict for a domain (pin: core zCheckDomainResponse). Nothing is
 * persisted by the call that returns this. */
export interface CheckDomainResult {
  /** The domain as submitted, trimmed. */
  domain: string;
  /** The zone that OWNS the records — the registrable apex, or a delegated
   * subzone when one exists. This is the zone the end user opens. */
  zone: string;
  provider: string;
  label: string;
  tier: DetectionTier;
  method: DetectionMethod;
  confidence: DetectionConfidence;
  nameServers: string[];
  /** `discovered: false` ⇒ no `providerId`/`providerName`. */
  domainConnect: {
    discovered: boolean;
    providerId?: string;
    providerName?: string;
  };
  guide: ProviderGuide;
  /** true ⇒ the domain's DNS provider offers one-click for at least one typical
   * setup: tier 1 (Cloudflare OAuth), tier 2 where the provider serves at least
   * one of DoDomain's Domain Connect templates, or a provider whose own one-click
   * integration is enabled (Porkbun, reported at tier 3). `tier: 2` alone only
   * means the provider speaks Domain Connect (IONOS does, and serves none, so
   * `false`). Fails closed. One-click is included on every plan. */
  oneClickAvailable: boolean;
  /** WHICH one-click `oneClickAvailable` means: `null` exactly when it is
   * `false`, else the mechanism (`"cloudflare_oauth"`, `"domain_connect"`, or
   * the provider's own integration such as `"hostinger_oauth"`). */
  oneClickVia: Exclude<ConnectMechanism, "manual"> | null;
}

// ── Webhook endpoints ───────────────────────────────────────────────────────
// The delivery targets an app POSTs its events to — the same set the dashboard's
// Webhooks card manages, so this can be driven from CI/IaC instead of clicked.

/** One registered delivery target (pin: core zWebhookEndpointSummary).
 * Deliberately carries NO `secret`: the signing secret is show-once, so no read
 * surface can ever hand back the ability to forge our signatures. */
export interface WebhookEndpoint {
  id: string;
  appId: string;
  /** The NORMALIZED url stored for the endpoint, not the raw input string. */
  url: string;
  createdAt: string;
  /** When the endpoint was auto-paused (no successful delivery for 7 days and
   * at least 5 dead-lettered deliveries in that span), or null while it is
   * delivering. Paused endpoints record new events as skipped and send
   * nothing until `webhookEndpoints.resume` (or an `update` that changes the
   * url). */
  pausedAt: string | null;
}

/** Result of webhookEndpoints.list (pin: core zListWebhookEndpointsResponse). */
export interface ListWebhookEndpointsResult {
  endpoints: WebhookEndpoint[];
}

/** Body for webhookEndpoints.create and .update (pin: core
 * zWebhookEndpointInput). One shape, because `url` is the only mutable field. */
export interface WebhookEndpointInput {
  /** Must be https and must not resolve to a localhost/private/link-local
   * address; an app cannot register the same normalized url twice. Both
   * refusals arrive as a `DoDomainError` with `status: 400`. */
  url: string;
}

/** What create and rotateSecret return (pin: core
 * zWebhookEndpointSecretResponse) — the endpoint PLUS its plaintext signing
 * secret.
 *
 * **SHOW-ONCE.** `secret` appears in these two responses and in no read surface
 * ever again: store it the moment you receive it. Feed it to `verifyWebhook` as
 * the `secret` argument. */
export interface WebhookEndpointWithSecret extends WebhookEndpoint {
  /** `whsec_...` — store it now; nothing returns it a second time. */
  secret: string;
}

/** Outcome of webhookEndpoints.delete (pin: core
 * zDeleteWebhookEndpointResponse). A body rather than a bare 204 so an
 * automated caller can log WHAT it removed. */
export interface DeleteWebhookEndpointResult {
  id: string;
  deleted: true;
}

// ── Credentials ─────────────────────────────────────────────────────────────

/** Argument of keys.rotate (pin: core zRotateAppSecretKeyInput).
 *
 * Omit it (or pass `overlapHours: 0`) for the default IMMEDIATE cutover — the
 * kill switch, which also terminates any overlap window still live from an
 * earlier rotation. `1 | 24` keeps the old key authenticating for that many
 * hours alongside the new one. Exactly ONE previous key is ever kept: rotating
 * again replaces it, killing key n-1 instantly. */
export interface RotateSecretKeyInput {
  overlapHours?: 0 | 1 | 24;
}

/** Outcome of keys.rotate (pin: core zRotateAppSecretKeyResponse).
 *
 * With the default `overlapHours: 0` there is NO grace window: the key that
 * authorized the call stopped authenticating the instant this was produced, so
 * this object is the ONLY copy of the new secret — a caller that drops it has
 * locked itself out of the API and must rotate again from the dashboard. */
export interface RotateSecretKeyResult {
  appId: string;
  /** Echoed UNCHANGED — rotation never touches the publishable key. Assert on
   * it to confirm an automated rotation rewrote the app you meant. */
  publicKey: string;
  /** The NEW `dd_sk_...`. Persist it before doing anything else. */
  secretKey: string;
  rotatedAt: string;
  /** When the PREVIOUS key stops authenticating — null on a zero-overlap
   * rotation (it already has). Only one previous key ever exists; a later
   * rotation replaces it. */
  previousKeyExpiresAt: string | null;
}

// ── Webhooks ────────────────────────────────────────────────────────────────

/** Every event type DoDomain delivers (pin: core zWebhookEventType). */
export type WebhookEventType =
  | "connection.verified"
  | "connection.failed"
  | "connection.disconnected"
  | "session.completed"
  | "session.abandoned";

/** The canonical webhook envelope (pin: core zWebhookEvent). Dedupe on `id`;
 * branch on `type`. `data` is left as an open record on purpose — the payload
 * varies per `type` and gains fields additively. */
export interface WebhookEvent {
  /** Stable idempotency key — the same value on every retry of one delivery. */
  id: string;
  type: WebhookEventType;
  /** ISO 8601 datetime. */
  occurredAt: string;
  data: Record<string, unknown>;
}

/** The EXACT body DoDomain PUTs on the wire (pin: core zWebhookEventWire):
 * the canonical envelope plus the deprecated `event` alias. Type your receiver
 * against `WebhookEvent` unless you still read the alias. */
export interface WebhookEventWire extends WebhookEvent {
  /**
   * @deprecated Legacy alias for `type`, byte-identical to it. Present only so
   * receivers written against the pre-2026-08-06 `{event,data}` body keep
   * working. New receivers must read `type` and dedupe on `id`.
   */
  event: WebhookEventType;
}

/**
 * Verifies a DoDomain webhook signature header over the RAW request body.
 * (pin: core verifyWebhook)
 */
export type VerifyWebhook = (
  secret: string,
  body: string,
  header: string,
  toleranceMs?: number,
  nowMs?: number,
) => boolean;
