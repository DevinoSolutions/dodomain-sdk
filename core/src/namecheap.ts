// Namecheap one-click connect (T-22248) over Namecheap's OAuth-protected MCP
// server. Read live 2026-11-28 (unauthenticated metadata GETs only):
//   - protected resource https://mcp.namecheap.com/ (POST /mcp answers 401 with
//     `resource_metadata`), authorization server issuer https://www.namecheap.com;
//   - authorize https://www.namecheap.com/connect/authorize, token
//     https://auth.namecheap.com/connect/token (the MCP authorization-server
//     metadata; the OIDC document names www.namecheap.com/connect/token instead);
//   - PKCE S256, public clients (`token_endpoint_auth_methods_supported: none`),
//     grants authorization_code + refresh_token, open dynamic client
//     registration (an OPERATOR step, scripts/namecheap-register-oauth-client.mjs);
//   - scopes openid, offline_access, mcp.namecheap.com, mcp.namecheap.com.read,
//     mcp.namecheap.com.write.
// WALL (probed 2026-12-15, T-22248): Namecheap's "open" registration endpoint
// hands EVERY registrant the same shared public client id (one
// client_id whatever client_name or redirect_uris are sent), and its authorize
// endpoint only accepts that client's allow-listed redirects (loopback,
// claude.ai, chatgpt.com): https://app.dodomain.io/api/v1/namecheap/callback
// is refused (redirect to /sso/error) while the same request with a loopback
// redirect reaches the Namecheap login. So this flow cannot run in prod until
// Namecheap allow-lists our callback or issues us a client of our own
// (asked partners@namecheap.com 2026-12-03, no answer). It stays dark: no
// NAMECHEAP_OAUTH_CLIENT_ID is set anywhere.
// The tool surface comes from Namecheap's own public "Namecheap MCP Tools
// Reference" (knowledgebase article 10824, 2026-10-20, re-read 2026-12-15 as
// updated 2026-12-07; pinned by test/namecheap-contract.test.ts): `dns_records_get`
// (read), `dns_records_save` (adds records or updates the TTL of existing ones:
// an upsert, NEVER a whole-zone replace like the classic setHosts) and
// `dns_records_delete`, beside account tools that register domains (spends
// money), change nameservers and contacts. This adapter calls ONLY
// `dns_records_get` and `dns_records_save` (plus the MCP `initialize`
// handshake), and never sends `force` (so one refused record fails the whole
// save and nothing is written); scripts/check-namecheap-bans.sh fails the build
// on any other tool name or on `force` here.
//
// The grant: we ask for `mcp.namecheap.com.write` only. No `offline_access`, so
// Namecheap issues no refresh token, and no `openid`. The access token is
// exchanged and used INSIDE one callback request and then dropped: it is never
// returned, stored, logged or reported.
// TODO(T-22248): the live proof must confirm (1) the authorize request with
// `resource=https://mcp.namecheap.com/` and this one scope is accepted, (2) the
// consent screen's read/write choice maps onto that scope, (3) the access-token
// lifetime, and whether Namecheap's revocation endpoint
// (https://www.namecheap.com/connect/revocation, secret-auth only in its OIDC
// document) honours a public client; revoke here once it does.
// TODO(scope): the MCP streamable-HTTP client below is a second copy of the one
// in dynadot.ts. Extract one shared client once either provider is
// live-proven, so the extraction never changes an unproven adapter blind.
import { createHash, randomBytes } from "node:crypto";
import { domainToASCII } from "node:url";

import { apexOf } from "./apex.ts";
import { emailPolicyKindOf } from "./email-records.ts";
import {
  allowsCoexistingValues,
  hasAddressRecordConflict,
  recordAnswerMatches,
  recordValueMatches,
  requiresPriority,
  tierCanWrite,
  writtenTtl,
} from "./record-capabilities.ts";
import { fqdnFor, zoneRelativeName, zRecords, type SessionRecord } from "./records.ts";
import { z } from "./zod-runtime.ts";

/** RFC 9207: the `iss` a genuine Namecheap authorization response carries. */
export const NAMECHEAP_ISSUER = "https://www.namecheap.com";
export const NAMECHEAP_AUTHORIZE_URL = "https://www.namecheap.com/connect/authorize";
export const NAMECHEAP_TOKEN_URL = "https://auth.namecheap.com/connect/token";
/** The RFC 8707 resource the token is minted for (the MCP server). */
export const NAMECHEAP_MCP_RESOURCE = "https://mcp.namecheap.com/";
export const NAMECHEAP_MCP_URL = "https://mcp.namecheap.com/mcp";
/** Read and write; never offline_access (no refresh token) or openid. */
export const NAMECHEAP_SCOPE = "mcp.namecheap.com.write";
export const NAMECHEAP_CALLBACK_PATH = "/api/v1/namecheap/callback";
/** How long a started approval may take before its state is refused and reaped. */
export const NAMECHEAP_FLOW_SECONDS = 1800;
const MCP_PROTOCOL_VERSION = "2025-06-18";
/** `dns_records_get`'s `take` maximum and `dns_records_save`'s record cap. */
const MAX_RECORDS = 500;
/** The bound on one MCP response body we are willing to parse. */
const MAX_RESPONSE_CHARS = 1_000_000;

export interface NamecheapConfig {
  clientId: string;
  redirectUri: string;
}

const zState = z
  .string()
  .max(450)
  .regex(/^[A-Za-z0-9_-]{32}(?:~e(?:\.[A-Za-z0-9_-]+)?)?$/);
/** Namecheap's authorization server metadata advertises
 * `authorization_response_iss_parameter_supported: true`, so RFC 9207 §2.4
 * applies: a response WITHOUT `iss` is refused, and any issuer but Namecheap's
 * is a mix-up. Both fail the parse, before any code exchange. */
const zIss = z.literal(NAMECHEAP_ISSUER);
export const zNamecheapCallback = z.union([
  z.object({
    state: zState,
    code: z.string().min(1).max(4096),
    iss: zIss,
    error: z.never().optional(),
  }),
  z.object({
    state: zState,
    error: z.string().regex(/^[a-z0-9_]{1,64}$/),
    // TODO(T-22248): optional on the ERROR arm only until the live proof shows
    // whether Namecheap's error redirect (e.g. a Deny) carries `iss`; an error
    // response exchanges nothing, so accepting it without `iss` writes nothing.
    iss: zIss.optional(),
    code: z.never().optional(),
  }),
]);

export function namecheapPkce(): { verifier: string; challenge: string } {
  const verifier = randomBytes(32).toString("base64url");
  return { verifier, challenge: createHash("sha256").update(verifier).digest("base64url") };
}

/** The authorize request: PKCE S256, the MCP server as `resource`, one scope. */
export function buildNamecheapAuthorizeUrl(
  config: NamecheapConfig,
  state: string,
  challenge: string,
): string {
  if (!config.clientId || !/^[A-Za-z0-9_-]{43}$/.test(challenge)) {
    throw new Error("Namecheap: invalid OAuth configuration or PKCE challenge");
  }
  const url = new URL(NAMECHEAP_AUTHORIZE_URL);
  url.search = new URLSearchParams({
    response_type: "code",
    client_id: config.clientId,
    redirect_uri: config.redirectUri,
    scope: NAMECHEAP_SCOPE,
    code_challenge: challenge,
    code_challenge_method: "S256",
    state: zState.parse(state),
    resource: NAMECHEAP_MCP_RESOURCE,
  }).toString();
  return url.toString();
}

/**
 * Where a Namecheap apply stopped.
 *
 * - `records`            the session's records cannot be written through this API.
 * - `exchange`           the code exchange failed or answered no usable token.
 * - `initialize`         the MCP handshake failed.
 * - `forbidden`          the grant lacks write: the token's granted `scope` has
 *                        no mcp.namecheap.com.write (a read-only consent), or
 *                        Namecheap refused a call (`application.forbidden`, 403).
 * - `invalid_params`     a JSON-RPC -32602 "invalid params" reply. Namecheap
 *                        documents it for a tool the grant does not cover, but
 *                        the code is generic (our own malformed arguments answer
 *                        it too): the customer sees the read-only notice (the
 *                        likeliest cause) AND it is reported, until the live
 *                        proof pins what Namecheap means by it. TODO(T-22248)
 * - `not_in_account`     the domain is not in the approving Namecheap account.
 * - `not_namecheap_dns`  the domain does not use Namecheap DNS.
 * - `rate_limited`       Namecheap answered 429 or `tooManyRequests`.
 * - `unavailable`        Namecheap reported itself unavailable.
 * - `read`               the records read failed for any other reason. Nothing was written.
 * - `unreadable`         the read answered, but not in a shape we can read whole.
 * - `conflict`           existing records would be changed or contradicted.
 * - `refused`            Namecheap's save refused a record (`business.conflict`;
 *                        without `force` that refuses the whole call). MX is
 *                        refused unless the domain's Mail Settings are Custom MX.
 * - `expired`            the session expired before the write was sent.
 * - `write`              the write failed in transit or with a server error. The
 *                        zone may have been partly updated.
 */
type NamecheapStage =
  | "records"
  | "exchange"
  | "initialize"
  | "forbidden"
  | "invalid_params"
  | "not_in_account"
  | "not_namecheap_dns"
  | "rate_limited"
  | "unavailable"
  | "read"
  | "unreadable"
  | "conflict"
  | "refused"
  | "expired"
  | "write";

/** Only fixed stages and HTTP status escape the credential boundary. No response
 * body, provider text, transport exception, token, or cause is ever attached. */
export class NamecheapError extends Error {
  readonly stage: NamecheapStage;
  readonly status: number | undefined;
  constructor(stage: NamecheapStage, status?: number) {
    super(`Namecheap ${stage} failed${status === undefined ? "" : ` (HTTP ${status})`}`);
    this.name = "NamecheapError";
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
  if (normalized === null) throw new NamecheapError("records");
  return normalized;
}

/** One record of `dns_records_save`'s `records` array (Namecheap MCP Tools
 * Reference): `type`, a zone-relative `name` ("@" for the apex), an optional
 * `ttl` (60..3600) and its type's value fields. A/AAAA carry `address`, CNAME
 * `cname`, TXT `value`, MX `exchange` + `preference`. */
export type NamecheapRecordItem = { type: string; name: string; ttl?: number } & (
  | { address: string }
  | { cname: string }
  | { value: string }
  | { exchange: string; preference: number }
);

/**
 * The Namecheap domain a session's records live in, and what each record
 * becomes there: the registrable apex (Namecheap holds DNS per registered
 * domain, `domainName`), every record composed against the SESSION domain
 * before it is made relative to that zone, exactly as verification composes it.
 * A TTL outside 60..3600 moves to the nearest bound (record-capabilities.ts
 * TIER_TTL_RULES, so the approval panel shows the TTL sent); none requested =
 * none sent, and Namecheap keeps its default.
 * TODO(T-22248): the first live write must confirm TXT publishes raw (no
 * literal quotes, DigitalOcean's #724 lesson), that CNAME/MX targets without
 * a trailing dot are taken as absolute names, and that a pre-existing TXT at
 * the target name survives the save (the upsert key is undocumented; the
 * re-read in applyNamecheapRecords detects a loss, it cannot prevent one).
 */
export function namecheapRecordItems(
  domain: string,
  records: SessionRecord[],
): { zone: string; items: NamecheapRecordItem[] } {
  const normalized = normalizeDomain(domain);
  const zone = apexOf(normalized);
  const parsed = zRecords.min(1).max(MAX_RECORDS).safeParse(records);
  if (!parsed.success) throw new NamecheapError("records");
  const items = parsed.data.map((record): NamecheapRecordItem => {
    if (!tierCanWrite("namecheap_oauth", record.type)) throw new NamecheapError("records");
    const fqdn = domainToASCII(fqdnFor(record.host, normalized)).toLowerCase();
    if (!fqdn || (fqdn !== zone && !fqdn.endsWith(`.${zone}`))) throw new NamecheapError("records");
    if (record.ttl !== undefined && record.ttl <= 0) throw new NamecheapError("records");
    const name = zoneRelativeName(fqdn, zone);
    const written = writtenTtl("namecheap_oauth", record.ttl);
    const ttl = written === null ? {} : { ttl: written };
    const value = record.value.trim();
    if (!value) throw new NamecheapError("records");
    if (requiresPriority(record.type)) {
      if (record.priority === undefined || record.priority < 0 || record.priority > 65535)
        throw new NamecheapError("records");
      return {
        type: record.type,
        name,
        ...ttl,
        exchange: value.replace(/\.$/, ""),
        preference: record.priority,
      };
    }
    if (record.type === "CNAME")
      return { type: record.type, name, ...ttl, cname: value.replace(/\.$/, "") };
    // TXT is matched case-sensitively and exactly by Namecheap: sent as is.
    if (record.type === "TXT") return { type: record.type, name, ...ttl, value: record.value };
    return { type: record.type, name, ...ttl, address: value };
  });
  return { zone, items };
}

// ── The existing-records read ───────────────────────────────────────────────

/** One record already in the zone, in the form the conflict guard compares. */
export interface NamecheapExistingRecord {
  /** Zone-relative, lower-case, "@" for the apex: the form we write. */
  name: string;
  type: string;
  /** The value in resolver-answer form ("10 mx.example.com" for MX), or null
   * for a type whose value we never compare (it conflicts by name and type). */
  answer: string | null;
}

/** Types whose rows share a name with ours under the shared conflict rules.
 * Anything else at a name we write (URL/FRAME redirects, ALIAS, NS, ...)
 * occupies it in ways those rules cannot judge, so the write is refused. */
const PLAIN_DNS_TYPES: ReadonlySet<string> = new Set([
  "A",
  "AAAA",
  "CNAME",
  "TXT",
  "MX",
  "SRV",
  "CAA",
]);

function isRecordObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stringField(item: Record<string, unknown>, key: string): string | null {
  const value = item[key];
  return typeof value === "string" && value.length > 0 ? value : null;
}

/** A zone record name in the form our own record names take, or null when it
 * cannot be read with confidence. */
function existingName(raw: unknown, zone: string): string | null {
  if (typeof raw !== "string") return null;
  const name = raw.trim().toLowerCase().replace(/\.$/, "");
  if (name === "" || name === "@" || name === zone) return "@";
  const relative = name.endsWith(`.${zone}`) ? name.slice(0, -(zone.length + 1)) : name;
  return /^(?:[a-z0-9_*-]+\.)*[a-z0-9_*-]+$/.test(relative) ? relative : null;
}

const TXT_STRING = /"((?:[^"\\]|\\["\\])*)"/g;
/** A TXT value as resolvers return it: surrounding quotes removed and split
 * strings ("a" "b") joined. Anything else carrying quotes or escapes is
 * ambiguous and comes back null. */
function existingTxtValue(raw: string): string | null {
  if (!/["\\]/.test(raw)) return raw;
  const value = raw.trim();
  if (!/^"(?:[^"\\]|\\["\\])*"(?:\s*"(?:[^"\\]|\\["\\])*")*$/.test(value)) return null;
  return [...value.matchAll(TXT_STRING)].map((m) => m[1]!.replace(/\\(["\\])/g, "$1")).join("");
}

function normalizeExisting(item: unknown, zone: string): NamecheapExistingRecord {
  if (!isRecordObject(item) || typeof item.type !== "string")
    throw new NamecheapError("unreadable");
  const name = existingName(item.name, zone);
  const type = item.type.trim().toUpperCase();
  if (name === null || !/^[A-Z0-9]{1,16}$/.test(type)) throw new NamecheapError("unreadable");
  let answer: string | null = null;
  if (type === "A" || type === "AAAA") answer = stringField(item, "address");
  else if (type === "CNAME") answer = stringField(item, "cname");
  else if (type === "TXT") {
    const raw = stringField(item, "value");
    answer = raw === null ? null : existingTxtValue(raw);
  } else if (type === "MX") {
    const exchange = stringField(item, "exchange");
    const preference = item.preference;
    answer =
      exchange !== null && typeof preference === "number" && Number.isInteger(preference)
        ? `${preference} ${exchange}`
        : null;
  } else return { name, type, answer: null };
  if (answer === null) throw new NamecheapError("unreadable");
  return { name, type, answer: type === "TXT" ? answer : answer.trim() };
}

const zZone = z.object({
  items: z.array(z.unknown()).max(MAX_RECORDS),
  total: z.number().int().nonnegative(),
  omittedRecords: z.array(z.unknown()).max(MAX_RECORDS).optional(),
});

/**
 * What `dns_records_get` returned: `{ items, total, omittedRecords? }`, in
 * `structuredContent` or as JSON text in `content[*].text`. `total` counts the
 * records left out of `items` too (URL/FRAME/URL301 redirects and values
 * Namecheap cannot show); those arrive as `omittedRecords` `{type, name}` and
 * are kept here with no answer, so a write at their name is refused. A read
 * that does not account for every counted record (another page, or records
 * neither listed nor omitted) is `unreadable`: a conflict could hide in it.
 * TODO(T-22248): pin the live output shape on the first proof and narrow this.
 */
export function parseNamecheapZone(result: unknown, zone: string): NamecheapExistingRecord[] {
  if (!isRecordObject(result)) throw new NamecheapError("unreadable");
  const candidates: unknown[] = [];
  if (result.structuredContent !== undefined) candidates.push(result.structuredContent);
  if (Array.isArray(result.content)) {
    for (const part of result.content) {
      if (isRecordObject(part) && part.type === "text" && typeof part.text === "string") {
        try {
          candidates.push(JSON.parse(part.text));
        } catch {
          // Not JSON: this part carries no record list.
        }
      }
    }
  }
  for (const candidate of candidates) {
    const page = zZone.safeParse(candidate);
    if (!page.success) continue;
    const omitted = page.data.omittedRecords ?? [];
    if (page.data.items.length + omitted.length < page.data.total)
      throw new NamecheapError("unreadable");
    const existing = page.data.items.map((item) => normalizeExisting(item, zone));
    for (const row of omitted) {
      if (!isRecordObject(row) || typeof row.type !== "string")
        throw new NamecheapError("unreadable");
      const name = existingName(row.name, zone);
      const type = row.type.trim().toUpperCase();
      if (name === null || !/^[A-Z0-9]{1,16}$/.test(type)) throw new NamecheapError("unreadable");
      existing.push({ name, type, answer: null });
    }
    return existing;
  }
  throw new NamecheapError("unreadable");
}

const exclusive = (type: string) => type === "CNAME" || type === "ALIAS";

/**
 * Which session records still need writing, or (by throwing `conflict`)
 * whether writing any of them would change or contradict what the zone, or the
 * request itself, already holds. Records already present are skipped, so the
 * upsert never rewrites a TTL the customer set. The shared rules every
 * own-API one-click applies: a CNAME (or ALIAS) never shares a name with
 * another type, A/AAAA/MX never gain a second value beside a different one,
 * TXT coexists unless it is a second, different email policy of one kind, and
 * a non-DNS row (a URL redirect, NS, ...) at the name refuses outright.
 */
export function planNamecheapWrite(
  domain: string,
  records: SessionRecord[],
  zone: string,
  existing: ReadonlyArray<NamecheapExistingRecord>,
): SessionRecord[] {
  const normalized = normalizeDomain(domain);
  const nameOf = (record: SessionRecord) =>
    zoneRelativeName(domainToASCII(fqdnFor(record.host, normalized)).toLowerCase(), zone);
  if (
    hasAddressRecordConflict(
      records.map((record) => ({ name: nameOf(record), type: record.type, value: record.value })),
      existing.map((record) => ({ ...record, value: record.answer })),
    )
  )
    throw new NamecheapError("conflict");
  // The whole requested batch first, including names absent from the zone.
  // Identical requests are harmless duplicates.
  for (const [index, record] of records.entries()) {
    for (const other of records.slice(0, index)) {
      if (nameOf(record) !== nameOf(other)) continue;
      if (record.type === "CNAME" || other.type === "CNAME") {
        if (
          record.type !== other.type ||
          !recordValueMatches(record.type, record.value, other.value)
        )
          throw new NamecheapError("conflict");
      }
      const policy = record.type === "TXT" ? emailPolicyKindOf(record.value) : null;
      if (
        policy !== null &&
        other.type === "TXT" &&
        emailPolicyKindOf(other.value) === policy &&
        record.value !== other.value
      )
        throw new NamecheapError("conflict");
    }
  }
  const toWrite: SessionRecord[] = [];
  for (const record of records) {
    const name = nameOf(record);
    const policy = record.type === "TXT" ? emailPolicyKindOf(record.value) : null;
    let alreadyPresent = false;
    for (const set of existing) {
      if (set.name !== name) continue;
      if (!PLAIN_DNS_TYPES.has(set.type)) throw new NamecheapError("conflict");
      if (set.type !== record.type) {
        if (exclusive(set.type) || exclusive(record.type)) throw new NamecheapError("conflict");
        continue;
      }
      if (set.answer === null) throw new NamecheapError("conflict");
      if (recordAnswerMatches(record.type, record.value, set.answer, record.priority)) {
        alreadyPresent = true;
        continue;
      }
      // An existing member can satisfy another requested value of this set.
      const requested = records.some(
        (candidate) =>
          nameOf(candidate) === name &&
          candidate.type === record.type &&
          recordAnswerMatches(candidate.type, candidate.value, set.answer!, candidate.priority),
      );
      if (requested) continue;
      if (!allowsCoexistingValues(record.type)) throw new NamecheapError("conflict");
      if (policy !== null && emailPolicyKindOf(set.answer) === policy)
        throw new NamecheapError("conflict");
    }
    const duplicate = toWrite.some(
      (written) =>
        nameOf(written) === name &&
        written.type === record.type &&
        written.value === record.value &&
        written.priority === record.priority,
    );
    if (!alreadyPresent && !duplicate) toWrite.push(record);
  }
  return toWrite;
}

// ── HTTP + the MCP streamable-HTTP client ───────────────────────────────────

/** HTTP errors carry only fixed stages and statuses. Never expose a body,
 * arbitrary transport exception, credential or cause outside this module. */
async function request(
  fetcher: typeof fetch,
  stage: NamecheapStage,
  url: string,
  init: RequestInit,
): Promise<Response> {
  try {
    const response = await fetcher(url, {
      ...init,
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(15_000),
    });
    if (!response.ok) {
      if (response.status === 429) throw new NamecheapError("rate_limited", 429);
      throw new NamecheapError(stage, response.status);
    }
    return response;
  } catch (error) {
    if (error instanceof NamecheapError) throw error;
    throw new NamecheapError(stage);
  }
}

async function text(stage: NamecheapStage, response: Response): Promise<string> {
  let body: string;
  try {
    body = await response.text();
  } catch {
    throw new NamecheapError(stage);
  }
  if (body.length > MAX_RESPONSE_CHARS) throw new NamecheapError(stage);
  return body;
}

/** The JSON-RPC messages in an MCP response: an SSE stream (`data:` lines,
 * events split by a blank line) or a plain JSON object or batch array. */
export function parseNamecheapMcpMessages(
  contentType: string | null,
  body: string,
): unknown[] | null {
  const messages: unknown[] = [];
  if ((contentType ?? "").toLowerCase().includes("text/event-stream")) {
    for (const event of body.split(/\r?\n\r?\n/)) {
      const data = event
        .split(/\r?\n/)
        .filter((line) => line.startsWith("data:"))
        .map((line) => line.slice(5).replace(/^ /, ""))
        .join("\n");
      if (data.trim() === "") continue;
      try {
        messages.push(JSON.parse(data));
      } catch {
        return null;
      }
    }
    return messages;
  }
  if (body.trim() === "") return messages;
  try {
    const parsed: unknown = JSON.parse(body);
    return Array.isArray(parsed) ? (parsed as unknown[]) : [parsed];
  } catch {
    return null;
  }
}

/** Read an SSE response only until the reply we wait for has arrived, then
 * release the stream: a server may keep the stream open after answering. */
async function sseUntil(
  stage: NamecheapStage,
  response: Response,
  done: (message: unknown) => boolean,
): Promise<unknown[] | null> {
  const reader = response.body?.getReader();
  if (reader === undefined) return [];
  const decoder = new TextDecoder();
  let buffered = "";
  try {
    for (;;) {
      const chunk = await reader.read();
      if (!chunk.done) buffered += decoder.decode(chunk.value, { stream: true });
      if (buffered.length > MAX_RESPONSE_CHARS) throw new NamecheapError(stage);
      // Only complete events (ending in a blank line) are parsed mid-stream.
      const end = chunk.done ? buffered.length : buffered.search(/\r?\n\r?\n(?![\s\S]*\r?\n\r?\n)/);
      const complete = chunk.done ? buffered : end < 0 ? "" : buffered.slice(0, end);
      const messages = parseNamecheapMcpMessages("text/event-stream", complete);
      if (messages === null) return null;
      if (chunk.done || messages.some(done)) return messages;
    }
  } catch (error) {
    if (error instanceof NamecheapError) throw error;
    throw new NamecheapError(stage);
  } finally {
    await reader.cancel().catch(() => undefined);
  }
}

/** The only tools this adapter may call (scripts/check-namecheap-bans.sh). */
type NamecheapToolName = "dns_records_get" | "dns_records_save";

/** The tool error codes Namecheap documents (`structuredContent.error.code`,
 * or the `<code>:` prefix of the text). Only these fixed codes are read; no
 * provider `detail` or `validationErrors` text ever leaves this module. */
const TOOL_ERROR_CODES = [
  "application.request.badRequest",
  "application.request.tooManyRequests",
  "application.forbidden",
  "business.notFound",
  "business.invalidArgument",
  "business.conflict",
  "infrastructure.serviceUnavailable",
  "application.outgoingRequestTimeout",
  "infrastructure.unhandled",
] as const;
type ToolErrorCode = (typeof TOOL_ERROR_CODES)[number];

function toolErrorCode(result: Record<string, unknown>): ToolErrorCode | null {
  const structured = isRecordObject(result.structuredContent)
    ? result.structuredContent.error
    : undefined;
  const fromStructured =
    isRecordObject(structured) && typeof structured.code === "string" ? structured.code : null;
  const first = Array.isArray(result.content) ? result.content[0] : undefined;
  const fromText =
    isRecordObject(first) && typeof first.text === "string"
      ? (/^\s*([A-Za-z]+(?:\.[A-Za-z]+)+)\s*:/.exec(first.text)?.[1] ?? null)
      : null;
  const code = fromStructured ?? fromText;
  return (TOOL_ERROR_CODES as readonly string[]).includes(code ?? "")
    ? (code as ToolErrorCode)
    : null;
}

/** A tool error's fixed stage. A read refused as not-found or invalid is the
 * domain's own situation; a save refused as a conflict is Namecheap's checker. */
function stageForToolError(stage: "read" | "write", code: ToolErrorCode | null): NamecheapStage {
  if (code === "application.forbidden") return "forbidden";
  if (code === "application.request.tooManyRequests") return "rate_limited";
  if (code === "business.notFound") return "not_in_account";
  if (stage === "read") {
    if (code === "infrastructure.serviceUnavailable") return "unavailable";
    if (code === "application.outgoingRequestTimeout") return "unavailable";
    if (code === "business.invalidArgument") return "not_namecheap_dns";
    return "read";
  }
  // The save re-reads the zone itself; when THAT re-read fails Namecheap
  // answers serviceUnavailable or outgoingRequestTimeout although the records
  // may be written (KB 10824): the outcome is unknown, so it is `write` and
  // the shared DNS verification decides, never "Namecheap is unavailable".
  // An MX while Mail Settings are not Custom MX is refused before anything is
  // written with business.invalidArgument (KB 10824): the customer's own
  // situation, like business.conflict.
  if (code === "business.conflict" || code === "business.invalidArgument") return "refused";
  return "write";
}

/** JSON-RPC "invalid params": Namecheap answers it for a tool the grant does
 * not cover ("Tool <name> not found"), but also for any malformed call, so it
 * gets its own reported stage (`invalid_params`). */
const JSON_RPC_INVALID_PARAMS = -32602;

/** A short-lived MCP session bound to one bearer, used inside one request. */
function mcpSession(bearer: string, fetcher: typeof fetch) {
  let sessionId: string | undefined;
  let nextId = 1;

  async function post(stage: NamecheapStage, message: Record<string, unknown>): Promise<Response> {
    return request(fetcher, stage, NAMECHEAP_MCP_URL, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${bearer}`,
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
        ...(sessionId === undefined ? {} : { "Mcp-Session-Id": sessionId }),
      },
      body: JSON.stringify(message),
    });
  }

  /** One JSON-RPC request; returns its `result` or throws a fixed-stage error. */
  async function rpc(
    stage: NamecheapStage,
    method: string,
    params: Record<string, unknown>,
  ): Promise<{ result: Record<string, unknown>; response: Response }> {
    const id = nextId++;
    const response = await post(stage, { jsonrpc: "2.0", id, method, params });
    const contentType = response.headers.get("content-type");
    const isReply = (m: unknown) => isRecordObject(m) && m.id === id;
    const messages = (contentType ?? "").toLowerCase().includes("text/event-stream")
      ? await sseUntil(stage, response, isReply)
      : parseNamecheapMcpMessages(contentType, await text(stage, response));
    if (messages === null) throw new NamecheapError(stage);
    const reply = messages.find(isReply);
    if (!isRecordObject(reply)) throw new NamecheapError(stage);
    if (reply.error !== undefined) {
      const code = isRecordObject(reply.error) ? reply.error.code : undefined;
      throw new NamecheapError(code === JSON_RPC_INVALID_PARAMS ? "invalid_params" : stage);
    }
    if (!isRecordObject(reply.result)) throw new NamecheapError(stage);
    return { result: reply.result, response };
  }

  return {
    async initialize(): Promise<void> {
      const { response } = await rpc("initialize", "initialize", {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: {},
        clientInfo: { name: "DoDomain", version: "1.0.0" },
      });
      const header = response.headers.get("mcp-session-id");
      if (header !== null) {
        if (!/^[\x21-\x7E]{1,256}$/.test(header)) throw new NamecheapError("initialize");
        sessionId = header;
      }
      // A notification: the server answers 202 with no body.
      await post("initialize", { jsonrpc: "2.0", method: "notifications/initialized" });
    },
    /** Tool failures arrive as HTTP 200 with `isError: true`; only the fixed
     * error code is read, never the provider's text. */
    async callTool(
      stage: "read" | "write",
      name: NamecheapToolName,
      args: Record<string, unknown>,
    ): Promise<Record<string, unknown>> {
      const { result } = await rpc(stage, "tools/call", { name, arguments: args });
      if (result.isError === true)
        throw new NamecheapError(stageForToolError(stage, toolErrorCode(result)));
      return result;
    },
  };
}

const zToken = z.object({
  access_token: z.string().min(1),
  // Anything but Bearer is a token we do not know how to use (DPoP included).
  token_type: z
    .string()
    .regex(/^bearer$/i)
    .optional(),
  /** The granted scope (RFC 6749 §5.1), when the server echoes it. */
  scope: z.string().max(2048).optional(),
});

const zSaved = z.object({ saved: z.number().int().nonnegative() });

/** A zone row as the post-save check names it: never its value. */
export interface NamecheapLostRow {
  name: string;
  type: string;
}

/**
 * The re-read after a save (detection, not prevention): the save is an upsert
 * whose key Namecheap does not document. If it keys on name+type, a new TXT at
 * a name would REPLACE the customer's TXT there (an SPF, a site verification).
 * - `intact`     every row present before the save is still there.
 * - `lost`       rows present before the save are gone: the caller reports it
 *                at the highest severity, with these names and types.
 * - `unchecked`  the re-read failed or could not be read whole; reported too.
 * - `skipped`    nothing was saved, so nothing was re-read.
 */
export type NamecheapAfterSave =
  | { kind: "intact" }
  | { kind: "lost"; rows: NamecheapLostRow[] }
  | { kind: "unchecked"; stage: NamecheapStage }
  | { kind: "skipped" };

/** What the apply did: how many records it sent (0 when every one was already
 * present) and what the re-read after the save found, or the fixed-stage error
 * it stopped on. Never throws. */
export type NamecheapApplyOutcome =
  | { ok: true; written: number; afterSave: NamecheapAfterSave }
  | { ok: false; error: NamecheapError };

/** Rows of `before` (name, type, value) that `after` no longer holds. */
export function namecheapRowsLost(
  before: ReadonlyArray<NamecheapExistingRecord>,
  after: ReadonlyArray<NamecheapExistingRecord>,
): NamecheapLostRow[] {
  return before
    .filter(
      (row) =>
        !after.some(
          (kept) => kept.name === row.name && kept.type === row.type && kept.answer === row.answer,
        ),
    )
    .map(({ name, type }) => ({ name, type }));
}

/**
 * One request owns the entire credential lifetime: exchange the code, read the
 * domain's records, refuse every conflict before the single save, then drop the
 * token. The save adds only the missing records and never sends `force`, so a
 * record Namecheap refuses fails the call whole. `dns_records_delete` is never
 * called.
 */
export async function applyNamecheapRecords(
  input: {
    config: NamecheapConfig;
    code: string;
    verifier: string;
    domain: string;
    records: SessionRecord[];
    expiresAt: Date;
  },
  fetcher: typeof fetch = fetch,
): Promise<NamecheapApplyOutcome> {
  async function operate(): Promise<{ written: number; afterSave: NamecheapAfterSave }> {
    const { zone } = namecheapRecordItems(input.domain, input.records);
    const tokenResponse = await request(fetcher, "exchange", NAMECHEAP_TOKEN_URL, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: input.code,
        redirect_uri: input.config.redirectUri,
        client_id: input.config.clientId,
        code_verifier: input.verifier,
        resource: NAMECHEAP_MCP_RESOURCE,
      }).toString(),
    });
    // Size-capped like every other response body we read.
    let exchanged: unknown;
    try {
      exchanged = JSON.parse(await text("exchange", tokenResponse));
    } catch {
      throw new NamecheapError("exchange");
    }
    const token = zToken.safeParse(exchanged);
    if (!token.success) throw new NamecheapError("exchange");
    // A read-only consent shows in the granted scope: stop before any MCP call,
    // as the customer's own choice. No `scope` echoed = fall through; the
    // save's -32602 then catches it (`invalid_params`).
    if (token.data.scope !== undefined && !token.data.scope.split(/\s+/).includes(NAMECHEAP_SCOPE))
      throw new NamecheapError("forbidden");
    const mcp = mcpSession(token.data.access_token, fetcher);
    await mcp.initialize();

    const readZone = async () =>
      parseNamecheapZone(
        await mcp.callTool("read", "dns_records_get", { domainName: zone, take: MAX_RECORDS }),
        zone,
      );
    const existing = await readZone();
    const toWrite = planNamecheapWrite(input.domain, input.records, zone, existing);
    if (toWrite.length === 0) return { written: 0, afterSave: { kind: "skipped" } };
    const { items } = namecheapRecordItems(input.domain, toWrite);
    if (input.expiresAt.getTime() <= Date.now()) throw new NamecheapError("expired");
    const saved = zSaved.safeParse(
      parseSavedResult(
        await mcp.callTool("write", "dns_records_save", { domainName: zone, records: items }),
      ),
    );
    // A save that answered without its count may still have written: the
    // shared DNS verification after this call is what decides the outcome.
    // TODO(T-22248): pin the live `{saved}` shape and refuse a mismatch.
    const written = saved.success ? saved.data.saved : items.length;
    // The re-read: did the upsert take anything the customer already had?
    // TODO(T-22248): the live proof must show a pre-existing TXT at the target
    // name survives the save; until then this check is the only guard.
    let afterSave: NamecheapAfterSave;
    try {
      const lost = namecheapRowsLost(existing, await readZone());
      afterSave = lost.length === 0 ? { kind: "intact" } : { kind: "lost", rows: lost };
    } catch (error) {
      afterSave = {
        kind: "unchecked",
        stage: error instanceof NamecheapError ? error.stage : "read",
      };
    }
    return { written, afterSave };
  }

  try {
    return { ok: true, ...(await operate()) };
  } catch (error) {
    // Rebuilt from fixed fields so no provider-side stack or value travels on.
    return {
      ok: false,
      error:
        error instanceof NamecheapError
          ? new NamecheapError(error.stage, error.status)
          : new NamecheapError("write"),
    };
  }
}

/** `{saved}` from `structuredContent` or the first JSON text part. */
function parseSavedResult(result: Record<string, unknown>): unknown {
  if (result.structuredContent !== undefined) return result.structuredContent;
  const first = Array.isArray(result.content) ? result.content[0] : undefined;
  if (isRecordObject(first) && typeof first.text === "string") {
    try {
      return JSON.parse(first.text);
    } catch {
      return undefined;
    }
  }
  return undefined;
}
