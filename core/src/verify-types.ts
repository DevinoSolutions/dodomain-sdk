// Post-apply DNS verification types — the shapes verify.ts produces and
// records.ts / record-diff.ts consume. Tier-agnostic: manual, Cloudflare and
// Domain Connect sessions all verify through these. Split out of the former
// types.ts (naming batch 3) so the Domain Connect protocol types
// (domain-connect-types.ts) are not mistaken for the verify vocabulary.

import type { AddressRecordType, RecordType } from "./record-capabilities.ts";

/** One outcome vocabulary for the engine, REST schema and generated OpenAPI. */
export const VERIFICATION_OUTCOMES = [
  "verified",
  "propagating",
  "absent",
  "indeterminate",
  "domain_not_found",
  "address_conflict",
] as const;

/** A single expected DNS record for post-apply verification. */
export interface ExpectedRecord {
  type: RecordType;
  /** fully-qualified host, e.g. status.customer.com */
  fqdn: string;
  /**
   * expected value (target / txt data / ip / mx exchange). Matching is exact
   * (F-011/PM-018): case-sensitive for TXT (verification tokens are
   * case-significant); case- and trailing-dot-insensitive for the
   * hostname-valued types (CNAME/MX exchange).
   */
  expect: string;
  /**
   * MX preference (F-002 hop 1). Cloudflare requires it on write; when present,
   * verify.ts matches on exchange AND priority — a record applied with the wrong
   * preference no longer "verifies". Absent on non-MX types.
   */
  priority?: number;
}

/** One published A or AAAA answer, named with its family. */
export interface AddressRecordValue {
  type: AddressRecordType;
  value: string;
}

/**
 * How a record that is absent at its own name turned out to be published after
 * all (misplaced-record.ts, which owns the meaning of each word).
 */
export const MISPLACED_RECORD_KINDS = ["doubled_name", "wrong_type", "name_taken"] as const;

export type MisplacedRecordKind = (typeof MISPLACED_RECORD_KINDS)[number];

/** What IS published, and where, when the asked-for record is not. */
export interface MisplacedRecord {
  kind: MisplacedRecordKind;
  /** The fully-qualified name the found record sits at. */
  name: string;
  /** The found record's type. */
  type: RecordType;
  /** The found record's value, verbatim. */
  value: string;
  /** The zone that owns the name: what the person opens at their DNS provider. */
  zone: string;
}

/** A found record, "none" (nothing certain) or "unknown" (DNS did not answer). */
export type MisplacedLookup = MisplacedRecord | "none" | "unknown";

export interface VerificationResult {
  fqdn: string;
  type: string;
  present: boolean;
  authoritativeFound: string[];
  publicFound: string[];
  note: string;
  /**
   * F-011: distinguishes a confirmed absence from an indeterminate DNS
   * failure — a SERVFAIL/timeout no longer masquerades as "not there yet".
   * `present` stays fail-closed in every case (an error/indeterminate lookup
   * never sets it true); `outcome` is the richer signal for logs/UI.
   *   - "verified": present on both authoritative and public DNS.
   *   - "propagating": present on authoritative DNS; public resolvers haven't caught up.
   *   - "absent": the authoritative nameservers answered — the record genuinely isn't there (yet).
   *   - "indeterminate": the authoritative check itself failed (a DNS error, or the
   *     zone's nameservers couldn't be resolved at all) — retry, don't treat as absent.
   *   - "domain_not_found": the DOMAIN doesn't resolve at all — its apex NS query and the
   *     public resolver BOTH answered NXDOMAIN/NODATA (unregistered, misspelled, or no
   *     nameservers set). Terminal until the user fixes the domain: retrying can't help,
   *     which is exactly what made it a bug to bucket this with "indeterminate".
   *   - "address_conflict": an expected address matches, but an unrequested
   *     A/AAAA member also serves that name. Blocks connect-time verification;
   *     established-connection monitoring records a warning without downgrading.
   */
  outcome: (typeof VERIFICATION_OUTCOMES)[number];
  /**
   * The DNS error code behind an unconfirmed authoritative check: the record query's own
   * code or "NS_RESOLUTION_FAILED" when outcome is "indeterminate", and the apex NS query's
   * NXDOMAIN-class code (ENOTFOUND/ENODATA) when outcome is "domain_not_found".
   */
  authoritativeError?: string;
  /** DNS error code when the public-resolver lookup itself failed. Informational only — never gates `present`. */
  publicError?: string;
  /**
   * Only on outcome "address_conflict": the A/AAAA answers the zone's own
   * nameservers publish at this name that were NOT requested (both families),
   * verbatim. These are what the person has to delete (typically a registrar
   * parking address or a previous host); waiting never removes them.
   */
  conflictingAddresses?: AddressRecordValue[];
}
