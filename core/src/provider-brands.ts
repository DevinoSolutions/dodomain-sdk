// The NAME an end user reads for a DNS provider found by Domain Connect
// discovery alone (detect.ts's no-NS-match branch). ONE home.
//
// A provider's settings JSON carries two names (Domain Connect spec,
// "DNS Provider Discovery"): `providerName`, often the registered company, and
// the optional `providerDisplayName`, the name to SHOW. detect.ts used to show
// `providerName`, so a Glauca HexDNS zone read "Managed by AS207960 Cyfyngedig"
// and "Continue with AS207960 Cyfyngedig" (the company's legal name, prod
// 2026-11-30; dc.mrneon.online answers providerName "AS207960 Cyfyngedig",
// providerDisplayName "Glauca Digital").
//
// Order: a brand we pin below (the name the provider's own customers know),
// then the plain `providerName`. The display name is NOT used as the general
// fallback: providers fill it with product names ("Danego DNS Manager") that
// read worse than the plain name, so a legal-name case is pinned here instead.
//
// Dependency-free and type-only imports: reachable from `node --test` and from
// client components (the connect page brands a label it already stored).

import type { DomainConnectProviderSettings } from "./domain-connect-types.ts";

interface PinnedBrand {
  /** What the end user reads. */
  label: string;
  /** Names this provider's settings answered before, stored on older session rows. */
  formerLabels: readonly string[];
}

/** Domain Connect providerId -> the brand. Keys as the settings endpoints return them. */
const PINNED_BRANDS: Readonly<Record<string, PinnedBrand>> = {
  "glauca.digital": {
    label: "Glauca",
    formerLabels: ["AS207960 Cyfyngedig", "Glauca Digital", "Glauca HexDNS"],
  },
};

/** The label to show for a provider found by Domain Connect discovery. */
export function domainConnectProviderLabel(
  settings: Pick<DomainConnectProviderSettings, "providerId" | "providerName">,
): string {
  return PINNED_BRANDS[settings.providerId]?.label ?? settings.providerName;
}

/**
 * A label stored before this rule, rebranded: a session row written while
 * detect.ts still showed `providerName` keeps "AS207960 Cyfyngedig" in
 * `detectedDnsProviderLabel` until its next detection. Any other label is
 * returned as is.
 */
export function brandedProviderLabel(label: string): string {
  return pinnedBrandFor(label) ?? label;
}

/**
 * The pinned brand a name stands for, or null: a Domain Connect providerId
 * ("glauca.digital") or any label the provider has gone by, matched without
 * case. THE alias list for these providers: @dodomain/ui/provider-logos reads
 * it too, so the logo and the label can never disagree.
 */
export function pinnedBrandFor(name: string): string | null {
  const wanted = name.trim().toLowerCase();
  for (const [providerId, brand] of Object.entries(PINNED_BRANDS)) {
    if (providerId === wanted || brand.label.toLowerCase() === wanted) return brand.label;
    if (brand.formerLabels.some((former) => former.toLowerCase() === wanted)) return brand.label;
  }
  return null;
}

/**
 * A STORED provider label (`ConnectSession.detectedDnsProviderLabel`) as the
 * dashboard, the CSV export and the API show it: rebranded, null kept. THE
 * read seam for stored labels, so a list, a facet and an export never show a
 * provider's legal name or list one provider twice.
 */
export function displayProviderLabel(label: string | null): string | null {
  return label === null ? null : brandedProviderLabel(label);
}

/**
 * The stored labels a provider FILTER must match: a pinned brand ("Glauca")
 * also matches the rows written under its former labels, so filtering by the
 * one facet option still finds every session. Other labels pass through.
 */
export function storedProviderLabels(labels: readonly string[]): string[] {
  const out = new Set<string>();
  for (const label of labels) {
    out.add(label);
    for (const brand of Object.values(PINNED_BRANDS)) {
      if (brand.label === label) for (const former of brand.formerLabels) out.add(former);
    }
  }
  return [...out];
}

/**
 * The label every core answer gives a DNS provider nothing identified (detect.ts's
 * fallback, the generic guide, the sandbox): API vocabulary, English on the wire.
 * The end-user connect pages never show it as is: they recognise it by this ONE
 * constant (or the `unknown` provider id) and say it in the reader's language.
 */
export const UNKNOWN_DNS_PROVIDER_LABEL = "your DNS provider";
