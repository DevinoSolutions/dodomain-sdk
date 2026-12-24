// Which OVHcloud region a zone belongs to: client-safe (no `node:` imports),
// so the hosted connect page's offer gate (apps/web lib/ovh-offer.ts) and the
// server's adapter (ovh.ts, which re-exports this) decide it identically.

/**
 * An OVH account lives in exactly one region and an application key signs only
 * for its own region (spike 2026-10-30). The US region (api.us.ovhcloud.com,
 * OVH US LLC) is left out on purpose: US anonymous carts have no standalone
 * DNS-zone product, and its zones sit on dnsNNN.ovh.us + nsNNN.ovh.us (ovh.us
 * itself, resolved 2026-12-14), which no row below matches.
 */
export const OVH_REGIONS = ["ca", "eu"] as const;
export type OvhRegion = (typeof OVH_REGIONS)[number];

/**
 * The OVH regions a zone's nameservers can belong to, the likelier first;
 * empty when they are not all OVH's. More than one means the nameservers
 * cannot tell, and the customer names their account's region.
 *
 * - all `.ovh.ca` → ["ca"] (oc.mrneon.online, observed live 2026-11-03).
 * - all `.ovh.net` → ["eu"].
 * - every nameserver `.ovh.net` or `.anycast.me`, at least one `.ovh.net` →
 *   ["eu"] (ovhcloud.com: ns104/dns104.ovh.net + ns200/dns200.anycast.me).
 * - all `.anycast.me` → ["eu", "ca"]. OVHcloud's "Modifying an OVHcloud
 *   domain name's DNS servers" guide, identical in its en-gb, en-ca, fr-ca and
 *   en-us editions (updated 2026-03-27), says only the DNS anycast option uses
 *   specific servers, ns200.anycast.me + dns200.anycast.me, assigned
 *   automatically when subscribed; OVHcloud Canada sells that option too
 *   (ovhcloud.com/en-ca/domains/options/dns-anycast, CAD 1.75/year/domain).
 *   https://github.com/ovh/docs/blob/develop/pages/web_cloud/domains/dns_server_edit/guide.en-ca.md
 *   Our own OVH Europe account's new zone was assigned ns200.anycast.me
 *   (2026-12-14), so Europe is listed first.
 * - anything else (a `.ovh.ca` + `.ovh.net` mix, any non-OVH nameserver) → [].
 *
 * TODO(T-6776): the spike read that older CA accounts may also sit on
 * .ovh.net; such a zone routes to EU and its consent fails at OVH's login,
 * landing on the guided steps.
 */
export function ovhRegionsForNameServers(nameServers: readonly string[]): OvhRegion[] {
  const names = nameServers.map((ns) => ns.trim().toLowerCase().replace(/\.$/, ""));
  if (names.length === 0) return [];
  if (names.every((ns) => ns.endsWith(".ovh.ca"))) return ["ca"];
  if (!names.every((ns) => ns.endsWith(".ovh.net") || ns.endsWith(".anycast.me"))) return [];
  return names.some((ns) => ns.endsWith(".ovh.net")) ? ["eu"] : ["eu", "ca"];
}
