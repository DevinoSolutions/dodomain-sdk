// Whether a domain can ACTUALLY be set up in one click, read off what the
// template-support probe found — the ONE verdict behind every surface that
// answers "is one-click available here?": the preflight headline and discovery
// row (@dodomain/ui/preflight, both the dashboard tool and the public
// provider-detector) and `oneClickAvailable` on POST /api/v1/domains/check.
//
// Why it needed a home: tier 2 means the provider SPEAKS Domain Connect, not
// that it serves DoDomain's templates. On 2026-10-14 GoDaddy answered 404 for
// all five of them (not onboarded then; it has served all five since
// 2026-10-30), yet a paying integrator was told "Tier 2 — one-click" in green
// for a GoDaddy domain, three rows above five "not onboarded" rows. IONOS is
// the standing example today: speaks Domain Connect, serves none. The tier is a
// routing fact; one-click is this verdict.
//
// The verdict also knows a third kind of one-click: a provider whose OWN API
// integration DoDomain built (Porkbun DNS Connect, Hostinger OAuth). Detection
// keeps those providers at tier 3 "guided", because the integration is a
// deployment setting rather than a fact about the zone, so whether it is
// enabled arrives as an explicit input (apps/web lib/own-api-one-click.ts
// decides it) and this file stays pure: no env, no provider names.
//
// One runtime import, the template registry, which itself has none beyond
// erased types — so the browser bundles that render the preflight can ship it.

import { COVERAGE_EXCLUDED_SERVICE_IDS } from "./domain-connect-templates.ts";
import type { Tier } from "./detect.ts";
import type { ConnectWriteTier } from "./record-capabilities.ts";
import type { TemplateProbeOutcome } from "./schemas.ts";

/**
 * How much of DoDomain's template set the provider was found to serve. A
 * `prepared` template (submitted nowhere yet, so served nowhere) and an `extra`
 * one (served by some providers, an optional addition) are left out
 * (`COVERAGE_EXCLUDED_SERVICE_IDS`), so a provider serving every core template
 * reads "all" whether or not it serves an extra.
 *
 *   "all"         — every template was probed and every one is served.
 *   "some"        — at least one template is served (the others answered 404
 *                   or were not probed): one-click exists for those setups only.
 *   "none"        — at least one template was probed and none is served: the
 *                   provider has not enabled DoDomain's one-click.
 *   "unconfirmed" — no template was probed at all (flag off, no discovery,
 *                   probe failed, not tier 2), so nothing may be claimed
 *                   either way.
 */
export type TemplateOneClickCoverage = "all" | "some" | "none" | "unconfirmed";

export function templateOneClickCoverage(
  templates: Record<string, TemplateProbeOutcome>,
): TemplateOneClickCoverage {
  const outcomes = Object.entries(templates)
    .filter(([serviceId]) => !COVERAGE_EXCLUDED_SERVICE_IDS.has(serviceId))
    .map(([, outcome]) => outcome);
  const probed = outcomes.filter((outcome) => outcome.probed);
  if (probed.length === 0) return "unconfirmed";
  const served = probed.filter((outcome) => outcome.probed && outcome.supported).length;
  if (served === 0) return "none";
  return served === outcomes.length ? "all" : "some";
}

/**
 * true ⇒ this domain's provider offers DoDomain's one-click for at least one
 * typical setup: tier 1 (Cloudflare OAuth writes every record type directly),
 * tier 2 where the provider serves at least one of our templates, or a
 * provider whose own one-click API integration is enabled in this deployment
 * (`ownApiOneClickEnabled`: Porkbun today, whatever its tier). Fails CLOSED:
 * an unprobed tier 2 is `false`, the same direction the connect flow's own
 * readiness probe takes, because `false` only ever means "plan for guided
 * setup", which always works.
 *
 * Provider-level only. A session also needs a plan that includes one-click
 * (`packages/plans` `oneClickConnect`, true on every plan today); a tier-2 setup needs its records to
 * fill one of the templates the provider serves; an own-API setup still has
 * that integration's record-level limits (Porkbun's 25-record cap and type
 * matrix, core porkbun.ts `porkbunOneClickBlocker`).
 */
export function oneClickAvailableFor(result: {
  tier: Tier;
  templates: Record<string, TemplateProbeOutcome>;
  /** The detected provider's OWN one-click API integration is enabled here.
   *  Required, so a caller cannot forget it and silently answer `false`. */
  ownApiOneClickEnabled: boolean;
}): boolean {
  if (result.ownApiOneClickEnabled) return true;
  return detectedOneClickMechanism(result.tier, result.templates) !== null;
}

/** A one-click connect mechanism: every `ConnectWriteTier` except `manual`. */
export type OneClickMechanism = Exclude<ConnectWriteTier, "manual">;

/**
 * WHICH one-click a domain gets, the same verdict as `oneClickAvailableFor`
 * spelled as the mechanism instead of a yes/no: `null` exactly when that
 * function answers `false`. POST /api/v1/domains/check publishes it as
 * `oneClickVia`, because `tier` is the detection route and says 3 "guided" for
 * every own-API provider (Hostinger, Porkbun, ...) that DoDomain nonetheless
 * connects in one click (prod 2026-12-17: a Hostinger domain answered
 * `tier: 3, method: "guided", oneClickAvailable: true`).
 *
 * The own-API integration wins, as in `oneClickAvailableFor` (IONOS detects at
 * tier 2, serves no template, and connects through its own API key); then tier
 * 1 is Cloudflare OAuth; then tier 2 with at least one served template is
 * Domain Connect.
 */
export function oneClickMechanismFor(result: {
  tier: Tier;
  templates: Record<string, TemplateProbeOutcome>;
  /** The detected provider's own one-click integration when it is enabled
   *  here, else `null`. Required for the same reason as `ownApiOneClickEnabled`. */
  ownApiMechanism: OneClickMechanism | null;
}): OneClickMechanism | null {
  return result.ownApiMechanism ?? detectedOneClickMechanism(result.tier, result.templates);
}

/** The one-click the detected tier alone gives, without an own-API integration. */
function detectedOneClickMechanism(
  tier: Tier,
  templates: Record<string, TemplateProbeOutcome>,
): OneClickMechanism | null {
  if (tier === 1) return "cloudflare_oauth";
  if (tier === 3) return null;
  const coverage = templateOneClickCoverage(templates);
  return coverage === "all" || coverage === "some" ? "domain_connect" : null;
}
