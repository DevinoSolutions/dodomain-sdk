// MOCK upstream failures shared by adapter tests and the real telemetry/wire
// builder tests. All fetches are injected; no provider is contacted.
import { exchangeCode } from "../src/cloudflare/oauth.ts";
import { resolveZoneId } from "../src/cloudflare/dns.ts";
import { applyDigitalOceanRecords } from "../src/digitalocean.ts";
import { applyDynadotRecords } from "../src/dynadot.ts";
import { applyHostingerRecords } from "../src/hostinger.ts";
import { applyNamecheapRecords } from "../src/namecheap.ts";
import { applyNetlifyRecords } from "../src/netlify.ts";
import { applyOvhRecords, requestOvhConsent } from "../src/ovh.ts";
import { applySpaceshipRecords } from "../src/spaceship.ts";
import { applyGandiRecords } from "../src/gandi.ts";
import { applyInfomaniakRecords } from "../src/infomaniak.ts";
import { applyIonosRecords } from "../src/ionos.ts";
import type { SessionRecord } from "../src/records.ts";
import { discover } from "../src/discovery.ts";

export const mockSecrets = [
  "mock-access-PRIVATE",
  "mock-refresh-PRIVATE",
  "mock-id-PRIVATE",
  "mock-client-PRIVATE",
  "mock-code-PRIVATE",
  "mock-verifier-PRIVATE",
  "mock-bearer-PRIVATE",
  "dd_sess_private",
  "dd_sl_private",
  "dd_sk_private",
  "whsec_private",
];
export const mockErrorBody = JSON.stringify({
  success: false,
  error: "invalid_grant",
  access_token: mockSecrets[0],
  refresh_token: mockSecrets[1],
  id_token: mockSecrets[2],
  client_secret: mockSecrets[3],
  code: mockSecrets[4],
  code_verifier: mockSecrets[5],
  error_description: `authorization: Bearer ${mockSecrets[6]} ${mockSecrets.slice(7).join(" ")}`,
  errors: [
    { code: 1001, message: mockSecrets.join(" ") },
    { code: mockSecrets[0], message: "private" },
  ],
});
export const mockFailureResponses: { name: string; fetcher: typeof fetch }[] = [
  { name: "HTTP JSON error", fetcher: async () => new Response(mockErrorBody, { status: 400 }) },
  {
    name: "HTTP free-text error",
    fetcher: async () => new Response(`Upstream rejected ${mockErrorBody}`, { status: 502 }),
  },
  {
    name: "malformed successful response",
    fetcher: async () => new Response(`Invalid JSON ${mockErrorBody}`, { status: 200 }),
  },
  {
    name: "transport exception",
    fetcher: async () => {
      throw new Error(mockErrorBody);
    },
  },
];

const input = () => ({
  config: {
    clientId: "mock-client",
    clientSecret: "mock-client-secret",
    redirectUri: "https://app.example.com/callback",
  },
  code: "mock-grant",
  verifier: "mock-verifier",
  domain: "customer.com",
  records: [{ type: "TXT", host: "@", value: "mock-proof" }] as SessionRecord[],
  expiresAt: new Date(Date.now() + 60_000),
});
async function failureOf(run: () => Promise<unknown>): Promise<Error> {
  try {
    await run();
  } catch (error) {
    if (error instanceof Error) return error;
    throw new Error("MOCK adapter threw a non-Error");
  }
  throw new Error("MOCK failure unexpectedly succeeded");
}
async function outcomeError(
  outcome: Promise<{ ok: true } | { ok: false; error: Error }>,
): Promise<Error> {
  const result = await outcome;
  if (result.ok) throw new Error("MOCK failure unexpectedly succeeded");
  return result.error;
}

export const providerFailureRunners: {
  name: string;
  run: (fetcher: typeof fetch) => Promise<Error>;
}[] = [
  {
    name: "Domain Connect discovery",
    run: (fetcher) =>
      failureOf(() =>
        discover("customer.example", {
          resolveTxt: async () => [["provider.example"]],
          fetchJson: async (url) => {
            const response = await fetcher(url);
            return { ok: response.ok, status: response.status, json: await response.json() };
          },
        }),
      ),
  },
  {
    name: "Cloudflare OAuth",
    run: (fetchImpl) =>
      failureOf(() =>
        exchangeCode({
          config: input().config,
          code: "mock-grant",
          codeVerifier: "mock-verifier",
          fetchImpl,
        }),
      ),
  },
  {
    name: "Cloudflare DNS",
    run: (fetcher) => failureOf(() => resolveZoneId("mock-access", "customer.com", fetcher)),
  },
  {
    name: "DigitalOcean",
    run: (fetcher) => outcomeError(applyDigitalOceanRecords(input(), fetcher)),
  },
  { name: "Dynadot", run: (fetcher) => outcomeError(applyDynadotRecords(input(), fetcher)) },
  { name: "Hostinger", run: (fetcher) => outcomeError(applyHostingerRecords(input(), fetcher)) },
  { name: "Netlify", run: (fetcher) => outcomeError(applyNetlifyRecords(input(), fetcher)) },
  { name: "Namecheap", run: (fetcher) => outcomeError(applyNamecheapRecords(input(), fetcher)) },
  {
    name: "OVH consent",
    run: (fetcher) =>
      failureOf(() =>
        requestOvhConsent(
          {
            region: "eu",
            application: { applicationKey: "mock-key", applicationSecret: "mock-secret" },
            zone: "customer.com",
            callbackUrl: "https://app.example.com/callback",
            state: "s".repeat(32),
          },
          fetcher,
        ),
      ),
  },
  {
    name: "OVH apply",
    run: (fetcher) =>
      outcomeError(
        applyOvhRecords(
          {
            ...input(),
            region: "eu",
            application: { applicationKey: "mock-key", applicationSecret: "mock-secret" },
            consumerKey: "mock-consumer",
            zone: "customer.com",
          },
          fetcher,
        ),
      ),
  },
  {
    name: "Spaceship",
    run: (fetcher) =>
      outcomeError(
        applySpaceshipRecords(
          { ...input(), credentials: { apiKey: "mock-key", apiSecret: "mock-secret" } },
          fetcher,
        ),
      ),
  },
  {
    name: "Gandi",
    run: (fetcher) =>
      outcomeError(
        applyGandiRecords({ ...input(), credentials: { token: "mock-gandi-token" } }, fetcher),
      ),
  },
  {
    name: "Infomaniak",
    run: (fetcher) =>
      outcomeError(
        applyInfomaniakRecords(
          { ...input(), credentials: { token: "mock-infomaniak-token" } },
          fetcher,
        ),
      ),
  },
  {
    name: "IONOS",
    run: (fetcher) =>
      outcomeError(
        applyIonosRecords(
          {
            ...input(),
            credentials: { key: "0123456789abcdef0123456789abcdef.mock-ionos-secret" },
          },
          fetcher,
        ),
      ),
  },
];
