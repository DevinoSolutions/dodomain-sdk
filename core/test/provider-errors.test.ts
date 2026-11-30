import assert from "node:assert/strict";
import { test } from "node:test";
import {
  mockFailureResponses,
  mockSecrets,
  providerFailureRunners,
} from "./provider-error-fixtures.ts";
import { resolveZoneId, CfDnsError } from "../src/cloudflare/dns.ts";
import { zPorkbunCallback } from "../src/porkbun.ts";
import { applyHostingerRecords } from "../src/hostinger.ts";

for (const provider of providerFailureRunners) {
  for (const fixture of mockFailureResponses) {
    test(`${provider.name} discards secret-bearing ${fixture.name} at the source`, async () => {
      const error = await provider.run(fixture.fetcher);
      const diagnostic = `${error.message} ${error.stack} ${JSON.stringify(error)}`;
      for (const secret of mockSecrets) assert.ok(!diagnostic.includes(secret), provider.name);
      assert.equal(error.cause, undefined);
      assert.match(error.message, /failed|response|JSON/i);
    });
  }
}

test("Cloudflare failures retain only ten safe integer codes, never upstream code strings or messages", async () => {
  await assert.rejects(
    () =>
      resolveZoneId(
        "mock-token",
        "customer.com",
        async () =>
          new Response(
            JSON.stringify({
              success: false,
              errors: [
                { code: "mock-code-PRIVATE" },
                { code: 1.2 },
                { code: null },
                ...Array.from({ length: 30 }, (_, i) => ({
                  code: 1000 + i,
                  message: "mock-access-PRIVATE",
                })),
              ],
            }),
            { status: 403 },
          ),
      ),
    (error) => {
      assert.ok(error instanceof CfDnsError);
      assert.equal(error.status, 403);
      assert.deepEqual(
        error.errorCodes,
        Array.from({ length: 10 }, (_, i) => 1000 + i),
      );
      assert.doesNotMatch(JSON.stringify(error), /PRIVATE/);
      return true;
    },
  );
});

test("Porkbun maps unknown upstream error codes to fixed copy before the web flow can report them", () => {
  const callback = zPorkbunCallback.parse({
    state: "s".repeat(32),
    status: "error",
    error: "secret_provider_echo",
  });
  assert.equal(callback.error, "unknown");
});

test("Hostinger also replaces unexpected exceptions outside its HTTP wrapper", async () => {
  const result = await applyHostingerRecords(
    {
      config: {
        get clientId(): string {
          throw new Error("mock-access-PRIVATE");
        },
        redirectUri: "https://app.example.com/callback",
      },
      code: "mock-code",
      verifier: "mock-verifier",
      domain: "customer.com",
      records: [{ type: "TXT", host: "@", value: "mock-proof" }],
      expiresAt: new Date(Date.now() + 60_000),
    },
    async () => {
      throw new Error("MOCK unexpected network call");
    },
  );
  assert.equal(result.ok, false);
  if (result.ok) throw new Error("MOCK failure unexpectedly succeeded");
  assert.equal(result.error.message, "Hostinger write failed");
  assert.doesNotMatch(result.error.stack ?? "", /mock-access-PRIVATE/);
});
