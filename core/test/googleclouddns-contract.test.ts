// Google Cloud DNS CONTRACT test, core half. This file drives OUR client (the
// key reader, the JWT signer, the readers and builders, and
// applyGoogleCloudDnsRecords) against documents Google and the IETF publish,
// as opposed to googleclouddns.test.ts, whose stateful MOCK was written by us.
// Every DOC_ / RFC_ constant below is copied VERBATIM from, read 2026-12-15:
//   https://developers.google.com/identity/protocols/oauth2/service-account
//     (JWT header, claim set, token request and token response examples; the
//     "JWT error codes" table; "Addendum": kid = the key file's private_key_id,
//     iss = its client_email)
//   https://docs.cloud.google.com/dns/docs/reference/rest/v1/managedZones
//   https://docs.cloud.google.com/dns/docs/reference/rest/v1/resourceRecordSets
//   https://docs.cloud.google.com/dns/docs/reference/rest/v1/changes
//   https://docs.cloud.google.com/dns/docs/reference/rest/v1/changes/create
//   https://www.rfc-editor.org/rfc/rfc7515 Appendix A.2 (the RS256 example)
// If a fixture is changed to make our code pass, the test has stopped being a
// contract test.
//
// What the documents do NOT settle, and this file therefore does not claim:
//   - Google's printed JWT examples cannot be re-signed: their private key is
//     not published. The signer is held to RFC 7515 A.2 instead (RS256 is
//     deterministic, so the exact signature must come out), and the assertion
//     to Google's header and claim-set examples field by field;
//   - the Cloud DNS reference prints field tables, not example bodies, for
//     managedZones.list, resourceRecordSets.list and changes.create. The
//     shapes below are built from those tables and named as such;
//   - the API error body: the module reads `error.status` (the Google API
//     error model) or the token endpoint's `error` code, and falls back to the
//     HTTP status.
//
// Everything here is a MOCK: no request leaves the process.
import assert from "node:assert/strict";
import { createPrivateKey, createPublicKey, verify } from "node:crypto";
import { test } from "node:test";

import {
  GOOGLE_CLOUD_DNS_API_ORIGIN,
  GOOGLE_CLOUD_DNS_SCOPE,
  GOOGLE_JWT_GRANT_TYPE,
  GOOGLE_TOKEN_URL,
  applyGoogleCloudDnsRecords,
  googleCloudDnsStageFor,
  googleJwtAssertion,
  googleTokenRequestBody,
  readGoogleAccessToken,
  readGoogleCloudDnsChangeStatus,
  readGoogleCloudDnsManagedZones,
  readGoogleCloudDnsRecordSetPage,
  readGoogleErrorCode,
  readGoogleServiceAccountKey,
  rs256Signature,
} from "../src/googleclouddns.ts";

// ── RFC 7515 Appendix A.2 (line breaks inside values removed, as the RFC says) ──
const RFC_A2_JWK = {
  kty: "RSA",
  n: "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ",
  e: "AQAB",
  d: "Eq5xpGnNCivDflJsRQBXHx1hdR1k6Ulwe2JZD50LpXyWPEAeP88vLNO97IjlA7_GQ5sLKMgvfTeXZx9SE-7YwVol2NXOoAJe46sui395IW_GO-pWJ1O0BkTGoVEn2bKVRUCgu-GjBVaYLU6f3l9kJfFNS3E0QbVdxzubSu3Mkqzjkn439X0M_V51gfpRLI9JYanrC4D4qAdGcopV_0ZHHzQlBjudU2QvXt4ehNYTCBr6XCLQUShb1juUO1ZdiYoFaFQT5Tw8bGUl_x_jTj3ccPDVZFD9pIuhLhBOneufuBiB4cS98l2SR_RQyGWSeWjnczT0QU91p1DhOVRuOopznQ",
  p: "4BzEEOtIpmVdVEZNCqS7baC4crd0pqnRH_5IB3jw3bcxGn6QLvnEtfdUdiYrqBdss1l58BQ3KhooKeQTa9AB0Hw_Py5PJdTJNPY8cQn7ouZ2KKDcmnPGBY5t7yLc1QlQ5xHdwW1VhvKn-nXqhJTBgIPgtldC-KDV5z-y2XDwGUc",
  q: "uQPEfgmVtjL0Uyyx88GZFF1fOunH3-7cepKmtH4pxhtCoHqpWmT8YAmZxaewHgHAjLYsp1ZSe7zFYHj7C6ul7TjeLQeZD_YwD66t62wDmpe_HlB-TnBA-njbglfIsRLtXlnDzQkv5dTltRJ11BKBBypeeF6689rjcJIDEz9RWdc",
  dp: "BwKfV3Akq5_MFZDFZCnW-wzl-CCo83WoZvnLQwCTeDv8uzluRSnm71I3QCLdhrqE2e9YkxvuxdBfpT_PI7Yz-FOKnu1R6HsJeDCjn12Sk3vmAktV2zb34MCdy7cpdTh_YVr7tss2u6vneTwrA86rZtu5Mbr1C1XsmvkxHQAdYo0",
  dq: "h_96-mK1R_7glhsum81dZxjTnYynPbZpHziZjeeHcXYsXaaMwkOlODsWa7I9xXDoRwbKgB719rrmI2oKr6N3Do9U0ajaHF-NKJnwgjMd2w9cjz3_-kyNlxAr2v4IKhGNpmM5iIgOS1VZnOZ68m6_pbLBSp3nssTdlqvd0tIiTHU",
  qi: "IYd7DHOhrWvxkwPQsRM2tOgrjbcrfvtQJipd-DlcxyVuuM9sQLdgjVk2oy26F0EmpScGLq2MowX7fhd_QJQ3ydy5cY7YIBi87w93IKLEdfnbJtoOPLUW0ITrJReOgo1cq9SbsxYawBgfp_gh6A5603k2-ZQwVK0JKSHuLFkuQ3U",
};
const RFC_A2_PROTECTED_HEADER = "eyJhbGciOiJSUzI1NiJ9";
const RFC_A2_PAYLOAD =
  "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";
const RFC_A2_SIGNATURE =
  "cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw";

// ── Google's service-account guide ─────────────────────────────────────────
const DOC_HEADER_JSON = `{"alg":"RS256","typ":"JWT", "kid":"370ab79b4513eb9bad7c9bd16a95cb76b5b2a56a"}`;
const DOC_HEADER_BASE64URL =
  "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsICJraWQiOiIzNzBhYjc5YjQ1MTNlYjliYWQ3YzliZDE2YTk1Y2I3NmI1YjJhNTZhIn0=";
const DOC_CLAIM_SET = {
  iss: "761326798069-r5mljlln1rd4lrbhg75efgigp36m78j5@developer.gserviceaccount.com",
  scope: "https://www.googleapis.com/auth/devstorage.read_only",
  aud: "https://oauth2.googleapis.com/token",
  exp: 1328554385,
  iat: 1328550785,
};
const DOC_TOKEN_REQUEST_LINE = "POST /token HTTP/1.1";
const DOC_TOKEN_REQUEST_HOST = "Host: oauth2.googleapis.com";
const DOC_TOKEN_REQUEST_CONTENT_TYPE = "Content-Type: application/x-www-form-urlencoded";
const DOC_TOKEN_REQUEST_BODY_PREFIX =
  "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=";
// The guide prints this response with a comma missing after "scope"; the
// fields and values are copied as printed, the comma restored.
const DOC_TOKEN_RESPONSE = {
  access_token: "1/8xbJqaOZXSUZbHLl5EOtu1pxz3fmmetKx9W8CV4t79M",
  scope: "https://www.googleapis.com/auth/prediction",
  token_type: "Bearer",
  expires_in: 3600,
};
/** The "JWT error codes" table's `error` column, every row that names the key. */
const DOC_JWT_ERROR_CODES = ["unauthorized_client", "invalid_grant", "disabled_client"];

// ── Cloud DNS v1 reference field tables (no example bodies are printed) ────
/** managedZones: name, dnsName, nameServers[] ("Delegate your managedZone to
 * these virtual name servers"), visibility ("public" | "private"). */
const DOC_SHAPED_MANAGED_ZONES = {
  managedZones: [
    {
      kind: "dns#managedZone",
      name: "example-zone",
      dnsName: "example.com.",
      nameServers: [
        "ns-cloud-a1.googledomains.com.",
        "ns-cloud-a2.googledomains.com.",
        "ns-cloud-a3.googledomains.com.",
        "ns-cloud-a4.googledomains.com.",
      ],
      visibility: "public",
      creationTime: "2026-01-01T00:00:00.000Z",
      id: "1234567890",
    },
    {
      kind: "dns#managedZone",
      name: "example-internal",
      dnsName: "example.com.",
      visibility: "private",
    },
  ],
};
/** ResourceRecordSet: name ("For example, www.example.com."), type, ttl, rrdatas[]. */
const DOC_SHAPED_RRSETS = {
  rrsets: [
    {
      kind: "dns#resourceRecordSet",
      name: "www.example.com.",
      type: "TXT",
      ttl: 300,
      rrdatas: ['"v=spf1 include:_spf.example.net ~all"'],
    },
    {
      kind: "dns#resourceRecordSet",
      name: "geo.example.com.",
      type: "A",
      ttl: 300,
      routingPolicy: { geo: { items: [] } },
    },
  ],
};
/** Change: additions[], deletions[], startTime, id, status (pending | done), isServing, kind. */
const DOC_SHAPED_CHANGE = {
  additions: [],
  deletions: [],
  startTime: "2026-12-15T00:00:00.000Z",
  id: "7",
  status: "pending",
  isServing: false,
  kind: "dns#change",
};

const fromBase64url = (s: string) =>
  Buffer.from(s.replace(/=+$/, "").replace(/-/g, "+").replace(/_/g, "/"), "base64").toString(
    "utf8",
  );

/** A key file in the documented format, holding the RFC 7515 A.2 key. */
function rfcKeyFile(overrides: Record<string, unknown> = {}): string {
  const privateKey = createPrivateKey({ key: RFC_A2_JWK, format: "jwk" });
  return JSON.stringify({
    type: "service_account",
    project_id: "dodomain-contract",
    private_key_id: "370ab79b4513eb9bad7c9bd16a95cb76b5b2a56a",
    private_key: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    client_email: DOC_CLAIM_SET.iss,
    client_id: "123456789012345678901",
    auth_uri: "https://accounts.google.com/o/oauth2/auth",
    token_uri: "https://oauth2.googleapis.com/token",
    ...overrides,
  });
}

test("the RS256 signer reproduces RFC 7515 A.2's signature byte for byte", () => {
  const key = createPrivateKey({ key: RFC_A2_JWK, format: "jwk" });
  assert.equal(
    rs256Signature(`${RFC_A2_PROTECTED_HEADER}.${RFC_A2_PAYLOAD}`, key),
    RFC_A2_SIGNATURE,
  );
});

test("the key reader takes the documented key-file fields and ignores token_uri", () => {
  const key = readGoogleServiceAccountKey(
    rfcKeyFile({ token_uri: "https://attacker.invalid/token" }),
  );
  assert.equal(key.projectId, "dodomain-contract");
  assert.equal(key.clientEmail, DOC_CLAIM_SET.iss);
  assert.equal(key.privateKeyId, "370ab79b4513eb9bad7c9bd16a95cb76b5b2a56a");
  assert.equal(key.privateKey.asymmetricKeyType, "rsa");
});

test("the assertion's header is the guide's header, kid from private_key_id", () => {
  const key = readGoogleServiceAccountKey(rfcKeyFile());
  const [header] = googleJwtAssertion(key, DOC_CLAIM_SET.iat).split(".");
  assert.deepEqual(JSON.parse(fromBase64url(header!)), JSON.parse(DOC_HEADER_JSON));
  assert.deepEqual(JSON.parse(fromBase64url(DOC_HEADER_BASE64URL)), JSON.parse(DOC_HEADER_JSON));
});

test("the assertion's claim set has exactly the guide's required claims, aud the token URL, exp within the hour", () => {
  const key = readGoogleServiceAccountKey(rfcKeyFile());
  const [, payload] = googleJwtAssertion(key, DOC_CLAIM_SET.iat).split(".");
  const claims = JSON.parse(fromBase64url(payload!)) as Record<string, unknown>;
  assert.deepEqual(Object.keys(claims).sort(), Object.keys(DOC_CLAIM_SET).sort());
  assert.equal(claims.iss, DOC_CLAIM_SET.iss);
  assert.equal(claims.aud, DOC_CLAIM_SET.aud);
  assert.equal(claims.aud, GOOGLE_TOKEN_URL);
  assert.equal(claims.iat, DOC_CLAIM_SET.iat);
  assert.equal(claims.scope, GOOGLE_CLOUD_DNS_SCOPE);
  const lifetime = (claims.exp as number) - (claims.iat as number);
  assert.ok(lifetime > 0 && lifetime <= DOC_CLAIM_SET.exp - DOC_CLAIM_SET.iat);
});

test("the assertion verifies with the key's public half (RSASSA-PKCS1-v1_5 SHA-256)", () => {
  const key = readGoogleServiceAccountKey(rfcKeyFile());
  const [header, payload, signature] = googleJwtAssertion(key, DOC_CLAIM_SET.iat).split(".");
  const ok = verify(
    "sha256",
    Buffer.from(`${header}.${payload}`, "ascii"),
    createPublicKey(key.privateKey),
    Buffer.from(signature!.replace(/-/g, "+").replace(/_/g, "/"), "base64"),
  );
  assert.equal(ok, true);
});

test("the token request is the guide's raw dump: POST /token on oauth2.googleapis.com, form-encoded", async () => {
  const seen: { url: string; init: RequestInit }[] = [];
  const fetcher = (async (url: string, init: RequestInit) => {
    seen.push({ url, init });
    return new Response("{}", { status: 400 });
  }) as typeof fetch;
  await applyGoogleCloudDnsRecords(
    {
      key: rfcKeyFile({ token_uri: "https://attacker.invalid/token" }),
      domain: "example.com",
      records: [{ type: "TXT", host: "_dd", value: "token" }],
      expiresAt: new Date(Date.now() + 60_000),
      liveZone: { zone: "example.com", nameServers: ["ns-cloud-a1.googledomains.com"] },
    },
    { fetch: fetcher },
  );
  const url = new URL(seen[0]!.url);
  assert.equal(`${seen[0]!.init.method} ${url.pathname} HTTP/1.1`, DOC_TOKEN_REQUEST_LINE);
  assert.equal(`Host: ${url.host}`, DOC_TOKEN_REQUEST_HOST);
  const headers = seen[0]!.init.headers as Record<string, string>;
  assert.equal(`Content-Type: ${headers["content-type"]}`, DOC_TOKEN_REQUEST_CONTENT_TYPE);
  const body = typeof seen[0]!.init.body === "string" ? seen[0]!.init.body : "";
  assert.ok(body.startsWith(DOC_TOKEN_REQUEST_BODY_PREFIX));
  assert.equal(new URLSearchParams(body).get("grant_type"), GOOGLE_JWT_GRANT_TYPE);
  assert.equal(seen.length, 1);
});

test("the token request body round-trips the grant type and the assertion", () => {
  const params = new URLSearchParams(googleTokenRequestBody("a.b.c"));
  assert.equal(params.get("grant_type"), GOOGLE_JWT_GRANT_TYPE);
  assert.equal(params.get("assertion"), "a.b.c");
});

test("the guide's token response yields its access token", () => {
  assert.equal(readGoogleAccessToken(DOC_TOKEN_RESPONSE), DOC_TOKEN_RESPONSE.access_token);
});

test("every JWT error code the guide lists for a bad key maps to credentials", () => {
  for (const code of DOC_JWT_ERROR_CODES) {
    assert.equal(readGoogleErrorCode(JSON.stringify({ error: code })), code);
    assert.equal(googleCloudDnsStageFor(400, code, "read"), "credentials");
  }
});

test("a managedZones page built from the field table reads public and private zones apart", () => {
  const { zones, nextPageToken } = readGoogleCloudDnsManagedZones(DOC_SHAPED_MANAGED_ZONES);
  assert.equal(nextPageToken, null);
  assert.deepEqual(
    zones.map((z) => [z.name, z.dnsName, z.public, z.nameServers.length]),
    [
      ["example-zone", "example.com", true, 4],
      ["example-internal", "example.com", false, 0],
    ],
  );
});

test("an rrsets page built from the field table keeps simple sets and flags a routingPolicy set", () => {
  const www = readGoogleCloudDnsRecordSetPage(DOC_SHAPED_RRSETS, "www.example.com");
  assert.equal(www.sets.length, 1);
  assert.equal(www.sets[0]!.simple, true);
  const geo = readGoogleCloudDnsRecordSetPage(DOC_SHAPED_RRSETS, "geo.example.com");
  assert.equal(geo.sets[0]!.simple, false);
});

test("a Change built from the field table reads its id and status", () => {
  assert.deepEqual(readGoogleCloudDnsChangeStatus(DOC_SHAPED_CHANGE), {
    id: "7",
    status: "pending",
  });
  assert.deepEqual(readGoogleCloudDnsChangeStatus({ ...DOC_SHAPED_CHANGE, status: "done" }), {
    id: "7",
    status: "done",
  });
});

test("the API host is Cloud DNS's own and the scope is the narrowest documented one", () => {
  assert.equal(GOOGLE_CLOUD_DNS_API_ORIGIN, "https://dns.googleapis.com");
  assert.equal(GOOGLE_CLOUD_DNS_SCOPE, "https://www.googleapis.com/auth/ndev.clouddns.readwrite");
});
