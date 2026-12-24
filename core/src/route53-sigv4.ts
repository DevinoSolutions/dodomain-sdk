// AWS Signature Version 4 (SigV4), built on node:crypto only. The steps are
// AWS's own, read on 2026-12-15 at
// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html
// ("Create a signed AWS API request"): canonical request, its SHA-256, the
// string to sign, the HMAC chain that derives the signing key, the signature,
// the Authorization header. test/route53-sigv4.test.ts holds this file to
// AWS's published SigV4 test suite (awslabs/aws-c-auth
// tests/aws-signing-test-suite/v4, copied verbatim).
//
// Why no AWS SDK: the repo has no AWS dependency, the Route 53 connect makes
// four kinds of request, and a hand-held signer of ~100 lines keeps the
// pasted secret inside one module the ban gate can read
// (scripts/check-route53-bans.sh), instead of inside a dependency tree that
// reads credentials from the environment, the filesystem and instance metadata
// on its own.
//
// The secret enters `signSigV4` as an argument, is used as the first HMAC
// key, and leaves only as a signature. This file never stores, logs or returns
// it, and only core route53.ts may import it.
import { createHash, createHmac } from "node:crypto";

export interface SigV4Request {
  method: string;
  /** The full request URL. Its host is signed as `host`; its query is signed
   * in canonical order. Only paths of unreserved characters and `/` are
   * accepted (see canonicalUri). */
  url: URL;
  /** Extra headers to sign and send (name → value), e.g. `content-type`. */
  headers?: Readonly<Record<string, string>>;
  /** The request body, signed by its SHA-256 (the empty string for none). */
  body?: string;
  accessKeyId: string;
  secretAccessKey: string;
  region: string;
  service: string;
  /** The signing time (`x-amz-date`). */
  now: Date;
  /** Also sign and send `x-amz-content-sha256` (Amazon S3 needs it; the
   * test suite's `sign_body: true` cases use it). Route 53 does not. */
  signContentSha256?: boolean;
}

export interface SigV4Signed {
  /** The headers to send: every extra header, `x-amz-date`, the optional
   * `x-amz-content-sha256`, and `authorization`. `host` is left to the HTTP
   * client, which sends the URL's host. */
  headers: Record<string, string>;
  canonicalRequest: string;
  stringToSign: string;
  signature: string;
}

const sha256Hex = (data: string) => createHash("sha256").update(data, "utf8").digest("hex");
const hmac = (key: string | Buffer, data: string) =>
  createHmac("sha256", key).update(data, "utf8").digest();

/** UriEncode() as the AWS page defines it: every byte but A-Z a-z 0-9 - . _ ~
 * as %XX with upper-case hex; a space is %20, never `+`. */
export function awsUriEncode(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

/** YYYYMMDD'T'HHMMSS'Z' in UTC. */
export function amzDate(now: Date): string {
  return now
    .toISOString()
    .replace(/[-:]/g, "")
    .replace(/\.\d{3}/, "");
}

/** The URI-encoded absolute path. AWS encodes each path segment (twice for
 * services other than Amazon S3); for a path made only of unreserved
 * characters and `/`, every one of those encodings is the path itself, so
 * this signer accepts only such paths and refuses anything else rather than
 * guess. Every Route 53 path DoDomain sends is of that form (hosted zone and
 * change ids are upper-case letters and digits). */
function canonicalUri(url: URL): string {
  const path = url.pathname || "/";
  if (!/^\/[A-Za-z0-9\-._~/]*$/.test(path)) throw new Error("SigV4: unsupported path characters");
  return path;
}

/** Each name and value URI-encoded on its own, sorted by encoded name (then
 * value), joined with `&`; the empty string when there is no query. */
function canonicalQuery(url: URL): string {
  const pairs = [...url.searchParams.entries()].map(
    ([name, value]) => [awsUriEncode(name), awsUriEncode(value)] as const,
  );
  pairs.sort(([an, av], [bn, bv]) => (an < bn ? -1 : an > bn ? 1 : av < bv ? -1 : av > bv ? 1 : 0));
  return pairs.map(([name, value]) => `${name}=${value}`).join("&");
}

/** Lower-case name, value trimmed with inner runs of spaces collapsed. */
function canonicalHeaderValue(value: string): string {
  return value.trim().replace(/ +/g, " ");
}

/** The SigV4 signing key: HMAC("AWS4"+secret, date) → region → service →
 * "aws4_request". */
export function sigV4SigningKey(
  secretAccessKey: string,
  date: string,
  region: string,
  service: string,
): Buffer {
  const kDate = hmac(`AWS4${secretAccessKey}`, date);
  const kRegion = hmac(kDate, region);
  const kService = hmac(kRegion, service);
  return hmac(kService, "aws4_request");
}

/** Sign one request with SigV4 (AWS4-HMAC-SHA256) in the Authorization header. */
export function signSigV4(request: SigV4Request): SigV4Signed {
  const timestamp = amzDate(request.now);
  const date = timestamp.slice(0, 8);
  const body = request.body ?? "";
  const payloadHash = sha256Hex(body);

  const toSend: Record<string, string> = {};
  for (const [name, value] of Object.entries(request.headers ?? {}))
    toSend[name.toLowerCase()] = value;
  toSend["x-amz-date"] = timestamp;
  if (request.signContentSha256) toSend["x-amz-content-sha256"] = payloadHash;

  const signed = new Map<string, string>();
  signed.set("host", request.url.host);
  for (const [name, value] of Object.entries(toSend)) {
    if (name === "host" || name === "authorization")
      throw new Error(`SigV4: the ${name} header is set by the signer`);
    signed.set(name, canonicalHeaderValue(value));
  }
  const names = [...signed.keys()].sort();
  const canonicalHeaders = names.map((name) => `${name}:${signed.get(name)}\n`).join("");
  const signedHeaders = names.join(";");

  const canonicalRequest = [
    request.method.toUpperCase(),
    canonicalUri(request.url),
    canonicalQuery(request.url),
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join("\n");
  const scope = `${date}/${request.region}/${request.service}/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", timestamp, scope, sha256Hex(canonicalRequest)].join(
    "\n",
  );
  const signature = createHmac(
    "sha256",
    sigV4SigningKey(request.secretAccessKey, date, request.region, request.service),
  )
    .update(stringToSign, "utf8")
    .digest("hex");

  return {
    headers: {
      ...toSend,
      authorization: `AWS4-HMAC-SHA256 Credential=${request.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
    },
    canonicalRequest,
    stringToSign,
    signature,
  };
}
