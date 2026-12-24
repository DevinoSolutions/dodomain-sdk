// AWS Signature Version 4 against AWS's own published test suite. Every
// vector below is copied VERBATIM (request.txt, header-canonical-request.txt,
// header-string-to-sign.txt, header-signature.txt) from
//   https://github.com/awslabs/aws-c-auth/tree/main/tests/aws-signing-test-suite/v4
// (commit cfde41cf579fda82a1c51df70650902b56bfc999, fetched 2026-12-15), the
// suite AWS Labs maintains for its SDK signers. Every case's context.json is
// the same: access key AKIDEXAMPLE, secret
// wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY, region us-east-1, service
// "service", timestamp 2015-08-30T12:36:00Z. If a vector is changed to make
// our signer pass, this file has stopped being a conformance test.
//
// The cases chosen are the ones whose shape the Route 53 connect uses (GET and
// POST, a query string sorted and encoded, signed extra headers with values to
// trim, a signed body hash). Path-normalization cases are left out on purpose:
// the signer refuses any path outside unreserved characters and `/`.
import assert from "node:assert/strict";
import { test } from "node:test";

import { amzDate, awsUriEncode, signSigV4, sigV4SigningKey } from "../src/route53-sigv4.ts";

const ACCESS_KEY_ID = "AKIDEXAMPLE";
const SECRET = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
const REGION = "us-east-1";
const SERVICE = "service";
const NOW = new Date("2015-08-30T12:36:00Z");

const VECTORS: ReadonlyArray<{
  name: string;
  signBody: boolean;
  request: string;
  canonicalRequest: string;
  stringToSign: string;
  signature: string;
}> = [
  {
    name: "get-vanilla",
    signBody: false,
    request: "GET / HTTP/1.1\nHost:example.amazonaws.com\n",
    canonicalRequest:
      "GET\n/\n\nhost:example.amazonaws.com\nx-amz-date:20150830T123600Z\n\nhost;x-amz-date\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    stringToSign:
      "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/service/aws4_request\nbb579772317eb040ac9ed261061d46c1f17a8133879d6129b6e1c25292927e63",
    signature: "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
  },
  {
    name: "get-vanilla-query-order-key-case",
    signBody: false,
    request: "GET /?Param2=value2&Param1=value1 HTTP/1.1\nHost:example.amazonaws.com\n",
    canonicalRequest:
      "GET\n/\nParam1=value1&Param2=value2\nhost:example.amazonaws.com\nx-amz-date:20150830T123600Z\n\nhost;x-amz-date\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    stringToSign:
      "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/service/aws4_request\n816cd5b414d056048ba4f7c5386d6e0533120fb1fcfa93762cf0fc39e2cf19e0",
    signature: "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500",
  },
  {
    name: "get-vanilla-query-unreserved",
    signBody: false,
    request:
      "GET /?-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz=-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz HTTP/1.1\nHost:example.amazonaws.com\n",
    canonicalRequest:
      "GET\n/\n-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz=-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz\nhost:example.amazonaws.com\nx-amz-date:20150830T123600Z\n\nhost;x-amz-date\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    stringToSign:
      "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/service/aws4_request\nc30d4703d9f799439be92736156d47ccfb2d879ddf56f5befa6d1d6aab979177",
    signature: "9c3e54bfcdf0b19771a7f523ee5669cdf59bc7cc0884027167c21bb143a40197",
  },
  {
    name: "get-vanilla-utf8-query",
    signBody: false,
    request: "GET /?ሴ=bar HTTP/1.1\nHost:example.amazonaws.com\n",
    canonicalRequest:
      "GET\n/\n%E1%88%B4=bar\nhost:example.amazonaws.com\nx-amz-date:20150830T123600Z\n\nhost;x-amz-date\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    stringToSign:
      "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/service/aws4_request\neb30c5bed55734080471a834cc727ae56beb50e5f39d1bff6d0d38cb192a7073",
    signature: "2cdec8eed098649ff3a119c94853b13c643bcf08f8b0a1d91e12c9027818dd04",
  },
  {
    name: "get-unreserved",
    signBody: false,
    request:
      "GET /-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz HTTP/1.1\nHost:example.amazonaws.com\n",
    canonicalRequest:
      "GET\n/-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz\n\nhost:example.amazonaws.com\nx-amz-date:20150830T123600Z\n\nhost;x-amz-date\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    stringToSign:
      "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/service/aws4_request\n6a968768eefaa713e2a6b16b589a8ea192661f098f37349f4e2c0082757446f9",
    signature: "07ef7494c76fa4850883e2b006601f940f8a34d404d0cfa977f52a65bbf5f24f",
  },
  {
    name: "get-header-value-trim",
    signBody: false,
    request:
      'GET / HTTP/1.1\nHost:example.amazonaws.com\nMy-Header1: value1\nMy-Header2: "a   b   c"\n',
    canonicalRequest:
      'GET\n/\n\nhost:example.amazonaws.com\nmy-header1:value1\nmy-header2:"a b c"\nx-amz-date:20150830T123600Z\n\nhost;my-header1;my-header2;x-amz-date\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    stringToSign:
      "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/service/aws4_request\na726db9b0df21c14f559d0a978e563112acb1b9e05476f0a6a1c7d68f28605c7",
    signature: "acc3ed3afb60bb290fc8d2dd0098b9911fcaa05412b367055dee359757a9c736",
  },
  {
    name: "post-vanilla",
    signBody: false,
    request: "POST / HTTP/1.1\nHost:example.amazonaws.com\n",
    canonicalRequest:
      "POST\n/\n\nhost:example.amazonaws.com\nx-amz-date:20150830T123600Z\n\nhost;x-amz-date\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    stringToSign:
      "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/service/aws4_request\n553f88c9e4d10fc9e109e2aeb65f030801b70c2f6468faca261d401ae622fc87",
    signature: "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b",
  },
  {
    name: "post-header-key-sort",
    signBody: false,
    request: "POST / HTTP/1.1\nHost:example.amazonaws.com\nMy-Header1:value1\n",
    canonicalRequest:
      "POST\n/\n\nhost:example.amazonaws.com\nmy-header1:value1\nx-amz-date:20150830T123600Z\n\nhost;my-header1;x-amz-date\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    stringToSign:
      "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/service/aws4_request\n9368318c2967cf6de74404b30c65a91e8f6253e0a8659d6d5319f1a812f87d65",
    signature: "c5410059b04c1ee005303aed430f6e6645f61f4dc9e1461ec8f8916fdf18852c",
  },
  {
    name: "post-x-www-form-urlencoded",
    signBody: true,
    request:
      "POST / HTTP/1.1\nContent-Type:application/x-www-form-urlencoded\nHost:example.amazonaws.com\nContent-Length:13\n\nParam1=value1",
    canonicalRequest:
      "POST\n/\n\ncontent-length:13\ncontent-type:application/x-www-form-urlencoded\nhost:example.amazonaws.com\nx-amz-content-sha256:9095672bbd1f56dfc5b65f3e153adc8731a4a654192329106275f4c7b24d0b6e\nx-amz-date:20150830T123600Z\n\ncontent-length;content-type;host;x-amz-content-sha256;x-amz-date\n9095672bbd1f56dfc5b65f3e153adc8731a4a654192329106275f4c7b24d0b6e",
    stringToSign:
      "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/service/aws4_request\nb1edd1d03544c25390e32085d55b57acc9a3961bb59415ff86c45c3d89d16cfb",
    signature: "d3875051da38690788ef43de4db0d8f280229d82040bfac253562e56c3f20e0b",
  },
];

/** The suite's request.txt: "<METHOD> <path> HTTP/1.1", "Name:value" headers,
 * a blank line, the body. */
function parseRequest(raw: string) {
  const [head, ...rest] = raw.split("\n\n");
  const [requestLine, ...headerLines] = head!.split("\n");
  const [method, target] = requestLine!.split(" ");
  const headers: Record<string, string> = {};
  let host = "";
  for (const line of headerLines) {
    if (line === "") continue;
    const colon = line.indexOf(":");
    const name = line.slice(0, colon);
    const value = line.slice(colon + 1);
    if (name.toLowerCase() === "host") host = value.trim();
    else headers[name] = value;
  }
  return {
    method: method!,
    url: new URL(`https://${host}${target}`),
    headers,
    body: rest.join("\n\n"),
  };
}

for (const vector of VECTORS) {
  test(`SigV4 matches AWS's test suite case ${vector.name}`, () => {
    const request = parseRequest(vector.request);
    const signed = signSigV4({
      ...request,
      accessKeyId: ACCESS_KEY_ID,
      secretAccessKey: SECRET,
      region: REGION,
      service: SERVICE,
      now: NOW,
      signContentSha256: vector.signBody,
    });
    assert.equal(signed.canonicalRequest, vector.canonicalRequest);
    assert.equal(signed.stringToSign, vector.stringToSign);
    assert.equal(signed.signature, vector.signature);
    const scope = "20150830/us-east-1/service/aws4_request";
    const signedHeaders = vector.canonicalRequest.split("\n").at(-2);
    assert.equal(
      signed.headers.authorization,
      `AWS4-HMAC-SHA256 Credential=${ACCESS_KEY_ID}/${scope}, SignedHeaders=${signedHeaders}, Signature=${vector.signature}`,
    );
    assert.equal(signed.headers["x-amz-date"], "20150830T123600Z");
  });
}

test("the signing key is the HMAC chain AWS documents, and the secret never appears in the output", () => {
  const key = sigV4SigningKey(SECRET, "20150830", REGION, SERVICE);
  assert.equal(key.length, 32);
  const signed = signSigV4({
    method: "GET",
    url: new URL("https://example.amazonaws.com/"),
    accessKeyId: ACCESS_KEY_ID,
    secretAccessKey: SECRET,
    region: REGION,
    service: SERVICE,
    now: NOW,
  });
  const everything = JSON.stringify(signed);
  assert.ok(!everything.includes(SECRET));
  assert.ok(!everything.includes(key.toString("hex")));
});

test("UriEncode keeps only unreserved characters and writes a space as %20 with upper-case hex", () => {
  assert.equal(awsUriEncode("-._~AZaz09"), "-._~AZaz09");
  assert.equal(awsUriEncode("a b"), "a%20b");
  assert.equal(awsUriEncode("!'()*"), "%21%27%28%29%2A");
  assert.equal(awsUriEncode("example.com."), "example.com.");
  assert.equal(amzDate(new Date("2026-12-15T01:02:03.456Z")), "20261215T010203Z");
});

test("a path outside unreserved characters and slashes is refused, never guessed", () => {
  assert.throws(() =>
    signSigV4({
      method: "GET",
      url: new URL("https://example.amazonaws.com/a%20b"),
      accessKeyId: ACCESS_KEY_ID,
      secretAccessKey: SECRET,
      region: REGION,
      service: SERVICE,
      now: NOW,
    }),
  );
});
