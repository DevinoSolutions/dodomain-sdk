// MOCK of the Amazon Route 53 API (2013-04-01) for the core tests. No request
// leaves the process. Response bodies follow the API Reference's own example
// documents (element names, nesting, namespace); the error body follows AWS's
// REST-XML error shape (`<ErrorResponse><Error><Code>`), which no Route 53 API
// Reference page prints, so the module is held only to reading `<Code>`.
//
// It is STATEFUL: ChangeResourceRecordSets applies a batch all or nothing,
// refusing a CREATE of a set that exists and a DELETE that does not match the
// set exactly (API Reference, ChangeResourceRecordSets), so the tests can see
// what a write did to the zone. Every request's SigV4 signature is recomputed
// with the mock secret; a request whose URL, headers or body differ from what
// was signed is refused with SignatureDoesNotMatch, as AWS would.
import assert from "node:assert/strict";

import { parseRoute53Xml, ROUTE53_XMLNS, type XmlElement } from "../src/route53.ts";
import { signSigV4 } from "../src/route53-sigv4.ts";

/** MOCK credentials in IAM's documented shape. Never a real key. */
export const MOCK_ACCESS_KEY_ID = "AKIAMOCKTESTONLY0001";
export const MOCK_SECRET_ACCESS_KEY = "mock/secret+key+for+tests+only+000000000";
export const MOCK_CREDENTIALS = {
  accessKeyId: MOCK_ACCESS_KEY_ID,
  secretAccessKey: MOCK_SECRET_ACCESS_KEY,
};

/** The API Reference's GetHostedZone example delegation set. */
export const DOC_NAME_SERVERS = [
  "ns-2048.awsdns-64.com",
  "ns-2049.awsdns-65.net",
  "ns-2050.awsdns-66.org",
  "ns-2051.awsdns-67.co.uk",
];

export interface MockZone {
  id: string;
  /** As Route 53 stores it: fully qualified, trailing dot. */
  name: string;
  privateZone: boolean;
  nameServers: string[];
}

export interface MockSet {
  /** As Route 53 returns it: fully qualified, trailing dot. */
  name: string;
  type: string;
  ttl?: number;
  values: string[];
  /** Extra child elements of a non-simple set (alias, weighted, ...), raw XML. */
  extraXml?: string;
}

export interface MockCall {
  method: string;
  url: URL;
  headers: Record<string, string>;
  body: string;
}

const reversed = (name: string) => name.replace(/\.$/, "").split(".").reverse().join(".");

function xmlEscape(value: string): string {
  return value.replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" })[c]!);
}

export function errorXml(code: string, message: string): string {
  return `<?xml version="1.0"?>\n<ErrorResponse xmlns="${ROUTE53_XMLNS}"><Error><Type>Sender</Type><Code>${code}</Code><Message>${message}</Message></Error><RequestId>mock-request</RequestId></ErrorResponse>`;
}

export function invalidChangeBatchXml(message: string): string {
  return `<?xml version="1.0"?>\n<InvalidChangeBatch xmlns="${ROUTE53_XMLNS}"><Messages><Message>${message}</Message></Messages><RequestId>mock-request</RequestId></InvalidChangeBatch>`;
}

const xmlReply = (status: number, body: string) =>
  new Response(body, { status, headers: { "content-type": "text/xml" } });

function setXml(set: MockSet): string {
  return `
      <ResourceRecordSet>
         <Name>${xmlEscape(set.name)}</Name>
         <Type>${set.type}</Type>${set.extraXml ?? ""}${
           set.ttl === undefined
             ? ""
             : `
         <TTL>${set.ttl}</TTL>`
         }${
           set.values.length === 0
             ? ""
             : `
         <ResourceRecords>${set.values
           .map(
             (value) => `
            <ResourceRecord>
               <Value>${xmlEscape(value)}</Value>
            </ResourceRecord>`,
           )
           .join("")}
         </ResourceRecords>`
         }
      </ResourceRecordSet>`;
}

const sameSet = (a: MockSet, b: MockSet) =>
  a.name.toLowerCase() === b.name.toLowerCase() && a.type === b.type;

function readChangeSet(el: XmlElement): MockSet {
  const names = el.children.map((child) => child.name);
  // The element order of the API Reference's "Basic Syntax" example.
  assert.deepEqual(names, ["Name", "Type", "TTL", "ResourceRecords"]);
  const [name, type, ttl, records] = el.children;
  const values = records!.children.map((rr) => {
    assert.equal(rr.name, "ResourceRecord");
    assert.equal(rr.children.length, 1);
    assert.equal(rr.children[0]!.name, "Value");
    return rr.children[0]!.text;
  });
  return {
    name: name!.text.endsWith(".") ? name!.text : `${name!.text}.`,
    type: type!.text,
    ttl: Number(ttl!.text),
    values,
  };
}

export function mockRoute53(
  options: {
    zones?: MockZone[];
    sets?: Record<string, MockSet[]>;
    /** GetChange answers PENDING this many times before INSYNC. */
    pendingPolls?: number;
    override?: (call: MockCall, n: number) => Response | undefined;
  } = {},
) {
  const zones = options.zones ?? [
    {
      id: "Z1PA6795UKMFR9",
      name: "example.com.",
      privateZone: false,
      nameServers: DOC_NAME_SERVERS,
    },
  ];
  const state: Record<string, MockSet[]> = {};
  for (const zone of zones) state[zone.id] = [...(options.sets?.[zone.id] ?? [])];
  const calls: MockCall[] = [];
  let polls = 0;
  let changeSeq = 0;

  const fetcher = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : input.toString());
    const method = init?.method ?? "GET";
    const headers = { ...(init?.headers as Record<string, string>) };
    const body = typeof init?.body === "string" ? init.body : "";
    const call: MockCall = { method, url, headers, body };
    calls.push(call);
    const overridden = options.override?.(call, calls.length);
    if (overridden) return overridden;

    assert.equal(url.origin, "https://route53.amazonaws.com");
    const auth = headers.authorization ?? "";
    const credential = /Credential=([^/]+)\//.exec(auth)?.[1];
    if (credential !== MOCK_ACCESS_KEY_ID)
      return xmlReply(
        403,
        errorXml("InvalidClientTokenId", "The security token included in the request is invalid."),
      );
    const date = headers["x-amz-date"]!;
    const now = new Date(
      `${date.slice(0, 4)}-${date.slice(4, 6)}-${date.slice(6, 8)}T${date.slice(9, 11)}:${date.slice(11, 13)}:${date.slice(13, 15)}Z`,
    );
    const resigned = signSigV4({
      method,
      url,
      headers: headers["content-type"] ? { "content-type": headers["content-type"] } : {},
      body,
      ...MOCK_CREDENTIALS,
      region: "us-east-1",
      service: "route53",
      now,
    });
    if (resigned.headers.authorization !== auth)
      return xmlReply(
        403,
        errorXml("SignatureDoesNotMatch", "The request signature we calculated does not match."),
      );

    const path = url.pathname;
    if (method === "GET" && path === "/2013-04-01/hostedzonesbyname") {
      const start = reversed(url.searchParams.get("dnsname") ?? "");
      const max = Number(url.searchParams.get("maxitems") ?? "100");
      const sorted = [...zones]
        .sort((a, b) => (reversed(a.name) < reversed(b.name) ? -1 : 1))
        .filter((zone) => reversed(zone.name) >= start);
      const page = sorted.slice(0, max);
      return xmlReply(
        200,
        `<?xml version="1.0" encoding="UTF-8"?>
<ListHostedZonesByNameResponse xmlns="${ROUTE53_XMLNS}">
   <HostedZones>${page
     .map(
       (zone) => `
      <HostedZone>
         <Id>/hostedzone/${zone.id}</Id>
         <Name>${zone.name}</Name>
         <CallerReference>MyUniqueIdentifier1</CallerReference>
         <Config>
            <Comment>This is my first hosted zone.</Comment>
            <PrivateZone>${zone.privateZone}</PrivateZone>
         </Config>
         <ResourceRecordSetCount>42</ResourceRecordSetCount>
      </HostedZone>`,
     )
     .join("")}
   </HostedZones>
   <IsTruncated>${sorted.length > max}</IsTruncated>
   <MaxItems>${max}</MaxItems>
</ListHostedZonesByNameResponse>`,
      );
    }
    const zoneMatch = /^\/2013-04-01\/hostedzone\/([A-Z0-9]+)(\/rrset\/?)?$/.exec(path);
    const zone = zoneMatch ? zones.find((candidate) => candidate.id === zoneMatch[1]) : undefined;
    if (zoneMatch && !zone)
      return xmlReply(404, errorXml("NoSuchHostedZone", "No hosted zone found with ID"));
    if (zone && method === "GET" && !zoneMatch![2]) {
      return xmlReply(
        200,
        `<?xml version="1.0" encoding="UTF-8"?>
<GetHostedZoneResponse xmlns="${ROUTE53_XMLNS}">
   <HostedZone>
      <Id>/hostedzone/${zone.id}</Id>
      <Name>${zone.name}</Name>
      <CallerReference>2017-03-01T11:22:14Z</CallerReference>
      <Config>
         <Comment>This is my first hosted zone.</Comment>
         <PrivateZone>${zone.privateZone}</PrivateZone>
      </Config>
      <ResourceRecordSetCount>17</ResourceRecordSetCount>
   </HostedZone>${
     zone.privateZone
       ? `
   <VPCs>
      <VPC>
         <VPCRegion>us-east-2</VPCRegion>
         <VPCId>vpc-1a2b3c4d</VPCId>
      </VPC>
   </VPCs>`
       : `
   <DelegationSet>
      <NameServers>${zone.nameServers
        .map(
          (ns) => `
         <NameServer>${ns}</NameServer>`,
        )
        .join("")}
      </NameServers>
   </DelegationSet>`
   }
</GetHostedZoneResponse>`,
      );
    }
    if (zone && method === "GET" && zoneMatch![2]) {
      const start = reversed(url.searchParams.get("name") ?? "");
      const startType = url.searchParams.get("type") ?? "";
      const max = Number(url.searchParams.get("maxitems") ?? "100");
      const sorted = [...state[zone.id]!]
        .sort((a, b) =>
          reversed(a.name) === reversed(b.name)
            ? a.type < b.type
              ? -1
              : 1
            : reversed(a.name) < reversed(b.name)
              ? -1
              : 1,
        )
        .filter(
          (set) =>
            reversed(set.name) > start || (reversed(set.name) === start && set.type >= startType),
        );
      const page = sorted.slice(0, max);
      const next = sorted[max];
      return xmlReply(
        200,
        `<?xml version="1.0" encoding="UTF-8"?>
<ListResourceRecordSetsResponse xmlns="${ROUTE53_XMLNS}">
   <ResourceRecordSets>${page.map(setXml).join("")}
   </ResourceRecordSets>
   <IsTruncated>${next !== undefined}</IsTruncated>
   <MaxItems>${max}</MaxItems>${
     next
       ? `
   <NextRecordName>${next.name}</NextRecordName>
   <NextRecordType>${next.type}</NextRecordType>`
       : ""
   }
</ListResourceRecordSetsResponse>`,
      );
    }
    if (zone && method === "POST" && zoneMatch![2]) {
      assert.equal(headers["content-type"], "application/xml");
      const doc = parseRoute53Xml(body);
      assert.equal(doc.name, "ChangeResourceRecordSetsRequest");
      assert.ok(body.includes(`xmlns="${ROUTE53_XMLNS}"`));
      assert.deepEqual(
        doc.children.map((child) => child.name),
        ["ChangeBatch"],
      );
      const batch = doc.children[0]!;
      assert.deepEqual(
        batch.children.map((child) => child.name),
        ["Changes"],
      );
      const changes = batch.children[0]!.children.map((change) => {
        assert.equal(change.name, "Change");
        assert.deepEqual(
          change.children.map((child) => child.name),
          ["Action", "ResourceRecordSet"],
        );
        const action = change.children[0]!.text;
        assert.ok(["CREATE", "DELETE", "UPSERT"].includes(action), action);
        return { action, set: readChangeSet(change.children[1]!) };
      });
      // All or nothing: validate the whole batch against a copy, then commit.
      const next = [...state[zone.id]!];
      for (const { action, set } of changes) {
        const index = next.findIndex((existing) => sameSet(existing, set));
        if (action === "CREATE") {
          if (index >= 0)
            return xmlReply(
              400,
              invalidChangeBatchXml(
                `Tried to create resource record set [name='${set.name}', type='${set.type}'] but it already exists`,
              ),
            );
          next.push(set);
        } else if (action === "DELETE") {
          const current = next[index];
          if (
            !current ||
            current.extraXml ||
            current.ttl !== set.ttl ||
            JSON.stringify(current.values) !== JSON.stringify(set.values)
          )
            return xmlReply(
              400,
              invalidChangeBatchXml(
                `Tried to delete resource record set [name='${set.name}', type='${set.type}'] but the values provided do not match the current values`,
              ),
            );
          next.splice(index, 1);
        } else {
          if (index >= 0) next.splice(index, 1, set);
          else next.push(set);
        }
      }
      state[zone.id] = next;
      changeSeq++;
      return xmlReply(
        200,
        `<?xml version="1.0" encoding="UTF-8"?>
<ChangeResourceRecordSetsResponse xmlns="${ROUTE53_XMLNS}">
   <ChangeInfo>
      <Id>/change/C2682N5HXP0BZ${changeSeq}</Id>
      <Status>PENDING</Status>
      <SubmittedAt>2017-03-10T01:36:41.958Z</SubmittedAt>
   </ChangeInfo>
</ChangeResourceRecordSetsResponse>`,
      );
    }
    const changeMatch = /^\/2013-04-01\/change\/([A-Z0-9]+)$/.exec(path);
    if (changeMatch && method === "GET") {
      polls++;
      const status = polls > (options.pendingPolls ?? 0) ? "INSYNC" : "PENDING";
      return xmlReply(
        200,
        `<?xml version="1.0" encoding="UTF-8"?>
<GetChangeResponse xmlns="${ROUTE53_XMLNS}">
   <ChangeInfo>
      <Id>${changeMatch[1]}</Id>
      <Status>${status}</Status>
      <SubmittedAt>2017-03-10T01:36:41.958Z</SubmittedAt>
   </ChangeInfo>
</GetChangeResponse>`,
      );
    }
    return xmlReply(404, errorXml("UnknownOperationException", "Unknown operation"));
  }) as typeof fetch;

  return { fetcher, state, calls, polls: () => polls };
}

/** The ChangeResourceRecordSets calls a run made. */
export const writesOf = (calls: readonly MockCall[]) =>
  calls.filter((call) => call.method !== "GET");
