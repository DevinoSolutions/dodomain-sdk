// Amazon Route 53 API CONTRACT test, core half. This file drives OUR client
// (the readers, the builders and applyRoute53Records) against the documents
// AWS itself publishes, as opposed to route53.test.ts, whose stateful MOCK was
// written by us. Every DOC_ constant below is copied VERBATIM from the Route 53
// API Reference (API version 2013-04-01) or Developer Guide, read 2026-12-15:
//   https://docs.aws.amazon.com/Route53/latest/APIReference/API_ListHostedZonesByName.html
//   https://docs.aws.amazon.com/Route53/latest/APIReference/API_GetHostedZone.html
//   https://docs.aws.amazon.com/Route53/latest/APIReference/API_ListResourceRecordSets.html
//   https://docs.aws.amazon.com/Route53/latest/APIReference/API_GetChange.html
//   https://docs.aws.amazon.com/Route53/latest/APIReference/API_ChangeResourceRecordSets.html
//   https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/ResourceRecordTypes.html
// If a fixture is changed to make our code pass, the test has stopped being a
// contract test.
//
// What the documents do NOT settle, and this file therefore does not claim:
//   - the error body: no Route 53 API Reference page prints one. The module
//     reads `<Code>` (AWS's REST-XML `<ErrorResponse><Error><Code>`, or the
//     root element of the InvalidChangeBatch shape) and maps it through fixed
//     lists, with the HTTP status as the fallback;
//   - the ChangeResourceRecordSets response body beyond its Response Syntax
//     (no example response is printed), so the ChangeInfo reader is held to
//     the GetChange example, which has the same ChangeInfo element.
//
// Everything here is a MOCK: no request leaves the process.
import assert from "node:assert/strict";
import { test } from "node:test";

import type { SessionRecord } from "../src/records.ts";
import {
  ROUTE53_XMLNS,
  applyRoute53Records,
  normalizeRoute53Sets,
  parseRoute53Xml,
  readRoute53ChangeInfo,
  readRoute53Delegation,
  readRoute53HostedZones,
  readRoute53RecordSetPage,
  readRoute53TxtValue,
  route53ChangeBatchXml,
  route53RecordSets,
  route53TxtValue,
} from "../src/route53.ts";
import { DOC_NAME_SERVERS, MOCK_CREDENTIALS, mockRoute53, writesOf } from "./route53-mock.ts";

// ── fixtures copied verbatim from AWS's documentation ───────────────────────

/** ListHostedZonesByName, "Example Response". */
const DOC_LIST_HOSTED_ZONES_BY_NAME = `<?xml version="1.0" encoding="UTF-8"?>
<ListHostedZonesByNameResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
   <HostedZones>
      <HostedZone>
         <Id>/hostedzone/Z111111QQQQQQQ</Id>
         <Name>example.com.</Name>
         <CallerReference>MyUniqueIdentifier1</CallerReference>
         <Config>
            <Comment>This is my first hosted zone.</Comment>
            <PrivateZone>false</PrivateZone>
         </Config>
         <ResourceRecordSetCount>42</ResourceRecordSetCount>
      </HostedZone>
   </HostedZones>
   <IsTruncated>true</IsTruncated>
   <NextDNSName>example2.com</NextDNSName>
   <NextHostedZoneId>Z222222VVVVVVV</NextHostedZoneId>
   <MaxItems>1</MaxItems>
</ListHostedZonesByNameResponse>`;

/** GetHostedZone, "Example Response (Public Hosted Zone, Default Delegation Set Assigned by Route 53)". */
const DOC_GET_HOSTED_ZONE_PUBLIC = `<?xml version="1.0" encoding="UTF-8"?>
<GetHostedZoneResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
   <HostedZone>
      <Id>/hostedzone/Z1PA6795UKMFR9</Id>
      <Name>example.com.</Name>
      <CallerReference>2017-03-01T11:22:14Z</CallerReference>
      <Config>
         <Comment>This is my first hosted zone.</Comment>
         <PrivateZone>false</PrivateZone>
      </Config>
      <ResourceRecordSetCount>17</ResourceRecordSetCount>
   </HostedZone>
   <DelegationSet>
      <NameServers>
         <NameServer>ns-2048.awsdns-64.com</NameServer>
         <NameServer>ns-2049.awsdns-65.net</NameServer>
         <NameServer>ns-2050.awsdns-66.org</NameServer>
         <NameServer>ns-2051.awsdns-67.co.uk</NameServer>
      </NameServers>
   </DelegationSet>
</GetHostedZoneResponse>`;

/** GetHostedZone, "Example Response (Public Hosted Zone, Reusable Delegation Set)". */
const DOC_GET_HOSTED_ZONE_REUSABLE = `<?xml version="1.0" encoding="UTF-8"?>
<GetHostedZoneResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
   <HostedZone>
      <Id>/hostedzone/Z1PA6795UKMFR9</Id>
      <Name>example.com.</Name>
      <CallerReference>2017-03-02T10:44:04Z</CallerReference>
      <Config>
         <Comment>This is my first hosted zone.</Comment>
         <PrivateZone>false</PrivateZone>
      </Config>
      <ResourceRecordSetCount>17</ResourceRecordSetCount>
   </HostedZone>
   <DelegationSet>
      <Id>NU241VPSAMPLE</Id>
      <CallerReference>2017-03-01T11:22:14Z</CallerReference>
      <NameServers>
         <NameServer>ns-2048.awsdns-64.com</NameServer>
         <NameServer>ns-2049.awsdns-65.net</NameServer>
         <NameServer>ns-2050.awsdns-66.org</NameServer>
         <NameServer>ns-2051.awsdns-67.co.uk</NameServer>
      </NameServers>
   </DelegationSet>
</GetHostedZoneResponse>`;

/** GetHostedZone, "Example Response (Private Hosted Zone)". */
const DOC_GET_HOSTED_ZONE_PRIVATE = `<?xml version="1.0" encoding="UTF-8"?>
<GetHostedZoneResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
   <HostedZone>
      <Id>/hostedzone/Z1PA6795UKMFR9</Id>
      <Name>example.com.</Name>
      <CallerReference>myUniqueIdentifier</CallerReference>
      <Config>
         <Comment>This is my first hosted zone.</Comment>
         <PrivateZone>true</PrivateZone>
      </Config>
      <ResourceRecordSetCount>17</ResourceRecordSetCount>
   </HostedZone>
   <VPCs>
      <VPC>
         <VPCRegion>us-east-2</VPCRegion>
         <VPCId>vpc-1a2b3c4d</VPCId>
      </VPC>
   </VPCs>
</GetHostedZoneResponse>`;

/** ListResourceRecordSets, "Example Response". */
const DOC_LIST_RESOURCE_RECORD_SETS = `<?xml version="1.0" encoding="UTF-8"?>
<ListResourceRecordSetsResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
   <ResourceRecordSets>
      <ResourceRecordSet>
         <Name>example.com.</Name>
         <Type>SOA</Type>
         <TTL>900</TTL>
         <ResourceRecords>
            <ResourceRecord>
               <Value>ns-2048.awsdns-64.net. hostmaster.awsdns.com. 1 7200 900 1209600 86400</Value>
            </ResourceRecord>
         </ResourceRecords>
      </ResourceRecordSet>
   </ResourceRecordSets>
   <IsTruncated>true</IsTruncated>
   <MaxItems>1</MaxItems>
   <NextRecordName>example.com.</NextRecordName>
   <NextRecordType>NS</NextRecordType>
</ListResourceRecordSetsResponse>`;

/** GetChange, "Example Response". */
const DOC_GET_CHANGE = `<?xml version="1.0" encoding="UTF-8"?>
<GetChangeResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
   <ChangeInfo>
      <Id>C2682N5HXP0BZ4</Id>
      <Status>INSYNC</Status>
      <SubmittedAt>2017-03-10T01:36:41.958Z</SubmittedAt>
   </ChangeInfo>
</GetChangeResponse>`;

/** ChangeResourceRecordSets, "Request Syntax": the root and its namespace. */
const DOC_CHANGE_REQUEST_ROOT =
  '<ChangeResourceRecordSetsRequest xmlns="https://route53.amazonaws.com/doc/2013-04-01/">';

/** Developer Guide, "Supported DNS record types", each "Example for the Route 53 API". */
const DOC_A_VALUE = "<Value>192.0.2.1</Value>";
const DOC_AAAA_VALUE = "<Value>2001:0db8:85a3:0:0:8a2e:0370:7334</Value>";
const DOC_CNAME_VALUE = "<Value>hostname.example.com</Value>";
const DOC_MX_VALUE = "<Value>10 mail.example.com</Value>";
/** "TXT record type": the long-value form and the API examples. */
const DOC_TXT_SPLIT = '<Value>"String 1" "String 2" "String 3"</Value>';
const DOC_TXT_QUOTES = '<Value>"This string includes \\"quotation marks\\"."</Value>';
const DOC_TXT_SPF = '<Value>"v=spf1 ip4:192.168.0.1/16 -all"</Value>';

const valueOf = (xml: string) => parseRoute53Xml(xml).text;

// ── readers against the documented responses ────────────────────────────────

test("the documented ListHostedZonesByName answer reads as one public zone, cut short", () => {
  assert.deepEqual(readRoute53HostedZones(DOC_LIST_HOSTED_ZONES_BY_NAME), {
    zones: [{ id: "Z111111QQQQQQQ", name: "example.com", privateZone: false }],
    truncated: true,
  });
});

test("the documented GetHostedZone answers give the delegation set, and the private one none", () => {
  assert.deepEqual(readRoute53Delegation(DOC_GET_HOSTED_ZONE_PUBLIC), {
    nameServers: DOC_NAME_SERVERS,
    privateZone: false,
  });
  assert.deepEqual(readRoute53Delegation(DOC_GET_HOSTED_ZONE_REUSABLE), {
    nameServers: DOC_NAME_SERVERS,
    privateZone: false,
  });
  assert.deepEqual(readRoute53Delegation(DOC_GET_HOSTED_ZONE_PRIVATE), {
    nameServers: [],
    privateZone: true,
  });
});

test("the documented ListResourceRecordSets answer reads the SOA set and says more sets of that name follow", () => {
  const page = readRoute53RecordSetPage(DOC_LIST_RESOURCE_RECORD_SETS, "example.com");
  assert.equal(page.sets.length, 1);
  assert.equal(page.sets[0]!.type, "SOA");
  assert.equal(page.sets[0]!.simple, true);
  assert.deepEqual(page.sets[0]!.raw, {
    name: "example.com.",
    ttl: 900,
    values: ["ns-2048.awsdns-64.net. hostmaster.awsdns.com. 1 7200 900 1209600 86400"],
  });
  assert.deepEqual(page.next, { name: "example.com.", type: "NS" });
  // A type we never compare can only ever conflict by type.
  assert.deepEqual(normalizeRoute53Sets(page.sets, "example.com"), [
    { name: "@", type: "SOA", answer: null },
  ]);
  // Read for another name, the same page holds nothing and does not continue.
  assert.deepEqual(readRoute53RecordSetPage(DOC_LIST_RESOURCE_RECORD_SETS, "www.example.com"), {
    sets: [],
    next: null,
  });
});

test("the documented GetChange answer reads as INSYNC with its bare id", () => {
  assert.deepEqual(readRoute53ChangeInfo(DOC_GET_CHANGE, "GetChangeResponse"), {
    id: "C2682N5HXP0BZ4",
    status: "INSYNC",
  });
});

// ── value forms against the documented examples ─────────────────────────────

const record = (over: Partial<SessionRecord> & Pick<SessionRecord, "type" | "value">) =>
  ({ host: "@", ...over }) as SessionRecord;

test("A, AAAA, CNAME and MX values are written exactly in the documented API form", () => {
  const sets = route53RecordSets(
    "example.com",
    [
      record({ type: "A", value: "192.0.2.1" }),
      record({ type: "AAAA", host: "v6", value: "2001:0db8:85a3:0:0:8a2e:0370:7334" }),
      record({ type: "CNAME", host: "acme", value: "hostname.example.com." }),
      record({ type: "MX", value: "mail.example.com", priority: 10 }),
    ],
    "example.com",
  );
  assert.deepEqual(
    sets.map((set) => set.values[0]),
    [
      valueOf(DOC_A_VALUE),
      valueOf(DOC_AAAA_VALUE),
      valueOf(DOC_CNAME_VALUE),
      valueOf(DOC_MX_VALUE),
    ],
  );
});

test("TXT values are written and read in the documented quoted form", () => {
  assert.equal(route53TxtValue("v=spf1 ip4:192.168.0.1/16 -all"), valueOf(DOC_TXT_SPF));
  assert.equal(route53TxtValue('This string includes "quotation marks".'), valueOf(DOC_TXT_QUOTES));
  assert.equal(readRoute53TxtValue(valueOf(DOC_TXT_SPF)), "v=spf1 ip4:192.168.0.1/16 -all");
  assert.equal(
    readRoute53TxtValue(valueOf(DOC_TXT_QUOTES)),
    'This string includes "quotation marks".',
  );
  // "include all the strings in the same Value element": read as one string.
  assert.equal(readRoute53TxtValue(valueOf(DOC_TXT_SPLIT)), "String 1String 2String 3");
});

test("a TXT value over 255 characters is split into documented strings of at most 255", () => {
  const long = `v=DKIM1; k=rsa; p=${"A".repeat(400)}`;
  const written = route53TxtValue(long);
  const strings = written.match(/"[^"]*"/g)!;
  assert.equal(strings.length, 2);
  assert.equal(strings[0]!.length - 2, 255);
  assert.equal(readRoute53TxtValue(written), long);
});

test("the change batch uses the documented root, namespace and Basic Syntax element order", () => {
  const xml = route53ChangeBatchXml([
    {
      action: "CREATE",
      set: { name: "www.example.com.", type: "A", ttl: 300, values: ["192.0.2.1"] },
    },
  ]);
  assert.ok(xml.includes(DOC_CHANGE_REQUEST_ROOT));
  assert.equal(ROUTE53_XMLNS, "https://route53.amazonaws.com/doc/2013-04-01/");
  const set = parseRoute53Xml(xml).children[0]!.children[0]!.children[0]!.children[1]!;
  assert.deepEqual(
    set.children.map((child) => child.name),
    ["Name", "Type", "TTL", "ResourceRecords"],
  );
});

// ── the apply against the documented endpoints (MOCK transport) ─────────────

const inAnHour = () => new Date(Date.now() + 3_600_000);
const liveZone = { zone: "example.com", nameServers: DOC_NAME_SERVERS };

test("an apply calls only the documented endpoints, with the documented methods and queries", async () => {
  const mock = mockRoute53();
  const outcome = await applyRoute53Records(
    {
      credentials: MOCK_CREDENTIALS,
      domain: "example.com",
      records: [record({ type: "TXT", host: "_dodomain", value: "dodomain-verify=abc" })],
      expiresAt: inAnHour(),
      liveZone,
    },
    { fetch: mock.fetcher, sleep: async () => {} },
  );
  assert.deepEqual(outcome, { ok: true, written: 1, inSync: true });
  assert.deepEqual(
    mock.calls.map((call) => `${call.method} ${call.url.pathname}${call.url.search}`),
    [
      "GET /2013-04-01/hostedzonesbyname?dnsname=example.com&maxitems=6",
      "GET /2013-04-01/hostedzone/Z1PA6795UKMFR9",
      "GET /2013-04-01/hostedzone/Z1PA6795UKMFR9/rrset?name=_dodomain.example.com.&maxitems=100",
      "POST /2013-04-01/hostedzone/Z1PA6795UKMFR9/rrset/",
      "GET /2013-04-01/change/C2682N5HXP0BZ1",
    ],
  );
  assert.equal(writesOf(mock.calls).length, 1);
  assert.ok(!writesOf(mock.calls)[0]!.body.includes("UPSERT"));
});
