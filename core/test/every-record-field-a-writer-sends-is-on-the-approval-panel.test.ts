// T-20432 r6, security gate r5 Medium ("incomplete record approval"): the
// one-click confirm panel is where a customer approves the exact records before
// anything leaves for the provider, and it showed type, name, value and an
// optional priority only. Cloudflare and Porkbun wrote SRV weight and port and
// CAA flags and tag that the panel never showed, so two SRV requests differing
// only by port, or CAA `issue` and `issuewild`, looked identical before approval.
//
// The panel now renders every row from records.ts `recordDisplayFields`. This
// suite pins that helper against the WRITERS themselves, not against a second
// list of expectations: for every tier, every type it writes and every field of
// the record, a change that alters what the writer would send must alter the
// rows the customer approves, and a field the rows show must reach the writer.
// The TTL row appears exactly when the tier's writer sends the requested TTL,
// and shows the value it sends (Spaceship clamps). No network: Cloudflare's
// create runs for real against a fetch that records the request body.

import assert from "node:assert/strict";
import { test } from "node:test";

import { applySessionRecords } from "../src/cloudflare/apply.ts";
import { createRecord } from "../src/cloudflare/dns.ts";
import { digitaloceanRecordBodies } from "../src/digitalocean.ts";
import { dynadotRecordBodies } from "../src/dynadot.ts";
import { namecheapRecordItems } from "../src/namecheap.ts";
import { hostingerZoneBody } from "../src/hostinger.ts";
import { netlifyRecordBodies } from "../src/netlify.ts";
import { ovhRecordBodies } from "../src/ovh.ts";
import { porkbunRecords } from "../src/porkbun.ts";
import { domainConnectTemplate, renderTemplateRecords } from "../src/domain-connect-templates.ts";
import { compileToRecipe } from "../src/recipes.ts";
import {
  missingRecordFields,
  RECORD_PARAMETER_FIELDS,
  CLOUDFLARE_CREATE_TTL,
  DOMAIN_CONNECT_TEMPLATE_TTL,
  RECORD_TYPES,
  TIER_TTL_RULES,
  TIER_WRITABLE_TYPES,
  type ConnectWriteTier,
  type RecordType,
} from "../src/record-capabilities.ts";
import {
  fqdnFor,
  recordDisplayFields,
  zoneRelativeName,
  type SessionRecord,
} from "../src/records.ts";
import { spaceshipRecordItems } from "../src/spaceship.ts";
import { gandiRrsetWrites } from "../src/gandi.ts";
import { infomaniakRecordBodies } from "../src/infomaniak.ts";
import { ionosRecordBodies } from "../src/ionos.ts";
import { route53RecordSets } from "../src/route53.ts";
import { googleCloudDnsRecordSets } from "../src/googleclouddns.ts";
import { namecomRecordBodies } from "../src/namecom.ts";

const DOMAIN = "customer.com";

/** One complete record per accepted type: every field its type requires
 * (record-capabilities.ts missingRecordFields) plus a requested TTL. */
const BASE: Record<RecordType, SessionRecord> = {
  A: { type: "A", host: "www", value: "192.0.2.10", ttl: 300 },
  AAAA: { type: "AAAA", host: "www", value: "2001:db8::10", ttl: 300 },
  CNAME: { type: "CNAME", host: "www", value: "target.example.net", ttl: 300 },
  TXT: { type: "TXT", host: "_dodomain-challenge", value: "dodomain-verify=abc123", ttl: 300 },
  MX: { type: "MX", host: "@", value: "mx.example.net", priority: 10, ttl: 300 },
  SRV: {
    type: "SRV",
    host: "_sip._tcp",
    value: "sip.example.net",
    priority: 10,
    weight: 5,
    port: 5060,
    ttl: 300,
  },
  CAA: { type: "CAA", host: "@", value: "letsencrypt.org", flags: 0, tag: "issue", ttl: 300 },
  NS: { type: "NS", host: "delegated", value: "ns1.example.net", ttl: 300 },
};

const OTHER_VALUE: Record<RecordType, string> = {
  A: "192.0.2.11",
  AAAA: "2001:db8::11",
  CNAME: "other.example.net",
  TXT: "dodomain-verify=def456",
  MX: "mx2.example.net",
  SRV: "sip2.example.net",
  CAA: "digicert.com",
  NS: "ns2.example.net",
};

type Field = Exclude<keyof SessionRecord, "type">;

/** The same record with exactly one field changed. */
function mutate(record: SessionRecord, field: Field): SessionRecord {
  switch (field) {
    case "host":
      return { ...record, host: record.host === "@" ? "mail" : `${record.host}2` };
    case "value":
      return { ...record, value: OTHER_VALUE[record.type] };
    case "tag":
      return { ...record, tag: record.tag === "issue" ? "issuewild" : "issue" };
    case "flags":
      return { ...record, flags: record.flags === 0 ? 128 : 0 };
    case "ttl":
      return { ...record, ttl: (record.ttl ?? 300) * 2 };
    case "priority":
    case "weight":
    case "port":
      return { ...record, [field]: (record[field] ?? 0) + 1 };
  }
}

/** Cloudflare's real create, with a fetch that records the request body. */
async function cloudflareBodies(records: SessionRecord[]): Promise<unknown[]> {
  const bodies: unknown[] = [];
  const capture = (async (_url: string | URL | Request, init?: RequestInit) => {
    // createRecord always sends a JSON string body (cloudflare/dns.ts cfApi).
    if (typeof init?.body !== "string") throw new Error("Cloudflare create sent no JSON body");
    bodies.push(JSON.parse(init.body));
    return new Response(
      JSON.stringify({ success: true, result: { id: "rec-new", type: "", name: "", content: "" } }),
      { status: 200, headers: { "content-type": "application/json" } },
    );
  }) as typeof fetch;
  await applySessionRecords(
    records,
    { token: "tok", zoneId: "zone", domain: DOMAIN },
    {
      listRecords: async () => [],
      createRecord: (token, zoneId, rec) => createRecord(token, zoneId, rec, capture),
      updateRecordContent: async () => {
        throw new Error("no update expected on an empty zone");
      },
      verifyRecordViaApi: async () => ({ present: true, match: true, value: "", proxied: false }),
    },
  );
  return bodies;
}

/** Domain Connect: the session record as the start route hands it to the
 * template matcher (zone-relative name), TTL included, so a template that
 * ignored or used it would show here, plus the template records the provider
 * writes for that apply (the groups it names, else all): those carry the TTL. */
function domainConnectRecipe(records: SessionRecord[]): unknown {
  const recipe = domainConnectMatch(records);
  const groups = recipe.groupIds;
  return {
    recipe,
    writes: renderTemplateRecords(domainConnectTemplate(recipe.serviceId)).filter(
      (record) => groups === undefined || groups.includes(String(record.groupId)),
    ),
  };
}

function domainConnectMatch(records: SessionRecord[]) {
  return compileToRecipe(
    records.map((record) => ({
      type: record.type,
      name: zoneRelativeName(fqdnFor(record.host, DOMAIN), DOMAIN),
      value: record.value,
      ...(record.ttl === undefined ? {} : { ttl: record.ttl }),
      ...(record.priority === undefined ? {} : { priority: record.priority }),
    })),
    "glauca-hexdns",
  );
}

/** What each tier's writer would send for these records: its request body. */
const WRITERS: Record<Exclude<ConnectWriteTier, "manual">, (r: SessionRecord[]) => unknown> = {
  cloudflare_oauth: cloudflareBodies,
  porkbun_dns_connect: (records) => porkbunRecords(DOMAIN, records),
  digitalocean_oauth: (records) => digitaloceanRecordBodies(DOMAIN, records),
  hostinger_oauth: (records) => hostingerZoneBody(DOMAIN, records),
  spaceship_api_key: (records) => spaceshipRecordItems(DOMAIN, records),
  ovh_consent: (records) => ovhRecordBodies(DOMAIN, records, DOMAIN),
  dynadot_oauth: (records) => dynadotRecordBodies(DOMAIN, records),
  netlify_oauth: (records) => netlifyRecordBodies(DOMAIN, records),
  namecheap_oauth: (records) => namecheapRecordItems(DOMAIN, records).items,
  gandi_api_key: (records) => gandiRrsetWrites(DOMAIN, records),
  infomaniak_api_key: (records) => infomaniakRecordBodies(DOMAIN, records),
  ionos_api_key: (records) => ionosRecordBodies(DOMAIN, records),
  route53_api_key: (records) => route53RecordSets(DOMAIN, records, DOMAIN),
  googleclouddns_service_account: (records) => googleCloudDnsRecordSets(DOMAIN, records, DOMAIN),
  namecom_api_key: (records) => namecomRecordBodies(DOMAIN, records),
  domain_connect: domainConnectRecipe,
};

/** The writer's output, or the refusal it threw, as comparable text. */
async function sent(tier: keyof typeof WRITERS, record: SessionRecord): Promise<string> {
  try {
    return JSON.stringify(await WRITERS[tier]([record]));
  } catch (error) {
    return `refused: ${error instanceof Error ? error.message : String(error)}`;
  }
}

function shown(record: SessionRecord, tier: ConnectWriteTier): string {
  return JSON.stringify(recordDisplayFields(record, DOMAIN, tier));
}

/** Every `ttl` the writer's output carries. */
function ttlsIn(output: unknown): number[] {
  if (Array.isArray(output)) return output.flatMap(ttlsIn);
  if (output === null || typeof output !== "object") return [];
  return Object.entries(output).flatMap(([key, value]) =>
    key === "ttl" && typeof value === "number" ? [value] : ttlsIn(value),
  );
}

test("every field that changes what a tier's writer sends changes the rows the customer approves, and every row reaches the writer", async () => {
  let compared = 0;
  for (const tier of Object.keys(WRITERS) as (keyof typeof WRITERS)[]) {
    for (const type of TIER_WRITABLE_TYPES[tier]) {
      const base = BASE[type];
      const baseSent = await sent(tier, base);
      // A type this tier writes only through a template (Domain Connect) is
      // compared where a template takes the record on its own.
      if (baseSent.startsWith("refused:")) {
        assert.equal(tier, "domain_connect", `${tier} refused its own ${type}: ${baseSent}`);
        continue;
      }
      for (const field of Object.keys(base).filter((k) => k !== "type") as Field[]) {
        const changed = mutate(base, field);
        const writerChanged = (await sent(tier, changed)) !== baseSent;
        const rowsChanged = shown(changed, tier) !== shown(base, tier);
        assert.equal(
          rowsChanged,
          writerChanged,
          writerChanged
            ? `${tier} ${type}: changing ${field} changes what is sent but not what the customer approves`
            : `${tier} ${type}: changing ${field} changes the approval rows but not what is sent`,
        );
        compared += 1;
      }
    }
  }
  // Every tier with a writer took part, Domain Connect at least through its TXT.
  assert.ok(compared > 150, `only ${compared} comparisons ran`);
});

test("the TTL row shows the exact TTL each tier's writer sends, and names who chose one the session did not ask for", async () => {
  for (const tier of Object.keys(WRITERS) as (keyof typeof WRITERS)[]) {
    const record = tier === "domain_connect" ? BASE.TXT : BASE.MX;
    const output = JSON.parse(await sent(tier, record)) as unknown;
    const ttlRow = recordDisplayFields(record, DOMAIN, tier).find((row) => row.key === "ttl");
    const rule = TIER_TTL_RULES[tier];
    if (rule.kind === "domain_wide") {
      // Dynadot keeps one TTL per domain: the write carries none of the
      // session's, and the row says the domain's stays.
      assert.ok(!ttlsIn(output).includes(300), `${tier} sent the requested TTL after all`);
      assert.deepEqual(
        { value: ttlRow?.value, setBy: ttlRow?.setBy },
        { value: "Unchanged", setBy: "Dynadot" },
        tier,
      );
    } else {
      // The row's number IS what the writer sends: Cloudflare's 120 and the
      // template's 3600 come from the same constants the writers read.
      assert.deepEqual(ttlsIn(output), [Number(ttlRow?.value)], tier);
      assert.equal(ttlRow?.setBy, rule.kind === "fixed" ? rule.setBy : null, tier);
    }
  }
  assert.equal(CLOUDFLARE_CREATE_TTL, 120);
  assert.equal(DOMAIN_CONNECT_TEMPLATE_TTL, 3600);
  // Spaceship moves a TTL outside its 60..3600 window to the nearest bound,
  // and the row shows the moved value.
  for (const [requested, written] of [
    [30, 60],
    [86400, 3600],
  ] as const) {
    const record = { ...BASE.TXT, ttl: requested };
    assert.deepEqual(ttlsIn(spaceshipRecordItems(DOMAIN, [record])), [written]);
    const row = recordDisplayFields(record, DOMAIN, "spaceship_api_key").find(
      (r) => r.key === "ttl",
    );
    assert.equal(row?.value, String(written));
  }
  // Gandi clamps to LiveDNS's 300..2592000 for a NEW set, and the row says an
  // existing set keeps its own TTL (gandi.ts PATCHes values without a TTL).
  for (const [requested, written] of [
    [30, 300],
    [9_999_999, 2_592_000],
  ] as const) {
    const record = { ...BASE.TXT, ttl: requested };
    assert.deepEqual(ttlsIn(gandiRrsetWrites(DOMAIN, [record])), [written]);
    const row = recordDisplayFields(record, DOMAIN, "gandi_api_key").find((r) => r.key === "ttl");
    assert.equal(row?.value, String(written));
    assert.match(row?.note ?? "", /already has TXT records keeps its own/);
  }
  // Infomaniak clamps to its 300..86400 window the same way, and an existing
  // record keeps its own TTL (infomaniak.ts only ever creates a record).
  for (const [requested, written] of [
    [30, 300],
    [9_999_999, 86_400],
  ] as const) {
    const record = { ...BASE.TXT, ttl: requested };
    assert.deepEqual(ttlsIn(infomaniakRecordBodies(DOMAIN, [record])), [written]);
    const row = recordDisplayFields(record, DOMAIN, "infomaniak_api_key").find(
      (r) => r.key === "ttl",
    );
    assert.equal(row?.value, String(written));
    assert.match(row?.note ?? "", /already has TXT records keeps its own/);
  }
  // IONOS clamps to its 300..86400 window the same way, and an existing
  // record keeps its own TTL (ionos.ts only ever creates a record).
  for (const [requested, written] of [
    [30, 300],
    [9_999_999, 86_400],
  ] as const) {
    const record = { ...BASE.TXT, ttl: requested };
    assert.deepEqual(ttlsIn(ionosRecordBodies(DOMAIN, [record])), [written]);
    const row = recordDisplayFields(record, DOMAIN, "ionos_api_key").find((r) => r.key === "ttl");
    assert.equal(row?.value, String(written));
    assert.match(row?.note ?? "", /already has TXT records keeps its own/);
  }
  // Route 53 clamps to the 60..86400 window DoDomain chose inside the API's
  // 0..2147483647, sends 300 when none is requested (TTL is required on a
  // simple set), and an existing TXT set keeps its own TTL (route53.ts
  // re-creates it with every old value at its old TTL).
  for (const [requested, written] of [
    [30, 60],
    [9_999_999, 86_400],
  ] as const) {
    const record = { ...BASE.TXT, ttl: requested };
    assert.deepEqual(ttlsIn(route53RecordSets(DOMAIN, [record], DOMAIN)), [written]);
    const row = recordDisplayFields(record, DOMAIN, "route53_api_key").find((r) => r.key === "ttl");
    assert.equal(row?.value, String(written));
    assert.match(row?.note ?? "", /already has TXT records keeps its own/);
  }
  // Google Cloud DNS uses the same 60..86400 window (Cloud DNS publishes no
  // bound), sends 300 when none is requested, and a TXT set we extend keeps
  // its own TTL (googleclouddns.ts re-adds it with every old value).
  for (const [requested, written] of [
    [30, 60],
    [9_999_999, 86_400],
  ] as const) {
    const record = { ...BASE.TXT, ttl: requested };
    assert.deepEqual(ttlsIn(googleCloudDnsRecordSets(DOMAIN, [record], DOMAIN)), [written]);
    const row = recordDisplayFields(record, DOMAIN, "googleclouddns_service_account").find(
      (r) => r.key === "ttl",
    );
    assert.equal(row?.value, String(written));
    assert.match(row?.note ?? "", /already has TXT records keeps its own/);
  }
  // name.com clamps to 300 (its own published floor) ..86400 (our ceiling)
  // and creates each record on its own, so a TXT name that already has
  // records keeps theirs.
  for (const [requested, written] of [
    [30, 300],
    [9_999_999, 86_400],
  ] as const) {
    const record = { ...BASE.TXT, ttl: requested };
    assert.deepEqual(ttlsIn(namecomRecordBodies(DOMAIN, [record])), [written]);
    const row = recordDisplayFields(record, DOMAIN, "namecom_api_key").find((r) => r.key === "ttl");
    assert.equal(row?.value, String(written));
    assert.match(row?.note ?? "", /already has TXT records keeps its own/);
  }
  // No TTL requested: a tier that sends only a requested one shows no row; a
  // tier that writes its own still shows it, from what its writer sends,
  // including an API that requires a TTL (Infomaniak's `unrequested`).
  const { ttl: _omitted, ...withoutTtl } = BASE.SRV;
  for (const tier of Object.keys(TIER_TTL_RULES) as ConnectWriteTier[]) {
    const row = recordDisplayFields(withoutTtl, DOMAIN, tier).find((r) => r.key === "ttl");
    const rule = TIER_TTL_RULES[tier];
    const writesItsOwn =
      rule.kind === "fixed" ||
      rule.kind === "domain_wide" ||
      (rule.kind === "clamped" && rule.unrequested !== undefined);
    assert.equal(row !== undefined, writesItsOwn, tier);
  }
  assert.deepEqual(ttlsIn(await cloudflareBodies([withoutTtl])), [CLOUDFLARE_CREATE_TTL]);
  const { ttl: _none, ...txtWithoutTtl } = BASE.TXT;
  assert.deepEqual(ttlsIn(infomaniakRecordBodies(DOMAIN, [txtWithoutTtl])), [3600]);
  assert.equal(
    recordDisplayFields(txtWithoutTtl, DOMAIN, "infomaniak_api_key").find((r) => r.key === "ttl")
      ?.value,
    "3600",
  );
});

test("an SPF keeps the TTL of the zone's own SPF it merges into, and the row says so on both tiers that merge it", async () => {
  const spf: SessionRecord = {
    type: "TXT",
    host: "@",
    value: "v=spf1 include:amazonses.com ~all",
    ttl: 300,
  };
  // Cloudflare on a zone without an SPF creates it at its own 120...
  assert.deepEqual(ttlsIn(await cloudflareBodies([spf])), [CLOUDFLARE_CREATE_TTL]);
  const cf = recordDisplayFields(spf, DOMAIN, "cloudflare_oauth").find((r) => r.key === "ttl");
  assert.deepEqual(
    { value: cf?.value, note: cf?.note, setBy: cf?.setBy },
    {
      value: "120",
      note: "seconds (an SPF merged into an existing one keeps its own)",
      setBy: "DoDomain",
    },
  );
  // ...while a template's SPF merge (SPFM) carries no TTL at all.
  assert.deepEqual(ttlsIn(domainConnectRecipe([spf])), []);
  const dc = recordDisplayFields(spf, DOMAIN, "domain_connect").find((r) => r.key === "ttl");
  assert.deepEqual(
    { value: dc?.value, note: dc?.note, setBy: dc?.setBy },
    {
      value: "Not sent",
      note: "the SPF merges into the zone's SPF record",
      setBy: "your provider",
    },
  );
});

test("Hostinger's TTL row says a name that already has records of that type keeps its own, which is what its writer does", () => {
  const record = BASE.TXT;
  const fresh = hostingerZoneBody(DOMAIN, [record]);
  const existing = hostingerZoneBody(
    DOMAIN,
    [record],
    DOMAIN,
    new Set(["_dodomain-challenge:TXT"]),
  );
  assert.deepEqual(ttlsIn(fresh), [300]);
  assert.deepEqual(ttlsIn(existing), []);
  const row = recordDisplayFields(record, DOMAIN, "hostinger_oauth").find((r) => r.key === "ttl");
  assert.equal(row?.value, "300");
  assert.equal(row?.note, "seconds (a name that already has TXT records keeps its own)");
  const plain = recordDisplayFields(record, DOMAIN, "netlify_oauth").find((r) => r.key === "ttl");
  assert.equal(plain?.note, "seconds");
});

test("each record type's rows are its type, its full name, then exactly the fields its type requires plus its value, in presentation order", () => {
  for (const type of RECORD_TYPES) {
    const required = missingRecordFields({ type, value: "x" })?.fields ?? [];
    const listed = RECORD_PARAMETER_FIELDS[type].map((field) => field.key);
    assert.deepEqual([...listed].sort(), ["value", ...required].sort(), type);
    const { ttl: _ttl, ...record } = BASE[type];
    // A tier that sends only a requested TTL, so no TTL row joins these.
    const rows = recordDisplayFields(record, DOMAIN, "manual");
    assert.deepEqual(
      rows.map((row) => row.key),
      ["type", "host", ...listed],
      type,
    );
    assert.deepEqual(rows[0], {
      key: "type",
      label: "Type",
      value: type,
      note: null,
      setBy: null,
      // The same row as catalog keys (T-26865), what a page in another language says.
      words: { label: "type", value: null, note: null, setBy: null },
    });
    assert.equal(rows[1]?.value, fqdnFor(record.host, DOMAIN));
  }
  const rowsOf = (record: SessionRecord) =>
    recordDisplayFields(record, DOMAIN, "cloudflare_oauth").map((r) => [r.label, r.value]);
  assert.deepEqual(rowsOf(BASE.SRV).slice(2), [
    ["Priority", "10"],
    ["Weight", "5"],
    ["Port", "5060"],
    ["Target", "sip.example.net"],
    ["TTL", "120"],
  ]);
  assert.deepEqual(rowsOf(BASE.CAA).slice(2), [
    ["Flags", "0"],
    ["Tag", "issue"],
    ["Value", "letsencrypt.org"],
    ["TTL", "120"],
  ]);
  assert.deepEqual(rowsOf(BASE.MX).slice(2), [
    ["Value", "mx.example.net"],
    ["Priority", "10"],
    ["TTL", "120"],
  ]);
});

test("two SRV records that differ only by port, and a CAA issue beside an issuewild, get different rows with the difference named", () => {
  const sipA = BASE.SRV;
  const sipB = { ...BASE.SRV, port: 5061 };
  const rowsA = recordDisplayFields(sipA, DOMAIN, "porkbun_dns_connect");
  const rowsB = recordDisplayFields(sipB, DOMAIN, "porkbun_dns_connect");
  assert.notDeepEqual(rowsA, rowsB);
  assert.equal(rowsA.find((r) => r.key === "port")?.value, "5060");
  assert.equal(rowsB.find((r) => r.key === "port")?.value, "5061");

  const issue = recordDisplayFields(BASE.CAA, DOMAIN, "cloudflare_oauth");
  const wild = recordDisplayFields({ ...BASE.CAA, tag: "issuewild" }, DOMAIN, "cloudflare_oauth");
  assert.deepEqual(
    issue.find((r) => r.key === "tag"),
    {
      key: "tag",
      label: "Tag",
      value: "issue",
      note: "who may issue certificates",
      setBy: null,
      words: { label: "tag", value: null, note: { key: "caaIssue" }, setBy: null },
    },
  );
  assert.deepEqual(
    wild.find((r) => r.key === "tag"),
    {
      key: "tag",
      label: "Tag",
      value: "issuewild",
      note: "who may issue wildcard certificates",
      setBy: null,
      words: { label: "tag", value: null, note: { key: "caaIssuewild" }, setBy: null },
    },
  );
  const critical = recordDisplayFields({ ...BASE.CAA, flags: 128 }, DOMAIN, "cloudflare_oauth");
  assert.equal(critical.find((r) => r.key === "flags")?.note, "issuer critical");
  assert.equal(issue.find((r) => r.key === "flags")?.note, null);
});

test("a field the record does not carry is left out, never shown blank (a legacy MX stored before priority was required)", () => {
  const legacy: SessionRecord = { type: "MX", host: "@", value: "mx.example.net" };
  const rows = recordDisplayFields(legacy, DOMAIN, "netlify_oauth");
  assert.deepEqual(
    rows.map((r) => r.key),
    ["type", "host", "value"],
  );
});
