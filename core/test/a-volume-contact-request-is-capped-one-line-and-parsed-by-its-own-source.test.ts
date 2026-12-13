// The home pricing's Enterprise volume request (Aladdin 2026-12-09) rides the
// landing lead path with its own shape: core zLandingVolumeContactInput, picked
// by its source through parseLandingLeadRequest, which the landing proxy and the
// app route both run. These pin the spam guards that live in the shape.
import assert from "node:assert/strict";
import { describe, test } from "node:test";

import {
  LANDING_LEAD_CONSENT_VERSION,
  LANDING_VOLUME_CONSENT_VERSION,
  LANDING_VOLUME_LEAD_SOURCE,
  LANDING_VOLUME_RANGES,
  LANDING_VOLUME_RANGE_LABELS,
  isLandingVolumeContact,
  landingLeadRefusalCopy,
  parseLandingLeadRequest,
  zLandingVolumeContactInput,
} from "../src/schemas.ts";

const GOOD = {
  source: LANDING_VOLUME_LEAD_SOURCE,
  name: "  Ada Lovelace ",
  email: " Ada@Acme.io ",
  company: "Acme",
  volume: "10k-50k",
  message: "  We need an invoice.  ",
  consentVersion: LANDING_VOLUME_CONSENT_VERSION,
  fillMs: 9000,
};

describe("zLandingVolumeContactInput", () => {
  test("accepts a real request, trims every field and lowercases the email", () => {
    const lead = zLandingVolumeContactInput.parse(GOOD);
    assert.equal(lead.name, "Ada Lovelace");
    assert.equal(lead.email, "ada@acme.io");
    assert.equal(lead.message, "We need an invoice.");
  });

  test("the note is optional and stored as the empty string when left out", () => {
    const { message: _message, ...noNote } = GOOD;
    assert.equal(zLandingVolumeContactInput.parse(noNote).message, "");
  });

  test("refuses a name over 100, a company over 120 and a note over 1000 characters", () => {
    for (const patch of [
      { name: "a".repeat(101) },
      { company: "c".repeat(121) },
      { message: "m".repeat(1001) },
    ]) {
      assert.equal(
        zLandingVolumeContactInput.safeParse({ ...GOOD, ...patch }).success,
        false,
        Object.keys(patch)[0],
      );
    }
    assert.equal(
      zLandingVolumeContactInput.safeParse({
        ...GOOD,
        name: "a".repeat(100),
        company: "c".repeat(120),
        message: "m".repeat(1000),
      }).success,
      true,
      "the caps themselves are allowed",
    );
  });

  test("refuses an empty name or company, a broken email, an unknown range and an old promise", () => {
    for (const patch of [
      { name: "   " },
      { company: "" },
      { email: "not-an-email" },
      { volume: "a-million" },
      { consentVersion: LANDING_LEAD_CONSENT_VERSION },
    ]) {
      assert.equal(
        zLandingVolumeContactInput.safeParse({ ...GOOD, ...patch }).success,
        false,
        JSON.stringify(patch),
      );
    }
  });

  test("a newline or another control character in the name or the company is refused, so it never reaches an email subject", () => {
    for (const patch of [
      { name: "Ada\nBcc: x@evil.io" },
      { company: "Acme\r\nInc" },
      { name: "Ada\u0000" },
    ]) {
      assert.equal(
        zLandingVolumeContactInput.safeParse({ ...GOOD, ...patch }).success,
        false,
        JSON.stringify(patch),
      );
    }
  });

  test("the fill time is a required whole number of milliseconds", () => {
    const { fillMs: _fillMs, ...noTime } = GOOD;
    assert.equal(zLandingVolumeContactInput.safeParse(noTime).success, false);
    assert.equal(zLandingVolumeContactInput.safeParse({ ...GOOD, fillMs: -1 }).success, false);
    assert.equal(zLandingVolumeContactInput.safeParse({ ...GOOD, fillMs: 1.5 }).success, false);
  });

  test("a filled honeypot still parses, so the server can drop it quietly instead of telling the bot", () => {
    assert.equal(
      zLandingVolumeContactInput.safeParse({ ...GOOD, website: "https://spam.example" }).success,
      true,
    );
  });

  test("every volume range has the words the form, the email and the leads list show", () => {
    for (const range of LANDING_VOLUME_RANGES) {
      assert.ok(LANDING_VOLUME_RANGE_LABELS[range].length > 0, range);
      assert.ok(!LANDING_VOLUME_RANGE_LABELS[range].includes("—"), "no em dash");
    }
  });
});

describe("parseLandingLeadRequest", () => {
  test("a body with the volume source is parsed as a volume request, any other as a provider lead", () => {
    const volume = parseLandingLeadRequest(GOOD);
    assert.ok(volume.success);
    assert.ok(isLandingVolumeContact(volume.data));

    const provider = parseLandingLeadRequest({
      email: "founder@acme.io",
      domain: "app.acme.io",
      provider: "ionos",
      providerLabel: "IONOS",
      oneClick: false,
      source: "home-hero",
      consentVersion: LANDING_LEAD_CONSENT_VERSION,
    });
    assert.ok(provider.success);
    assert.equal(isLandingVolumeContact(provider.data), false);
  });

  test("a volume request cannot slip through as a provider lead by dropping its fields", () => {
    const { company: _company, ...noCompany } = GOOD;
    assert.equal(parseLandingLeadRequest(noCompany).success, false);
  });

  test("the refusal copy is our own plain words, never the visitor's input", () => {
    const hostile = { ...GOOD, name: "<script>\nalert(1)</script>" };
    assert.equal(parseLandingLeadRequest(hostile).success, false);
    const copy = landingLeadRefusalCopy(hostile);
    assert.equal(copy, "Check the form and send it again.");
    assert.equal(
      landingLeadRefusalCopy({ source: "home-hero" }),
      "Check the email and the domain, then send it again.",
    );
  });
});
