// The pricing page's "Free for open source" request (Amin 2026-12-23) rides the
// landing lead path with its own shape: core zLandingOpenSourceInput, picked by
// its source through parseLandingLeadRequest, which the landing proxy and the
// app route both run. These pin what a request must carry and what the shape
// refuses, so a bad link or a missing field never reaches the app.
import assert from "node:assert/strict";
import { describe, test } from "node:test";

import {
  LANDING_OSS_CONSENT_VERSION,
  LANDING_OSS_LEAD_SOURCE,
  LANDING_VOLUME_LEAD_SOURCE,
  isLandingOpenSourceRequest,
  isLandingVolumeContact,
  isPublicRepoUrl,
  landingLeadRefusalCopy,
  parseLandingLeadRequest,
  zLandingOpenSourceInput,
} from "../src/schemas.ts";

const GOOD = {
  source: LANDING_OSS_LEAD_SOURCE,
  repoUrl: " https://github.com/DevinoSolutions/mcp-servers ",
  about: "  A set of MCP servers.  ",
  email: " Ada@Acme.io ",
  consentVersion: LANDING_OSS_CONSENT_VERSION,
  fillMs: 9000,
};

describe("zLandingOpenSourceInput", () => {
  test("accepts a real request, trims the fields and lowercases the email", () => {
    const lead = zLandingOpenSourceInput.parse(GOOD);
    assert.equal(lead.repoUrl, "https://github.com/DevinoSolutions/mcp-servers");
    assert.equal(lead.about, "A set of MCP servers.");
    assert.equal(lead.email, "ada@acme.io");
  });

  test("the words about the project are optional and stored as the empty string", () => {
    const { about: _about, ...noAbout } = GOOD;
    assert.equal(zLandingOpenSourceInput.parse(noAbout).about, "");
  });

  test("a missing repository link is refused", () => {
    const { repoUrl: _repoUrl, ...noRepo } = GOOD;
    assert.equal(zLandingOpenSourceInput.safeParse(noRepo).success, false);
    assert.equal(zLandingOpenSourceInput.safeParse({ ...GOOD, repoUrl: "   " }).success, false);
  });

  test("a link that is not a public repository on a code host is refused", () => {
    for (const repoUrl of [
      "not a url",
      "github.com/org/repo",
      "ftp://github.com/org/repo",
      "javascript:alert(1)",
      "https://example.com/org/repo",
      "https://evilgithub.com/org/repo",
      "https://github.com.evil.example/org/repo",
      "https://github.com",
      "https://github.com/",
      "https://user:pass@github.com/org/repo",
      "https://github.com/org/re po",
      `https://github.com/${"a".repeat(300)}`,
    ]) {
      assert.equal(
        zLandingOpenSourceInput.safeParse({ ...GOOD, repoUrl }).success,
        false,
        repoUrl.slice(0, 60),
      );
    }
  });

  test("links on the known code hosts are accepted, http or https", () => {
    for (const repoUrl of [
      "https://github.com/org/repo",
      "http://github.com/org/repo",
      "https://www.github.com/org/repo/",
      "https://gitlab.com/group/sub/project",
      "https://bitbucket.org/team/repo",
      "https://codeberg.org/user/repo",
      "https://git.sr.ht/~user/repo",
    ]) {
      assert.equal(isPublicRepoUrl(repoUrl), true, repoUrl);
    }
  });

  test("a bad email, a note over 1000 characters and a wrong consent version are refused", () => {
    for (const patch of [
      { email: "nobody" },
      { email: "" },
      { about: "m".repeat(1001) },
      { about: "bell\u0007" },
      { consentVersion: "1999-01-01" },
      { fillMs: -1 },
    ]) {
      assert.equal(
        zLandingOpenSourceInput.safeParse({ ...GOOD, ...patch }).success,
        false,
        JSON.stringify(patch).slice(0, 60),
      );
    }
  });

  test("a filled honeypot still parses, so the server can drop it quietly", () => {
    const lead = zLandingOpenSourceInput.parse({ ...GOOD, website: "https://spam.example" });
    assert.equal(lead.website, "https://spam.example");
  });
});

describe("parseLandingLeadRequest for an open-source request", () => {
  test("picks the open-source shape by its source and says so through the guard", () => {
    const parsed = parseLandingLeadRequest(GOOD);
    assert.equal(parsed.success, true);
    if (!parsed.success) return;
    assert.equal(isLandingOpenSourceRequest(parsed.data), true);
    assert.equal(isLandingVolumeContact(parsed.data), false);
  });

  test("a refusal says what to check and never echoes what was typed", () => {
    const body = { ...GOOD, repoUrl: "https://example.com/secret-token-123" };
    assert.equal(parseLandingLeadRequest(body).success, false);
    const words = landingLeadRefusalCopy(body);
    assert.match(words, /repository link/);
    assert.ok(!words.includes("secret-token-123"));
  });

  test("the volume source keeps its own shape and words", () => {
    const body = { ...GOOD, source: LANDING_VOLUME_LEAD_SOURCE };
    assert.equal(parseLandingLeadRequest(body).success, false);
    assert.equal(landingLeadRefusalCopy(body), "Check the form and send it again.");
  });
});
