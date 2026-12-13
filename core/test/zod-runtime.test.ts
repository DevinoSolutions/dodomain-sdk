import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { globalConfig } from "zod/v4/core";

import { z } from "../src/zod-runtime.ts";

const PACKAGE_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const SRC = join(PACKAGE_ROOT, "src");

test("packages/core declares zod-runtime as a side effect, so the bundler keeps the browser's jitless switch", () => {
  // zod-runtime's only consumed export is a re-export of zod's own `z`; the
  // `config({ jitless: true })` call is a module-scope side effect. Under
  // `"sideEffects": false` the bundler is entitled to drop that module's body
  // and wire every import straight to "zod" — and Turbopack did exactly that:
  // on 2026-09-22 the config call was in none of the 16 chunks prod's connect
  // page loads, while zod's `Function("")` probe sat in one, and the CSP kept
  // reporting it from real integrator embeds for two weeks after the "fix"
  // (Sentry DODOMAIN-WEB-K, 11 events / 5 users). Listing the file keeps it.
  const manifest = JSON.parse(readFileSync(join(PACKAGE_ROOT, "package.json"), "utf8")) as {
    sideEffects?: unknown;
  };
  assert.ok(
    Array.isArray(manifest.sideEffects) && manifest.sideEffects.includes("./src/zod-runtime.ts"),
    `packages/core/package.json "sideEffects" must be an array listing "./src/zod-runtime.ts" (got ${JSON.stringify(manifest.sideEffects)}). ` +
      "Anything else lets the bundler drop zod-runtime's config() call, and zod's eval probe returns to the connect page (DODOMAIN-WEB-K, 2026-09-22).",
  );
});

test("every Next app that ships zod to the browser switches its eval probe off first thing, from its instrumentation-client", () => {
  // Core's own schemas going through zod-runtime only helps if core reaches the
  // page before anything else builds a schema, and on most pages it does not:
  // zod decides `allowsEval` the first time ANY `z.object()` is constructed, by
  // any copy of zod, and its config is one object on globalThis. Measured
  // 2026-10-01: `__zod_globalConfig` was `{}` after load on /signin, /docs, the
  // landing and /connect, and DODOMAIN-WEB-K was still firing from real browsers
  // on /dashboard, /billing, /settings and /support. Next requires each app's
  // instrumentation-client before hydration, so a side-effect import of
  // zod-runtime as that file's FIRST import runs before every page and layout
  // module. The exact specifier matters: it must be the subpath core lists in
  // `sideEffects`, or the bundler may drop the config() call again.
  const repoRoot = join(PACKAGE_ROOT, "..", "..");
  // apps/docs is not listed: since 2026-11-21 it ships NO zod to the browser
  // (the test below), so there is no probe to switch off, and importing
  // zod-runtime there would itself put all of zod back on every docs page.
  // apps/landing imports the switch ALONE (zod-jitless): zod-runtime also
  // carries core's `z`, i.e. all of classic zod, and importing it from the
  // landing's instrumentation-client shipped ~66 KB of compressed zod to every
  // landing page, /privacy included (measured 2026-12-10). Either subpath sets
  // the same page-wide config; both are listed in `sideEffects`.
  const clients: [string, string][] = [
    ["apps/web/src/instrumentation-client.ts", "@dodomain/core/zod-runtime"],
    ["apps/landing/src/instrumentation-client.ts", "@dodomain/core/zod-jitless"],
  ];
  for (const [relative, specifier] of clients) {
    const source = readFileSync(join(repoRoot, relative), "utf8");
    const firstImport = /^import\s[^;]*;/m.exec(source)?.[0];
    assert.equal(
      firstImport,
      `import "${specifier}";`,
      `${relative} must open with \`import "${specifier}";\` before any other import (got ${JSON.stringify(firstImport)}). ` +
        "Anything that imports first can build a zod schema before jitless is set, and the CSP logs zod's eval probe again (DODOMAIN-WEB-K).",
    );
  }
  const manifest = JSON.parse(readFileSync(join(PACKAGE_ROOT, "package.json"), "utf8")) as {
    exports?: Record<string, string>;
  };
  assert.equal(
    manifest.exports?.["./zod-runtime"],
    "./src/zod-runtime.ts",
    'packages/core must export "./zod-runtime" as the side-effect-listed file',
  );
  assert.equal(
    manifest.exports?.["./zod-jitless"],
    "./src/zod-jitless.ts",
    'packages/core must export "./zod-jitless" as the side-effect-listed file',
  );
});

test("the jitless switch is a side effect the bundler keeps, and it pulls in no zod schema library", () => {
  // zod-jitless.ts is the landing's whole instrumentation-client. Two ways it
  // can quietly stop working: the bundler drops its body (not listed in
  // `sideEffects`, the 2026-09-22 failure above), or it grows an import of the
  // classic "zod" namespace and every landing page ships all of zod again
  // (66 KB compressed, the 2026-12-10 measurement). zod-runtime must still
  // import it, so core's own schemas keep the switch too.
  const manifest = JSON.parse(readFileSync(join(PACKAGE_ROOT, "package.json"), "utf8")) as {
    sideEffects?: unknown;
  };
  assert.ok(
    Array.isArray(manifest.sideEffects) && manifest.sideEffects.includes("./src/zod-jitless.ts"),
    'packages/core/package.json "sideEffects" must list "./src/zod-jitless.ts", or the bundler may drop the config() call',
  );
  const jitless = readFileSync(join(SRC, "zod-jitless.ts"), "utf8");
  const specifiers = [...jitless.matchAll(/^import\s[^;]*?["']([^"']+)["'];/gm)].map((m) => m[1]);
  assert.deepEqual(
    specifiers,
    ["zod/v4/core"],
    "zod-jitless.ts may import only zod/v4/core (config), never the zod schema library",
  );
  const runtime = readFileSync(join(SRC, "zod-runtime.ts"), "utf8");
  assert.match(
    runtime,
    /^import "\.\/zod-jitless\.ts";/m,
    "zod-runtime.ts must import ./zod-jitless.ts so core's schemas keep the switch",
  );
});

test("the docs ship no zod to the browser, so they need no eval-probe switch, and the build gate holds that", () => {
  // 2026-11-21: one client import of the docs env module (t3-env) and one of a
  // constant from @dodomain/core/schemas shipped all of zod (93 KB compressed,
  // ~240 ms of main-thread script on a throttled phone) to every docs page, and
  // the docs Lighthouse performance floor failed on it. With no zod there, the
  // enforcing CSP has no eval probe to report. Two halves keep it that way: no
  // instrumentation-client re-importing zod via zod-runtime, and the post-build
  // gate that fails on any zod chunk in apps/docs/.next/static.
  const repoRoot = join(PACKAGE_ROOT, "..", "..");
  let docsClient: string | null = null;
  try {
    docsClient = readFileSync(join(repoRoot, "apps/docs/instrumentation-client.ts"), "utf8");
  } catch {
    docsClient = null;
  }
  assert.ok(
    docsClient === null || !docsClient.includes("zod-runtime"),
    "apps/docs/instrumentation-client.ts must not import @dodomain/core/zod-runtime: that import alone ships zod to every docs page",
  );
  const gate = readFileSync(join(repoRoot, "scripts/check-client-bundle-bans.sh"), "utf8");
  assert.match(gate, /DOCS_STATIC_DIR="apps\/docs\/\.next\/static"/);
  assert.match(gate, /\\\$ZodType/, "the gate greps the docs chunks for zod's $ZodType marker");
});

test("importing zod through zod-runtime leaves Node untouched — jitless is browser-only", () => {
  // This suite runs in Node, where there is no CSP and JIT-compiled validators
  // are simply faster. The accommodation is guarded on `window`, so the
  // integrator SDK (packages/node, which ships this module into THEIR process)
  // and apps/web's server tree keep zod at full speed. If this ever flips, the
  // guard has been dropped and every server-side parse got slower for a
  // browser-only reason.
  assert.equal(
    globalConfig.jitless,
    undefined,
    "jitless must stay unset outside the browser (typeof window === 'undefined' here)",
  );
  assert.equal(z.string().parse("still a working zod handle"), "still a working zod handle");
});

test("every core module that builds a schema goes through the one zod door", () => {
  // The companion to scripts/check-boundary-schema-bans.sh check #3, kept here
  // too so the rule survives a run of the unit suites alone: a core file that
  // imports zod directly produces schemas that never saw the jitless config,
  // and zod's Function("") probe — the CSP violation this whole arrangement
  // exists to stop (Sentry DODOMAIN-WEB-K, 2026-09-07) — quietly returns on
  // whichever page bundles it.
  const offenders = readdirSync(SRC, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name.endsWith(".ts"))
    .map((entry) => ({ dir: entry.parentPath, name: entry.name }))
    .filter(({ name }) => name !== "zod-runtime.ts")
    .filter(({ dir, name }) =>
      /^\s*import .*from "zod"/m.test(readFileSync(join(dir, name), "utf8")),
    )
    .map(({ name }) => name);
  assert.deepEqual(
    offenders,
    [],
    'these files import zod directly; use `import { z } from "./zod-runtime.ts"`',
  );
});
