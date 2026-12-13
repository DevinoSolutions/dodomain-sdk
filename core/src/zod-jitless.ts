// The browser half of zod-runtime.ts, on its own: switch zod's JIT (and the
// `Function("")` probe that decides it) off, and NOTHING else. Read
// zod-runtime.ts for why the switch exists (Sentry DODOMAIN-WEB-K) and why it
// must run before any schema is built.
//
// Why a separate file: zod-runtime.ts also hands core its `z`, and that import
// is the whole classic zod library, every locale included. apps/landing's
// instrumentation-client imported zod-runtime for the switch alone, which put
// ~66 KB of compressed zod (~300 KB of script to parse) on EVERY landing page,
// /privacy and /terms included, where no schema is ever built (measured
// 2026-12-10). `config` from "zod/v4/core" writes the same page-wide global
// (`globalThis.__zod_globalConfig`) every zod copy reads, without pulling in a
// schema class. A side effect by design: packages/core lists this file in
// `sideEffects`, and zod-runtime.test.ts fails the build if it stops.
import { config } from "zod/v4/core";

if (typeof window !== "undefined") {
  config({ jitless: true });
}
