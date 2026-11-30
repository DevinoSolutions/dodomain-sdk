// The keyless proof-of-work header's NAME and nonce bound, with no zod in the
// module graph. Browser code (packages/ui agent-setup.ts, behind the docs' and
// landing's Connect AI panel on every page) needs only these two constants;
// importing them from ./schemas.ts shipped that whole module and all of zod
// (93 KB compressed, ~240 ms of main-thread script on a throttled phone) to
// every docs page, and the docs Lighthouse performance floor failed on it.
// ./schemas.ts re-exports both, so server imports are unchanged.

/** The request header an ANONYMOUS keyless start carries its proof of work in
 * (T-18329): `<challenge>:<nonce>`, the challenge from a `428
 * KEYLESS_PROOF_REQUIRED` answer and a decimal nonce of at most
 * KEYLESS_PROOF_MAX_NONCE_DIGITS digits. One home for the server
 * (apps/web/src/lib/keyless-proof.ts) and the published spec. */
export const KEYLESS_PROOF_HEADER = "DoDomain-Keyless-Proof";
export const KEYLESS_PROOF_MAX_NONCE_DIGITS = 32;
