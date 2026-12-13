// customerRef (data moat N6, T-24645): the integrator's own id for the customer
// a session is for. It groups the Customers directory and is echoed on webhooks,
// so it must stay a short opaque id: an email or a name (personal data) is
// refused at the boundary, before it is stored or sent anywhere.
import assert from "node:assert/strict";
import { describe, test } from "node:test";

import {
  CUSTOMER_REF_MAX,
  zCreateSessionInput,
  zCustomerRef,
  zConnectionVerifiedPayload,
} from "../src/index.ts";

describe("zCustomerRef", () => {
  test("ids like the ones integrators already use are accepted", () => {
    for (const ok of ["cus_123", "acct-9", "org:42", "user.7", "A", "x".repeat(CUSTOMER_REF_MAX)]) {
      assert.equal(zCustomerRef.safeParse(ok).success, true, ok);
    }
  });

  test("an email, a name with a space, an over-long or empty value is refused", () => {
    for (const bad of [
      "jane@acme.com",
      "Jane Doe",
      "x".repeat(CUSTOMER_REF_MAX + 1),
      "",
      "-leading",
      "a/b",
    ]) {
      assert.equal(zCustomerRef.safeParse(bad).success, false, bad);
    }
  });
});

describe("customerRef at the boundaries", () => {
  test("session create accepts an optional customerRef and refuses an email in it", () => {
    const base = { domain: "acme.com", records: [{ type: "TXT", host: "_v", value: "x" }] };
    const without = zCreateSessionInput.safeParse(base);
    const withRef = zCreateSessionInput.safeParse({ ...base, customerRef: "cus_1" });
    const withEmail = zCreateSessionInput.safeParse({ ...base, customerRef: "a@b.co" });
    assert.equal(without.success, true, JSON.stringify(without.error?.issues));
    assert.equal(withRef.success, true);
    if (withRef.success) assert.equal(withRef.data.customerRef, "cus_1");
    assert.equal(withEmail.success, false);
  });

  test("a webhook payload may carry the session's customerRef", () => {
    const shape = zConnectionVerifiedPayload.shape as Record<string, unknown>;
    assert.equal("customerRef" in shape, true);
  });
});
