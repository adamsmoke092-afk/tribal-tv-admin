/**
 * Pool unit tests: the decisions that are pure functions of their inputs.
 *
 * These do not touch a database and do not make an upstream call. What they
 * protect is the part that is easy to break by accident and expensive to
 * break in production: the live-row predicate, the backoff, the poll bounds
 * and the install-id rule.
 *
 * The concurrency behaviour -- ten simultaneous first requests producing one
 * mint, a lease forced into the past, the pool bound under a cold-start
 * burst -- needs a real database and a deployed function, because it has to
 * make REAL upstream calls to be worth anything. That is the separate
 * vod-concurrency workflow, not this file.
 *
 * Run:
 *   deno test --allow-env supabase/functions/_shared/sessionPool.test.ts
 */

import { assertEquals, assertFalse, assertNotEquals, assert } from "https://deno.land/std@0.224.0/assert/mod.ts";
import { isValidInstallId } from "./installId.ts";
import { parseJwtClaims } from "./upstream.ts";
import {
  asProfile,
  BREAKER_FAILURES_PER_MINUTE,
  BREAKER_WINDOW_SECONDS,
  FAILED_BACKOFF_SECONDS,
  LEASE_SECONDS,
  LIVE_PREDICATE,
  POLL_ATTEMPTS,
  POLL_INTERVAL_MS,
} from "./sessionPool.ts";

Deno.test("the live-row predicate is the one that was verified by hand", () => {
  // This exact string was checked against the live table before any of this
  // code existed. It is pinned here because it is the kind of line that gets
  // "tidied" into the shorter, wrong form:
  //
  //   status IN ('active','minting') AND expires_at > now()
  //
  // which excludes every in-flight mint, because a minting row's expires_at
  // is NULL -- and an in-flight mint is exactly what a concurrent cold start
  // is. Ten simultaneous first requests would then count zero live rows,
  // all pass the bound, and all mint.
  assertEquals(
    LIVE_PREDICATE,
    "status='minting' OR (status='active' AND expires_at > now())",
  );

  // The failure mode, stated as a test so the reasoning is on the record.
  assertFalse(LIVE_PREDICATE.includes("IN ('active','minting')"));
  assertFalse(LIVE_PREDICATE.includes("status in"));
});

Deno.test("the lease and the backoff are both 30 seconds", () => {
  // The lease is what stops a crashed minter from wedging an install; the
  // backoff is what stops a persistent upstream failure from retrying the
  // login on every request.
  assertEquals(LEASE_SECONDS, 30);
  assertEquals(FAILED_BACKOFF_SECONDS, 30);
});

Deno.test("the poll is bounded at about two seconds", () => {
  // 150ms x 13 is ~2s. A 10ms interval would be 200 queries per waiting
  // request, and 1,800 queries for nine racers on one cold start.
  assertEquals(POLL_INTERVAL_MS, 150);
  assertEquals(POLL_ATTEMPTS, 13);
  const totalMs = POLL_INTERVAL_MS * POLL_ATTEMPTS;
  assert(totalMs >= 1_900 && totalMs <= 2_100);
});

Deno.test("the breaker opens on ten failed mints in a minute", () => {
  assertEquals(BREAKER_FAILURES_PER_MINUTE, 10);
  assertEquals(BREAKER_WINDOW_SECONDS, 60);
});

Deno.test("an install id must be 32-128 characters of hex or base64url", () => {
  // The shape the client sends: the SHA-256 of its ANDROID_ID.
  assert(isValidInstallId("a".repeat(64)));
  assert(isValidInstallId("0123456789abcdef".repeat(4)));
  // base64url's own alphabet.
  assert(isValidInstallId("A".repeat(31) + "-_" + "B".repeat(31)));

  assertFalse(isValidInstallId(null));
  assertFalse(isValidInstallId(""));
  assertFalse(isValidInstallId("a".repeat(31)));
  assertFalse(isValidInstallId("a".repeat(129)));
  // Characters outside the alphabet: a space, a slash, a plus.
  assertFalse(isValidInstallId("a".repeat(63) + " "));
  assertFalse(isValidInstallId("a".repeat(63) + "/"));
  assertFalse(isValidInstallId("a".repeat(63) + "+"));
});

Deno.test("the JWT claims read the expiry and the user", () => {
  // A token shaped like the upstream's: header.payload.signature, with the
  // payload base64url-encoded and unpadded.
  const payload = { userId: "2967583590080572472", exp: 1793932240 };
  const encoded = btoa(JSON.stringify(payload))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
  const token = `header.${encoded}.signature`;

  const claims = parseJwtClaims(token);
  assertEquals(claims.userId, "2967583590080572472");
  assertEquals(claims.exp, 1793932240);
});

Deno.test("the JWT claims accept uid and sub as the user field", () => {
  for (const field of ["uid", "sub"]) {
    const encoded = btoa(JSON.stringify({ [field]: "42", exp: 1 }))
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");
    const claims = parseJwtClaims(`h.${encoded}.s`);
    assertEquals(claims.userId, "42");
  }
});

Deno.test("a token that is not a JWT yields nulls, not a crash", () => {
  // The upstream's token might not be a JWT on some day, and the row's
  // expiry then falls back to the rotation ceiling. Throwing here would fail
  // the mint instead.
  assertEquals(parseJwtClaims("").userId, null);
  assertEquals(parseJwtClaims("").exp, null);
  assertEquals(parseJwtClaims("not-a-jwt").userId, null);
  assertEquals(parseJwtClaims("a.b").exp, null);
  // A payload that is not JSON.
  assertEquals(parseJwtClaims("a.!!!!.c").exp, null);
  assertNotEquals(parseJwtClaims("a.eyJ4IjoxfQ.c").exp, undefined);
});

Deno.test("a device profile stored as a JSON string is parsed back into an object", () => {
  // Rows written before the double-encoding fix hold a JSON STRING inside the
  // jsonb column, so the driver hands back a JS string. Reading `.ua` off it
  // gave undefined, and the upstream saw an empty User-Agent.
  const profile = {
    ua: "com.example.agent/1.0 (Linux; U; Android 12; en_US)",
    info: { package_name: "com.example.app" },
    spoofedIp: "103.241.1.2",
  };
  assertEquals(asProfile(JSON.stringify(profile)), profile);

  // An object already in the right shape passes through with its content
  // intact -- the fix must not change what a correctly stored row means.
  assertEquals(asProfile(profile), profile);
});

Deno.test("a device profile that is not an object is an empty profile", () => {
  // A profile that cannot be read must not take the request down: the
  // signer falls back to its defaults.
  assertEquals(asProfile(null), {});
  assertEquals(asProfile(undefined), {});

  // A string that is not JSON at all.
  assertEquals(asProfile("{not json"), {});

  // JSON that parses, but to something that is not an object.
  assertEquals(asProfile("[1,2,3]"), {});
  assertEquals(asProfile("42"), {});
  assertEquals(asProfile('"a string"'), {});

  // An array passed in directly, not as a string.
  assertEquals(asProfile([{ ua: "agent" }]), {});
});
