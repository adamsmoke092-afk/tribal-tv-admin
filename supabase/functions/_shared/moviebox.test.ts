/**
 * Two jobs in one file, and they are here together on purpose.
 *
 * 1. The RFC 1321 vectors for `_shared/md5.ts`. Its header has claimed since it
 *    was written that they are "verified ... in moviebox.test.ts", and that
 *    file did not exist until now -- so the claim was an intention, not a
 *    fact. This makes it true.
 *
 * 2. The `{ data: ... }` envelope, pinned. On 2026-11-25 the live mint failed
 *    with `visitor-login did not return a token
 *    (https://api6.aoneroom.com:200)`: the port had dropped the unwrap that
 *    BOTH reference clients perform before reading `token`
 *    (client.py:303-308, MovieBoxClient.kt:479-483), so it read a top-level
 *    `token` off the wrapper and found nothing, against a perfectly healthy
 *    HTTP 200. The fixtures below fail loudly if that unwrap is ever removed
 *    again.
 *
 * Nothing here touches the network or the environment, so this runs on every
 * push. `deno.yml` names it explicitly -- that workflow lists files, it does
 * not glob.
 */

import { assertEquals } from "https://deno.land/std@0.224.0/assert/mod.ts";
import { md5Bytes, md5HexUtf8 } from "./md5.ts";
import { unwrapEnvelope } from "./moviebox.ts";
import { describeShape, shapeSummary } from "./shape.ts";

/**
 * RFC 1321, appendix A.5.
 *
 * The three short ones exercise a single padded block; the three long ones
 * cross a block boundary, which is where the little-endian length field and
 * the 0x80 padding bit are actually tested. The empty string is separate again
 * -- it is the case where the padding IS the whole message.
 */
const RFC1321: ReadonlyArray<readonly [string, string]> = [
  ["", "d41d8cd98f00b204e9800998ecf8427e"],
  ["a", "0cc175b9c0f1b6a831c399e269772661"],
  ["abc", "900150983cd24fb0d6963f7d28e17f72"],
  ["message digest", "f96b697d7cb7938d525a2f31aaf161d0"],
  ["abcdefghijklmnopqrstuvwxyz", "c3fcd3d76192e4007dfb496cca67e13b"],
  [
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
    "d174ab98d277d9f5a5611c2c9f419d9f",
  ],
  [
    "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
    "57edf4a22be3c955ac49da2e2107b67a",
  ],
];

Deno.test("md5: RFC 1321 vectors, over utf8", () => {
  for (const [input, expected] of RFC1321) {
    assertEquals(md5HexUtf8(input), expected, `md5(${JSON.stringify(input)})`);
  }
});

Deno.test("md5: the byte path agrees with the utf8 path", () => {
  // md5Bytes is what the body hash uses directly, and it must not diverge from
  // the string helper -- a divergence would change the signed canonical string
  // and surface upstream as a 403 that reads like an expired token.
  const bytes = new TextEncoder().encode("abc");
  assertEquals(md5Bytes(bytes).length, 16);
  assertEquals(
    Array.from(md5Bytes(bytes), (b) => b.toString(16).padStart(2, "0")).join(""),
    "900150983cd24fb0d6963f7d28e17f72",
  );
});

Deno.test("the visitor-login envelope is unwrapped, not read raw", () => {
  // The live body, in the shape both references read. A top-level `token` is
  // NOT present, which is the whole bug: `upstream.ts` looked for exactly that
  // and found nothing.
  const raw = {
    code: 0,
    message: "",
    data: { token: "header.payload.signature", uid: "2967583590080572472" },
  };

  const unwrapped = unwrapEnvelope(raw) as Record<string, unknown>;
  assertEquals(unwrapped.token, "header.payload.signature");
  assertEquals(unwrapped.uid, "2967583590080572472");
});

Deno.test("an unwrapped body is passed through unchanged", () => {
  // The rule is conditional, exactly as client.py's is: the reference only
  // unwraps when `data` is present AND not null. A body that is already the
  // payload must not be mangled.
  assertEquals(unwrapEnvelope({ token: "abc" }), { token: "abc" });
});

Deno.test("null and absent data are not unwrapped", () => {
  // `{"data": null}` is what a 200-wrapped failure looks like, and unwrapping
  // it to `null` would turn one confusing error into another.
  assertEquals(unwrapEnvelope({ data: null }), { data: null });
  assertEquals(unwrapEnvelope({ code: 0, data: undefined }), { code: 0, data: undefined });
  assertEquals(unwrapEnvelope({ code: 0 }), { code: 0 });
});

Deno.test("a non-object payload is returned as-is", () => {
  // Python's guard is `isinstance(payload, dict)`, so arrays and scalars never
  // reach the unwrap at all.
  assertEquals(unwrapEnvelope(null), null);
  assertEquals(unwrapEnvelope("body"), "body");
  assertEquals(unwrapEnvelope(42), 42);
  assertEquals(unwrapEnvelope([1, 2]), [1, 2]);
});

Deno.test("data: false is unwrapped, because only null is excluded", () => {
  // Documenting a deliberate faithfulness to the reference rather than an
  // oversight: client.py tests `is not None` and Kotlin tests `!isNull`, so a
  // falsy-but-present `data` is unwrapped by both.
  assertEquals(unwrapEnvelope({ data: false }), false);
});

Deno.test("shapeSummary names keys and types, never values", () => {
  // This is the line that goes into a mint failure. It has to be specific
  // enough to identify a wrapper and safe enough to paste into a CI log.
  assertEquals(
    shapeSummary({ code: 0, message: "", data: { token: "secret", uid: "42" } }),
    "keys: code:number, message:string, data:object{token,uid}",
  );
  assertEquals(shapeSummary({ token: "secret" }), "keys: token:string");
});

Deno.test("shapeSummary handles the empty and malformed bodies", () => {
  // The three cases a status code cannot distinguish, and the reason this
  // function exists at all.
  assertEquals(shapeSummary(null), "body: null");
  assertEquals(shapeSummary([1, 2, 3]), "body: array(3)");
  assertEquals(shapeSummary("nope"), "body: string(4 chars)");
  assertEquals(shapeSummary(7), "body: number");
});

Deno.test("describeShape never emits a whole value", () => {
  // The samples are for recognising a shape. A 2,000-character token must not
  // end up in a log because someone walked a payload with a debugger helper.
  const long = "x".repeat(2_000);
  const fields = describeShape({ data: { token: long } });
  const token = fields.find((f) => f.path === "data.token");

  if (!token) throw new Error("expected a data.token field");
  if (token.sample.includes(long)) throw new Error("the sample leaked the whole value");
  assertEquals(token.expiryish, true, "a field named token is expiry-ish");
});
