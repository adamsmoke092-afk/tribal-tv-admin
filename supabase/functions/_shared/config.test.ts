import { assert, assertEquals } from "https://deno.land/std@0.224.0/assert/mod.ts";
import { boolFromConfig, CONFIG_TTL_MS } from "./config.ts";

/**
 * The config reader's shapes, and the fallback that decides whether a
 * missing row stops the tier.
 *
 * No network, no database, no secrets: this imports config.ts, which imports
 * db.ts, and db.ts only opens a connection when its `db()` is CALLED. So
 * importing it here is free and the test runs on every push.
 *
 * WHY THIS FILE EXISTS. The `enable_vod` row is read by TWO sides with TWO
 * opposite defaults -- the proxy treats a missing row as ENABLED (it is a
 * kill switch, and a tier that 503s itself because a migration has not run
 * is a far worse failure than the one it prevents), while the app treats a
 * missing row as OFF (it decides whether to SHOW the movies tab). That
 * asymmetry is deliberate, and it is exactly the kind of thing a future edit
 * "fixes" into consistency without understanding why it was split. These
 * assertions are what says so.
 *
 * The SHAPE matters for the same reason and in the other direction: the app
 * only reads the row when its jsonb value is an OBJECT (it skips anything
 * else silently), so the contract between the two sides is
 * `{"enabled": <bool>}`. The proxy is the forgiving side and accepts more
 * shapes; the app is not. The live test
 * ("offline: the tier-wide kill switch stops every request") writes the
 * object form, so it proves the proxy end of the contract against the live
 * database.
 */

Deno.test("the object shape both sides agree on is read", () => {
  // `{"enabled": true}` is the contract. The migration writes it, the app
  // reads it, the live test writes it.
  assertEquals(boolFromConfig({ enabled: true }, false), true);
  assertEquals(boolFromConfig({ enabled: false }, true), false);
});

Deno.test("a bare boolean is read too", () => {
  // The proxy is the forgiving side. The app would IGNORE this shape, which
  // is why the row must be the object form.
  assertEquals(boolFromConfig(true, false), true);
  assertEquals(boolFromConfig(false, true), false);
});

Deno.test("the strings true and false are read", () => {
  assertEquals(boolFromConfig("true", false), true);
  assertEquals(boolFromConfig("false", true), false);
  // The quotes and the whitespace a hand-written row tends to carry.
  assertEquals(boolFromConfig('"true"', false), true);
  assertEquals(boolFromConfig("  TRUE  ", false), true);
});

Deno.test("a MISSING row takes the fallback, and the kill switch's fallback is ENABLED", () => {
  // THIS IS THE LOAD-BEARING ONE. Absent means ENABLED on the proxy.
  //
  // The opposite default on the app (absent means OFF) is deliberate and is
  // documented on both read sites. If this assertion ever has to change, it
  // changes because the two sides were UNIFIED ON PURPOSE, not because a
  // value was typed wrong.
  assertEquals(boolFromConfig(undefined, true), true);
  assertEquals(boolFromConfig(null, true), true);

  // And the same call with the app's default gives the app's answer, so the
  // difference between the two sides is visible in one place.
  assertEquals(boolFromConfig(undefined, false), false);
});

Deno.test("a malformed row takes the fallback rather than stopping the tier", () => {
  // A configuration mistake must not be able to take the tier down. With the
  // kill switch's fallback (enabled) a malformed row leaves the tier SERVING,
  // which is the safe direction: the operator sees a row that does not do
  // what they think, not a tier that has stopped.
  assertEquals(boolFromConfig({ enabled: "maybe" }, true), true);
  assertEquals(boolFromConfig({ nothing: "useful" }, true), true);
  assertEquals(boolFromConfig(42, true), true);
  assertEquals(boolFromConfig("", true), true);
});

Deno.test("the config cache is short enough for the switch to be a switch", () => {
  // The TTL is what bounds how long a warm isolate can keep serving the old
  // value. A minute is the outer limit: past that, "flip the row and wait" is
  // no longer an answer, and the switch stops being usable in an incident.
  assert(CONFIG_TTL_MS > 0, "the config must not be cached forever");
  assert(
    CONFIG_TTL_MS <= 60_000,
    `the config cache is ${CONFIG_TTL_MS}ms, which is longer than a minute; ` +
      "a kill switch nobody can rely on in an incident is not a kill switch",
  );
});
