/**
 * The concurrency suite: the pool's claims under real concurrency, against the
 * DEPLOYED function and the LIVE database.
 *
 * These are the plan's tests 18, 19, 26, 27 and 28. They are here, in CI,
 * rather than on a phone because they need real concurrent HTTP calls against
 * a deployed function -- and because a suite that mocks the database would
 * have mocked away the very thing being tested: the advisory lock.
 *
 * What each one proves:
 *
 *   18  concurrent first requests on ONE install produce exactly ONE upstream
 *       login. This is the test the plan's review history caught the
 *       claim-then-mint redesign for: if the claim does not hold, extra mints
 *       happen, extra upstream sessions are burned, and none of them is
 *       visible in the pool.
 *
 *       The plan says TEN simultaneous. This plan's Edge Runtime serves about
 *       four concurrent invocations, so ten come back 546
 *       WORKER_RESOURCE_LIMIT or 504 after a 150-second idle timeout --
 *       measured, on two separate runs. The ten-way race is therefore proved
 *       at the database layer by _shared/sessionPool.concurrency.test.ts, and
 *       this keeps four as an end-to-end smoke test of the whole pipeline.
 *
 *   19  a lease forced into the past mid-flight is reclaimed by the next
 *       request, rather than wedging that install forever.
 *
 *   26  a cold-start burst above POOL_SIZE evicts the stalest rows and never
 *       leaves more live rows than the bound allows. Fired in waves of four,
 *       for the same platform reason as 18.
 *
 *   27  the device limit refuses a second install while every row the
 *       principal holds is fresh, and evicts instead once one is stale.
 *
 *   28  a reinstall -- the SAME install id -- reuses the same row instead of
 *       creating a second one, so it does not reach the device limit.
 *
 * Requirements (CI secrets):
 *   SUPABASE_ACCESS_TOKEN  a project PAT, for the SQL the setup and teardown
 *                          need. It runs through the Management API.
 *   VOD_TEST_EMAIL         a dedicated test account.
 *   VOD_TEST_PASSWORD      its password.
 *
 * The suite makes REAL upstream calls and mints REAL upstream sessions. That
 * is the point: a mock would not have caught the in-flight-mint counting
 * bug. It also means the suite should be run when nothing else is using the
 * pool.
 *
 * WHY EVERY TEST CLEANS THE CACHE AND THE QUOTA WINDOWS. The catalog cache is
 * keyed by route + params with NO install id and NO user id, and /search lives
 * for an hour. A warm entry is therefore served to a request that is meant to
 * reach the pool, and the claim, the device limit and the eviction are all
 * skipped -- the test passes while testing nothing. The quota window is per
 * (user, install, hour), so repeated runs inside one hour would otherwise turn
 * a later request into a 429. Every test that asserts on the pool empties both
 * first and uses its own keyword, so no two requests can share a cache key.
 */

import { assert, assertEquals } from "https://deno.land/std@0.224.0/assert/mod.ts";

const PROJECT_REF = Deno.env.get("SUPABASE_PROJECT_REF") ?? "jigzoerxsbumpijksveo";
const SUPABASE_URL = `https://${PROJECT_REF}.supabase.co`;
const FUNCTION_URL = `${SUPABASE_URL}/functions/v1/vod-proxy`;
const MGMT_URL = `https://api.supabase.com/v1/projects/${PROJECT_REF}/database/query`;

const TOKEN = Deno.env.get("SUPABASE_ACCESS_TOKEN") ?? "";
const EMAIL = Deno.env.get("VOD_TEST_EMAIL") ?? "";
const PASSWORD = Deno.env.get("VOD_TEST_PASSWORD") ?? "";
const PUBLISHABLE_KEY = Deno.env.get("SUPABASE_PUBLISHABLE_KEY") ?? "";

function requireSecrets(): void {
  const missing: string[] = [];
  if (!TOKEN) missing.push("SUPABASE_ACCESS_TOKEN");
  if (!EMAIL) missing.push("VOD_TEST_EMAIL");
  if (!PASSWORD) missing.push("VOD_TEST_PASSWORD");
  if (!PUBLISHABLE_KEY) missing.push("SUPABASE_PUBLISHABLE_KEY");
  if (missing.length > 0) {
    throw new Error(
      `missing secrets: ${missing.join(", ")}. Without them the suite would ` +
        `pass by asserting nothing, which is worse than failing.`,
    );
  }
}

/** Run SQL through the Management API. */
async function sql(query: string): Promise<Array<Record<string, unknown>>> {
  const response = await fetch(MGMT_URL, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${TOKEN}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ query }),
  });

  if (!response.ok) {
    throw new Error(`SQL failed (${response.status}): ${await response.text()}`);
  }
  return await response.json() as Array<Record<string, unknown>>;
}

async function scalar(query: string): Promise<number> {
  const rows = await sql(query);
  const first = Object.values(rows[0] ?? {})[0];
  return Number(first ?? 0);
}

let accessToken = "";
let userId = "";

/** Sign the test account in. The token is a Supabase JWT; `sub` is the user id. */
async function signIn(): Promise<void> {
  const response = await fetch(`${SUPABASE_URL}/auth/v1/token?grant_type=password`, {
    method: "POST",
    headers: {
      apikey: PUBLISHABLE_KEY,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ email: EMAIL, password: PASSWORD }),
  });

  if (!response.ok) {
    throw new Error(`sign-in failed (${response.status}): ${await response.text()}`);
  }

  const body = await response.json() as { access_token?: string };
  if (!body.access_token) throw new Error("sign-in returned no access token");
  accessToken = body.access_token;

  const payload = JSON.parse(
    atob(
      body.access_token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/").padEnd(
        body.access_token.split(".")[1].length +
          ((4 - (body.access_token.split(".")[1].length % 4)) % 4),
        "=",
      ),
    ),
  );
  userId = String(payload.sub ?? "");
  if (!userId) throw new Error("the access token carries no sub");
}

/** A 64-character hex install id, the shape the client sends. */
function installId(seed: string): string {
  let out = "";
  let hash = 0x811c9dc5;
  for (let i = 0; i < seed.length; i++) {
    hash ^= seed.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
    out += hash.toString(16).padStart(8, "0");
  }
  return out.slice(0, 64);
}

interface CallResult {
  status: number;
  json: Record<string, unknown> | null;
}

async function callProxy(
  route: string,
  install: string,
  init: { method?: string; body?: unknown } = {},
): Promise<CallResult> {
  const response = await fetch(`${FUNCTION_URL}${route}`, {
    method: init.method ?? "GET",
    headers: {
      Authorization: `Bearer ${accessToken}`,
      apikey: PUBLISHABLE_KEY,
      "X-Install-Id": install,
      "Content-Type": "application/json",
    },
    body: init.body === undefined ? undefined : JSON.stringify(init.body),
  });

  const text = await response.text();
  let json: Record<string, unknown> | null = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  return { status: response.status, json };
}

/**
 * A one-line rendering of a response, for a log or an assertion message.
 *
 * A bare status cannot tell "the pool refused" from "the handler threw" from
 * "the database connection failed" -- all three are a number. The catch-all
 * puts the exception message in the body (index.ts:741-744) and the config
 * check names itself, so printing the body is the difference between a
 * diagnosis and a round trip to the dashboard. The first run of this suite
 * failed with ten bare 500s and this function did not exist yet.
 */
function brief(result: CallResult | undefined): string {
  if (!result) return "(no response)";
  if (!result.json) return String(result.status);
  const body = JSON.stringify(result.json);
  return `${result.status} ${body.length > 300 ? `${body.slice(0, 300)}...` : body}`;
}

/** The live-row count, using the same predicate the pool uses. */
async function liveCount(): Promise<number> {
  return await scalar(
    `select count(*)::int as n from vod_sessions
      where user_id = '${userId}'
        and (status='minting' OR (status='active' AND expires_at > now()))`,
  );
}

async function rowCount(): Promise<number> {
  return await scalar(
    `select count(*)::int as n from vod_sessions where user_id = '${userId}'`,
  );
}

async function setConfig(key: string, value: string): Promise<void> {
  await sql(
    `insert into app_config (key, value) values ('${key}', '${value}')
       on conflict (key) do update set value = excluded.value`,
  );
}

async function setDeviceLimit(limit: number): Promise<void> {
  await sql(
    `update vod_access set device_limit = ${limit} where user_id = '${userId}'`,
  );
}

async function cleanRows(): Promise<void> {
  await sql(`delete from vod_sessions where user_id = '${userId}'`);
}

async function cleanMintLog(): Promise<void> {
  await sql(`delete from vod_mint_log where created_at > now() - interval '1 hour'`);
}

/**
 * Empty the catalog cache.
 *
 * The cache key is the route plus its normalised params and carries NO install
 * id and NO user id (index.ts:241-244), with a one-hour TTL for /search. So a
 * response cached by an earlier test in this run -- or by an earlier run of
 * this suite inside the hour -- is handed to a request that is supposed to
 * reach the pool, and the pool assertions then measure nothing. A cache hit
 * returns before the quota and before the claim (index.ts:585-592), which is
 * exactly the path these tests exist to exercise.
 */
async function cleanCache(): Promise<void> {
  await sql(`delete from vod_cache where cache_key like '/search%'`);
}

/**
 * Empty the quota windows.
 *
 * The counter is per (user, install, hour bucket) and cleanRows does not touch
 * it. Ten requests in test 18 against the default limit of 60 are fine once,
 * but several runs inside one hour would make a later request a 429 and turn
 * "unexpected statuses" into a flake that reads like a pool bug.
 */
async function cleanQuota(): Promise<void> {
  await sql(`delete from vod_quota_windows where user_id = '${userId}'`);
}

Deno.test("setup: sign in and clear the test account's rows", async () => {
  requireSecrets();
  await signIn();
  await cleanRows();
  await cleanCache();
  await cleanQuota();
  assert(userId.length > 0, "the test user id is known");
});

Deno.test("18: concurrent first requests on one install mint exactly once", async () => {
  await cleanRows();
  await cleanMintLog();
  await cleanCache();
  await cleanQuota();

  const install = installId("test-18");
  const before = await scalar(
    `select count(*)::int as n from vod_mint_log where outcome = 'ok'`,
  );

  // Warm ONE isolate before the burst.
  //
  // Ten simultaneous COLD starts exceed the Edge Runtime's worker budget, and
  // the platform answers 546 WORKER_RESOURCE_LIMIT before the function runs at
  // all -- which says nothing about the pool, but does fail this test. It
  // happened on the suite's third run. /sign-out-others is handled before the
  // cache, the quota and the claim, so it warms the runtime and touches the
  // database while creating no row and no cache entry that this test measures.
  const warm = await callProxy("/sign-out-others", installId("test-18-warm"), {
    method: "POST",
    body: {},
  });
  console.log(`   warm-up: ${brief(warm)}`);
  assert(warm.status === 200, `the warm-up request must succeed (${brief(warm)})`);

  // Four requests, overlapping, with nothing cached and no row to find. Four
  // is what this plan's Edge Runtime will actually serve at once; a ten-way
  // burst comes back 546 WORKER_RESOURCE_LIMIT and proves nothing (see the
  // header). The ten-way race is proved at the database layer instead.
  const results = await Promise.all(
    Array.from({ length: 4 }, async (_, i) => {
      await new Promise((resolve) => setTimeout(resolve, i * 25));
      return await callProxy("/search", install, {
        method: "POST",
        body: { keyword: "matrix-18", page: 1, perPage: 5 },
      });
    }),
  );

  const statuses = results.map((r) => r.status);
  console.log(`   statuses: ${statuses.join(", ")}`);
  console.log(`   first answer: ${brief(results[0])}`);

  // Every request must have an answer. The losers of the race either waited
  // for the winner's session (200) or timed out of the poll (503) -- what
  // they must NOT do is fail in a way that loses the session.
  assert(
    statuses.every((s) => s === 200 || s === 503),
    `unexpected statuses: ${statuses.join(", ")}; first answer: ${brief(results[0])}`,
  );
  assert(
    statuses.filter((s) => s === 200).length >= 1,
    "at least one request must have succeeded",
  );

  const after = await scalar(
    `select count(*)::int as n from vod_mint_log where outcome = 'ok'`,
  );

  const minted = after - before;
  console.log(`   upstream logins: ${minted}`);
  console.log(`   rows for this user: ${await rowCount()}`);

  // THE assertion: one install, one mint, one row.
  assertEquals(minted, 1, "concurrent first requests must mint exactly once");
  assertEquals(await rowCount(), 1, "one install must hold exactly one row");
});

Deno.test("19: a lease forced into the past is reclaimed, not wedged", async () => {
  await cleanRows();
  await cleanCache();
  await cleanQuota();

  const install = installId("test-19");

  // One real request, so the row exists and the fingerprint is the pool's.
  const first = await callProxy("/search", install, {
    method: "POST",
    body: { keyword: "matrix-19a", page: 1, perPage: 5 },
  });
  assertEquals(first.status, 200, `the first request must succeed (${brief(first)})`);

  // Now pretend a minter died mid-flight: the row says it is minting, and its
  // lease expired an hour ago.
  await sql(
    `update vod_sessions
        set status = 'minting',
            lease_expires_at = now() - interval '1 hour',
            token = null,
            expires_at = null
      where user_id = '${userId}'`,
  );

  // A DIFFERENT keyword on purpose: same keyword would be a cache hit, and a
  // cache hit returns before the claim, so the dead lease would never be
  // exercised and this test would pass without touching the thing it tests.
  const second = await callProxy("/search", install, {
    method: "POST",
    body: { keyword: "matrix-19b", page: 1, perPage: 5 },
  });

  console.log(`   after the forced lease: ${second.status}`);
  assertEquals(
    second.status,
    200,
    "the next request must reclaim the stale lease, not wedge on it",
  );
  assertEquals(await rowCount(), 1, "the reclaimed row is the same row");
});

Deno.test("26: a cold-start burst above POOL_SIZE evicts and never exceeds the bound", async () => {
  await cleanRows();
  await cleanMintLog();
  await cleanCache();
  await cleanQuota();

  const originalPoolSize = String(
    (await sql(`select value from app_config where key = 'pool_size'`))[0]?.value ?? "500",
  );
  const bound = 5;
  const installs = 8;

  // The per-principal bound must not bite before the global one, so it is
  // lifted for this test and restored afterwards. It cannot be lifted far:
  // vod_access.device_limit has `check (device_limit between 1 and 10)`, so
  // 10 is the ceiling and 8 installs still fit under it. (A previous version
  // set 100 here, which the CHECK rejects outright -- the UPDATE throws and
  // the test never reaches the burst.)
  const originalDeviceLimit = Number(
    (await sql(`select device_limit from vod_access where user_id = '${userId}'`))[0]
      ?.device_limit ?? 2,
  );

  try {
    await setConfig("pool_size", String(bound));
    await setDeviceLimit(10);

    // A DISTINCT keyword per install. With one shared keyword every request
    // would share one cache key, the first to finish would cache it, and the
    // later ones would be cache hits -- no claim, no row, and rowCount would
    // come back short.
    //
    // Fired in waves of four, not all eight at once: eight concurrent
    // invocations exceed this plan's Edge Runtime budget (546), which would
    // fail the test for a platform reason. The eviction being measured does
    // not depend on simultaneity -- the second wave's claims run against the
    // first wave's settled rows, which is exactly when a stalest-row eviction
    // can happen.
    const results: CallResult[] = [];
    const wave = 4;
    for (let start = 0; start < installs; start += wave) {
      const batch = await Promise.all(
        Array.from({ length: Math.min(wave, installs - start) }, (_, k) => {
          const i = start + k;
          return callProxy("/search", installId(`test-26-${i}`), {
            method: "POST",
            body: { keyword: `matrix-26-${i}`, page: 1, perPage: 5 },
          });
        }),
      );
      results.push(...batch);
    }

    const statuses = results.map((r) => r.status);
    console.log(`   statuses: ${statuses.join(", ")}`);
    const bad = results.filter((r) => r.status !== 200);
    if (bad.length > 0) console.log(`   non-200: ${bad.map(brief).join(" | ")}`);

    const live = await liveCount();
    const retired = await scalar(
      `select count(*)::int as n from vod_sessions
        where user_id = '${userId}' and status = 'retired'`,
    );

    console.log(`   live: ${live} (bound ${bound}), retired: ${retired}`);
    console.log(`   rows total: ${await rowCount()}`);

    assert(
      live <= bound,
      `the pool held ${live} live rows with a bound of ${bound}`,
    );
    assertEquals(await rowCount(), installs, "every install kept its own row");
    assert(
      retired >= installs - bound,
      `expected at least ${installs - bound} evictions, got ${retired}`,
    );
  } finally {
    await setConfig("pool_size", originalPoolSize.replace(/"/g, ""));
    await setDeviceLimit(originalDeviceLimit);
    await cleanRows();
  }
});

Deno.test("27: the device limit refuses a second install until one row is stale", async () => {
  await cleanRows();
  await cleanCache();
  await cleanQuota();

  const originalDeviceLimit = Number(
    (await sql(`select device_limit from vod_access where user_id = '${userId}'`))[0]
      ?.device_limit ?? 2,
  );

  try {
    await setDeviceLimit(1);

    const installA = installId("test-27-a");
    const installB = installId("test-27-b");

    const a = await callProxy("/search", installA, {
      method: "POST",
      body: { keyword: "matrix-27a", page: 1, perPage: 5 },
    });
    assertEquals(a.status, 200, `the first install must succeed (${brief(a)})`);

    // The second install, with the only row the principal holds still fresh.
    //
    // Its keyword must differ from install A's. The cache key carries no
    // install id, so an identical keyword would be served from A's cached
    // response -- a 200, before the claim, and the 403 below would never be
    // produced.
    const b = await callProxy("/search", installB, {
      method: "POST",
      body: { keyword: "matrix-27b", page: 1, perPage: 5 },
    });
    console.log(`   second install: ${b.status} ${JSON.stringify(b.json?.error ?? {})}`);
    assertEquals(b.status, 403, "a fresh row at the limit must refuse the second install");
    assertEquals(
      (b.json?.error as Record<string, unknown> | undefined)?.code,
      "device_limit",
      "the refusal must name itself, so the app can offer the escape hatch",
    );

    // Now make the first row stale, and the second install takes its place.
    await sql(
      `update vod_sessions
          set last_used_at = now() - interval '8 days'
        where user_id = '${userId}' and install_fingerprint = (
          select install_fingerprint from vod_sessions
           where user_id = '${userId}' and status = 'active' limit 1
        )`,
    );

    const bAgain = await callProxy("/search", installB, {
      method: "POST",
      body: { keyword: "matrix-27c", page: 1, perPage: 5 },
    });
    console.log(`   second install after the row went stale: ${bAgain.status}`);
    assertEquals(bAgain.status, 200, "a stale row must be evicted, not refused");
    assertEquals(await liveCount(), 1, "the principal still holds exactly one live row");
  } finally {
    await setDeviceLimit(originalDeviceLimit);
    await cleanRows();
  }
});

Deno.test("28: a reinstall reuses the same row instead of creating a second", async () => {
  await cleanRows();
  await cleanCache();
  await cleanQuota();

  const originalDeviceLimit = Number(
    (await sql(`select device_limit from vod_access where user_id = '${userId}'`))[0]
      ?.device_limit ?? 2,
  );

  try {
    await setDeviceLimit(1);

    // The same install id, twice: that is what a reinstall is, because
    // ANDROID_ID survives uninstall and reinstall.
    const install = installId("test-28");

    const first = await callProxy("/search", install, {
      method: "POST",
      body: { keyword: "matrix-28a", page: 1, perPage: 5 },
    });
    assertEquals(first.status, 200, `the first request must succeed (${brief(first)})`);

    const before = await rowCount();
    // A different keyword again: a repeat of the first one would be a cache
    // hit, which returns before the claim and would make this pass without
    // exercising the reuse it is named for.
    const second = await callProxy("/search", install, {
      method: "POST",
      body: { keyword: "matrix-28b", page: 1, perPage: 5 },
    });

    console.log(`   reinstall: ${second.status}, rows ${before} -> ${await rowCount()}`);
    assertEquals(second.status, 200, "a reinstall must not be refused");
    assertEquals(await rowCount(), 1, "a reinstall must not create a second row");
    assertEquals(await liveCount(), 1, "the principal still holds exactly one live row");
  } finally {
    await setDeviceLimit(originalDeviceLimit);
    await cleanRows();
  }
});

Deno.test("teardown: the test account's rows are removed", async () => {
  await cleanRows();
  await cleanCache();
  await cleanQuota();
  const left = await rowCount();
  console.log(`   rows left: ${left}`);
  assertEquals(left, 0, "the suite must leave no rows behind");
});
