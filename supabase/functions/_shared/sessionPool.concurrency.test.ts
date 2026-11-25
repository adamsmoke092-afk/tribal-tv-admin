/**
 * The pool's claim under REAL concurrency, at the database layer.
 *
 * WHY THIS EXISTS NEXT TO vod-proxy.concurrency.test.ts. The HTTP suite has to
 * go through the Edge Runtime, and this plan serves only about four concurrent
 * invocations before the platform answers 546 WORKER_RESOURCE_LIMIT or times
 * the request out at 150 seconds. Ten simultaneous cold starts are exactly the
 * case claim-then-mint was redesigned for, so the race is proved HERE -- against
 * the live database, through the same Supavisor pooler the function uses,
 * calling the same claim() the proxy calls -- while the HTTP suite keeps a
 * smaller burst as an end-to-end smoke test of the whole pipeline.
 *
 * WHAT IT PROVES. The advisory lock, the live-count, both evictions and the
 * insert all live inside claim(). Ten concurrent claims for ONE install must
 * produce exactly ONE row and ONE winner; the other nine must be told to poll.
 * A mock would have hidden the lock, which is the thing under test.
 *
 * Requirements (CI secrets):
 *   VOD_DB_URL             the Supavisor transaction pooler URL, port 6543 --
 *                          the same secret the deployed function uses
 *   SUPABASE_ACCESS_TOKEN  setup and teardown SQL, and the row counts
 *   VOD_TEST_EMAIL         a dedicated test account
 *   VOD_TEST_PASSWORD      its password
 *   SUPABASE_PUBLISHABLE_KEY  to sign that account in for a real user id
 */

import { assert, assertEquals } from "https://deno.land/std@0.224.0/assert/mod.ts";
import { assertPoolerUrl } from "./db.ts";
import { claim, PoolError } from "./sessionPool.ts";

const PROJECT_REF = Deno.env.get("SUPABASE_PROJECT_REF") ?? "jigzoerxsbumpijksveo";
const SUPABASE_URL = `https://${PROJECT_REF}.supabase.co`;
const MGMT_URL = `https://api.supabase.com/v1/projects/${PROJECT_REF}/database/query`;

const TOKEN = Deno.env.get("SUPABASE_ACCESS_TOKEN") ?? "";
const EMAIL = Deno.env.get("VOD_TEST_EMAIL") ?? "";
const PASSWORD = Deno.env.get("VOD_TEST_PASSWORD") ?? "";
const PUBLISHABLE_KEY = Deno.env.get("SUPABASE_PUBLISHABLE_KEY") ?? "";
const DB_URL = Deno.env.get("VOD_DB_URL") ?? "";

/**
 * The concurrency the design assumes: POOL_SIZE defaults to 500, and the
 * plan's test 18 is ten simultaneous first requests on one install. This is
 * the number the HTTP suite cannot reach.
 */
const RACE = 10;

/** The per-principal bound and staleness window the claim is driven with. */
const DEVICE_LIMIT = 10;
const POOL_SIZE = 500;
const DEVICE_STALE_DAYS = 7;

function requireSecrets(): void {
  const missing: string[] = [];
  if (!DB_URL) missing.push("VOD_DB_URL");
  if (!TOKEN) missing.push("SUPABASE_ACCESS_TOKEN");
  if (!EMAIL) missing.push("VOD_TEST_EMAIL");
  if (!PASSWORD) missing.push("VOD_TEST_PASSWORD");
  if (!PUBLISHABLE_KEY) missing.push("SUPABASE_PUBLISHABLE_KEY");
  if (missing.length > 0) {
    throw new Error(
      `missing secrets: ${missing.join(", ")}. Without them this suite would ` +
        `pass by asserting nothing, which is worse than failing.`,
    );
  }
  // A direct 5432 connection works for one call and then exhausts the
  // project's connection limit. Better to fail here, in a test, than under
  // real traffic -- and this is the first place a wrong URL would show up.
  assertPoolerUrl(DB_URL);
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
  return Number(Object.values(rows[0] ?? {})[0] ?? 0);
}

let userId = "";

/** Sign the test account in; `sub` is the auth.users id the claim keys on. */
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

  const payloadPart = body.access_token.split(".")[1];
  const padded = payloadPart.replace(/-/g, "+").replace(/_/g, "/")
    .padEnd(payloadPart.length + ((4 - (payloadPart.length % 4)) % 4), "=");
  const payload = JSON.parse(atob(padded)) as { sub?: string };

  userId = String(payload.sub ?? "");
  if (!userId) throw new Error("the access token carries no sub");
}

async function cleanRows(): Promise<void> {
  await sql(`delete from vod_sessions where user_id = '${userId}'`);
}

async function rowCount(): Promise<number> {
  return await scalar(
    `select count(*)::int as n from vod_sessions where user_id = '${userId}'`,
  );
}

/** The live-row count, using the same predicate the pool uses. */
async function liveCount(): Promise<number> {
  return await scalar(
    `select count(*)::int as n from vod_sessions
      where user_id = '${userId}'
        and (status='minting' OR (status='active' AND expires_at > now()))`,
  );
}

async function retiredCount(): Promise<number> {
  return await scalar(
    `select count(*)::int as n from vod_sessions
      where user_id = '${userId}' and status = 'retired'`,
  );
}

Deno.test("setup: sign in and clear the test account's rows", async () => {
  requireSecrets();
  await signIn();
  await cleanRows();
  assert(userId.length > 0, "the test user id is known");
});

Deno.test("claim: ten simultaneous claims on ONE install produce exactly one row", async () => {
  await cleanRows();

  const fingerprint = "db-race-18";

  // Fired together, with no row to find. This is the race the whole
  // claim-then-mint design exists for: if the lock or the count is wrong, more
  // than one claim inserts, and the extra rows are upstream sessions that
  // nothing will ever retire.
  const results = await Promise.all(
    Array.from({ length: RACE }, () => claim(fingerprint, userId, DEVICE_LIMIT, POOL_SIZE, DEVICE_STALE_DAYS)),
  );

  const winners = results.filter((r) => r.rowId !== null);
  const pollers = results.filter((r) => r.rowId === null);

  console.log(`   winners: ${winners.length}, told to poll: ${pollers.length}`);
  console.log(`   rows for this install: ${await rowCount()}`);

  assertEquals(winners.length, 1, `exactly one of ${RACE} claims must take the row`);
  assertEquals(pollers.length, RACE - 1, "every other claim must be told to poll");
  assert(
    results.every((r) => !r.takeover),
    "one principal on one install is not an account switch",
  );
  assertEquals(await rowCount(), 1, "one install must hold exactly one row");
});

Deno.test("claim: a live lease is not stolen, and a dead one is reclaimed", async () => {
  await cleanRows();

  const fingerprint = "db-race-19";

  const first = await claim(fingerprint, userId, DEVICE_LIMIT, POOL_SIZE, DEVICE_STALE_DAYS);
  assert(first.rowId !== null, "the first claim must take the row");

  // The row is 'minting' with a live lease: a second claim must be told to
  // poll, not given the row. Handing it over would mean two minters on one
  // install and two upstream sessions.
  const blocked = await claim(fingerprint, userId, DEVICE_LIMIT, POOL_SIZE, DEVICE_STALE_DAYS);
  assertEquals(blocked.rowId, null, "a live lease must not be stolen");

  // Now pretend the minter died mid-flight: expire the lease.
  await sql(
    `update vod_sessions
        set lease_expires_at = now() - interval '1 hour'
      where install_fingerprint = '${fingerprint}'`,
  );

  const reclaimed = await claim(fingerprint, userId, DEVICE_LIMIT, POOL_SIZE, DEVICE_STALE_DAYS);
  assertEquals(
    reclaimed.rowId,
    first.rowId,
    "the next claim must reclaim the same row, not wedge and not insert a second",
  );
  assertEquals(await rowCount(), 1, "reclaiming must not create a second row");
});

Deno.test("claim: the device limit refuses a second install while the first is fresh", async () => {
  await cleanRows();

  const first = await claim("db-limit-a", userId, 1, POOL_SIZE, DEVICE_STALE_DAYS);
  assert(first.rowId !== null, "the first claim must take the row");

  // The first row is 'minting' with a live lease, so it IS live -- and it is
  // not evictable, because only a STALE row may be given up to make room. The
  // principal is therefore at their limit with nothing they can surrender, and
  // the claim must refuse rather than let them exceed it.
  //
  // THIS is the property the HTTP suite could not prove for a day: its fake
  // install ids collided, so the "second install" WAS the first install again
  // and the limit was never once asked to refuse anything. Unbounded users
  // over their device limit is exactly the failure that leaks upstream
  // sessions, so it is asserted here -- at the layer where it is
  // deterministic and needs no platform worker.
  let refused = 0;
  try {
    await claim("db-limit-b", userId, 1, POOL_SIZE, DEVICE_STALE_DAYS);
  } catch (e) {
    if (e instanceof PoolError && e.status === 403) refused = 1;
    else throw e;
  }

  assertEquals(refused, 1, "the second install must be refused at the device limit");
  assertEquals(await rowCount(), 1, "a refused claim must not create a row");
});

Deno.test("claim: at the global bound a new install evicts the STALEST row, and the bound holds", async () => {
  await cleanRows();
  const bound = 5;

  // `bound` SETTLED rows, oldest first. Settled matters: the eviction victim
  // must be an 'active' row, because a row that is still minting belongs to a
  // request that is in flight and cannot be taken away from it.
  for (let i = 0; i < bound; i++) {
    await sql(
      `insert into vod_sessions
         (install_fingerprint, user_id, status, token, expires_at, last_used_at)
       values ('db-bound-${i}', '${userId}', 'active', 'seeded', now() + interval '1 day', now() - interval '${bound - i} days')`,
    );
  }
  assertEquals(await liveCount(), bound, "the seeded rows must be live");

  const result = await claim("db-bound-new", userId, 100, bound, DEVICE_STALE_DAYS);
  assert(
    result.rowId !== null,
    "the pool evicts, it never refuses -- a new install must always get a row",
  );

  console.log(`   live: ${await liveCount()} (bound ${bound}), retired: ${await retiredCount()}`);
  assertEquals(await liveCount(), bound, "the pool must stay AT its bound");
  assertEquals(await retiredCount(), 1, "exactly one row must have been evicted");

  const stalest = await scalar(
    `select count(*)::int as n from vod_sessions
      where install_fingerprint = 'db-bound-0' and status = 'retired'`,
  );
  assertEquals(stalest, 1, "the STALEST row must be the one given up");
});

Deno.test("claim: a burst of cold starts stays within the bound plus the burst", async () => {
  await cleanRows();
  const bound = 5;
  const burst = 10;

  const results = await Promise.all(
    Array.from({ length: burst }, (_, i) =>
      claim(`db-burst-${i}`, userId, 100, bound, DEVICE_STALE_DAYS)
    ),
  );

  const live = await liveCount();
  console.log(
    `   live: ${live} (bound ${bound}), retired: ${await retiredCount()}, rows: ${await rowCount()}`,
  );

  assertEquals(
    results.filter((r) => r.rowId !== null).length,
    burst,
    "every install in the burst must get its own row",
  );
  assertEquals(await rowCount(), burst, "one row per install, and no more");

  // THE SOFT BOUND, MEASURED. A burst can overshoot the bound, because a row
  // that is still MINTING cannot be evicted -- there is no settled row to
  // give up, and the design says evict rather than refuse. What must never
  // happen is UNBOUNDED growth: each claim adds at most one row, so the
  // overshoot is bounded by the size of the burst.
  //
  // The number printed above is that overshoot, on every run, so the question
  // stays in sight. Whether the pool SHOULD hold the bound under a burst --
  // which needs a claim that waits for a slot rather than a row to evict -- is
  // a design decision for the plan, not something this test decides.
  assert(
    live <= bound + burst,
    `the pool held ${live} live rows; a burst of ${burst} may overshoot a bound of ${bound}, but never by more than the burst`,
  );
});

Deno.test("teardown: the test account's rows are removed", async () => {
  await cleanRows();
  assertEquals(await rowCount(), 0, "the suite must leave no rows behind");
});
