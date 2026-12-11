/**
 * The session pool: claim-then-mint.
 *
 * This is the only module allowed to mint an upstream session.
 *
 * The shape, and why it is this shape:
 *
 *   1. LOOK. A live row for this install AND this principal. The user_id
 *      filter is not a nicety: without it, account B on the same device
 *      silently inherits account A's session AND A's device profile.
 *
 *   2. CLAIM. One committed write, no network inside it. The count and the
 *      write happen in the same transaction under one advisory lock, so they
 *      cannot interleave with another claim.
 *
 *   3. MINT. The network call, outside every transaction. Never hold a
 *      transaction across the upstream login: the lock is global, and a lock
 *      held across a 400ms network call is a lock every other install waits
 *      behind.
 *
 *   4. FILL. Write the token back, guarded on `status='minting'` so a row
 *      that was reclaimed while we were minting is not overwritten with a
 *      token that now belongs to nobody.
 *
 * The old design minted first and settled races with an optimistic UPDATE,
 * discarding the loser. Both paths leaked a minted JWT, and the leak was
 * invisible: a discarded mint never becomes a row, so it never counted
 * against the pool bound. Claim-then-mint has no loser to discard.
 */

import { db } from "./db.ts";
import { loadConfig } from "./config.ts";
import {
  mintUpstreamSession,
  signingContext,
  type SessionMaterial,
} from "./upstream.ts";

/**
 * THE live-row predicate.
 *
 * Do not rewrite this from the prose. It was verified by hand against the
 * live table before any of this code existed, because it is the kind of
 * predicate that looks right and is wrong:
 *
 *   status='minting' OR (status='active' AND expires_at > now())
 *
 * A 'minting' row has expires_at IS NULL, so the natural-looking
 *
 *   status IN ('active','minting') AND expires_at > now()
 *
 * silently excludes EVERY in-flight mint -- and an in-flight mint is exactly
 * what a concurrent cold start is. Ten simultaneous first requests would all
 * count zero live rows, all pass the bound, and all mint.
 *
 * Counting 'retired'/'failed'/expired rows instead is the other wrong way:
 * reinstalls would permanently shrink a principal's allowance.
 *
 * This exact string is used by both eviction CTEs and by the live count.
 */
export const LIVE_PREDICATE =
  "status='minting' OR (status='active' AND expires_at > now())";

/** How long a claim may be held before another request may take the row. */
export const LEASE_SECONDS = 30;

/** How long a failed row waits before it may be retried. The backoff. */
export const FAILED_BACKOFF_SECONDS = 30;

/** Poll interval while another request is minting this install. */
export const POLL_INTERVAL_MS = 150;

/** Poll attempts before the waiter gives up. 150ms x 13 is about two seconds. */
export const POLL_ATTEMPTS = 13;

/**
 * Failed mints in the last minute that open the circuit breaker.
 *
 * The breaker exists because nothing else bounds mint ATTEMPTS -- only active
 * rows. A cold start coinciding with a 401 storm is precisely when the login
 * endpoint gets hammered, and each attempt burns an upstream session.
 */
export const BREAKER_FAILURES_PER_MINUTE = 10;

/** How long the breaker stays open. */
export const BREAKER_WINDOW_SECONDS = 60;

export type MintOutcome = "ok" | "failed" | "discarded" | "takeover";

export interface PoolSession {
  /** The row id, so the caller can retire exactly this row. */
  id: string;
  installFingerprint: string;
  userId: string | null;
  token: string;
  /** The row's effective expiry, in epoch seconds. */
  expiresAt: number | null;
  deviceProfile: Record<string, unknown>;
}

export class PoolError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly retryAfterSeconds: number | null = null,
  ) {
    super(message);
  }
}

/**
 * A row is live when it is minting or when it is active and unexpired.
 *
 * The predicate lives in one place, as a SQL fragment, so the CTE and any
 * later query cannot drift apart.
 */
const LIVE_SQL = `(${LIVE_PREDICATE})`;

interface ClaimRow {
  id: string;
  token: string | null;
  expires_at: string | null;
  // `unknown`, not an object type: rows written before the double-encoding fix
  // come back as a JSON *string* (jsonb_typeof = 'string'). See asProfile().
  device_profile: unknown;
}

/**
 * The stored device profile as an object, whatever shape the column holds.
 *
 * Rows written before 2026-12-10 hold a JSON string inside the jsonb column
 * (the profile was stringified and the driver encoded it a second time), so
 * the driver hands back a JS string and `.ua` / `.info` / `.spoofedIp` were all
 * undefined -- every call after the minting one went out with an empty
 * User-Agent, no client info and x-forwarded-for 0.0.0.0. Parse a string;
 * pass an object through; anything else is an empty profile.
 */
export function asProfile(value: unknown): Record<string, unknown> {
  if (typeof value === "string") {
    try {
      const parsed: unknown = JSON.parse(value);
      return parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)
        ? parsed as Record<string, unknown>
        : {};
    } catch {
      return {};
    }
  }
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : {};
}

function toEpochSeconds(value: string | null): number | null {
  if (!value) return null;
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? null : parsed / 1000;
}

/**
 * Look for a session this install already holds for this principal.
 *
 * A hit is also touched, so the LRU eviction has a recency signal to work
 * with. Without the touch, `last_used_at` is the mint time and the eviction
 * order stops being LRU.
 */
export async function findLiveSession(
  installFingerprint: string,
  userId: string,
): Promise<PoolSession | null> {
  const rows = await db().unsafe(
    `select id, token, expires_at, device_profile
       from vod_sessions
      where install_fingerprint = $1
        and user_id = $2
        and status = 'active'
        and expires_at > now()
      limit 1`,
    [installFingerprint, userId],
  ) as ClaimRow[];

  const row = rows[0];
  if (!row || !row.token) return null;

  await db().unsafe(
    `update vod_sessions set last_used_at = now() where id = $1`,
    [row.id],
  );

  return {
    id: row.id,
    installFingerprint,
    userId,
    token: row.token,
    expiresAt: toEpochSeconds(row.expires_at),
    deviceProfile: asProfile(row.device_profile),
  };
}

interface ClaimResult {
  rowId: string | null;
  /** True when this claim took the row over from another principal. */
  takeover: boolean;
}

/**
 * The claim: count, evict, and take the row, in one transaction.
 *
 * Returns the row id, or null when another request holds a live claim on this
 * install and the caller should poll instead.
 *
 * The transaction holds `pg_advisory_xact_lock` for its whole duration, which
 * is a global lock: every claim in the system serialises on it. That is
 * acceptable because claims happen on cold start, expiry and retirement, not
 * per request. If it ever becomes hot, shard it -- a per-install lock for the
 * claim, then a short pool lock only for the count-and-evict step, taken in
 * that order to avoid deadlock.
 *
 * EXPORTED for the database-level concurrency test
 * (_shared/sessionPool.concurrency.test.ts). It is the only function that
 * takes the advisory lock, and that test drives it directly: the Edge Runtime
 * serves only about four concurrent invocations on this plan, so the
 * ten-way race this design assumes cannot be proved through HTTP.
 */
export async function claim(
  installFingerprint: string,
  userId: string,
  deviceLimit: number,
  poolSize: number,
  deviceStaleDays: number,
): Promise<ClaimResult> {
  const sql = db();

  const result = await sql.begin(async (tx) => {
    // The lock first, before any count. A count taken before the lock is a
    // count that can be stale by the time the write lands.
    await tx.unsafe(`select pg_advisory_xact_lock(hashtext('vod_pool'))`);

    // --- per-principal bound (device_limit) -----------------------------
    //
    // One statement, because the caller has to distinguish three outcomes and
    // a bare UPDATE's rowcount cannot express them:
    //   live < limit              -> proceed
    //   live >= limit, evicted=1  -> proceed
    //   live >= limit, evicted=0  -> 403 (every row they hold is fresh)
    //
    // The eviction victim must be STALE: a principal who is at their limit
    // with three rows they all used today is not over their limit, they are
    // using it.
    //
    // make_interval's days argument is INTEGER; only secs is double
    // precision. A ::double precision cast on days matches no overload and
    // the statement fails with "function make_interval(days => double
    // precision) does not exist" -- which is what the concurrency suite found
    // on 2026-11-24, the first run that reached this statement.
    //
    // Every bind parameter must also be REFERENCED. Postgres cannot infer the
    // type of a parameter the query never uses, and answers "could not
    // determine data type of parameter $N" -- which is what the next run
    // found, because this statement was numbered $2..$4 while the array still
    // passed the install fingerprint in slot 1. It takes three parameters and
    // the fingerprint is not one of them.
    const principal = await tx.unsafe(
      `with live as (
         select count(*)::int as n from vod_sessions
          where user_id = $1 and ${LIVE_SQL}
       ), victim as (
         select id from vod_sessions
          where user_id = $1 and status = 'active'
            and last_used_at < now() - make_interval(days => $3::int)
          order by last_used_at asc
          limit 1
       ), evicted as (
         update vod_sessions set status = 'retired'
          where id = (select id from victim)
            and (select n from live) >= $2
          returning 1
       )
       select (select n from live) as live_count,
              (select count(*)::int from evicted) as evicted`,
      [userId, deviceLimit, deviceStaleDays],
    ) as Array<{ live_count: number; evicted: number }>;

    const liveCount = Number(principal[0]?.live_count ?? 0);
    const principalEvicted = Number(principal[0]?.evicted ?? 0);

    if (liveCount >= deviceLimit && principalEvicted === 0) {
      // Every row this principal holds is fresh. Refusing is the one thing
      // this whole module does refuse, and the app answers it with
      // "sign out other devices".
      throw new PoolError(
        `device limit reached (${liveCount} live, limit ${deviceLimit})`,
        403,
      );
    }

    // --- global bound (POOL_SIZE) ----------------------------------------
    //
    // Same shape, no user filter, and NO age filter: this bound is hard, so
    // the stalest row goes regardless of how recently it was used. Eviction,
    // not refusal -- the caller always gets a slot, so the rowcount is not
    // interpreted.
    await tx.unsafe(
      `with live as (
         select count(*)::int as n from vod_sessions where ${LIVE_SQL}
       ), victim as (
         select id from vod_sessions
          where status = 'active'
          order by last_used_at asc
          limit 1
       ), evicted as (
         update vod_sessions set status = 'retired'
          where id = (select id from victim)
            and (select n from live) >= $1
          returning 1
       )
       select (select n from live) as live_count,
              (select count(*)::int from evicted) as evicted`,
      [poolSize],
    );

    // --- branch (i): no row at all -- a new install ----------------------
    //
    // ON CONFLICT DO NOTHING alone is NOT enough: it conflicts on any
    // existing row regardless of status, so an expired, retired or failed row
    // would fall through to the poll branch and 503 forever.
    const inserted = await tx.unsafe(
      `insert into vod_sessions
         (install_fingerprint, user_id, status, lease_expires_at)
       values ($1, $2, 'minting', now() + make_interval(secs => $3::double precision))
       on conflict (install_fingerprint) do nothing
       returning id`,
      [installFingerprint, userId, LEASE_SECONDS],
    ) as Array<{ id: string }>;

    if (inserted[0]?.id) return { rowId: inserted[0].id, takeover: false };

    // --- branch (ii-b): the row is live and belongs to ANOTHER principal --
    //
    // An account switch on one device. The install has one slot, so the new
    // principal takes it and the old owner is retired. This is a takeover, not
    // a share: the old owner's next request re-mints.
    //
    // It has to be explicit. The single-column unique constraint makes it
    // unavoidable: one install, one row. Without this branch the new
    // principal's lookup misses, the insert conflicts, the reclaim branch does
    // not match, and the poll either hands over the old owner's row -- the
    // leak, reopened one layer down -- or 503s for up to 90 days.
    const taken = await tx.unsafe(
      `update vod_sessions
          set status = 'retired'
        where install_fingerprint = $1
          and user_id is distinct from $2
          and status = 'active' and expires_at > now()
        returning id`,
      [installFingerprint, userId],
    ) as Array<{ id: string }>;

    if (taken.length > 0) {
      // The row is now retired, so the reclaim branch can take it.
      const reclaimed = await tx.unsafe(
        `update vod_sessions
            set status = 'minting', user_id = $2,
                lease_expires_at = now() + make_interval(secs => $3::double precision)
          where install_fingerprint = $1
            and status = 'retired'
          returning id`,
        [installFingerprint, userId, LEASE_SECONDS],
      ) as Array<{ id: string }>;

      if (reclaimed[0]?.id) {
        return { rowId: reclaimed[0].id, takeover: true };
      }
    }

    // --- branch (ii): the row exists and is reclaimable ------------------
    //
    // The failed-lease check is the backoff. Without it, a persistent
    // upstream failure retries visitor-login on every request and the lease
    // set on failure does nothing.
    const reclaimed = await tx.unsafe(
      `update vod_sessions
          set status = 'minting', user_id = $2,
              lease_expires_at = now() + make_interval(secs => $3::double precision)
        where install_fingerprint = $1
          and (
                (status = 'failed' and lease_expires_at < now())
             or status = 'retired'
             or (status = 'active' and expires_at < now())
             or (status = 'minting' and lease_expires_at < now())
          )
        returning id`,
      [installFingerprint, userId, LEASE_SECONDS],
    ) as Array<{ id: string }>;

    if (reclaimed[0]?.id) {
      return { rowId: reclaimed[0].id, takeover: false };
    }

    // --- branch (iii): neither matched -> a live claim is in progress ----
    return { rowId: null, takeover: false };
  }) as ClaimResult;

  return result;
}

/**
 * Wait for another request's claim on this install to finish.
 *
 * Bounded: 150ms x 13 is about two seconds, then 503. A 10ms interval would
 * be 200 queries per waiting request, and 1,800 queries for nine racers on
 * one cold start.
 */
async function pollForSession(
  installFingerprint: string,
  userId: string,
): Promise<PoolSession | null> {
  for (let attempt = 0; attempt < POLL_ATTEMPTS; attempt++) {
    await new Promise((resolve) => setTimeout(resolve, POLL_INTERVAL_MS));

    const rows = await db().unsafe(
      `select id, token, expires_at, device_profile
         from vod_sessions
        where install_fingerprint = $1
          and user_id = $2
          and status = 'active'
          and token is not null
        limit 1`,
      [installFingerprint, userId],
    ) as ClaimRow[];

    const row = rows[0];
    if (row?.token) {
      await db().unsafe(
        `update vod_sessions set last_used_at = now() where id = $1`,
        [row.id],
      );
      return {
        id: row.id,
        installFingerprint,
        userId,
        token: row.token,
        expiresAt: toEpochSeconds(row.expires_at),
        deviceProfile: asProfile(row.device_profile),
      };
    }
  }

  return null;
}

/**
 * Write the minted token back, and fail the row if the mint threw.
 *
 * `expires_at` is the TOKEN's own expiry capped by our rotation policy. The
 * cap is a ceiling, not the source: if the upstream shortens the lifetime, the
 * row must expire with it, or it serves a dead token until the first 401.
 */
async function fillIn(
  rowId: string,
  material: SessionMaterial,
  rotationDays: number,
): Promise<void> {
  await db().unsafe(
    `update vod_sessions
        set token = $2,
            device_profile = $3::text::jsonb,
            status = 'active',
            expires_at = least(
              coalesce(
                $4::timestamptz,
                now() + make_interval(days => $5::int)
              ),
              now() + make_interval(days => $5::int)
            ),
            lease_expires_at = null,
            last_used_at = now()
      where id = $1 and status = 'minting'`,
    [
      rowId,
      material.token,
      JSON.stringify(material.deviceProfile),
      material.expiresAt === null ? null : new Date(material.expiresAt * 1000).toISOString(),
      rotationDays,
    ],
  );
}

async function markFailed(rowId: string): Promise<void> {
  // A lease, never NULL: a NULL lease never expires, so the row would be
  // unreclaimable and this install would be wedged for good.
  await db().unsafe(
    `update vod_sessions
        set status = 'failed',
            lease_expires_at = now() + make_interval(secs => $2::double precision)
      where id = $1 and status = 'minting'`,
    [rowId, FAILED_BACKOFF_SECONDS],
  );
}

/** Record what a mint did. This is the only place mint volume is visible. */
export async function logMintOutcome(
  installFingerprint: string,
  ipHash: string | null,
  outcome: MintOutcome,
): Promise<void> {
  await db().unsafe(
    `insert into vod_mint_log (install_fingerprint, ip_hash, outcome)
     values ($1, $2, $3)`,
    [installFingerprint, ipHash, outcome],
  );
}

/**
 * The two mint backstops.
 *
 * The per-IP limit is a BACKSTOP, not a control: the global pool bound and
 * the breaker are the real limits, and they have no false-positive mode. The
 * per-IP number exists to stop one naive host filling the pool in an hour.
 * It is deliberately generous (300/hour) because carrier-grade NAT is common
 * on Southern African mobile networks, where one public IPv4 is shared by
 * hundreds of unrelated subscribers -- a tight cap would throttle genuine
 * strangers with no recourse.
 *
 * The breaker opens on sustained mint FAILURES, which is what a signing or
 * credential fault looks like from here. Every attempt during a 401 storm
 * would otherwise burn an upstream session.
 */
export async function assertMintAllowed(ipHash: string | null): Promise<void> {
  const config = await loadConfig();

  const failures = await db().unsafe(
    `select count(*)::int as n
       from vod_mint_log
      where outcome = 'failed'
        and created_at > now() - make_interval(secs => $1::double precision)`,
    [BREAKER_WINDOW_SECONDS],
  ) as Array<{ n: number }>;

  if (Number(failures[0]?.n ?? 0) >= BREAKER_FAILURES_PER_MINUTE) {
    throw new PoolError(
      "mint circuit breaker is open",
      503,
      BREAKER_WINDOW_SECONDS,
    );
  }

  if (!ipHash) return;

  const recent = await db().unsafe(
    `select count(*)::int as n
       from vod_mint_log
      where ip_hash = $1
        and created_at > now() - make_interval(secs => 3600)`,
    [ipHash],
  ) as Array<{ n: number }>;

  if (Number(recent[0]?.n ?? 0) >= config.mintPerIpHour) {
    throw new PoolError(
      "mint rate limit reached for this address",
      429,
      3600,
    );
  }
}

/**
 * Get a session for this install and principal, minting one if needed.
 *
 * This is the entry point the proxy uses, and the only path that can mint.
 */
export async function getSession(
  installFingerprint: string,
  userId: string,
  deviceLimit: number,
  ipHash: string | null,
): Promise<PoolSession> {
  const config = await loadConfig();

  const existing = await findLiveSession(installFingerprint, userId);
  if (existing) return existing;

  const { rowId, takeover } = await claim(
    installFingerprint,
    userId,
    deviceLimit,
    config.poolSize,
    config.deviceStaleDays,
  );

  if (!rowId) {
    const polled = await pollForSession(installFingerprint, userId);
    if (polled) return polled;
    throw new PoolError(
      "another request is minting this install's session",
      503,
      2,
    );
  }

  if (takeover) {
    // Logged outside the claim transaction, so the signal survives a rollback.
    await logMintOutcome(installFingerprint, ipHash, "takeover");
  }

  // The mint is here, outside every transaction.
  let material: SessionMaterial;
  try {
    await assertMintAllowed(ipHash);
    material = await mintUpstreamSession(signingContext());
  } catch (e) {
    await markFailed(rowId);
    await logMintOutcome(installFingerprint, ipHash, "failed");
    if (e instanceof PoolError) throw e;
    throw new PoolError(
      `mint failed: ${e instanceof Error ? e.message : String(e)}`,
      502,
    );
  }

  await fillIn(rowId, material, config.sessionRotationDays);
  await logMintOutcome(installFingerprint, ipHash, "ok");

  return {
    id: rowId,
    installFingerprint,
    userId,
    token: material.token,
    expiresAt: material.expiresAt,
    deviceProfile: material.deviceProfile as unknown as Record<string, unknown>,
  };
}

/** Retire a row: its upstream session is no longer trusted. */
export async function retireSession(rowId: string): Promise<void> {
  await db().unsafe(
    `update vod_sessions set status = 'retired' where id = $1 and status = 'active'`,
    [rowId],
  );
}

/**
 * Retire every row this principal owns EXCEPT the caller's own install.
 *
 * The explicit escape hatch for the one case staleness cannot detect: a
 * device that is genuinely gone (factory reset, lost, keystore rotated) but
 * whose row is still fresh. No upstream call, no mint -- it only flips the
 * status, so the surviving install reclaims a slot on its next request.
 */
export async function signOutOtherDevices(
  userId: string,
  keepInstallFingerprint: string,
): Promise<number> {
  const rows = await db().unsafe(
    `update vod_sessions
        set status = 'retired'
      where user_id = $1
        and install_fingerprint is distinct from $2
        and status = 'active'
      returning id`,
    [userId, keepInstallFingerprint],
  ) as Array<{ id: string }>;

  return rows.length;
}
