/**
 * Configuration the pool and the proxy read at request time.
 *
 * Two sources, deliberately separated:
 *
 *   app_config      rows in the database, tunable without a deploy. The values
 *                   are jsonb STRINGS ("500", not 500), because the column is
 *                   jsonb and the app reads them as strings -- a number is
 *                   accepted too, since jsonb holds both and the plan for a
 *                   number is a number.
 *   process env     thresholds that are not worth a deploy of their own. They
 *                   have the plan's defaults, so a missing variable changes
 *                   nothing.
 *
 * Per-principal limits are NOT here: `device_limit` and
 * `rate_limit_per_hour_per_device` live on the principal's `vod_access` row
 * and are read with it, per request, because they are the user's entitlement
 * and can differ between users.
 */

import { db } from "./db.ts";

export interface VodConfig {
  /** Bound on live sessions. The pool evicts to stay under it; it never refuses. */
  poolSize: number;
  /** Ceiling on a session's age. The row still expires with the token's own exp when that is sooner. */
  sessionRotationDays: number;
  /** How old a row must be before it counts as stale enough to evict for a principal at their limit. */
  deviceStaleDays: number;
  /** Mints from one IP in an hour before the proxy warns. */
  mintPerIpAlert: number;
  /** Mints from one IP in an hour before the proxy refuses. */
  mintPerIpHour: number;
  /**
   * The tier-wide kill switch.
   *
   * ABSENT MEANS ENABLED. This is a switch that STOPS the tier, not one that
   * starts it, and a missing row must not stop it: the migration that writes
   * the row has not necessarily run, and a tier that 503s itself because its
   * switch row is missing is a far worse failure than the one it prevents.
   *
   * The app reads the same row with the opposite default -- its `enable_vod`
   * defaults to false, because there the flag decides whether to SHOW the tab.
   * Two defaults for one row, deliberately: the app's flag is a show-switch and
   * this one is a kill-switch.
   */
  enableVod: boolean;
}

const DEFAULTS: VodConfig = {
  poolSize: 500,
  sessionRotationDays: 90,
  deviceStaleDays: 7,
  // Plan §7. The alert is the early warning; the refusal is the backstop.
  mintPerIpAlert: 50,
  mintPerIpHour: 300,
  // A kill switch defaults to ON. See the field's comment.
  enableVod: true,
};

/**
 * A jsonb value that may be the string "500" or the number 500.
 *
 * Both are accepted because the column is jsonb and the seed wrote strings.
 * A value that is neither is a configuration mistake, and it falls back to the
 * default rather than to NaN -- a NaN pool size would silently disable
 * eviction, and a silent fallback is worse than a wrong-looking number in a
 * log line.
 */
function numberFromConfig(value: unknown, fallback: number): number {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string") {
    const parsed = Number.parseInt(value.trim(), 10);
    if (Number.isFinite(parsed)) return parsed;
  }
  return fallback;
}

/**
 * A jsonb value that may be an object (`{"enabled": true}`), a boolean, or the
 * strings "true" and "false".
 *
 * The row's value is an OBJECT because the app reads it that way -- see
 * `parseFeatureFlags` in `supabase/AppConfig.kt`, which reads
 * `value["enabled"]`. A bare boolean or string is accepted too, so a
 * hand-written row does not have to be an object.
 *
 * A value that is none of those is a configuration mistake, and it falls back
 * to the default: for this flag the default is ENABLED, so a malformed row
 * cannot silently stop the tier.
 *
 * EXPORTED so that config.test.ts can pin the shapes and the fallback. The
 * app reads the SAME row with the OPPOSITE default (missing means OFF, because
 * there the flag decides whether to SHOW the tab), so the two defaults are
 * deliberately different -- and a test is what stops a future edit from
 * "fixing" them into consistency by accident.
 */
export function boolFromConfig(value: unknown, fallback: boolean): boolean {
  if (value === null || value === undefined) return fallback;
  if (typeof value === "boolean") return value;
  if (typeof value === "string") {
    const text = value.trim().replace(/^"|"$/g, "").toLowerCase();
    if (text === "true") return true;
    if (text === "false") return false;
    return fallback;
  }
  if (typeof value === "object") {
    const enabled = (value as Record<string, unknown>)["enabled"];
    if (typeof enabled === "boolean") return enabled;
    if (typeof enabled === "string") {
      const text = enabled.trim().replace(/^"|"$/g, "").toLowerCase();
      if (text === "true") return true;
      if (text === "false") return false;
    }
  }
  return fallback;
}

function intFromEnv(name: string, fallback: number): number {
  const raw = Deno.env.get(name);
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw.trim(), 10);
  return Number.isFinite(parsed) ? parsed : fallback;
}

let cached: VodConfig | null = null;
let cachedAtMs = 0;

/**
 * How long a cached config survives on a warm isolate.
 *
 * Module scope survives ACROSS invocations: Supabase keeps an isolate warm and
 * reuses it. A `cached` that never expired therefore pinned `pool_size` for
 * that isolate's whole life, and the sentence formerly in this comment -- "a
 * config change takes effect on the next claim" -- was not true. An operator
 * lowering pool_size in the dashboard would wait for an isolate recycle, which
 * can be hours. Thirty seconds converges well inside the time an operator
 * spends looking at the change, while a burst of requests still shares one
 * read.
 *
 * THE WINDOW IS PER ISOLATE, NOT PER PROJECT. This module-level cache is one
 * cache per warm Deno isolate, and the Edge Runtime runs several. Each isolate
 * re-reads on its OWN 30s window, so the tier-wide worst case is 30s plus the
 * request interval of the slowest warm isolate. A cold isolate reads the new
 * value at once -- and then caches it for another 30s. "30 seconds" is
 * therefore a per-isolate bound, and quoting it as a project-wide guarantee
 * during an incident would be wrong.
 */
export const CONFIG_TTL_MS = 30_000;

/**
 * The current configuration.
 *
 * Cached for CONFIG_TTL_MS, not forever: a request that reads app_config three
 * times is three round trips for a value that changes on the order of days,
 * but "read once" is not "never re-read", and the difference is what makes the
 * config row tunable at all.
 */
export async function loadConfig(): Promise<VodConfig> {
  if (cached && Date.now() - cachedAtMs < CONFIG_TTL_MS) return cached;

  const rows = await db().unsafe(
    `select key, value from app_config
      where key in ('pool_size', 'session_rotation_days', 'device_stale_days', 'enable_vod')`,
  ) as Array<{ key: string; value: unknown }>;

  const byKey = new Map(rows.map((r) => [r.key, r.value]));

  cached = {
    poolSize: numberFromConfig(byKey.get("pool_size"), DEFAULTS.poolSize),
    sessionRotationDays: numberFromConfig(
      byKey.get("session_rotation_days"),
      DEFAULTS.sessionRotationDays,
    ),
    deviceStaleDays: numberFromConfig(
      byKey.get("device_stale_days"),
      DEFAULTS.deviceStaleDays,
    ),
    mintPerIpAlert: intFromEnv("MINT_PER_IP_ALERT", DEFAULTS.mintPerIpAlert),
    mintPerIpHour: intFromEnv("MINT_PER_IP_HOUR", DEFAULTS.mintPerIpHour),
    enableVod: boolFromConfig(byKey.get("enable_vod"), DEFAULTS.enableVod),
  };
  cachedAtMs = Date.now();

  return cached;
}
