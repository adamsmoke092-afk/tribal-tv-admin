/**
 * vod-proxy: the only route from the app to the upstream.
 *
 * The pipeline's ORDER is load-bearing, and every step below says why it sits
 * where it does:
 *
 *   1. the gateway has already verified the JWT, and the handler checks the
 *      bearer itself, because a publishable key passes the gateway;
 *   2. the principal is resolved authoritatively against GoTrue, and the
 *      entitlement row decides whether this principal may use the tier at all;
 *   3. X-Install-Id is validated BEFORE any write, so a malformed request
 *      cannot create a row;
 *   4. the cache is consulted before the quota, so a cache hit is served
 *      without a write and a database hiccup degrades one route instead of
 *      taking down every route;
 *   5. the quota is an atomic upsert that FAILS CLOSED -- a request that
 *      cannot prove it is under quota does not reach the upstream;
 *   6. the session is claimed under one advisory lock, so the count and the
 *      write cannot interleave with another claim;
 *   7. the upstream call is signed, budgeted, and fails over across hosts;
 *   8. the answer is normalised, and raw upstream errors are never forwarded;
 *   9. a successful answer is cached.
 *
 * There is no public catalog endpoint. Every route sits behind steps 1-2,
 * including /search: an unauthenticated catalog would be a public proxy for
 * the upstream with a nicer name.
 *
 * Required environment (all secrets, set by scripts/set-vod-secrets.sh):
 *   VOD_SIGNING_SECRET  the upstream's HMAC key, hex
 *   VOD_CERT_SHA256      the upstream's signing-certificate fingerprint
 *   VOD_DB_URL           the Supavisor pooler URL, port 6543
 *   VOD_INSTALL_SALT     HMAC salt for the install fingerprint
 *   VOD_MINT_IP_SALT     HMAC salt for the per-IP mint counter
 */

import { loadConfig } from "../_shared/config.ts";
import { db } from "../_shared/db.ts";
import { isValidInstallId } from "../_shared/installId.ts";
import {
  DETAILS_PATH,
  RESOURCES_PATH,
  SEARCH_PATH,
  SEASON_INFO_PATH,
  type DeviceProfile,
} from "../_shared/moviebox.ts";
import {
  collectEpisodeList,
  type ResourceFilter,
  resolveResources,
} from "../_shared/resources.ts";
import {
  dispatchSigned,
  signingContext,
  // STILL USED, by the mint-retry helper below (lines ~349 and ~352). It was
  // removed with the resolver's local copy and broke the type-check in BOTH
  // jobs -- `deno.yml` checks this entrypoint too. Grep for a symbol before
  // dropping its import.
  type DispatchResult,
} from "../_shared/upstream.ts";
import {
  asProfile,
  getSession,
  logMintOutcome,
  PoolError,
  retireSession,
  signOutOtherDevices,
  type PoolSession,
} from "../_shared/sessionPool.ts";

const AUTH_TIMEOUT_MS = 5_000;
const QUOTA_WINDOW = "hour";

/** Cache TTLs. /resources is deliberately absent -- see CACHEABLE_ROUTES. */
const SEARCH_TTL_SECONDS = 3_600;
const DETAILS_TTL_SECONDS = 86_400;

/**
 * The routes whose responses may be cached.
 *
 * /resources is NOT in the list, and that is a decision rather than an
 * omission. The upstream's resource response embeds CDN URLs, and the plan's
 * own rule is that a cached URL minted under one session must not be handed
 * to another principal -- and that a URL whose embedded validity is shorter
 * than the cache TTL is a dead link with no explanation. Until a live
 * response has been captured and checked for expiry-bearing fields, /resources
 * is served fresh every time. Correctness first; the capture decides later.
 */
const CACHEABLE_ROUTES = new Set(["/search", "/details"]);

function json(body: unknown, status = 200, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...extraHeaders },
  });
}

/** The route part of the path, after /vod-proxy. */
function routeOf(pathname: string): string {
  const marker = "/vod-proxy";
  const at = pathname.indexOf(marker);
  const rest = at === -1 ? pathname : pathname.slice(at + marker.length);
  if (!rest) return "/";
  return rest.startsWith("/") ? rest : `/${rest}`;
}

/**
 * The platform's view of the caller's address, never the raw header's first entry. */
function clientIp(req: Request): string {
  const forwarded = req.headers.get("x-forwarded-for");
  if (forwarded) {
    const parts = forwarded.split(",").map((p) => p.trim()).filter(Boolean);
    // The LAST entry is the one the platform appended; the first is whatever
    // the client sent, and a client that rotates it defeats the limit
    // entirely.
    if (parts.length > 0) return parts[parts.length - 1];
  }
  return req.headers.get("x-real-ip") ?? "unknown";
}

/** HMAC-SHA256, hex, for the install fingerprint and the IP hash. */
async function hmacHex(secret: string, value: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(value),
  );
  return Array.from(new Uint8Array(signature))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function apiKeyFromEnv(): string | undefined {
  return Deno.env.get("SUPABASE_ANON_KEY") ??
    Deno.env.get("SUPABASE_PUBLISHABLE_KEY") ??
    undefined;
}

interface Principal {
  id: string;
  email: string | null;
  provider: string | null;
}

/**
 * The caller, resolved against GoTrue.
 *
 * A local JWT decode would be one fewer round trip, but a deleted user's token
 * stays valid until `exp` -- up to an hour -- which makes "did the principal
 * survive?" answerable with a token that no longer maps to an account.
 * GET /auth/v1/user is authoritative and immediate.
 */
async function resolvePrincipal(token: string): Promise<Principal | null> {
  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  if (!supabaseUrl) return null;

  const controller = new AbortController();
  const timer = setTimeout(
    () => controller.abort(new Error(`timeout after ${AUTH_TIMEOUT_MS}ms`)),
    AUTH_TIMEOUT_MS,
  );

  try {
    const headers: Record<string, string> = { Authorization: `Bearer ${token}` };
    const apiKey = apiKeyFromEnv();
    if (apiKey) headers.apikey = apiKey;

    const response = await fetch(`${supabaseUrl}/auth/v1/user`, {
      headers,
      signal: controller.signal,
    });

    if (!response.ok) return null;
    const user = await response.json();
    if (!user?.id) return null;

    return {
      id: String(user.id),
      email: user.email ?? null,
      provider: user.app_metadata?.provider ?? null,
    };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

interface Entitlement {
  isActive: boolean;
  deviceLimit: number;
  rateLimitPerHourPerDevice: number;
}

async function readEntitlement(userId: string): Promise<Entitlement | null> {
  const rows = await db().unsafe(
    `select is_active, device_limit, rate_limit_per_hour_per_device
       from vod_access where user_id = $1`,
    [userId],
  ) as Array<{
    is_active: boolean;
    device_limit: number;
    rate_limit_per_hour_per_device: number;
  }>;

  const row = rows[0];
  if (!row) return null;

  return {
    isActive: row.is_active,
    deviceLimit: Number(row.device_limit),
    rateLimitPerHourPerDevice: Number(row.rate_limit_per_hour_per_device),
  };
}

/**
 * The quota check: one atomic upsert, failing closed.
 *
 * A bare UPDATE is wrong twice. It races between concurrent requests, and it
 * returns zero rows for a brand-new window -- which reads as "over quota" on
 * a user's very first request of the hour.
 *
 * Zero rows back means the limit is reached. Any database error means 503
 * and no upstream call: a request that cannot prove it is under quota does
 * not reach the upstream.
 */
async function chargeQuota(
  userId: string,
  installFingerprint: string,
  limit: number,
): Promise<boolean> {
  const rows = await db().unsafe(
    `insert into vod_quota_windows
       (user_id, install_fingerprint, window_start, n)
     values ($1, $2, date_trunc('${QUOTA_WINDOW}', now()), 1)
     on conflict (user_id, install_fingerprint, window_start)
     do update set n = vod_quota_windows.n + 1
       where vod_quota_windows.n < $3
     returning n`,
    [userId, installFingerprint, limit],
  ) as Array<{ n: number }>;

  return rows.length > 0;
}

/** The cache key: the route plus its normalised parameters. No user_id. */
function cacheKey(route: string, params: Record<string, string>): string {
  const parts = Object.keys(params).sort().map((k) => `${k}=${params[k]}`);
  return `${route}?${parts.join("&")}`;
}

/**
 * A cached payload as the object it was stored from.
 *
 * Rows written before 2026-12-10 hold a JSON string inside the jsonb column
 * (stringified once here and encoded a second time by the driver), so a cache
 * hit returned `data` as a STRING. Cached payloads are always objects, so a
 * string is parsed; anything else passes through.
 */
function storedJson(value: unknown): unknown {
  if (typeof value !== "string") return value;
  try {
    return JSON.parse(value);
  } catch {
    return value;
  }
}

async function readCache(key: string): Promise<unknown | null> {
  try {
    const rows = await db().unsafe(
      `select payload from vod_cache
        where cache_key = $1 and expires_at > now()`,
      [key],
    ) as Array<{ payload: unknown }>;
    return storedJson(rows[0]?.payload ?? null);
  } catch {
    // A cache READ failure is a miss, not a failure: the route can still be
    // served, and the quota write below is the part that fails closed.
    return null;
  }
}

async function writeCache(key: string, payload: unknown, ttlSeconds: number): Promise<void> {
  try {
    await db().unsafe(
      `insert into vod_cache (cache_key, payload, expires_at)
       values ($1, $2::text::jsonb, now() + make_interval(secs => $3::double precision))
       on conflict (cache_key) do update
         set payload = excluded.payload,
             fetched_at = now(),
             expires_at = excluded.expires_at`,
      [key, JSON.stringify(payload), ttlSeconds],
    );
  } catch {
    // A cache WRITE failure must not fail the request the user already got an
    // answer for.
  }
}

/** The append-only audit log. Not the quota counter -- that is vod_quota_windows. */
async function logUsage(
  userId: string,
  installFingerprint: string,
  endpoint: string,
  status: number,
  latencyMs: number,
): Promise<void> {
  try {
    await db().unsafe(
      `insert into vod_usage
         (user_id, install_fingerprint, endpoint, http_status, latency_ms)
       values ($1, $2, $3, $4, $5)`,
      [userId, installFingerprint, endpoint, status, latencyMs],
    );
  } catch {
    // The audit log is not worth failing a request over.
  }
}

interface UpstreamCall {
  method: string;
  path: string;
  body?: unknown;
}

/**
 * The device profile as it was stored with the session.
 *
 * It is stored in `device_profile` as JSON, so it comes back as a plain
 * object; the shape the signer needs is rebuilt from it. The spoofed IP
 * travels with the profile on purpose: a session that claims a different
 * client IP on each request looks like a different device to the upstream,
 * and the point of the pool is that one install keeps one identity.
 */
function profileOf(session: PoolSession): DeviceProfile & { spoofedIp: string } {
  // asProfile: a profile stored before the double-encoding fix is a JSON string.
  const stored = asProfile(session.deviceProfile) as {
    ua?: string;
    info?: Record<string, unknown>;
    spoofedIp?: string;
  };
  return {
    ua: stored.ua ?? "",
    info: stored.info ?? {},
    spoofedIp: stored.spoofedIp ?? "0.0.0.0",
  };
}

/**
 * Dispatch, with the upstream-auth rules.
 *
 *   401 / 407  the session is dead -> retire it, mint a replacement, retry ONCE
 *   403         the session may be dead -> retire it and retry once, but the
 *               LOOP GUARD applies: if a freshly minted session fails auth
 *               immediately, this is a signing or credential fault, not a dead
 *               token. Retiring again would burn a new upstream session on
 *               every request, so the failure is recorded and the breaker
 *               opens instead.
 *   429         the token is fine and the egress IP is throttled -> do NOT
 *               retire. The host pool has already tried the next host; if
 *               every host 429s, the answer is 429 and the session stays.
 */
async function callUpstream(
  session: PoolSession,
  call: UpstreamCall,
  installFingerprint: string,
  userId: string,
  deviceLimit: number,
  ipHash: string | null,
): Promise<{ result: DispatchResult; session: PoolSession; retried: boolean }> {
  const signing = signingContext();

  const dispatch = async (active: PoolSession): Promise<DispatchResult> =>
    await dispatchSigned({
      method: call.method,
      path: call.path,
      body: call.body ?? null,
      token: active.token,
      profile: profileOf(active),
      signing,
    });

  let result = await dispatch(session);
  const authFailed = result.status === 401 || result.status === 403 || result.status === 407;

  if (!authFailed) {
    return { result, session, retried: false };
  }

  // Retire: this session is no longer trusted.
  await retireSession(session.id);

  let replacement: PoolSession;
  try {
    replacement = await getSession(
      installFingerprint,
      userId,
      deviceLimit,
      ipHash,
    );
  } catch (e) {
    if (e instanceof PoolError) {
      return { result, session, retried: false };
    }
    throw e;
  }

  result = await dispatch(replacement);

  if (result.status === 401 || result.status === 403 || result.status === 407) {
    // The LOOP GUARD. A session that was just minted and is already being
    // rejected is not a dead token -- it is a signing or credential fault.
    // Recording the failure feeds the mint breaker, so the next requests stop
    // minting instead of burning an upstream session each.
    await logMintOutcome(installFingerprint, ipHash, "failed");
  }

  return { result, session: replacement, retried: true };
}

/**
 * Normalisation.
 *
 * The upstream's envelopes are unwrapped where they are known, and everything
 * else is passed through untouched. Nothing here forwards an upstream error
 * body: those echo URLs and internals, and the app has no use for them.
 */
function normaliseSearch(payload: unknown): { results: unknown[] } {
  const body = (payload ?? {}) as Record<string, unknown>;

  const results = body.results;
  if (Array.isArray(results)) {
    const first = results[0];
    // The reference returns `results[0]["subjects"]` -- the FIRST group only
    // (client.py:357-364). This flattens EVERY group, which is a deliberate
    // divergence: taking only the first would silently truncate a grouped
    // response. Every observed response has carried one group, so the two
    // agree in practice, and this has not been seen against a multi-group
    // body -- the shape line in a failure message is what would reveal one.
    if (first && typeof first === "object" && Array.isArray((first as Record<string, unknown>).subjects)) {
      const flat: unknown[] = [];
      for (const group of results) {
        const subjects = (group as Record<string, unknown>).subjects;
        if (Array.isArray(subjects)) flat.push(...subjects);
      }
      return { results: flat };
    }
    return { results };
  }

  if (Array.isArray(body.list)) return { results: body.list };
  return { results: [] };
}

function normaliseDetails(payload: unknown): { subject: unknown; seasons?: unknown } {
  const body = (payload ?? {}) as Record<string, unknown>;
  const subject = body.subject ?? body;
  return { subject };
}

// `resolveResources` lives in `_shared/resources.ts`, not here.
//
// IT MOVED SO IT COULD BE TESTED. `Deno.serve` below runs at module load, so
// importing this file from a test would start a server -- which meant the
// resolver had no test, which is why "no playable stream" reached a device
// before anybody knew the resolver was reading one level too deep.
// `_shared/resources.test.ts` pins the unwrapped shape, the placeholder
// recovery, and the rules for dropping a link that cannot play.

Deno.serve(async (req) => {
  const started = Date.now();
  const url = new URL(req.url);
  const route = routeOf(url.pathname);

  try {
    // --- 1. authentication ------------------------------------------------
    //
    // The gateway has already verified the JWT (verify_jwt = true). The
    // handler checks the bearer itself, because a publishable key passes the
    // gateway on `apikey` for migration compatibility and would otherwise
    // reach the handler as an unauthenticated caller.
    const header = req.headers.get("authorization") ?? "";
    if (!header.toLowerCase().startsWith("bearer ")) {
      return json({ ok: false, error: { code: "no_token", message: "missing bearer token" } }, 401);
    }
    const token = header.slice("bearer ".length).trim();
    if (!token) {
      return json({ ok: false, error: { code: "no_token", message: "empty bearer token" } }, 401);
    }

    const principal = await resolvePrincipal(token);
    if (!principal) {
      return json({ ok: false, error: { code: "bad_token", message: "token rejected" } }, 401);
    }

    // --- 1b. the tier-wide kill switch ------------------------------------
    //
    // `enable_vod` STOPS the tier for everyone, and a missing row does not
    // stop it (see VodConfig.enableVod). Until this check existed, the row was
    // read by the APP only -- the app hid the tab, and the proxy served every
    // request regardless, so flipping it off stopped nothing at all.
    //
    // It lands within CONFIG_TTL_MS (30s) because the config is cached, which
    // is long enough to be a switch and short enough for an emergency. The
    // read costs nothing extra: the claim reads the same cached config, so this
    // call warms the cache it would have paid for anyway.
    //
    // HOW SOON IT LANDS IS PER ISOLATE, NOT PER PROJECT. The cache is at
    // module scope, so each warm Deno isolate re-reads on its own 30s window.
    // A cold isolate reads the new value at once -- and then caches it for
    // another 30s. A warm isolate that fetched the old value five seconds ago
    // serves the old value for another 25s. So "30 seconds" is a PER-ISOLATE
    // bound, not a project-wide guarantee: the tier-wide worst case is 30s
    // plus the request interval of the slowest warm isolate. Do not promise
    // "30s, guaranteed" during an incident.
    const config = await loadConfig();
    if (!config.enableVod) {
      return json(
        { ok: false, error: { code: "tier_disabled", message: "the VOD tier is switched off" } },
        503,
      );
    }

    // --- 2. entitlement ---------------------------------------------------
    const entitlement = await readEntitlement(principal.id);
    if (!entitlement) {
      return json(
        { ok: false, error: { code: "no_entitlement", message: "this account has no VOD access" } },
        403,
      );
    }
    if (!entitlement.isActive) {
      return json(
        { ok: false, error: { code: "revoked", message: "this account's access is disabled" } },
        403,
      );
    }

    // --- 3. the install id, before any write ------------------------------
    const installId = req.headers.get("x-install-id");
    if (!isValidInstallId(installId)) {
      return json(
        {
          ok: false,
          error: {
            code: "bad_install_id",
            message: "X-Install-Id must be 32-128 characters of hex or base64url",
          },
        },
        400,
      );
    }

    const installSalt = Deno.env.get("VOD_INSTALL_SALT");
    if (!installSalt) {
      return json({ ok: false, error: { code: "config", message: "VOD_INSTALL_SALT is not set" } }, 500);
    }
    const installFingerprint = await hmacHex(installSalt, installId);

    const mintSalt = Deno.env.get("VOD_MINT_IP_SALT");
    const ipHash = mintSalt ? await hmacHex(mintSalt, clientIp(req)) : null;

    // --- /sign-out-others: no upstream call, no mint ----------------------
    if (route === "/sign-out-others") {
      if (req.method !== "POST") {
        return json({ ok: false, error: { code: "method", message: "POST only" } }, 405);
      }
      const retired = await signOutOtherDevices(principal.id, installFingerprint);
      return json({ ok: true, data: { retired } });
    }

    // --- 4. cache ---------------------------------------------------------
    const cacheable = CACHEABLE_ROUTES.has(route);
    const cacheParams: Record<string, string> = {};
    let upstreamCall: UpstreamCall | null = null;
    let cacheKeyValue = "";
    /**
     * The subject the `/resources` route is for.
     *
     * It is needed AGAIN at the normalisation step, because resolving a
     * placeholder link is a second call and that call needs the subject id.
     * The route branch cannot hand it over directly -- the branch ends long
     * before the dispatch happens.
     */
    let resourcesSubjectId = "";
    let resourcesFilter: ResourceFilter = {};
    let resourcesQuery: URLSearchParams | null = null;

    if (route === "/search") {
      if (req.method !== "POST") {
        return json({ ok: false, error: { code: "method", message: "POST only" } }, 405);
      }
      const body = await req.json().catch(() => ({})) as Record<string, unknown>;
      const keyword = String(body.keyword ?? "").trim();
      if (!keyword) {
        return json(
          { ok: false, error: { code: "bad_request", message: "keyword is required" } },
          400,
        );
      }
      const page = Math.max(1, Number(body.page ?? 1) || 1);
      const perPage = Math.min(100, Math.max(1, Number(body.perPage ?? 15) || 15));
      const subjectType = Math.max(0, Number(body.subjectType ?? 0) || 0);

      cacheParams.keyword = keyword;
      cacheParams.page = String(page);
      cacheParams.perPage = String(perPage);
      cacheParams.subjectType = String(subjectType);

      upstreamCall = {
        method: "POST",
        path: SEARCH_PATH,
        body: { keyword, page, perPage, subjectType },
      };
    } else if (route === "/details") {
      if (req.method !== "GET") {
        return json({ ok: false, error: { code: "method", message: "GET only" } }, 405);
      }
      const subjectId = url.searchParams.get("subjectId") ?? "";
      if (!subjectId) {
        return json(
          { ok: false, error: { code: "bad_request", message: "subjectId is required" } },
          400,
        );
      }
      cacheParams.subjectId = subjectId;
      upstreamCall = {
        method: "GET",
        path: `${DETAILS_PATH}?subjectId=${encodeURIComponent(subjectId)}`,
      };
    } else if (route === "/resources") {
      if (req.method !== "GET") {
        return json({ ok: false, error: { code: "method", message: "GET only" } }, 405);
      }
      const subjectId = url.searchParams.get("subjectId") ?? "";
      if (!subjectId) {
        return json(
          { ok: false, error: { code: "bad_request", message: "subjectId is required" } },
          400,
        );
      }
      resourcesSubjectId = subjectId;
      const season = url.searchParams.get("se") ?? "";
      const episode = url.searchParams.get("ep") ?? "";
      let page = url.searchParams.get("page") ?? "1";
      let perPage = url.searchParams.get("perPage") ?? "20";
      const resolution = url.searchParams.get("resolution") ?? "";
      const maxResolution = url.searchParams.get("maxResolution") ?? "";

      // These become part of a signed upstream query and of a filter, so
      // they are digits or nothing. (Before v14 they were forwarded raw.)
      for (const [name, value] of [
        ["se", season],
        ["ep", episode],
        ["page", page],
        ["perPage", perPage],
        ["maxResolution", maxResolution],
      ] as const) {
        if (value !== "" && !/^\d{1,5}$/.test(value)) {
          return json(
            { ok: false, error: { code: "bad_request", message: `${name} must be a whole number` } },
            400,
          );
        }
      }
      const wantSeason = season === "" ? 0 : Number(season);
      const wantEpisode = episode === "" ? 0 : Number(episode);
      resourcesFilter = {
        season: wantSeason,
        episode: wantEpisode,
        maxResolution: maxResolution === "" ? 0 : Number(maxResolution),
      };
      // THE UPSTREAM IGNORES se/ep (measured 2026-12-11), so an episode is
      // found by reading the list from page 1 and filtering on each link's
      // own season/episode. The caller's page/perPage mean nothing then, and
      // the upstream refuses a perPage above 20.
      if (wantSeason > 0 || wantEpisode > 0) {
        page = "1";
        perPage = "20";
      }

      const query = new URLSearchParams({ subjectId, page, perPage });
      if (season) query.set("se", season);
      if (episode) query.set("ep", episode);
      if (resolution) query.set("resolution", resolution);
      resourcesQuery = query;

      upstreamCall = {
        method: "GET",
        path: `${RESOURCES_PATH}?${query.toString()}`,
      };
    } else {
      return json({ ok: false, error: { code: "no_route", message: `no route ${route}` } }, 404);
    }

    if (cacheable) {
      cacheKeyValue = cacheKey(route, cacheParams);
      const cached = await readCache(cacheKeyValue);
      if (cached !== null) {
        // Served WITHOUT charging quota: a cache hit consumed no upstream
        // capacity, so charging it would punish the user for our cache
        // working.
        return json({ ok: true, data: cached, cached: true });
      }
    }

    // --- 5. quota, failing closed ----------------------------------------
    let withinQuota: boolean;
    try {
      withinQuota = await chargeQuota(
        principal.id,
        installFingerprint,
        entitlement.rateLimitPerHourPerDevice,
      );
    } catch {
      return json(
        { ok: false, error: { code: "quota_unavailable", message: "quota check failed" } },
        503,
        { "Retry-After": "2" },
      );
    }
    if (!withinQuota) {
      return json(
        { ok: false, error: { code: "rate_limited", message: "hourly limit reached" } },
        429,
        { "Retry-After": "3600" },
      );
    }

    // --- 6. the session ----------------------------------------------------
    let session: PoolSession;
    try {
      session = await getSession(
        installFingerprint,
        principal.id,
        entitlement.deviceLimit,
        ipHash,
      );
    } catch (e) {
      if (e instanceof PoolError) {
        // The annotation is load-bearing. Without it, TypeScript widens the
        // conditional's two branches into a union where the empty one carries
        // `"Retry-After"?: undefined` -- and an optional-undefined property is
        // not assignable to Record<string, string>, because undefined is not
        // a string.
        const headers: Record<string, string> = e.retryAfterSeconds
          ? { "Retry-After": String(e.retryAfterSeconds) }
          : {};
        // A 403 from the pool is the device limit, and the app's answer to it
        // is the escape hatch: "sign out other devices". It needs its own code
        // to tell it apart from a revoked entitlement.
        const code = e.status === 403 ? "device_limit" : "pool";
        return json(
          { ok: false, error: { code, message: e.message } },
          e.status,
          headers,
        );
      }
      throw e;
    }

    // --- 7. the upstream call ---------------------------------------------
    const call = upstreamCall as UpstreamCall;
    const { result } = await callUpstream(
      session,
      call,
      installFingerprint,
      principal.id,
      entitlement.deviceLimit,
      ipHash,
    );

    await logUsage(
      principal.id,
      installFingerprint,
      route,
      result.status,
      Date.now() - started,
    );

    if (result.status === 429) {
      // The session is fine; the egress IP is throttled. The host pool has
      // already tried every host.
      return json(
        { ok: false, error: { code: "upstream_rate_limited", message: "upstream is rate limiting" } },
        429,
        { "Retry-After": "30" },
      );
    }

    if (result.exhausted) {
      return json(
        { ok: false, error: { code: "upstream_timeout", message: "upstream did not answer in time" } },
        504,
      );
    }

    if (result.status >= 500) {
      return json(
        { ok: false, error: { code: "upstream_error", message: "upstream error" } },
        502,
      );
    }

    if (result.status >= 400) {
      // A 4xx is an ANSWER, not a fault: a missing title is a missing title.
      // The upstream's body is not forwarded -- it echoes URLs and internals.
      return json(
        { ok: false, error: { code: "upstream_rejected", message: "the upstream rejected this request" } },
        result.status,
      );
    }

    // --- 8. normalisation --------------------------------------------------
    let data: unknown;
    if (route === "/search") {
      data = normaliseSearch(result.json);
    } else if (route === "/details") {
      const normalised = normaliseDetails(result.json);
      const subject = normalised.subject as Record<string, unknown> | null;
      const subjectType = Number(subject?.subjectType ?? subject?.stype ?? 1);
      if (subjectType === 2) {
        // A series needs its season list, and it is a second upstream call.
        // A failure here omits the seasons and nothing else: the details the
        // user asked for are already in hand.
        const seasons = await dispatchSigned({
          method: "GET",
          path: `${SEASON_INFO_PATH}?subjectId=${encodeURIComponent(cacheParams.subjectId)}`,
          body: null,
          token: session.token,
          profile: profileOf(session),
          signing: signingContext(),
        });
        if (seasons.status < 400) normalised.seasons = seasons.json;
      }
      data = normalised;
    } else if (route === "/resources") {
      // RESOLVE, DON'T PASS THROUGH.
      //
      // The upstream's `data.list[]` carries `resourceLink` values, and some
      // of them are PLACEHOLDERS rather than playable URLs. The app needs a
      // `direct[]` of playable links and the User-Agent to fetch them with,
      // so the list is resolved here -- including the recovery call for a
      // placeholder -- under the SAME session, with no new mint.
      const dispatchResource = (path: string) =>
        dispatchSigned({
          method: "GET",
          path,
          body: null,
          token: session.token,
          profile: profileOf(session),
          signing: signingContext(),
        });

      let payload: unknown = result.json;
      let scan: { pagesRead: number; truncated: boolean } | null = null;
      const wantSeason = resourcesFilter.season ?? 0;
      const wantEpisode = resourcesFilter.episode ?? 0;
      if (wantSeason > 0 || wantEpisode > 0) {
        // Only an episode request pages. Same session, no new mint.
        const base = resourcesQuery ?? new URLSearchParams({ subjectId: resourcesSubjectId });
        const collected = await collectEpisodeList(
          result.json,
          (n) => {
            const q = new URLSearchParams(base);
            q.set("page", String(n));
            return dispatchResource(`${RESOURCES_PATH}?${q.toString()}`);
          },
          wantSeason,
          wantEpisode,
        );
        payload = collected.payload;
        scan = { pagesRead: collected.pagesRead, truncated: collected.truncated };
      }

      const resolved = await resolveResources(
        payload,
        resourcesSubjectId,
        profileOf(session).ua,
        dispatchResource,
        resourcesFilter,
      );
      // `scan` is additive: an app that only reads `direct` is unaffected.
      data = scan ? { ...resolved, scan } : resolved;
    } else {
      data = result.json;
    }

    // --- 9. cache ----------------------------------------------------------
    if (cacheable) {
      await writeCache(
        cacheKeyValue,
        data,
        route === "/search" ? SEARCH_TTL_SECONDS : DETAILS_TTL_SECONDS,
      );
    }

    return json({ ok: true, data });
  } catch (e) {
    const message = e instanceof Error ? e.message : String(e);
    // The message otherwise lives only in the response body. CI prints it now,
    // but the dashboard's function logs record nothing but the 500, and the
    // first two real failures of this handler were diagnosed from CI for
    // exactly that reason. No secret is in this string: these are Postgres and
    // upstream errors, and the connection string never reaches it.
    console.error("vod-proxy failed:", message);
    return json({ ok: false, error: { code: "server_error", message } }, 500);
  }
});
