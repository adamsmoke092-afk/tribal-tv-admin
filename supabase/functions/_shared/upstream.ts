/**
 * Talking to the upstream: the mint, and the signed dispatch with host
 * failover.
 *
 * The signing itself is NOT reimplemented here. It lives in
 * `_shared/moviebox.ts`, which is the port of the reference client and is
 * pinned to it by the parity vectors in `probe/probe.test.ts`. This module
 * decides WHICH host is asked, HOW LONG it gets, and what to do when it says
 * no.
 *
 * The upstream contract, from the reference implementation
 * (~/moviebox-test/findings/client.py):
 *
 *   POST /wefeed-mobile-bff/user-api/visitor-login   body {}   -> { data: { token, uid? } }
 *   POST /wefeed-mobile-bff/subject-api/search/v2     body {keyword,page,perPage,subjectType}
 *   GET  /wefeed-mobile-bff/subject-api/get?subjectId=...
 *   GET  /wefeed-mobile-bff/subject-api/resource?subjectId=...&page=...&perPage=...[&se=&ep=]
 *
 * The `{ data: ... }` wrapper is written out in full here because leaving it
 * implicit is what broke the mint. Every response passes through
 * `unwrapEnvelope` in `dispatchSigned` below, exactly as the reference's
 * transport does, so every caller of this module -- and the proxy's
 * normalisers -- sees the INNER object. Reading a field off the wrapper is
 * always a bug, and it fails silently: the field is simply absent.
 *
 * The token is a JWT, and its own `exp` is the session's real expiry. The
 * pool's rotation policy is a CEILING on that, never a replacement for it: if
 * the upstream shortens the lifetime, the row must expire with it or it
 * serves a dead token until the first 401.
 */

import {
  buildHeaders,
  compactJson,
  generateDeviceProfile,
  HOSTS,
  randomSpoofedIp,
  unwrapEnvelope,
  VLOGIN_PATH,
  type DeviceProfile,
} from "./moviebox.ts";
import { shapeSummary } from "./shape.ts";

/** Per-host budget. A host that has not answered in this long is abandoned. */
export const PER_HOST_TIMEOUT_MS = 5_000;

/** Total budget for one chain of hosts. Past this the caller gets a 504. */
export const TOTAL_BUDGET_MS = 20_000;

export interface SigningContext {
  secret: Uint8Array;
  certSha256: string;
}

/**
 * The signing secret, decoded from hex.
 *
 * `VOD_SIGNING_SECRET` is hex and only hex. It could have been base64, and
 * the two are not safely distinguishable -- a 60-character hex string is also
 * valid base64 -- so an auto-detect would decode to the wrong bytes about half
 * the time and fail as a 407 from the gateway. One format, loudly enforced.
 *
 * The secret is read from the environment and never logged, never returned and
 * never written anywhere. `set-vod-secrets.sh` puts it in the project's
 * function secrets.
 */
export function signingContext(): SigningContext {
  const hex = Deno.env.get("VOD_SIGNING_SECRET");
  if (!hex) {
    throw new Error("VOD_SIGNING_SECRET is not set");
  }

  const trimmed = hex.trim();
  if (!/^[0-9a-fA-F]+$/.test(trimmed) || trimmed.length % 2 !== 0) {
    throw new Error("VOD_SIGNING_SECRET is not valid hex");
  }

  const bytes = new Uint8Array(trimmed.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = Number.parseInt(trimmed.slice(i * 2, i * 2 + 2), 16);
  }

  const certSha256 = Deno.env.get("VOD_CERT_SHA256");
  if (!certSha256) {
    throw new Error("VOD_CERT_SHA256 is not set");
  }

  return { secret: bytes, certSha256: certSha256.trim() };
}

export interface SessionMaterial {
  token: string;
  /** The upstream's own id for this session, when it reports one. */
  userId: string | null;
  /** The token's own expiry, in epoch SECONDS. Null when the token is not a JWT. */
  expiresAt: number | null;
  /**
   * The device profile as sent, plus the spoofed IP.
   *
   * The spoofed IP is stored with the profile because it must stay the same
   * for the life of the session: a session that claims a different client IP
   * on each request looks like a different device to the upstream, and the
   * whole point of the pool is that one install keeps one identity.
   */
  deviceProfile: DeviceProfile & { spoofedIp: string };
}

/**
 * Read the claims out of the upstream's JWT.
 *
 * The signature is NOT verified -- this is not our token and we have no key
 * for it. It is read for two facts only: when it expires, and which upstream
 * user it belongs to. A token that does not parse as a JWT yields nulls, and
 * the caller falls back to the rotation ceiling.
 */
export function parseJwtClaims(token: string): { userId: string | null; exp: number | null } {
  const parts = token.split(".");
  if (parts.length < 2) return { userId: null, exp: null };

  try {
    const payload = JSON.parse(
      atob(parts[1].replace(/-/g, "+").replace(/_/g, "/").padEnd(
        parts[1].length + ((4 - parts[1].length % 4) % 4),
        "=",
      )),
    );
    const userId = payload.userId ?? payload.uid ?? payload.sub ?? null;
    const exp = typeof payload.exp === "number" ? payload.exp : null;
    return { userId: userId === null ? null : String(userId), exp };
  } catch {
    return { userId: null, exp: null };
  }
}

export interface DispatchAttempt {
  host: string;
  status: number | null;
  ms: number;
  error?: string;
}

export interface DispatchResult {
  /** The status to surface to the app. */
  status: number;
  /** The raw upstream body. Empty when there was none. */
  body: string;
  /** The parsed body, when it was JSON. */
  json: unknown;
  /** The host that answered, when one did. */
  host: string | null;
  attempts: DispatchAttempt[];
  /** Every host answered 429. The session is fine; the egress IP is throttled. */
  allRateLimited: boolean;
  /** The time budget ran out before any host answered. */
  exhausted: boolean;
}

export interface DispatchOptions {
  method: string;
  /** Path and query, already encoded, e.g. "/subject-api/get?subjectId=1". */
  path: string;
  /** The JSON body, or null for no body. */
  body?: unknown;
  token: string | null;
  profile: DeviceProfile & { spoofedIp: string };
  signing: SigningContext;
  budgetMs?: number;
}

/**
 * One signed request, across the host pool.
 *
 * The failover rules, and why each one is what it is:
 *
 *   5xx / timeout / connection error -> try the next host. A dead host costs
 *       one timeout, and the pool keeps the order the reference uses so a
 *       revived host stays reachable.
 *   429 -> try the next host, but do NOT retire the session. The token is
 *       fine; the egress IP is throttled. Reminting from the same IP gets the
 *       same 429 and burns a fresh upstream session for nothing.
 *   2xx / 4xx (other than 429) -> answer. A 404 is an answer, and failing
 *       over it would turn one missing title into seven upstream calls.
 *
 * The whole chain shares one time budget. When it runs out the caller gets a
 * 504 rather than a platform kill in the middle of a response.
 */
export async function dispatchSigned(options: DispatchOptions): Promise<DispatchResult> {
  const budgetMs = options.budgetMs ?? TOTAL_BUDGET_MS;
  const deadline = Date.now() + budgetMs;
  const attempts: DispatchAttempt[] = [];
  let sawRateLimit = false;

  for (const host of HOSTS) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      return {
        status: 504,
        body: "",
        json: null,
        host: null,
        attempts,
        allRateLimited: sawRateLimit,
        exhausted: true,
      };
    }

    const url = `${host}${options.path}`;
    const body = options.body === undefined || options.body === null
      ? null
      : compactJson(options.body);
    const tsMs = Date.now();
    const headers = buildHeaders({
      method: options.method,
      url,
      body,
      tsMs,
      secret: options.signing.secret,
      certSha256: options.signing.certSha256,
      profile: options.profile,
      spoofedIp: options.profile.spoofedIp,
      rand: Math.floor(Math.random() * 1_000_000_000),
      token: options.token,
    });

    const controller = new AbortController();
    const timer = setTimeout(
      () => controller.abort(new Error(`timeout after ${remaining}ms`)),
      Math.min(PER_HOST_TIMEOUT_MS, remaining),
    );
    const started = Date.now();

    try {
      const response = await fetch(url, {
        method: options.method,
        headers,
        body,
        signal: controller.signal,
      });

      const text = await response.text();
      const attempt: DispatchAttempt = {
        host,
        status: response.status,
        ms: Date.now() - started,
      };
      attempts.push(attempt);

      if (response.status === 429) {
        sawRateLimit = true;
        continue;
      }

      if (response.status >= 500) {
        continue;
      }

      let json: unknown = null;
      try {
        // Unwrapped here, at the one place every response passes through, so
        // that no caller ever sees the `{ data: ... }` wrapper. `body` keeps
        // the raw text, so the wrapper is still available for diagnosis.
        json = text ? unwrapEnvelope(JSON.parse(text)) : null;
      } catch {
        json = null;
      }

      return {
        status: response.status,
        body: text,
        json,
        host,
        attempts,
        allRateLimited: false,
        exhausted: false,
      };
    } catch (e) {
      attempts.push({
        host,
        status: null,
        ms: Date.now() - started,
        error: e instanceof Error ? e.message : String(e),
      });
    } finally {
      clearTimeout(timer);
    }
  }

  // Every host answered 429: the session is healthy and the egress IP is
  // throttled. The caller must NOT retire the session.
  if (sawRateLimit) {
    return {
      status: 429,
      body: "",
      json: null,
      host: null,
      attempts,
      allRateLimited: true,
      exhausted: false,
    };
  }

  return {
    status: 502,
    body: "",
    json: null,
    host: null,
    attempts,
    allRateLimited: false,
    exhausted: false,
  };
}

/**
 * Mint an upstream session.
 *
 * `visitor-login` with an empty body -- the body is `{}`, two bytes, and the
 * signature covers those two bytes exactly, so it is built by `compactJson`
 * and never by hand.
 *
 * A failed mint throws. The caller (the pool) turns that into
 * `status='failed'` with a 30-second lease, which is the backoff: without it
 * a persistent upstream failure retries the login on every request.
 */
export async function mintUpstreamSession(
  signing: SigningContext,
  budgetMs = TOTAL_BUDGET_MS,
): Promise<SessionMaterial> {
  const profile = {
    ...generateDeviceProfile(),
    spoofedIp: randomSpoofedIp(),
  };

  const result = await dispatchSigned({
    method: "POST",
    path: VLOGIN_PATH,
    body: {},
    token: null,
    profile,
    signing,
    budgetMs,
  });

  const payload = result.json as Record<string, unknown> | null;
  const token = payload && typeof payload.token === "string" ? payload.token : null;

  if (!token) {
    const detail = result.attempts
      .map((a) => `${a.host}:${a.status ?? a.error ?? "no answer"}`)
      .join(", ");
    // Three ways a 200 can carry no token, and the status code cannot tell
    // them apart: an empty body, a body that is not JSON, and a JSON body
    // whose shape is not what this function reads. Only the third is a parsing
    // bug here, and the shape line is what distinguishes them.
    const shape = result.body.length === 0
      ? "body was empty"
      : result.json === null
      ? `body is not JSON (${result.body.length} bytes)`
      : shapeSummary(result.json);
    throw new Error(`visitor-login did not return a token (${detail}; ${shape})`);
  }

  const claims = parseJwtClaims(token);
  const reportedUid = payload && typeof payload === "object"
    ? (payload.uid ?? payload.userId ?? null)
    : null;

  return {
    token,
    userId: reportedUid === null ? claims.userId : String(reportedUid),
    expiresAt: claims.exp,
    deviceProfile: profile,
  };
}
