/**
 * MovieBox handshake, ported from ~/moviebox-test/findings/client.py.
 *
 * Every function here has a one-to-one counterpart in that file, and the names
 * are kept close so a parity failure can be traced to a single line. Where the
 * port deliberately differs it is noted inline.
 *
 * Nothing in this module reads a secret from the environment at import time.
 * The caller passes the secret in, so tests can run against a fixture and the
 * probe can read it from Deno.env once, at the edge.
 */

import { base64, hmacMd5, md5Hex, md5HexUtf8, concat } from "./md5.ts";

const encoder = new TextEncoder();

/**
 * Host pool, in the reference implementation's order.
 *
 * The plan notes api6sg.aoneroom.com fails DNS in its own logs, so it is
 * effectively six hosts. It is kept in the list because the reference keeps it:
 * a dead host costs one timeout, and dropping an entry that later revives costs
 * a working route.
 */
export const HOSTS = [
  "https://api6.aoneroom.com",
  "https://api5.aoneroom.com",
  "https://api4.aoneroom.com",
  "https://api4sg.aoneroom.com",
  "https://api3.aoneroom.com",
  "https://api6sg.aoneroom.com",
  "https://api.inmoviebox.com",
] as const;

export const VLOGIN_PATH = "/wefeed-mobile-bff/user-api/visitor-login";

// The search endpoint. Validated against the live upstream during Phase 0's
// concurrency measurement — ten concurrent signed calls returned data
// (docs/phase0-results.md) — which also makes it the first non-login path the
// port has proven. Nothing imports it now that the measurement is deleted; the
// proxy will.
export const SEARCH_PATH = "/wefeed-mobile-bff/subject-api/search/v2";

// The remaining catalog paths, from client.py. They live here rather than in
// the proxy so that every upstream path in the system is in one file: a path
// spelled twice is a path that eventually differs.
export const DETAILS_PATH = "/wefeed-mobile-bff/subject-api/get";
export const SEASON_INFO_PATH = "/wefeed-mobile-bff/subject-api/season-info";
export const RESOURCES_PATH = "/wefeed-mobile-bff/subject-api/resource";
/**
 * The recovery call for a placeholder resource link.
 *
 * The upstream answers `/resource` with a `resourceLink` that is sometimes a
 * PLACEHOLDER -- a deprecation hash, or `macdn.aoneroom.com/other/` -- rather
 * than a playable URL. The real link comes from this endpoint, which is asked
 * with the placeholder as `failUrl`.
 *
 * THE QUERY STRING IS PERCENT-DECODED BEFORE IT IS SIGNED, and that is not a
 * detail: `sortedQueryString` exists for this call. Signing the encoded form
 * breaks it with a 403 that looks exactly like a bad token.
 */
export const RESOURCE_POSITION_PATH =
  "/wefeed-mobile-bff/subject-api/resource-position/v2";

// /resources stays OUT of the proxy's CACHEABLE_ROUTES, and this is the answer
// to the plan's open "do not guess this one": FINDINGS.md §4.5 says its `list`
// entries carry a `resourceLink`, and the sample URLs in the same document
// carry their own `sign` and `t` parameters. A cached link is therefore a link
// that expires while it sits in the cache, which is a dead stream handed to a
// user with no explanation. The conclusion is not to cache it, not to cache it
// briefly -- and the capture script can still confirm the stricter
// session-bound question if anyone wants it re-opened.

export const BUILD_TAG_SALT = "oneroom";
export const STREAM_REFERER = "https://sportslive.wine";

/**
 * The one media type this client sends, and the one the signature covers.
 *
 * It is a single constant on purpose. The TribalFlix 407 was caused by the
 * transport rewriting `application/json` to `application/json; charset=utf-8`
 * -- 16 characters to 31 -- while the signature was computed over the 16-char
 * form. The gateway read the mismatch as tampering and answered 407. Any second
 * literal here reintroduces that class of bug, so the header value and the
 * signed value must be the same binding, not two strings that happen to match.
 */
export const JSON_MEDIA_TYPE = "application/json";

export const DEPRECATION_HASHES = [
  "1c7de0bd3393702d9191801f15f88f8d",
  "9a0461bc39da389663bf3dbb17091d3f",
  "b164fbfb4347792950bdfbfb563d39d9",
  "/notice.mp4",
] as const;

const VERSION_CODES = [50020117, 50020118, 50020119, 50020120, 50020121] as const;

const ANDROIDS = [
  ["9", "PQ3A.190605.03081104"],
  ["10", "QP1A.191005.007.A3"],
  ["11", "RP1A.200720.011"],
  ["12", "S1B.220414.015"],
  ["13", "TQ2A.230405.003"],
] as const;

const DEVICES = [
  ["23078RKD5C", "Redmi"],
  ["2201117TY", "Redmi"],
  ["2201117TG", "Redmi"],
  ["22101316G", "Redmi"],
  ["21121210G", "Redmi"],
  ["M2012K11AG", "Redmi"],
] as const;

const IP_PREFIXES = [
  "103.241",
  "49.36",
  "117.195",
  "106.198",
  "122.162",
  "157.32",
  "182.70",
  "103.58",
  "27.60",
  "59.90",
] as const;

export function isPlaceholderUrl(url: string): boolean {
  if (!url) return false;
  const lower = url.toLowerCase();
  for (const h of DEPRECATION_HASHES) {
    if (lower.includes(h)) return true;
  }
  return lower.includes("macdn.aoneroom.com") && lower.includes("/other/");
}

/**
 * Sorted query string, with values PERCENT-DECODED.
 *
 * This is the single most likely place to get parity wrong. client.py runs the
 * query through urllib.parse.parse_qsl, which unquotes before returning, so the
 * string that gets signed contains `failUrl=https://cdn.example/a/b.mp4` and
 * not `failUrl=https%3A%2F%2F...`. Signing the encoded form breaks
 * resource-position/v2, and it breaks it with a 403 that looks like a bad
 * token rather than a bad encoding.
 *
 * URLSearchParams also unquotes, and it turns `+` into a space in both the key
 * and the value -- which is what parse_qsl does too.
 */
export function sortedQueryString(url: string): string {
  const search = new URL(url).search;
  if (!search || search === "?") return "";

  const byKey = new Map<string, string[]>();
  for (const [k, v] of new URLSearchParams(search)) {
    const existing = byKey.get(k);
    if (existing) existing.push(v);
    else byKey.set(k, [v]);
  }

  const parts: string[] = [];
  for (const key of [...byKey.keys()].sort()) {
    for (const value of byKey.get(key)!) parts.push(`${key}=${value}`);
  }
  return parts.join("&");
}

/**
 * `urlparse(url).path`, not `new URL(url).pathname`.
 *
 * The two disagree in ways that change the signed bytes:
 *
 *   https://h            urlparse -> ""        new URL -> "/"
 *   https://h/a/../b     urlparse -> "/a/../b"  new URL -> "/b"
 *   https://h/a b        urlparse -> "/a b"     new URL -> "/a%20b"
 *
 * The reference signs the left column. `new URL` normalises, resolves dot
 * segments and percent-encodes, so any URL that needs one of those would produce
 * a canonical string the upstream never sees -- and the failure is a rejected
 * signature, which reads like an expired token, not like a bad URL.
 *
 * Deliberately dumb: find the authority, then take everything up to the first
 * `?` or `#`. No decoding, no normalisation, no validation.
 */
export function urlPath(url: string): string {
  const schemeEnd = url.indexOf("://");

  let authorityStart: number;
  if (schemeEnd !== -1) {
    authorityStart = schemeEnd + 3;
  } else if (url.startsWith("//")) {
    // Scheme-relative. urlparse still treats the next segment as the netloc.
    authorityStart = 2;
  } else {
    // No authority at all: urlparse puts the whole thing in `path`.
    const cut = url.search(/[?#]/);
    return cut === -1 ? url : url.slice(0, cut);
  }

  const pathStart = url.indexOf("/", authorityStart);
  if (pathStart === -1) return "";

  const cut = url.slice(pathStart).search(/[?#]/);
  return cut === -1 ? url.slice(pathStart) : url.slice(pathStart, pathStart + cut);
}

/**
 * Seven newline-joined lines. The blank body case uses EMPTY STRINGS, not "0"
 * and not md5("") -- client.py assigns "" and "" when body is None.
 */
export function buildCanonicalString(
  method: string,
  accept: string | null,
  contentType: string | null,
  url: string,
  body: string | null,
  tsMs: number,
): string {
  const path = urlPath(url);
  const query = sortedQueryString(url);
  const canonicalUrl = query ? `${path}?${query}` : path;

  let bodyLen = "";
  let bodyHash = "";
  if (body !== null) {
    const bytes = encoder.encode(body);
    bodyLen = String(bytes.length);
    bodyHash = md5Hex(bytes.slice(0, 102400));
  }

  return [
    method.toUpperCase(),
    accept ?? "",
    contentType ?? "",
    bodyLen,
    String(tsMs),
    bodyHash,
    canonicalUrl,
  ].join("\n");
}

export function generateXTrSignature(
  method: string,
  accept: string | null,
  contentType: string | null,
  url: string,
  body: string | null,
  tsMs: number,
  secret: Uint8Array,
): string {
  const canonical = buildCanonicalString(method, accept, contentType, url, body, tsMs);
  const mac = hmacMd5(secret, encoder.encode(canonical));
  return `${tsMs}|2|${base64(mac)}`;
}

export function generateXClientToken(tsMs: number): string {
  const ts = String(tsMs);
  const reversed = [...ts].reverse().join("");
  return `${ts},${md5HexUtf8(reversed)}`;
}

/**
 * `{secs}{ms:03d}000{rand}` with the random tail UNPADDED.
 *
 * The BFF document pad-starts the tail to three digits; client.py does not.
 * That is a real divergence, and only one of the two can be right.
 */
export function buildStamp(tsMs: number, rand: number): string {
  const seconds = Math.floor(tsMs / 1000);
  const millis = String(tsMs % 1000).padStart(3, "0");
  return `${seconds}${millis}000${rand}`;
}

export function generateXClientBuild(tsMs: number, certSha256: string, rand: number): string {
  const stamp = buildStamp(tsMs, rand);
  return `${stamp}.${md5HexUtf8(certSha256 + BUILD_TAG_SALT + stamp)}`;
}

export function randomSpoofedIp(rng: () => number = Math.random): string {
  const prefix = IP_PREFIXES[Math.floor(rng() * IP_PREFIXES.length)];
  const a = Math.floor(rng() * 254) + 1;
  const b = Math.floor(rng() * 254) + 1;
  return `${prefix}.${a}.${b}`;
}

export interface DeviceProfile {
  ua: string;
  info: Record<string, unknown>;
}

/**
 * Note `version_code` is a NUMBER, matching client.py, and `X-Client-Build` is
 * NOT part of the profile -- buildHeaders appends it. The BFF document got both
 * of these wrong.
 *
 * Key order follows client.py exactly. Nothing hashes this value, so order
 * should not matter; it is preserved anyway so a byte diff against the
 * reference is meaningful.
 */
export function generateDeviceProfile(rng: () => number = Math.random): DeviceProfile {
  const pick = <T>(items: readonly T[]): T => items[Math.floor(rng() * items.length)];

  const versionCode = pick(VERSION_CODES);
  const android = pick(ANDROIDS);
  const device = pick(DEVICES);

  let deviceId = "";
  for (let i = 0; i < 32; i++) {
    deviceId += "0123456789abcdef"[Math.floor(rng() * 16)];
  }

  const ua =
    `com.community.oneroom/${versionCode} (Linux; U; Android ${android[0]}; ` +
    `en_US; ${device[0]}; Build/${android[1]}; Cronet/135.0.7012.3)`;

  const info: Record<string, unknown> = {
    package_name: "com.community.oneroom",
    version_name: "4.0.01.0813.03",
    version_code: versionCode,
    os: "android",
    os_version: android[0],
    install_ch: "ps",
    device_id: deviceId,
    install_store: "ps",
    gaid: crypto.randomUUID(),
    brand: device[1],
    model: device[0],
    system_language: "en",
    net: "NETWORK_WIFI",
    region: "US",
    timezone: "America/New_York",
    sp_code: "40401",
    "X-Play-Mode": "2",
  };

  return { ua, info };
}

export interface BuildHeadersArgs {
  method: string;
  url: string;
  body: string | null;
  tsMs: number;
  secret: Uint8Array;
  certSha256: string;
  profile: DeviceProfile;
  spoofedIp: string;
  rand: number;
  token?: string | null;
}

/**
 * Header set for one request. `x-tr-signature` is computed over the same `url`
 * and `body` that are sent, including the query string as written -- the
 * decoding happens only inside the canonical string.
 */
export function buildHeaders(args: BuildHeadersArgs): Record<string, string> {
  const buildTag = generateXClientBuild(args.tsMs, args.certSha256, args.rand);

  const headers: Record<string, string> = {
    "User-Agent": args.profile.ua,
    Accept: JSON_MEDIA_TYPE,
    "Content-Type": JSON_MEDIA_TYPE,
    // No Connection header. It is a forbidden header name in the Fetch spec,
    // so Deno may drop it or reject the request outright, and it is not part of
    // the canonical string -- nothing is signed over it. Sending it buys
    // nothing and risks a per-host failure that reads like an outage.
    "x-client-token": generateXClientToken(args.tsMs),
    "x-tr-signature": generateXTrSignature(
      args.method,
      JSON_MEDIA_TYPE,
      JSON_MEDIA_TYPE,
      args.url,
      args.body,
      args.tsMs,
      args.secret,
    ),
    "x-client-build": buildTag,
    "x-client-info": JSON.stringify({
      ...args.profile.info,
      "X-Client-Build": buildTag,
    }),
    "x-client-status": "0",
    "x-forwarded-for": args.spoofedIp,
  };

  if (args.token) headers.Authorization = `Bearer ${args.token}`;
  return headers;
}

/**
 * Compact JSON, matching json.dumps(separators=(",", ":")). The app learned the
 * hard way that a charset suffix in Content-Type breaks the signature; the body
 * itself has the same property, so it is serialised in exactly one place.
 */
export function compactJson(value: unknown): string {
  return JSON.stringify(value);
}

/**
 * The `data` envelope, unwrapped.
 *
 * Not decoration, and not optional: every caller in the reference reads the
 * UNWRAPPED body. client.py does it in its transport, before any caller sees
 * the response --
 *
 *   payload = json.loads(raw)
 *   if isinstance(payload, dict) and "data" in payload and payload.get("data") is not None:
 *       return payload["data"]
 *   return payload
 *
 * (client.py:303-308) -- and the Android client does exactly the same thing
 * (MovieBoxClient.kt:479-483).
 *
 * Without this step `visitor-login` returns `{code, message, data: {token}}`,
 * a top-level read for `token` finds nothing, and the mint fails against an
 * HTTP 200. That is precisely what happened on 2026-11-25: the port moved
 * client.py's `request()` into `dispatchSigned` but left the unwrap behind, so
 * `upstream.ts` read `payload.token` off the wrapper.
 *
 * Deliberately more permissive than the Kotlin client in one place: that one
 * requires `data` to be an object (`getJSONObject` throws otherwise).
 * client.py returns whatever `data` is, so this does too, and a non-object
 * `data` is passed through rather than rejected here.
 */
export function unwrapEnvelope(payload: unknown): unknown {
  if (payload === null || typeof payload !== "object" || Array.isArray(payload)) {
    return payload;
  }

  const body = payload as Record<string, unknown>;
  if ("data" in body && body.data !== null && body.data !== undefined) {
    return body.data;
  }
  return payload;
}

export { concat };