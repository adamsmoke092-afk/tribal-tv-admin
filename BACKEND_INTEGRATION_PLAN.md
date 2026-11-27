# Tribal TV — MovieBox Backend Integration Plan

**Status:** Phase 0.5 auth gate **closed 2026-11-23** (A1–A8, with evidence) — **Phase 1 built, deployed and CI-green as of 2026-11-25** (§14 v6.6) — **Phase 2's app side built and CI-green 2026-11-26** (session store, sign-in flow, the proxy-side `enable_vod` kill switch pulled forward). **The kill switch was written on 2026-11-25 but NOT deployed until 2026-11-26** — the source, the repo, the plan and the app all said it existed while the function serving traffic had no switch in it at all (§14 v6.7). **VidSrc was removed from the app on 2026-11-26** (§14 v6.8), so the Movies tab IS the VOD screen and the `enable_vod` row is one switch with one meaning rather than two defaults — but **Phase 3 has not started, so the app has no movie playback at all**: the VOD screen searches the catalogue, opens a detail view, and has no play button on purpose. The operator dashboard (Phase 1.5) is not built, and no real user has yet reached the VOD path.
**Date:** 2026-11-16 (v6.1), revised 2026-11-26 (v6.8)
**Target app:** `~/tribal tv` (applicationId `com.tribaltv.app`, package `com.example.iptvapp`)
**Decisions this plan assumes** (all confirmed by Adam):

| Decision | Choice |
|---|---|
| What the backend does | Proxy the MovieBox JSON API, cache catalog/metadata, gate with real accounts |
| Video bytes | **Never** through the backend — app streams from the CDN directly |
| Who may call it | Any signed-in account. **Movies requires sign-in; IPTV does not** |
| Identity providers | Google Sign-In (GMS devices) **and** email + password (no-GMS devices). A code is only ever a signup confirmation or a password reset — **never a login** (v6.3) |
| Pool identity key | App install id — a routing key, not an identity |
| Routing | Sticky: one session per install |
| Dead token | Retire immediately, mint replacement, retry the request once |
| Pool bound | **No refusal.** Global LRU pool, `POOL_SIZE` config row (default 500); over size, evict the stalest session |
| VidSrc | Replaced entirely by MovieBox in the Movies tab |
| Hosting | Supabase, deployed through GitHub Actions |

---

## 1. Why this design exists

Two prior engagements define the threat model.

**MovieBox.** The HMAC secret (`DEFAULT_SECRET_BYTES`) and the APK certificate SHA-256 shipped inside the DEX. Extraction required `strings`/jadx — no exploitation, no runtime hooking. Once those two constants were out, the entire gateway could be driven from a 400-line Python file with zero interaction with the real app. That file is `~/moviebox-test/findings/client.py`.

**YouCine.** A per-app 3DES key plus stream signing (`sign_o3`, `Content-Auth`, `Content-License`) protected by ijiami packing (`assets/ijiami.dat`, `libexec.so`, stub `classes.dex`, `android:name=s.h.e.l.l.S`). The packer held for weeks and still only stopped *static* extraction — the protocol, envelope format, endpoint and response shape were all recovered anyway. It blocked on needing root or a PC, not on being unbreakable. See `youcine-HANDOFF.md`.

**Conclusion that drives everything:** the durable protection is *the absence of secrets from the device*, not obfuscation on it. Packing cost YouCine maintenance and bought time. Cost us nothing to conclude it doesn't scale.

So:

- No HMAC secret, no cert hash, no DES key, no signing code path in the APK.
- The app asks our function for data; the function signs upstream.
- Everything else in this plan is defence in depth around that one property.

### Honest limit

With a public backend, **a leaked account is enough**. No obfuscation stops that. Only quotas, revocation and anomaly detection do — which is why Phase 1 ships them rather than deferring them.

The v5 gate is real, but it is not a sybil wall. Google accounts are free and so are email accounts. Sign-in filters the scanner that finds the function URL in an APK and curls it; it does not stop someone willing to create accounts. The bounds that actually hold are `device_limit` per principal, the per-IP mint limit (§7), and `POOL_SIZE` on live upstream sessions. Treat sign-in as a speed bump that makes abuse attributable, not as a limit.

### Reversed decisions (2026-11-15)

Two earlier decisions are withdrawn. Both are recorded rather than deleted, because the reasoning that produced them still constrains what replaces them.

| Withdrawn | Why | Replaced by |
|---|---|---|
| **No login; free to use** — the app would ask for nothing, because some users will not hand over personal information | A publicly distributed APK with an unauthenticated function is a public MovieBox proxy. The anon key ships in the APK by design and `verify_jwt` accepts it, so there was no gate at all — only obscurity | Sign-in required for Movies; IPTV stays free and anonymous (§4, §9) |
| **100-session cap, refuse past it** | The refusal was the problem, not the bound. A hard cap turns someone else's abandoned row into your lockout | Global LRU pool of `POOL_SIZE`; over size, evict the stalest session. No user is ever refused (§7) |

The privacy cost is real and is not hidden: a Movies user now hands over a Google identity or an email address. The mitigation is scoping, not denial — the free tier (IPTV) requires no account and no personal information, so the app is still useful to someone who will not sign in. That is the whole reason the gate sits on Movies and not on launch.

---

## 2. Terminology

A **session** is a pair that must never be separated:

```
session = { visitor JWT, device profile }
device profile = User-Agent + x-client-info JSON (package_name, version_code,
                 os_version, device_id, gaid, brand, model, timezone, ...)
```

Reason: `client.py:build_headers` shows UA, `x-client-info`, `x-client-token`, `x-client-build` and `x-tr-signature` are independent inputs. Rotating a JWT while keeping an old UA would look *less* like a real app session, not more.

The word "token" in earlier discussion covered both things. This plan always says **session** for the pair and **JWT** for the bearer value alone.

**install fingerprint** = `HMAC-SHA256(server_salt, client_install_uuid)`. The raw install id is never stored server-side, so a database leak cannot be correlated with a device, and the id itself is not usable as a lookup oracle.

It is a **routing key, not an identity**. It says "this install already holds a session, hand it back"; it does not say who the user is, and it bounds nothing. Identity is the principal below.

**principal** = the `auth.users` row. One per Google `sub`, or one per verified email address. This is what `moviebox_access`, `device_limit` and revocation key on. A principal can hold several installs (phone, tablet); an install belongs to exactly one principal at a time.

**free tier** = IPTV channels. No principal, no Supabase session, no backend call. Works signed in, signed out, or never signed in.

**gated tier** = Movies/TV. Requires a principal, because every request costs an upstream MovieBox session.

---

## 3. Current state (verified by reading the repo)

| Item | State today |
|---|---|
| Supabase libs | `supabase-kt:2.0.0` + `postgrest-kt`, `realtime-kt`, `gotrue-kt` already declared |
| Config injection | `BuildConfig.SUPABASE_URL`, `SUPABASE_ANON_KEY` from env vars or `local.properties` |
| Client object | `supabase/SupabaseClient.kt` singleton, throws if URL/key blank |
| Repositories | `CuratedPlaylistRepository`, `AppConfigRepository` (PostgREST, `Result`-less, swallow-to-default) |
| Tables | `curated_playlists`, `app_config` (+ reusable `update_updated_at_column()` trigger fn) |
| RLS style | `auth.jwt() ->> 'email' in ('adam@tribal.tv','admin@tribal.tv')` for admin writes |
| Edge Functions | **disabled** — `[functions] enabled = false` in `supabase/config.toml` |
| Media3 | `1.4.1`: exoplayer, ui, **hls**, datasource, session — **no `media3-exoplayer-dash`** |
| Movies feature | VidSrc-based: `VidSrcRepository`, `VidSrcModels`, `VidSrcUrlBuilder`, `VidSrcPlayerActivity`, `MoviesViewModel`, `MoviesScreen` |
| Feature flags | `FeatureFlags.enableVidSrcMovies`, `vidSrcBaseUrl` |
| Local storage | `SettingsStore` → SharedPreferences `tribal_tv_settings` |
| CI | GitHub Actions builds the debug APK; the Supabase CLI cannot run under Termux |
| Auth config (exact) | **This is the repo's local `config.toml`, not the hosted project.** As of v6.2 it sets `enable_signup = true` in both blocks, `otp_expiry = 600`, `otp_length = 6`, `site_url = https://example.invalid`, and wires the Magic Link template to `supabase/templates/magic_link.html`. `enable_confirmations` stays **on**. `password_hibp_enabled = true` in this file is **aspirational for the hosted project** — HIBP needs Supabase's Pro plan and is unavailable on the current one (confirmed 2026-11-23), so the hosted project does not have it. The hosted project's live state is in §10 |
| CI signing | Debug **and** release are signed with the rotated release keystore when `TRIBAL_TV_KEYSTORE_B64` exists; `scripts/verify-apk-signing.sh` fails either job unless the APK certificate is `63cb1cef…` (`AUDIT.md` C1 closed 2026-11-18) |
| Package identity | `build.gradle.kts:12` namespace `com.example.iptvapp`; `:20` applicationId `com.tribaltv.app` — the OAuth client registers the **applicationId** |
| Supabase init | `SupabaseClient.initialize` warns and continues when the URL/key are blank (unconfigured = local playlists + default flags); `PostgrestClient.get` then refuses, and both repositories fall back to their documented defaults |
| IPTV startup dependency | `IptvViewModel.kt:168-172` requires `SupabaseClient.client` and fetches curated playlists + feature flags before `ready = true` |
| Free-tier RLS | `curated_playlists` and `app_config` already have public read policies with no `to` clause, so `anon` is included — the free tier's data path works unauthenticated |

### Constraints inherited from TribalFlix (both cost real time)

1. **`Content-Type` must be exactly `application/json`.** OkHttp's `String.toRequestBody(mediaType)` rewrites the media type to `application/json; charset=utf-8` (31 chars). `x-tr-signature` is computed over the 16-char string. The gateway treats the mismatch as tampering and answers **HTTP 407**, surfaced as `ProtocolException: Received HTTP_PROXY_AUTH (407) code while not using proxy`. Fix: build bodies from bytes — `body.toByteArray().toRequestBody(mediaType)`. Verified by dumping wire header lengths: every other header matched `client.py` byte-for-byte.
2. **`DefaultMediaSourceFactory` loads the DASH source factory reflectively.** Without `media3-exoplayer-dash` on the classpath, asking for an `.mpd` throws inside `LaunchedEffect` and kills the process. Direct MP4 keeps working, which makes it look like a codec bug rather than a missing dependency. *No longer applies to this app — DASH is removed — but it is why the plan never assumes a media module is present.*

Both failure modes are reproduced by the same class of mistake — silent assumptions about what the transport actually sends — so §6 and §8 make them explicit test cases.

---

## 4. Architecture

Two paths, and they must not be confused. The free tier never touches the backend; the gated tier never works without it.

```
FREE TIER — IPTV (no account, no backend)
Tribal TV
   ├─ M3U playlist ───────────────────────────────► iptv-org / user URL
   ├─ EPG guide ───────────────────────────────────► guide URL
   └─ stream ─────────────────────────────────────► channel CDN

   Supabase is used only for optional curated-playlist and feature-flag
   enrichment, cached locally. Its absence must not break this path.
```

```
GATED TIER — Movies/TV (principal required)
Tribal TV
   │  Authorization: Bearer <Supabase access token>
   │  X-Install-Id (routing key only)
   ▼
Supabase Edge Function  vod-proxy
   ├─ verify JWT (gateway verify_jwt + auth.getUser)   → 401
   ├─ check moviebox_access.is_active + quota          → 403 / 429
   ├─ CLAIM the install's slot (committed write)       → 503 if a live claim wins
   ├─ device_limit: evict this principal's stalest row that is stale, else 403
   ├─ POOL_SIZE: evict the globally stalest row, never refuse
   ├─ resolve session (sticky by install fingerprint)
   │     miss/expired/retired/failed → visitor-login → fill the claim
   ├─ sign upstream request (MD5/HMAC-MD5), host failover
   ├─ read/write moviebox_cache (TTL)
   └─ return normalized JSON
   │
   ▼  video URLs returned to the app, fetched by the phone directly
CDN  sbcdn*/bcdn/cacdn.hakunaymatata.com
```

Video never traverses Supabase. Edge Functions are not built for large streaming bodies: they would add egress cost, hit wall-clock limits and buffer poorly. Keeping the payload JSON-only also keeps the caching layer meaningful.

---

## 5. Phase 0 — Signing spike (gate)

Nothing else is built until this returns 200. It exists to answer one question: **can Deno reproduce MovieBox's handshake?** Web Crypto provides HMAC but **no MD5**, and MD5 is required by three separate headers.

### Files

```
supabase/functions/_shared/md5.ts          vendored pure-TS MD5 (~100 lines)
supabase/functions/_shared/moviebox.ts     ported signing + host pool
supabase/functions/probe/index.ts          POST /probe → visitor-login status
supabase/functions/probe/probe.test.ts     parity vectors
```

### `moviebox.ts` ports, each against its `client.py` counterpart

| TS function | Source | Notes |
|---|---|---|
| `md5Hex(bytes)` | `hashlib.md5().hexdigest()` | lowercase hex |
| `sortedQueryString(url)` | `sorted_query_string` | must **percent-decode values** — Python round-trips through `parse_qsl`; signing the encoded form silently breaks `resource-position/v2` |
| `buildCanonicalString(method, accept, contentType, url, body, tsMs)` | `build_canonical_string` | 7 `\n`-joined lines; when `body === null`, `bodyLen` and `bodyHash` are empty strings, **not** `"0"`/`md5("")` |
| `generateXTrSignature(...)` | `generate_x_tr_signature` | `{ts}|2|{base64(HMAC-MD5(canonical, SECRET))}` |
| `generateXClientToken(tsMs)` | `generate_x_client_token` | `{ts},{md5(reversed ts string)}` |
| `generateXClientBuild(tsMs)` | `generate_x_client_build` | stamp = `floor(ts/1000)` + **zero-padded 3-digit ms** + `"000"` + **unpadded** random 0–999; then `{stamp}.{md5(CERT+salt+stamp)}` |
| `generateDeviceProfile()` | `generate_device_profile` | identical lists, identical UA template |
| `randomSpoofedIp()` | `random_spoofed_ip` | same 10 prefixes, octets 1–254 inclusive |
| `isPlaceholderUrl(url)` | `is_placeholder_url` | deprecation hashes + `macdn.aoneroom.com` ∧ `/other/` |

### Acceptance tests (must pass in CI before Phase 1)

1. `md5Hex("{}") === "99914b932bd37a50b983c5e7c90ae93b"`
2. Fixed input `(POST, application/json, application/json, https://api6.aoneroom.com/wefeed-mobile-bff/user-api/visitor-login, "{}", 1793932240739)` produces a signature **byte-identical** to `client.py` on this phone. Generate the expected value once, paste it into the test as a literal.
3. Same for a GET with a query string, e.g. `.../subject-api/get?subjectId=6391474290696802080`.
4. Stamp format test: `ts = 1793932240007` ⇒ ms part renders `007`.
5. `POST /probe` returns `{status: 200}` against at least one live host.

### Optional but valuable measurement in Phase 0

Fire N concurrent searches on a single session and watch for 429. This decides whether the whole session pool is a throughput mechanism or purely an isolation mechanism — all traffic egresses from Supabase IPs regardless, so a per-IP limit would be untouched by rotation. Cheap to learn now, expensive to discover later.

### Fallback branch — if MD5-in-Deno fails parity

The gate is **parity**, not "MD5 exists". A vendored MD5 that produces the right digest but the wrong canonical string is a failure, and the failure mode is a 403 that looks like a bad token.

If parity is not reached after a bounded effort (one day), the proxy moves to **Go**, not the app:

| Moves | Stays |
|---|---|
| `_shared/` signing, host pool, device profile | the schema, the migrations, RLS |
| the proxy handler and the probe | Supabase Auth (it still issues the JWT) |
| JWT verification | the app contract — same routes, same JSON, same `Authorization: Bearer` |

`crypto/md5` and `crypto/hmac` are stdlib in Go, so the risk that motivated this gate disappears. The app does not change: it never knew which runtime signed.

**The cost, stated plainly.** A Go service is a **second privileged DB caller**. It connects with the service-role key (or a direct Postgres connection), so RLS stops being a backstop for that path and every authorization check that RLS currently enforces must be in Go code. That is the real price, and it is why Go is a fallback rather than the default.

Two things that are easy to miss when moving:

- **JWT verification.** `auth.getUser(token)` is a network call to GoTrue. In Go, either call `GET /auth/v1/user` with the same token (preserves the "authoritative, revoked users rejected immediately" semantics) or verify locally against the project JWKS (one fewer round trip, but a deleted user's token stays valid until `exp` — up to 1 h). Call GoTrue; the latency is not the problem.
- **The function URL changes.** It is no longer `*.supabase.co/functions/v1/…`. That is a `BuildConfig` value, not a code change — but it is a value that must not be hardcoded in two places.

If parity passes in Deno, none of this is built. The branch exists so that a Phase 0 failure costs a day, not an architecture.

---

## 5.5 Phase 0.5 — Auth spike (gate)

Same rule as Phase 0: nothing else is built until this passes. It answers one question — **can a real device get a Supabase JWT, by both routes, and can the function tell who it is?** If not, the pool is irrelevant, because there is no principal to key it on.

### What it proves

| # | Claim | How | Status |
|---|---|---|---|
| A1 | Google ID token → Supabase session works | Credential Manager on the Y7, `signInWithIdToken(provider = GOOGLE, idToken, nonce)` | ✅ **closed 2026-11-23** — working on-device |
| A2 | The nonce contract is right | raw nonce to Supabase, `SHA-256(raw)` to Google; a wrong pairing must fail loudly, not silently | ✅ **closed 2026-11-23** — working on-device |
| A3 | **Password signup → code → session works** | `signUp(email, password)` → mailed code → `verifyOtp(type = signup)` → session. Sign-in is `signInWithPassword` → `POST /auth/v1/token?grant_type=password`, **no email round-trip** | ✅ **closed 2026-11-23** — fresh signup (`adamphiri455@gmail.com`) → code accepted → session returned |
| A4 | The flow is native, not a browser link | the **Confirm Signup** and **Reset Password** templates show `{{ .Token }}` as plain text and no `{{ .ConfirmationURL }}`; `emailRedirectTo` is not passed | ✅ **closed 2026-11-23** — **but only after the template bug recorded below was found and fixed** |
| A5 | The principal is real and readable | the device's own token against GoTrue's `/auth/v1/user` returns the same `uid` and `provider` | ✅ **closed 2026-11-23** — `uid`/`provider` confirmed against GoTrue directly. **The disposable `whoami` edge function was never built**; the equivalent check was run from the app, against GoTrue, with the real device token. The function-side half ("the proxy accepts this JWT") has no function to hit yet and lands with Phase 1 |
| A6 | Identity survives reinstall | uninstall, reinstall, sign in again → **same** `auth.uid()` | ✅ **closed 2026-11-23** — same `uid` `719942cb-f715-4772-aacf-bf3fdede46c5` after uninstall → reinstall → password login |
| A7 | No-GMS devices still work | email path only; Google button hidden by `GoogleApiAvailability` | ✅ **closed 2026-11-23** — real Huawei, GMS reports `SERVICE_INVALID`, Google button correctly hidden, email path is the whole flow |
| A8 | The SHA-1 is stable | two consecutive CI builds produce the same signing cert SHA-1 | ✅ **closed 2026-11-23** — two runs ~8 h apart, both SHA-1 `63cb1cef21ec6a158c9331cd50f17c133734c7c3` |

### Files

```
supabase/functions/whoami/index.ts        returns { uid, email, provider } or 401
app/src/main/java/.../auth/AuthSpike.kt  temporary screen: Google button + email + password form (v6.3)
```

`whoami` is disposable. It exists to prove A5 and A6 on the real device before any schema is written. **It was never needed** — the equivalent check was run from the app against GoTrue with the real device token (`GET /auth/v1/user`), which is the same request `whoami` would have made.

### Acceptance

- A1–A8 all pass on the Y7.
- A3, A4, A6, A7 pass on a device or emulator **without** Google Play Services.
- A8 passes across two CI runs — if the SHA-1 moves, the keystore is not pinned and Google Sign-In will fail on every build (§10).

If A8 fails, stop. Nothing downstream is worth building until the signing identity is stable.

**Met 2026-11-23.** All eight closed, with the evidence in the table above. Per §13's own rule — nothing else is built until this passes — **Phase 1 is unblocked.**

**The template bug worth remembering, because it is easy to reintroduce.** Both the Confirm Signup and the Reset Password templates had `{{ .Token }}` wrapped inside an `<a href="...">` tag:

```html
<!-- wrong — Token is a raw 6-digit string, not a URL -->
<p><a href="{{ .Token }}">Reset password</a></p>
```

The templates *looked* code-based at a glance, so reading the template was not evidence that the code was visible — it was buried as a nonsense link destination, and both flows broke while the template looked fixed. Fixed by rendering it as plain text:

```html
<p style="font-size:28px; font-weight:bold; letter-spacing:4px;">{{ .Token }}</p>
```

**The lesson: verify the rendered email, never the template source.** "The template contains `{{ .Token }}`" and "the user can read the code" are different claims, and only the second one is the requirement. A template edit is proved by the delivered mail, or it is not proved.

---

## 6. Phase 1 — Schema

New migrations following the existing house style (plain SQL, `if not exists`, reuse of `update_updated_at_column()`).

**Withheld by Adam's explicit instruction (2026-11-23): `remove_iptv_config` — do not apply it without him saying so directly.** It is not described in this plan and is not in the repo, so nothing in this document should be read as approving it.

### `moviebox_sessions`

```sql
create table if not exists moviebox_sessions (
    id uuid primary key default gen_random_uuid(),
    install_fingerprint text not null unique,
    user_id uuid references auth.users(id) on delete cascade,
    token text,
    device_profile jsonb,
    status text not null default 'minting'
        check (status in ('minting','active','retired','failed')),
    lease_expires_at timestamptz,
    created_at timestamptz not null default now(),
    expires_at timestamptz,
    last_used_at timestamptz not null default now(),
    updated_at timestamptz not null default now()
);
create index if not exists idx_moviebox_sessions_active
    on moviebox_sessions (status, expires_at);
-- reclaims claims abandoned by a crashed minter
create index if not exists idx_moviebox_sessions_lease
    on moviebox_sessions (status, lease_expires_at)
    where status = 'minting';
-- global LRU eviction: oldest last_used_at among rows nobody is minting
create index if not exists idx_moviebox_sessions_lru
    on moviebox_sessions (last_used_at)
    where status = 'active';
-- per-principal LRU eviction for device_limit
create index if not exists idx_moviebox_sessions_user_lru
    on moviebox_sessions (user_id, last_used_at)
    where status = 'active';

-- RLS is not optional here. This table holds live JWTs and lives in `public`,
-- which PostgREST exposes to `anon` and `authenticated` by default. Without
-- these two lines the anon key in the APK can read every session in the pool.
alter table moviebox_sessions enable row level security;
revoke all on moviebox_sessions from anon, authenticated;
```

`token`, `device_profile` and `expires_at` are nullable on purpose: the row is created by the **claim** step before the upstream login happens, then filled in. `status='minting'` with a `lease_expires_at` is what makes claim-then-mint safe (§7). The partial index on leases exists so a crashed minter can be swept without a table scan.

There is **no cap column and no slot number**. The pool is bounded by counting live rows against `POOL_SIZE` at claim time (§7), not by allocating a fixed set of slots. That is deliberate: a slot table would have to be refilled when a slot frees, and a crashed holder would strand it. Counting plus eviction means any stalest row can be reclaimed, so there is nothing to strand.

**`install_fingerprint` is unique on its own, and that is load-bearing.** One install holds one slot, so a second principal on the same device cannot get a second row — it must take the first one over (§7 branch ii-b). A composite `(user_id, install_fingerprint)` unique would let A and B each hold a live session on one device, doubling upstream sessions per device and breaking the "one install, one slot" premise in §2. The cost of the single-column constraint is that an account switch retires the previous principal's session; that is intended behaviour, not a leak.

No RLS policy rows at all: RLS is enabled above and, with no policies, even `authenticated` sees nothing. Only the service role (used inside the function) can read it. **"No policies" is only safe because RLS is on** — a table in `public` with RLS disabled is readable by anyone holding the anon key, which ships in the APK.

### Supporting tables

| Table | Columns | Purpose |
|---|---|---|
| ~~`moviebox_install_keys`~~, ~~`moviebox_nonces`~~ | — | **withdrawn with decision A.** No per-install signing, so no key table and no nonce table. Kept here as a tombstone so earlier references resolve; see §8 for why the layer was dropped rather than fixed |
| `moviebox_quota_windows` | `user_id`, `install_fingerprint`, `window_start`, `n int` — **`primary key (user_id, install_fingerprint, window_start)`** | the counter the quota check actually increments. **Deliberately per-device, not per-principal:** a principal's ceiling is `device_limit × rate_limit_per_hour_per_device`, so one device cannot starve the other. `moviebox_usage` is an append-only audit log and cannot be `UPDATE`d; a fresh window has no row, so the check must be an upsert, not a bare UPDATE |
| `moviebox_cache` | `cache_key pk` (endpoint+normalised params), `payload jsonb`, `fetched_at`, `expires_at` | TTL'd upstream responses |
| `moviebox_usage` | `user_id`, `install_fingerprint`, `endpoint`, `http_status`, `latency_ms`, `created_at` | append-only audit log. **Not** the quota counter — see `moviebox_quota_windows` |
| `moviebox_access` | `user_id pk`, `is_active`, `device_limit default 2`, `rate_limit_per_hour_per_device` | entitlement + kill switch per **principal**. `device_limit` is now the primary per-account bound, not a secondary one. The rate column is named `_per_device` so the schema cannot be misread as a shared budget |
| `moviebox_mint_log` | `install_fingerprint`, `ip_hash`, `outcome` (`ok`\|`failed`\|`discarded`\|`takeover`), `created_at` | lets you *see* mint volume and leak rate; the pool counts live rows, not attempts. `ip_hash = HMAC-SHA256(MINT_IP_SALT, client_ip)` — never the raw IP, and the sweep deletes rows after 8 days, so the hash is short-lived. This is the table the per-IP mint limit counts (§7). `takeover` is a (ii-b) account switch, logged separately so a fingerprint claimed by many principals is visible as a collision rather than as normal churn |
| `app_config` (existing) | `key`, `value jsonb` | gains `pool_size` (default 500), `session_rotation_days` (default 90) and `device_stale_days` (default 7). Config, not secrets — tunable without a deploy |

**Every table in this section gets the same two lines**, not just `moviebox_sessions`:

```sql
alter table <t> enable row level security;
revoke all on <t> from anon, authenticated;
```

`moviebox_access` and `moviebox_usage` then add an owner-read policy (`user_id = auth.uid()`, `to authenticated`). The rest stay policy-free and service-role-only. A table in `public` with RLS *not* enabled is readable by anyone holding the anon key — which ships in the APK — so "no policies" is only safe if RLS is actually on. This is the same class of defect as a cap stated as a rule with no mechanism.

**`moviebox_access` rows are created by a trigger, not by the function.** Without one, a new principal has no row, and §8 step 2's `is_active` check either 403s every new user or silently defaults to allow — neither is written down:

```sql
create or replace function create_moviebox_access()
returns trigger language plpgsql security definer as $$
begin
    insert into moviebox_access (user_id) values (new.id)
    on conflict (user_id) do nothing;
    return new;
end $$;

create trigger on_auth_user_created_moviebox
    after insert on auth.users
    for each row execute function create_moviebox_access();
```

`security definer` is required: the trigger runs as `supabase_auth_admin`, which has no rights on `public.moviebox_access`.

**Linking policy — decided: A (verified email + auto-link).** A Google sign-in and an email + password account for the same address are two `auth.users` rows unless GoTrue links them.

| Policy | Setting | Consequence |
|---|---|---|
| **A. Verified email + auto-link** (chosen) | Email provider on, `enable_signup = true`, `enable_confirmations = on`, auto-link on verified email | One principal per person. Needs SMTP. The address is proven **once**, at signup confirmation or reset — and `enable_confirmations` on is what makes that proof exist at all |
| **B. No email path** (rejected) | Email provider off | No SMTP needed. **Huawei users without GMS cannot sign in at all** — which is the requirement this revision exists to satisfy |

Policy B is not a weaker version of A; it is the absence of the feature. Under v6.3 the password *is* the email credential, so "no confirmations" does not mean "unverified email signup" — it means "an email signup that never becomes usable". `enable_confirmations` stays **on**, which is also what closes the `/auth/v1/signup` bypass.

**Re-read the security property under v6.3.** Under v6.1 the OTP proved possession of the mailbox at the moment of sign-in, which is what made auto-linking safe by construction. Under v6.3 the password proves knowledge **once**, and the mailbox proof happens once too (at confirmation or at reset). Auto-linking a Google identity to an email identity on the same verified address is therefore still safe — both sides proved the same address, by the same route — but the proof is not repeated on every sign-in. That is the trade the revision makes: a mail-free login in exchange for a one-time verification.

**Two cases to decide deliberately, not accidentally:**

- **A Google-only account running "forgot password".** Should succeed and add a password to that same principal (same verified email ⇒ same principal, decision A). It works through the normal route: `/recover` → code → `verifyOtp(type = recovery)` → `updateUser`.
- **A Google-only account running "sign up".** This is the case that does **not** work the same way: `signUp` answers an already-registered address with a decoy user, so no password is set and no confirmation is mailed. The app shows the identical "check your email" copy, so the user is not misled — but they are also not helped, and the only route to a password on that principal is "forgot password". Worth an explicit live test case rather than an assumption.

The residual risk is a **shared mailbox** — a catch-all domain, a family address, or someone who signs up with an address they do not own. That is not a takeover (they need the code once), it is a shared account. `device_limit` still bounds it, and the audit table shows who did what.

`vod_usage` and `vod_access` were going to get owner-read policies (`user_id = auth.uid()`). **Dropped in v6.2:** `revoke all` plus a policy `to authenticated` is a contradiction — the policy can never fire without a `SELECT` grant — and nothing in the app reads either table directly. If the app ever needs to show its own entitlement, add a `/vod/me` route to the proxy instead of a second auth path. Everything holding credentials or session material stays service-role-only.

**Correction from review:** the earlier version of this table had `moviebox_install_keys.key_hash` and described it as a credential store. That was unusable — an HMAC cannot be verified from a hash of its key (§8). The table is now withdrawn entirely with decision A, so the question is moot.

### Rotation policy

`expires_at = least(jwt.exp, now() + interval '90 days')` — the **JWT's own `exp`**, capped by our rotation policy. Not `now() + 90 days` on its own: that assumes the upstream lifetime never changes, and if it shortens, every row keeps serving a dead token until the first 401. The observed JWT runs `iat → exp = 7,776,300 s` ≈ **90 days** (`~/.moviebox_session.json`), while `FINDINGS.md` §4.1 claims ~7, so the value is not stable enough to hardcode. Parse `exp` at mint time; rotation is a ceiling, not the source.

Rotation and eviction are now two different clocks and must not be conflated. Rotation is **age**: a row older than 90 days is replaced on next use. Eviction is **pressure**: when live rows exceed `POOL_SIZE`, the stalest row is retired regardless of age. A row can be evicted long before it rotates, and that is the point — eviction is what keeps the pool bounded now that there is no cap to refuse at.

---

## 7. Phase 1 — Session pool logic

`supabase/functions/_shared/sessionPool.ts` is the only module allowed to mint tokens.

```
getSession(installFp, userId):
  1. SELECT * WHERE install_fingerprint = $1
       AND status='active' AND now() < expires_at AND user_id = $2
         hit → touch last_used_at, return it
       (user_id matters: without it, account B on the same device silently
        inherits account A's session AND A's device profile)

  2. needMint = miss OR expired OR retired OR failed

     a. CLAIM — one committed write, no network inside it.
        The claim transaction also enforces both bounds, so the count and the
        write cannot interleave with another claim:

          BEGIN;
          SELECT pg_advisory_xact_lock(hashtext('moviebox_pool'));

          -- per-principal bound (device_limit). One statement, because the
          -- caller must distinguish three outcomes and a bare UPDATE's
          -- rowcount cannot express them:
          --   live < limit              → proceed
          --   live >= limit, evicted=1  → proceed
          --   live >= limit, evicted=0  → 403 (every row is fresh)
          -- A live mint is status='minting', so it is excluded by construction.
          WITH live AS (
            SELECT count(*) AS n FROM moviebox_sessions
             WHERE user_id = $2
               AND (status='minting'
                    OR (status='active' AND expires_at > now()))
          ), victim AS (
            SELECT id FROM moviebox_sessions
             WHERE user_id = $2 AND status='active'
               AND last_used_at < now() - make_interval(days => $device_stale_days)
             ORDER BY last_used_at ASC
             LIMIT 1
          ), evicted AS (
            UPDATE moviebox_sessions SET status='retired'
             WHERE id = (SELECT id FROM victim)
               AND (SELECT n FROM live) >= $device_limit
            RETURNING 1
          )
          SELECT (SELECT n FROM live) AS live_count,
                 (SELECT count(*) FROM evicted) AS evicted;

          -- global bound (POOL_SIZE). Same shape, no user filter, and NO age
          -- filter: this bound is hard, so the stalest row goes regardless of
          -- how recently it was used. Eviction, not refusal — the caller
          -- always gets a slot, so the rowcount is not interpreted.
          WITH live AS (
            SELECT count(*) AS n FROM moviebox_sessions
             WHERE status='minting'
                OR (status='active' AND expires_at > now())
          ), victim AS (
            SELECT id FROM moviebox_sessions
             WHERE status='active'
             ORDER BY last_used_at ASC
             LIMIT 1
          ), evicted AS (
            UPDATE moviebox_sessions SET status='retired'
             WHERE id = (SELECT id FROM victim)
               AND (SELECT n FROM live) >= $pool_size
            RETURNING 1
          )
          SELECT (SELECT n FROM live) AS live_count,
                 (SELECT count(*) FROM evicted) AS evicted;

        `ON CONFLICT DO NOTHING` alone is NOT enough: it conflicts on any
        existing row regardless of status, so expired / retired / failed rows
        would fall through to the poll branch and 503 forever. Four branches:

          (i) no row at all — new install
              INSERT (install_fingerprint, user_id, status='minting',
                      lease_expires_at = now() + 30s)
                ON CONFLICT (install_fingerprint) DO NOTHING
              RETURNING id

          (ii) row exists and is reclaimable
              UPDATE moviebox_sessions
                 SET status='minting', user_id=$2,
                     lease_expires_at = now() + 30s
               WHERE install_fingerprint = $1
                 AND ( (status='failed' AND lease_expires_at < now())
                    OR status='retired'
                    OR (status='active'  AND expires_at < now())
                    OR (status='minting' AND lease_expires_at < now()) )
              RETURNING id
              -- the failed-lease check is the backoff. Without it, a persistent
              -- upstream failure retries visitor-login on every request and the
              -- 30 s lease set in step (d) does nothing.

          (ii-b) row exists, is live, and belongs to a DIFFERENT principal
              -- account switch on one device. The install has one slot, so
              -- the new principal takes it and the old owner is retired.
              -- This is a takeover, not a share: A's next request re-mints.
              UPDATE moviebox_sessions
                 SET status='retired'
               WHERE install_fingerprint = $1
                 AND user_id IS DISTINCT FROM $2
                 AND status='active' AND expires_at > now()
              RETURNING id;          -- then re-run (ii) to claim it

          (iii) neither returned a row → a live claim is in progress
              poll every 150 ms, at most 13 times (~2 s), for
                status='active' AND user_id = $2
              still not active → 503 + Retry-After: 2

     b. mint = visitorLogin()                       // network, outside any tx
     c. fill it in:
          UPDATE SET token=..., device_profile=..., status='active',
                    expires_at=least(jwt_exp, now()+rotation),
                    lease_expires_at=NULL
           WHERE id = claimedId AND status='minting'
        -- jwt_exp comes from the token we just received, not from our policy.
        -- rotation is a ceiling: if the upstream shortens the lifetime, the row
        -- must expire with it, or we serve a dead token until the first 401.
     d. if the mint throws → status='failed' AND lease_expires_at=now()+30s
        (keep a lease; NULL never expires, so the row would be unreclaimable)

  3. return session

onUpstreamAuthFailure(session, code, request):
  401 / 407            → retire + mint replacement + retry ONCE
  403                  → retire + retry once, but see the loop guard below
  429                  → DO NOT retire. The token is fine; the egress IP is
                         throttled. Reminting from the same IP gets the same 429
                         and burns a fresh upstream session for nothing.
                         Try the next host; if every host 429s, return 429 +
                         Retry-After to the app and leave the session active.
  loop guard           → if a freshly minted session immediately fails auth again,
                         this is a signing/config fault, not a dead token:
                         trip the mint circuit breaker and stop minting. Do NOT
                         keep retiring, or every request burns a new upstream session.
```

**Why (ii-b) exists, and what it costs.** Without it, the `user_id` filter in step 1 is a read-side fix only: B's lookup misses, the INSERT conflicts on A's live row, the reclaim branch does not match it, and the poll either hands B A's row — the leak, reopened one layer down — or never matches and 503s B for up to 90 days. The single-column unique constraint is what makes this unavoidable: one install, one row. The only correct resolution is an explicit takeover.

The cost is bounded and visible. Each account switch retires one session and mints one, so two people alternating accounts on one device thrash at the rate they switch, not per request. The mint rate limit and breaker catch pathological toggling, and `moviebox_mint_log` records it. If that ever becomes a real pattern, the fix is a per-install cooldown on takeover, not a composite unique key.

**`ANDROID_ID` collisions are the one failure (ii-b) makes worse, so they get a detector.** `ANDROID_ID` is not guaranteed unique across physical devices: older and non-compliant builds have returned a shared constant (the `9774d56d682e549c` class), and cheap or heavily-modified ROMs are exactly where broken provisioning concentrates — which is the budget-device, no-GMS population this app targets. If two unrelated people collide, they do not get an error; they silently round-robin one slot through (ii-b), each seeing their session die for no reason. That is worse than the UUID-orphan problem it replaced, because it is invisible.

Two cheap defences, neither of which changes the happy path:

- **Client-side denylist.** Reject `null`, `""`, `9774d56d682e549c`, all-zeros and all-`f`s, and fall back to the persisted random UUID. A device with a broken `ANDROID_ID` then gets the old orphan-on-reinstall behaviour instead of a collision — a worse experience for one user, not a silent DoS for two.
- **Log (ii-b) as its own outcome.** `moviebox_mint_log.outcome = 'takeover'`, distinct from `ok`. Account switching is rare, so a fingerprint with more than a couple of distinct `user_id`s in an hour, or more than a handful of takeovers, is either a collision or abuse. Alert on it. Without the distinct outcome this pattern is indistinguishable from normal churn, which is the whole reason it would go unnoticed.

If the alert ever fires in the wild, the fallback is a per-principal fingerprint — `HMAC(server_salt, install_id || user_id)` — which gives each colliding principal their own row at the cost of one extra upstream session per colliding device. That is a Phase 4 change, not a Phase 1 one: it breaks "one install, one slot" for exactly the devices that need it broken, and it should not be built until a collision is observed.

### Why claim-then-mint replaced the optimistic-guard design

The previous revision minted first and used `ON CONFLICT DO NOTHING` / an optimistic `UPDATE ... WHERE expires_at = old` to settle races, discarding the losing token. Two problems found in review, both real:

1. **Both paths leaked.** The insert race *and* the rotation race each discarded a minted JWT.
2. **The leak was invisible.** A discarded mint never becomes a row, so it never counts toward the pool bound. The bound was enforcing something the pool did not actually measure.

Claim-then-mint removes both: exactly one process may mint per install at a time, and there is no loser to discard.

### Rules that matter

- **Never hold a transaction across the upstream login call.** The claim is its own committed write; the network happens after it.
- **Leases must expire** (30 s here). A crashed minter without a lease would wedge that install permanently — strictly worse than the race being fixed.
- **One retry maximum**, plus the loop guard above. Retrying against a gateway that rejects our signature turns an outage into a self-inflicted ban.
- **Global mint rate limit + circuit breaker.** Nothing in the original design bounded *mint attempts*, only active rows. Cold start coinciding with a 401 storm is precisely when the login endpoint gets hammered. Breaker trips on sustained auth failure and opens only on a manual flag or a cooldown.
- **Per-IP mint limit — a backstop, not a control.** The global limit bounds total mint volume; it does not stop one host with many accounts from consuming all of it. Count `moviebox_mint_log` rows by `ip_hash` in the last hour, alert at `MINT_PER_IP_ALERT` (default 50), refuse at `MINT_PER_IP_HOUR` (default 300) with 429. The IP is hashed with `MINT_IP_SALT` and never stored raw; the 8-day sweep bounds retention.
  **Why 300 and not 10.** Carrier-grade NAT is common on Southern African mobile networks: one public IPv4 is shared by hundreds of unrelated subscribers. A tight per-IP cap therefore throttles genuine strangers who have no recourse and no way to know why, while a scripted actor rotates IPs or uses a proxy and is barely inconvenienced. The account-scoped controls — `device_limit` and the global mint breaker — are the real bounds and have no false-positive mode. This number exists to stop one naive host from filling `POOL_SIZE` in an hour, nothing more.
  **Take the IP from the platform's trusted header, not the first `X-Forwarded-For` entry.** The first entry is client-controlled; rotating it defeats the limit entirely and makes the control decorative.
- **The claim lock is global, and that is a known ceiling.** `pg_advisory_xact_lock(hashtext('moviebox_pool'))` serialises every claim in the system, not just claims for one install. At this scale that is fine: claims happen on cold start, expiry and retirement, not per request. If it ever becomes hot, shard it — a per-install lock for the claim, plus a short pool lock only for the count/evict step, taken in that order to avoid deadlock.
- **Count discarded/failed mints as a metric.** Even with claiming, visibility into mint volume is how a slow leak gets noticed.
- **`POOL_SIZE` is a bound, not a refusal.** Over size, retire the globally stalest `active` row and claim its place. The user always gets a session; the pool never grows past the bound. Sticky isolation survives because the row is still unique to one install — eviction changes *who* holds it, never *shares* it.
- **The bound needs a mechanism, not a sentence.** A bare `INSERT` does not check the count, so N concurrent cold starts can all claim before any of them looks. Count, evict and claim must be one transaction holding `pg_advisory_xact_lock(hashtext('moviebox_pool'))`; the lock is released before the network call, so it never spans the mint.
- **`device_limit` is now the primary per-account bound and must be enforced.** With the global cap gone, `moviebox_access.device_limit` is the only thing stopping one principal from holding every slot. §8 step 5 counts that principal's live rows and evicts their own stalest row if it is stale; it 403s only when every row they hold is fresh.
- **Count live rows, not reclaimable ones — and mind the NULL.** `status='minting'` rows have `expires_at IS NULL`, so `status IN ('active','minting') AND expires_at > now()` silently excludes every in-flight mint and lets N concurrent cold starts all pass the check. Use `status='minting' OR (status='active' AND expires_at > now())`. Counting `retired`/`failed`/expired rows instead would make reinstalls permanently shrink a principal's allowance.
- **The sweep is a correctness control, not hygiene.** With no cap, nothing forces dead rows out: the sweep is the only thing retiring abandoned sessions. If it silently stops, live upstream sessions grow without bound and no request ever fails to reveal it. Alert on row count, not just on job failure.
- **Polling must be bounded.** 150 ms × 13 ≈ 2 s, then 503. A 10 ms interval would be 200 queries per waiting request and 1,800 queries for nine racers on one cold start.

---

## 8. Phase 1 — The proxy function

`supabase/functions/vod-proxy/index.ts`

### Endpoints

| Route | Upstream | Cache TTL |
|---|---|---|
| `POST /search` | `subject-api/search/v2` | 1 h |
| `GET /details` | `subject-api/get` (+ `season-info` when `subjectType == 2`) | 24 h |
| ~~`GET /play-info`~~ | `subject-api/play-info/v2` | **withdrawn and deleted (v5)** — DASH removed from the app, so the manifest and its signed cookies are unused. The cookie parsers (`extractEdgeCacheManifest`, `extractCloudFrontManifest`) are deleted with it, not kept dormant |
| `GET /resources` | `subject-api/resource` | **none — do not cache** (resolved 2026-11-25: its `list` entries carry `resourceLink` values with their own `sign` and `t` parameters, so a cached link is a link that expires while it sits in the cache) |
| `GET /captions` | `subject-api/get-ext-captions` | **TBC, but not implemented** — no route serves it, so it cannot leak a dead link; if it is added, the no-cache rule applies with it |
| `GET /recover` | `subject-api/resource-position/v2` | no cache |
| `POST /sign-out-others` | — (local only) | no cache |

`/sign-out-others` retires every `moviebox_sessions` row this principal owns except the caller's own install. It is the explicit escape hatch for the one case staleness cannot detect: a device that is genuinely gone (factory reset, lost, keystore rotated) but whose row is still fresh. No upstream call, no mint — it only flips `status` to `retired`, so the next request from the surviving install reclaims a slot. The app shows it on the 403 screen from §8 step 5.

`play-info` is withdrawn with DASH, which removes the "signed cookies expire before the cache does" hazard entirely — one fewer TTL to get wrong. If DASH ever returns, restore the endpoint *and* the no-cache rule together; they are a pair.

**Deleted, not dormant (v5).** Dead code in a security-sensitive proxy is a liability: it is the part nobody reviews, and it is the part a future change re-enables by accident. Git history is the archive. If DASH returns, restore from the commit that removed it.

**Resolved for `/resources`, 2026-11-25: do not cache it.** Both were given 6-hour TTLs on assumption, and the assumption was wrong — `/resources`' `list` entries carry `resourceLink` values with their own `sign` and `t` parameters (FINDINGS.md §4.5), so a cached link is a link that expires *before* the cache does, and the app receives dead links with no explanation. The TTL is therefore **none**, not "short": a link is not metadata, and the rule in this section is **cache metadata, never credentials**. `/captions` is still TBC, but no route serves it — it cannot leak a dead link; if it is ever added, it inherits the same rule.

**The cache is shared across principals, which is a second reason not to cache URLs.** `cache_key` is endpoint + normalised params, with no `user_id`. That is correct for catalog data and wrong for anything session-bound: if `/resources` returns a URL minted under the session that fetched it, a cache hit hands that URL to a different principal. Test 25 checks expiry; it must also check ownership. The rule is **cache metadata, never credentials** — and if a URL turns out to be session-bound, either key the cache by `user_id` or do not cache it.

### Request pipeline

Ordering is load-bearing. Cache hits are served *before* quota, so a database hiccup degrades gracefully instead of taking down every route.

```
1. Gateway verify_jwt          → unauthenticated rejected before the function runs
2. auth.getUser(token)         → authoritative + moviebox_access.is_active
2a. X-Install-Id present and well-formed (32–128 chars, hex or base64url)
     missing or malformed → 400, no DB write, no upstream call.
     Never generate one server-side: a per-request random id creates a new
     row per request and fills the pool in minutes.
3. CACHE LOOKUP
     hit  → serve immediately, do NOT charge quota. Cached routes stay up
            through a DB outage because nothing here needs a write.
     miss → continue
4. Quota increment — atomic upsert, and fail closed:
       INSERT INTO moviebox_quota_windows
              (user_id, install_fingerprint, window_start, n)
       VALUES ($1, $2, date_trunc('hour', now()), 1)
       ON CONFLICT (user_id, install_fingerprint, window_start)
       DO UPDATE SET n = moviebox_quota_windows.n + 1
         WHERE moviebox_quota_windows.n < $3
       RETURNING n
     zero rows → over quota → 429 + Retry-After.
     A bare UPDATE is wrong twice: it races between concurrent requests, and
     it returns zero rows for a brand-new window, which reads as "over quota"
     on a user's very first request of the hour.
     On any DB error → 503 + Retry-After, no upstream call.
5. device_limit — count this principal's live sessions and evict if needed.
     One statement, because a bare UPDATE's rowcount cannot distinguish
     "under the limit" from "at the limit, nothing stale to evict":
       WITH live AS (SELECT count(*) AS n ...),
            victim AS (SELECT id ... last_used_at < now() - make_interval(days => $device_stale_days) ...),
            evicted AS (UPDATE ... WHERE id=(SELECT id FROM victim)
                          AND (SELECT n FROM live) >= $device_limit RETURNING 1)
       SELECT (SELECT n FROM live) AS live_count,
              (SELECT count(*) FROM evicted) AS evicted;
     live_count < device_limit             → proceed
     live_count >= device_limit, evicted=1 → proceed
     live_count >= device_limit, evicted=0 → 403, no upstream call
     The NULL matters: a 'minting' row has expires_at IS NULL, so
     `status IN ('active','minting') AND expires_at > now()` would exclude
     every in-flight mint and let concurrent cold starts all pass.
     Retired/failed/expired rows are excluded on purpose: counting them would
     let reinstalls permanently shrink the allowance.
     Staleness is a proxy for "dead", not a proof. A same-day reinstall keeps
     the same install id (§9, ANDROID_ID), so it does not create a second row
     and does not reach this branch at all. A genuinely new device at the cap
     gets 403 — correct — and the app offers "sign out other devices" as the
     explicit escape hatch.
5b. POOL_SIZE — count all live sessions:
       SELECT count(*) FROM moviebox_sessions
        WHERE status='minting'
           OR (status='active' AND expires_at > now())
     at or over app_config.pool_size → retire the globally stalest active row
     and continue. Never 403. This is the bound that replaced the 100 cap.
     Both 5 and 5b run inside the claim transaction (§7 step 2a), under
     pg_advisory_xact_lock, so the count cannot go stale between check and write.
6. Resolve session (§7), sign, dispatch across the hosts
     per-host timeout 5 s, total budget 20 s for the whole chain
     failover on 5xx / timeout / connection error
     429 → try the next host, do NOT retire the session
     budget exhausted → 504 to the app, rather than a platform kill mid-response
7. Normalized JSON to the app. Never forward raw upstream errors verbatim —
   they echo URLs and internals.
8. On success, populate the cache.
```

**Quota charging on failure — decided:** a request that reached upstream and failed over still consumed real capacity, so it is charged. A request that failed *before* any upstream call (401/409/429/503) is not charged. Refunding 5xx responses would need a second compensating write and buys little; the asymmetry is documented rather than left implicit.

### Secrets vs configuration (Edge Function env)

Secrets: `MOVIEBOX_SECRET_B64`, `MOVIEBOX_CERT_SHA256`.

Not secrets, plain config: `session_rotation_days` and `pool_size` (both `app_config` rows), cache TTLs, quota limits, mint rate-limit thresholds.

`INSTALL_KEY_MASTER` is gone with decision A — there is no per-install key to derive.

### Request authentication — decided: the Supabase JWT, nothing else

The function accepts a Supabase access token and nothing else. It never sees a Google ID token, never sees a password, and never validates a Google token itself — Supabase Auth performs that exchange and issues the JWT.

Two client-side paths mint that JWT:

| Path | Client flow | Server sees |
|---|---|---|
| Google | Credential Manager → Google ID token → `signInWithIdToken(provider = GOOGLE, idToken, nonce)` | a Supabase JWT |
| Email | signup: `signUp(email, password)` → code from the email → `verifyOtp(type = signup)`; sign-in: `signInWithPassword` → `POST /auth/v1/token?grant_type=password`; reset: `resetPasswordForEmail` → code → `verifyOtp(type = recovery)` → `updateUser` — **all return a session** | a Supabase JWT |

**There is a password now (v6.3).** The v6.1 "no password anywhere" line is withdrawn: the password is the credential for an existing account, and possession of the mailbox proves it only once, at signup confirmation and at reset. The Huawei path is still equal to the Google path rather than a degraded one — both are "prove you control an identity provider, get a session" — but the proof for email is now one mail, not one mail per sign-in.

Three consequences, all deliberate:

- **Sign-in is no longer an email.** Deliverability is on the *signup* critical path, not the login path. A provider outage stops new accounts from being created; it does not stop anyone signing in with a password they already have.
- **Reinstall costs no email.** The refresh token lives in app storage and is wiped by uninstall, so the user signs in again with the password — no mail, no code, no wait. This is the single biggest quality gain of the revision.
- **Enumeration must be handled in the UI, not the endpoint.** `signUp` answers an already-registered address with a **decoy user** and `resetPasswordForEmail` answers an unknown address with the **same success**, so the app cannot tell the cases apart — and must not try. Both paths show the identical "check your email" copy, and the signup user object is never displayed.

The passwordless endpoint is still reachable server-side even though the app never calls it, so "no OTP login" is a client convention, not a server guarantee. That is acceptable: an account created that way is the creator's own, and it cannot be used to reach anyone else's. If it ever needs to be enforced, it is a custom auth hook, not a dashboard toggle.

The function is indifferent to which path was used. That is the point: adding a provider later does not touch the proxy.

Earlier revisions added a per-install HMAC key: `X-Sig` over a canonical string, plus `X-Ts` / `X-Nonce` and a nonce table. **Dropped (decision A).** The Supabase access token already authenticates the principal, and the gateway verifies it before the function runs. A second per-install credential would only narrow revocation from "this user" to "this device" — and with `device_limit` default 2, that is not worth a key-issuance endpoint, a nonce table, and a canonicalization contract that must stay byte-identical between Kotlin and Deno.

It also deletes four defects instead of deferring them: the missing issuance path, the nonce table's missing unique constraint, the `|` separator collision, and the UTF-8 byte-length gap in the signing vectors. All four existed only because of this layer.

What remains:

- `X-Install-Id` — the raw install UUID, a **plain routing key** for sticky session assignment, not a credential. It is paired with `user_id` in the session lookup (§7 step 1), which is what makes the account-switch fix work.
- Revocation is principal-level: set `moviebox_access.is_active = false`, or delete the `auth.users` row. Deleting the row cascades to `moviebox_sessions` and retires the upstream session with it.
- `device_limit` bounds the device axis per principal, so one account cannot hold unbounded sessions.

### No public catalog endpoint

Every MovieBox route sits behind steps 1–2, including `/search` and `/details`. There is no "browse without signing in" endpoint.

That is a deliberate cost: the Movies tab cannot show a catalog until the user signs in. The alternative — an unauthenticated catalog endpoint — is a public MovieBox proxy with a nicer name, and it would be scraped within days of the APK being found. The free tier is IPTV, which needs no backend at all; that is what makes the gate affordable.

If a signed-out Movies tab is ever wanted, the only safe shape is a **static, bundled** list of a few dozen titles shipped in the APK, with no upstream call. Do not add a live unauthenticated endpoint for it.

If per-device revocation is ever genuinely needed, the right shape is an Android Keystore keypair (option C in §12), not a shared secret in prefs.

### Deliberately not doing

No packer, no code obfuscation, no key derivation inside the app. YouCine demonstrates the cost and the ceiling.

### Attestation deferred — distribution reason, not hardware

**Correction (v5):** the earlier text claimed Play Integrity "cannot work on your Huawei Y7 — no Google Play Services." That is wrong. The Y7 has the Play Store installed, so it has GMS, and Play Integrity can run on it.

The real reason to defer is distribution. A sideloaded APK will not receive the `PLAY_RECOGNIZED` verdict, and using the API at all requires the app to be registered in Play Console with a cloud project number. So the control would be available but weak for exactly the users this app has — people installing an APK from a link.

Deferred to Phase 4 on those grounds. Verify the current verdict semantics before relying on them; the `PLAY_RECOGNIZED` / `MEETS_DEVICE_INTEGRITY` split has changed before and may change again.

---

## 9. App changes

| File | Change |
|---|---|
| `SettingsStore.kt` | add `installId()` — **`Settings.Secure.ANDROID_ID`**, not a random UUID. On Android 8+ it is scoped to (app signing key, user, device), so it survives uninstall/reinstall and app-data clear, which is exactly the case that was orphaning rows. Fall back to a persisted random UUID if it is null, `""`, `9774d56d682e549c`, all-zeros or all-`f`s — a broken value must not become a shared fingerprint (§7). **Routing key only** |
| `supabase/VodRepository.kt` | **new**. Mirrors `VidSrcRepository`'s contract exactly: injectable `CoroutineDispatcher`, returns `Result<T>`, pure `parse*` companions for JVM tests. Sends `Authorization` + `X-Install-Id` (routing key only — no request signing) |
| `supabase/AuthRepository.kt` | **new**. Two entry points: `signInWithGoogle(idToken, nonce)` and the email path — `signUp(email, password)` → `verifyEmailOtp(email, code, SIGNUP)` → session, `signInWithPassword(email, password)` → session (**no email**), `resetPasswordForEmail(email)` → `verifyEmailOtp(email, code, RECOVERY)` → session → `updateUser(password)`. **The v6.1 "no password, no signup, no reset" line is withdrawn.** Plus `signOut()`, `signOutOtherDevices()`. Exposes `sessionState: StateFlow<Session?>` and `otpCooldown: StateFlow<Long>` (seconds until "resend" is allowed — one cooldown drives both the signup and the reset resend) |
| `supabase/GoogleSignIn.kt` | **new**. Credential Manager wrapper. Generates the raw nonce, passes `SHA-256(raw)` to Google, returns `(idToken, rawNonce)`. Checks `GoogleApiAvailability.isGooglePlayServicesAvailable()` first and reports `Unavailable` rather than throwing |
| `supabase/SupabaseClient.kt` | wrap `initialize` in `runCatching`; expose `isConfigured`; do not throw from `onCreate`. A build with blank URL/key must still run IPTV |
| `TribalTvApplication.kt` | call the guarded init; never let it crash the process |
| `IptvViewModel.kt` | **Reorder `init`.** Today `SupabaseClient.client` is the first thing it touches, so a throw kills the coroutine and `ready` never becomes true — splash forever. Set `ready = true` and load channels *first*, then enrich with curated playlists and flags inside a separate `runCatching` on its own `launch`. Empty list + defaults on failure, cached locally with a TTL so a launch is not two PostgREST calls |
| `supabase/AppConfig.kt` | add `enableVod` to `FeatureFlags` and to `parseFeatureFlags`; `DEFAULT` stays **off** until Phase 3 |
| `supabase/migrations/…_vod_flags.sql` | **new.** `insert into app_config (key, value) values ('enable_vod','true'), ('pool_size','500'), ('session_rotation_days','90'), ('device_stale_days','7') on conflict (key) do update set value = excluded.value`. The existing seed uses `do nothing`, so re-running it will not add or change these rows |
| `movies/MoviesViewModel.kt` | swap `VidSrcRepository` → `VodRepository`; keep the UI-facing surface; expose `signedOut` so the screen can show the gate |
| `movies/MoviesScreen.kt` | adapt item mapping (title/poster/year/rating from search results); render the sign-in gate when `signedOut` |
| `movies/VidSrc*.kt` | **delete** `VidSrcRepository`, `VidSrcModels`, `VidSrcUrlBuilder`, `VidSrcPlayerActivity` |
| `player/StreamHeaders.kt` | reuse as-is for the spoofed UA |
| `PlayerScreen.kt` | route playback through the resolved headers |
| `supabase/AppConfig.kt` | replace `enableVidSrcMovies`/`vidSrcBaseUrl` with `enableVod`; keep `FeatureFlags.DEFAULT` semantics, default **off** until Phase 3 |
| `MainActivity.kt` | **no launch gate.** IPTV is the start destination and works signed out. The Movies tab shows the sign-in screen; Back returns to IPTV |
| `app/build.gradle.kts` | add `androidx.credentials:credentials`, `credentials-play-services-auth`, `com.google.android.libraries.identity.googleid:googleid`; add explicit `com.squareup.okhttp3:okhttp`; `buildConfigField` for `GOOGLE_SERVER_CLIENT_ID`. **No `media3-exoplayer-dash`** — DASH is removed |
| `supabase/config.toml` | `[functions] enabled = true`; `verify_jwt = true` for **all three** — `vod-proxy`, `whoami`, `probe` (probe mints, so it is not a public diagnostic); `[auth.external] enabled = true`, `enable_signup = true` |

### Install id: `ANDROID_ID`, and the keystore interaction

A random UUID in SharedPreferences is wiped by uninstall, which is Adam's normal update path — so every update would orphan a row and, at `device_limit`, eventually refuse the user. `Settings.Secure.ANDROID_ID` on Android 8+ is scoped to (app signing key, user, device) and survives uninstall, reinstall and "clear data". It is the right value for a routing key.

Two consequences, both must be handled:

- **Rotating the signing keystore changes every install's `ANDROID_ID`.** That rotation is required by §10 (C1), so do it **before** the first public build, or accept a one-time wave of orphaned rows. After launch, a keystore rotation is a migration, not a routine change.
- **It is a device identifier, so do not send it raw.** The app sends `SHA-256(ANDROID_ID)` as `X-Install-Id`; the server HMACs that again with `server_salt` for the stored fingerprint. Two hashes, neither reversible, and the server never sees the platform value.

`ANDROID_ID` can be spoofed on a rooted device. That is acceptable: it is a routing key, not a credential, and the pool bound does not depend on it being honest.

### Sign-out other devices

The 403 from §8 step 5 is correct but unhelpful on its own — the user cannot see which device is holding the slot. The screen that renders it gets one action: **"Sign out other devices"**, which calls `POST /sign-out-others` and retries. That covers the lost-phone and factory-reset cases without weakening the rule, and it is the only place the app needs to know that `device_limit` exists.

### Sign-in gate placement

The gate is on the **Movies tab**, not on launch. That is the whole product decision: IPTV is the free tier and must open without an account, so a user who will not hand over an email still gets a working app.

Consequences that must be built, not assumed:

- **Signed out is a normal state**, not an error. `sessionState` starts `null`; the Movies tab renders the sign-in screen; IPTV renders channels.
- **Back from sign-in returns to IPTV**, not to a dead end.
- **A 401 from the proxy** (expired or revoked session) returns the user to the sign-in screen and leaves IPTV untouched. It must not clear playlists, favourites or settings.
- **Sign-out clears the client session only.** It does not retire the server row — otherwise sign-out/sign-in toggling is a mint storm. The row recycles by staleness (§7).
- **The Movies tab is gated at entry**, browse included. There is no unauthenticated catalog endpoint (§8).

### Nonce contract

Google's ID-token flow and Supabase's `signInWithIdToken` both take a nonce, and they take **different forms of it**:

```
raw      = 32 random bytes, base64url
Google   ← SHA-256(raw) as hex        (goes into the ID token's nonce claim)
Supabase ← raw                        (hashes it and compares)
```

Pass the same string to both and every sign-in fails with an opaque error. Pass them the wrong way round and it fails the same way. This is the single most common way this flow is misconfigured; test it explicitly (Phase 0.5, A2).

### GMS detection

```kotlin
val gms = GoogleApiAvailability.getInstance()
    .isGooglePlayServicesAvailable(context) == ConnectionResult.SUCCESS
```

`gms == false` → hide "Continue with Google" entirely and show only the email form. Do not show a disabled button, and do not let the Credential Manager call run and fail: on a GMS-less device it throws, and the user reads that as "the app is broken" rather than "use the other option". Huawei users are a large share of the target audience, so this is the default path for many of them, not an edge case.

### Download resume

A resolved CDN URL is a bearer capability: once handed out it works without a session, and it may expire. So:

- The gate is on **acquisition** (resolving the URL), not on the bytes.
- If a download resumes after the URL expired, re-resolve it. That needs a valid session; if there is none, fail with a clear "sign in to resume" message rather than a generic network error.
- Do not describe this as DRM or as protection of the file. It is not.

### Header rules carried into the app

- **Direct MP4 only.** DASH was removed from the app, so the only playback path is the progressive MP4 URL from `/resources`.
- Send the spoofed `User-Agent` and **no `Referer`**. The DASH referer (`https://sportslive.wine`) yields **HTTP 429** on direct MP4 (`FINDINGS.md` §5.2).
- Headers go through `ResolvingDataSource` so retries never drop them.

### Playback robustness (lessons applied)

- Wrap `player.play()` in try/catch and attach a `Player.Listener` that surfaces `PlaybackException.errorCodeName`. Missing modules currently crash instead of reporting.
- Download-style operations must force `withContext(Dispatchers.IO)` internally — blocking OkHttp on a Compose Main scope throws `NetworkOnMainThreadException`, whose message is `null` and produces useless errors like `Download failed: null`.
- Any failure message includes the exception **class name**, never just `message`.

---

## 10. Deployment

The Supabase CLI is a Go binary and will not run reliably under Termux, so deploys go through CI — consistent with the app already being built entirely by GitHub Actions.

New `.github/workflows/deploy-backend.yml`:

1. checkout
2. setup Deno (run `_shared` unit tests — **fail the deploy on a parity mismatch**)
3. `supabase db push` via CLI action
4. `supabase functions deploy vod-proxy` and `probe`

Secrets: `SUPABASE_ACCESS_TOKEN`, `SUPABASE_PROJECT_REF`, `SUPABASE_DB_PASSWORD`, plus the MovieBox constants.

Interim manual path if the workflow needs debugging: paste migration SQL into the dashboard SQL editor, and set function secrets in Dashboard → Settings → Function secrets.

### Function auth config

| Function | `verify_jwt` | Why |
|---|---|---|
| `vod-proxy` | `true` | every route is gated |
| `whoami` | `true` | returns the caller's identity; 401 without |
| `probe` | `true` | **it mints an upstream session** — an unauthenticated probe is a public mint endpoint |

`probe` is the one that is easy to get wrong: it exists to test the handshake, so it is tempting to leave it open "just for setup". It calls `visitor-login`. Gate it, and delete it once Phase 0 is green.

### Scheduled jobs

`pg_cron` (available on Supabase) runs three jobs:

| Job | Schedule | What |
|---|---|---|
| `sweep` | hourly | delete `retired`/`failed` rows and rows with `expires_at < now() - 8 days`; delete `moviebox_quota_windows` older than 7 days; delete `moviebox_cache` where `expires_at < now() - 1 day`; delete `moviebox_mint_log` older than 8 days |
| `pool-metric` | 5 min | write the live-session count to a metrics row; alert if it exceeds `POOL_SIZE` or drops to 0 |
| `collision-check` | hourly | `select install_fingerprint, count(distinct user_id) from moviebox_mint_log where outcome='takeover' and created_at > now() - interval '1 hour' group by 1 having count(distinct user_id) > 2` → alert |

The sweep is the only thing retiring abandoned sessions (§7), so its failure is silent by construction. `pool-metric` exists to make that failure loud. Without it, "the sweep stopped" and "nobody is using the app" look identical.

### Auth configuration (dashboard, not code)

**Verified 2026-11-23 against the live dashboard — read, not assumed.**

| Item | Value | Why |
|---|---|---|
| Google provider | enabled | the GMS path |
| Google **Authorized Client IDs** | the **Web** client ID | `signInWithIdToken` validates `aud`; the Android client ID is not the audience of an ID token |
| Email provider | enabled | the no-GMS path — **the only one Huawei users have** |
| `enable_confirmations` | **on** | this is what withholds the session from a password signup until the code is verified. It is the control that closes the `/auth/v1/signup` bypass at the source, and it is why the signup flow is safe |
| Password sign-in | enabled (`POST /auth/v1/token?grant_type=password`) | the only login method. No email round-trip on sign-in, so mail is no longer on the login critical path |
| `signInWithOtp` | **retired** (v6.3) | passwordless login is withdrawn; a code is only ever a signup confirmation or a password reset |
| Confirm Signup template | `{{ .Token }}` as **plain text**, no `{{ .ConfirmationURL }}` | **verified by the delivered email** — see the template bug in §5.5 |
| Reset Password template | same code-only treatment, body copy says "password reset code" | **verified by the delivered email** |
| `site_url` | off `localhost:3000` | was a dev leftover pointing at a link template that no longer exists |
| CAPTCHA / Attack Protection | **not enabled — deliberately deferred** | needs an hCaptcha/Turnstile account and site key, which does not exist yet. **Do not enable it before the app can answer the challenge** — see the trap below |
| Leaked-password (HIBP) check | **unavailable on the current plan** (Supabase Pro) | not a bug and not worth chasing on this plan; the client-side rule is length + letters/digits, and the residual risk is recorded in §12 |
| `rate_limit_email_sent` | raised deliberately | it is the **signup/reset** rate limit now. The default (2/hour) locks out a user who mistypes twice |
| Resend free tier | **3,000/month, 100/day** | **re-read this under v6.3**: mail is one message per signup plus occasional resets, not one per sign-in. The daily cap is no longer the ceiling it was in v6.1 — it binds on a launch day with a reinstall wave, not on ordinary use. Monitor it; upgrade before telling anyone about the app |
| `resend-email` edge function | **deleted** | it was Supabase's own unused auto-scaffolded Resend quickstart boilerplate, not part of this app |

**The CAPTCHA trap — read this before enabling Attack Protection.** The Android client has **no Turnstile/hCaptcha widget wired in**. Enabling Attack Protection in the dashboard *before the app can present and answer the challenge* breaks every signup and every password reset, because GoTrue starts requiring a token the app has no way to obtain. The order is: widget in the app → verified end-to-end on a device → **then** the dashboard switch. The switch is one click, and one click without the app-side work takes the no-GMS path down.

### SMTP — required, and no longer on the login path

**Decided: Resend.** Free tier, sender domain verified. Supabase's built-in SMTP is rate-limited to a handful per hour and is explicitly not for production.

**Re-read this under v6.3.** With passwords, mail is **one message per signup plus occasional resets** — it is no longer every sign-in. Without a provider:

- a signup returns success and the confirmation mail never arrives, so the account never becomes usable;
- the user can still sign in with a password they already set, and a reset is the way back in if they cannot;
- so the no-GMS path degrades to "cannot create an account" rather than "cannot sign in at all".

That is a materially weaker dependency than v6.1's, and it is why the daily-cap arithmetic below is no longer the binding constraint it was. Send one real signup confirmation to a real inbox and complete `verifyOtp(type = signup)` before Phase 1 is called done. Test 45 is that check.

**Hosted only. Local dev keeps Inbucket.** `supabase start` catches mail on `http://localhost:54324` and costs nothing. If Resend were configured in `config.toml`'s `[auth.email.smtp]`, every local sign-in would send a real email and burn the daily quota. So the SMTP block is deliberately absent from `config.toml`; the hosted project gets it from `scripts/apply-auth-smtp.sh`, which reads the key from `~/.resend_key` (mode 600) and never writes it to a tracked file.

**Two caps, and under v6.1 the daily one bound first.** Resend's free tier is 3,000/month **and 100/day**. At one email per sign-in (the retired passwordless model):

| Refresh token lifetime | Emails per user per month | Users at 3,000/month |
|---|---|---|
| 1 day | ~30 | ~100 |
| 7 days | ~4 | ~750 |
| 30 days | ~1 | ~3,000 |

The monthly column is the steady-state ceiling. The daily cap is the burst ceiling, and it is the one that matters: launch day, a reinstall wave, or an afternoon of testing can exhaust 100 before noon. When it does, **OTP sign-in fails for everyone until midnight UTC, and the failure is indistinguishable from "the email never arrived"** — `signInWithOtp` returns success, Resend accepts nothing, and the user waits for a code that was never sent. There is no error path to build for this, because the app cannot tell the difference. The control is a monitor on Resend's dashboard and a paid tier before any launch that involves telling people about the app.

**Under v6.3 these numbers are a launch-day problem, not a daily one.** One email per signup and occasional resets means ordinary use is nowhere near either cap; 100/day binds only on a launch day, a reinstall wave or a test session. The failure mode is unchanged and still silent — signup returns success, Resend accepts nothing, the code is never sent and the user waits for a mail that will not come — so it is still a monitor, not an error path.

So the session lifetime is not a security knob here — it is an email-volume knob. Keep the refresh token long (30 days), and let the *upstream* session rotate on its own 90-day clock. The two lifetimes are independent and should stay that way. Setting a 1-day app session because the upstream token "feels" short would multiply mail volume by 30 for no security gain, and would hit the daily cap 30× sooner.

**Re-read the paragraph above under v6.3:** with passwords, mail is no longer per sign-in, so the refresh-token lifetime is a security knob again rather than an email-volume one. The 30-day recommendation is unchanged, but the reason for it is now privacy and convenience rather than quota arithmetic — and a short token would no longer multiply mail volume, it would only sign the user out more often.

**Abuse surface.** `signInWithOtp` will mail any address the caller supplies. That is an email-bombing vector aimed at your provider quota and at third parties. Mitigate with CAPTCHA on the send (Turnstile works in a WebView without GMS), a per-address cooldown in the app (60 s, with a visible countdown), and `rate_limit_email_sent` raised only as far as real usage needs — and never above what the daily cap can absorb.

**Under v6.3 the surface is smaller but not closed.** `/auth/v1/signup` and `/auth/v1/recover` will still mail any address the caller supplies, so the vector remains — it is just no longer reachable by every sign-in. The controls are the same: a per-address cooldown in the app (60 s, with a visible countdown, on both the signup and the reset resend), `rate_limit_email_sent` raised only as far as real usage needs, and CAPTCHA on the send **once the app can answer the challenge** (§10's trap).

### Google Cloud

Two OAuth clients, both needed:

| Client | Type | Fields |
|---|---|---|
| Android | Android | package `com.tribaltv.app` + **release** keystore SHA-1 |
| Web | Web application | used as `serverClientId` in the app **and** as the Authorized Client ID in Supabase |

The Android client is what lets Google Play services trust the caller. The Web client is what Supabase validates the token against. Registering only the Android client produces `DEVELOPER_ERROR`; registering only the Web client produces an `aud` mismatch. Both, or neither works.

The package name is `applicationId` (`build.gradle.kts:20`), **not** the `namespace` (`:12`). Registering `com.example.iptvapp` fails with the same unhelpful `DEVELOPER_ERROR`.

### CI signing — closed 2026-11-18

Was: `build.yml` built `assembleDebug` for distribution. The debug keystore is
minted per runner, so its SHA-1 changed on every build and Google Sign-In would
have failed on every install.

Now:

1. `debug` **and** `release` are signed with the rotated release keystore when
   `TRIBAL_TV_KEYSTORE_B64` exists (`build.gradle.kts`, `buildTypes.debug`). With
   no secret, debug falls back to AGP's default key and release builds unsigned
   — the documented pre-secret behaviour, not a gap.
2. Both passwords come from secrets. `AUDIT.md` C1 is closed.
3. The keystore was rotated with `scripts/rotate-signing-key.sh` — OpenSSL
   PKCS#12, no JDK needed. Registered SHA-1:
   `63:CB:1C:EF:21:EC:6A:15:8C:93:31:CD:50:F1:7C:13:37:34:C7:C3`.
4. `scripts/verify-apk-signing.sh` fails **either** job unless the APK's
   certificate matches. Test 41.

What the first attempt got wrong, kept because it will recur: the check parsed
apksigner's `Signer #1 certificate SHA-1 digest:` label, matched nothing, and
reported "no digest" on an APK that was correctly signed. That label is not a
stable interface across build-tools versions. It is now a membership test —
strip colons, lowercase, grep for the 40-hex digest — and it prints apksigner's
raw output when it fails. Guessing at another tool's output format is a failure
mode in its own right.

---

## 11. Verification checklist

| # | Test | Expected |
|---|---|---|
| 1 | Deno MD5/HMAC vectors | pass in CI |
| 2 | Signature parity vs `client.py` for fixed ts/url/body | byte-identical |
| 3 | `POST /probe` | 200 |
| 4 | Two install ids, ten calls each | two distinct `session_id`s, never shared |
| 5 | Force `expires_at` into the past | next call mints a replacement, no error |
| 6 | Plant a garbage token | retire + exactly one retry + success |
| ~~7~~ | *withdrawn — install signing dropped (decision A)* | — |
| ~~8~~ | *withdrawn — revocation is principal-level* | — |
| 9 | Exceed hourly quota | 429, zero upstream calls |
| 10 | Inspect wire `Content-Type` from the function | exactly `application/json` |
| 11 | Unauthenticated call to the function | 401 before any DB/upstream work |
| 12 | Log scan | no JWT, signature or stream URL present |
| 13 | On device: search → details → direct MP4 play | plays, no crash |
| 14 | On device: direct MP4 play sends no `Referer` | plays; no 429 |
| 15 | On device: download | file written, progress persisted |
| 16 | APK scan (`strings` / jadx) | no secret, no signing code |
| ~~**17**~~ | *withdrawn — no install signature to canonicalize (decision A)* | — |
| **18** | **Concurrent mint, same install** — 10 simultaneous first requests | exactly one `visitor-login` upstream; others wait and reuse it |
| **19** | **Crashed minter** — set a claim's `lease_expires_at` into the past mid-flight | next request reclaims; install is not wedged |
| ~~**20**~~ | *withdrawn — no nonce table (decision A)* | — |
| **21** | **Quota DB error** on a cache **miss** | 503 + Retry-After, no upstream call |
| **22** | **Quota DB error** on a cache **hit** | served normally — cached routes survive a DB outage |
| **23** | **Mint circuit breaker** — force repeated post-mint auth failures | breaker trips after threshold, minting stops, no sustained upstream login storm |
| **24** | **403 loop guard** — a fresh session 403s immediately | treated as signing/config fault, not an endless retire-and-remint cycle |
| **25** | **`/resources` and `/captions` TTL audit** — capture a live response, look for embedded expiry | TTL set below the shortest embedded validity, or URLs excluded from cache |
| **26** | **Pool bound** — `POOL_SIZE` live sessions, 20 concurrent first-requests from 20 distinct installs | 20 evictions, 0 refusals; live count never exceeds `POOL_SIZE` |
| **27** | **`device_limit` enforced** — principal at their limit, every row fresh, new install | 403, zero upstream calls |
| **28** | **`device_limit` accounting** — reinstall twice, then add a third install | third evicts the principal's stalest **stale** row and succeeds; live rows never exceed `device_limit` |
| **29** | **Reclaim after `failed`** — force a mint failure, then retry | reclaims and mints; no permanent deadlock |
| **30** | **Reclaim after `retired`** — retire a session, next request | reclaims and mints |
| **31** | **Polling budget** — 10 concurrent first requests on one install | exactly 1 upstream login; each waiter ≤13 polls, ≤~2 s |
| **32** | **Upstream 429** — every host returns 429 | app gets 429 + Retry-After; session stays `active`; no mint |
| **33** | **Total budget** — every host hangs | 504 within ~20 s, not a platform kill mid-response |
| **34** | **Non-ASCII body** — search `"Amélie"` | signature matches `client.py`; proves byte length, not char length |
| ~~**35**~~ | *withdrawn — no canonical signed string (decision A)* | — |
| **36** | **Cleanup job** — rows retired/expired >8 days | removed; the pool counts live rows only |
| **37** | **Wrong `aud`** — Google ID token minted for a different client | rejected, no session |
| **38** | **Replayed nonce** — same nonce twice | second rejected |
| **39** | **Reinstall, same Google account** | same `auth.uid()`; slot reclaimed, no 403 |
| **40** | **Second principal, one device** — sign in as B on A's install | B gets its own row; A's session and device profile are not inherited |
| **41** | **Signing identity** — `apksigner verify --print-certs` in CI | SHA-1 equals the registered Android OAuth client |
| **42** | **IPTV, no session** — fresh install, never signed in, Supabase unreachable | channels and EPG load |
| **43** | **IPTV, blank config** — build with empty `SUPABASE_URL` / `SUPABASE_ANON_KEY` | app launches; IPTV works; Movies shows the sign-in screen |
| **44** | **Movies, no JWT** — call the function with the anon key only | 401; app shows the gate, does not crash |
| **45** | **Signup confirmation end to end** — `signUp(email, password)` → code arrives → `verifyOtp(type = signup)` → session → Movies loads | works with the configured SMTP provider; **a password is set and asked for**, and no session exists until the code is verified |
| **46** | **Same-day reinstall at the cap** — at `device_limit`, uninstall and reinstall within the hour | no 403; `ANDROID_ID` is unchanged, so the same row is reused |
| **47** | **Account switch on one device** — A signed in, then B signs in on A's install | A's row is retired, B gets a new row and a new token; A's next request mints a fresh one; B never receives A's device profile |
| **48** | **Quota is per-device** — one principal, two installs, `rate_limit_per_hour_per_device = N` | each install gets N/hour; the principal's total is 2N, and neither starves the other |
| **49** | **Per-IP mint limit** — 301 mints in an hour from one `ip_hash` | the 301st is refused 429; a different IP is unaffected; the alert fires at 50, long before the wall |
| **50** | **Sign out other devices** — at `device_limit`, call `POST /sign-out-others` | the caller's row survives, the others are `retired`, the next request claims a slot |
| **51** | **`ANDROID_ID` collision** — two principals alternate on one fingerprint | each takeover logged as `takeover`; the distinct-principal alert fires; the ping-pong is visible in `moviebox_mint_log` rather than looking like normal churn |
| **52** | **Missing `X-Install-Id`** — call with a valid JWT and no header | 400, no row created, no upstream call |
| **53** | **`failed` backoff** — force a mint failure, retry immediately, then after 30 s | immediate retry → 503 + Retry-After, zero upstream calls; after the lease → reclaims and mints |
| **54** | **JWT `exp` shorter than rotation** — mint a token with a 1 h `exp` | `expires_at` follows the token, not `now() + 90 days`; the next request after 1 h re-mints |
| **55** | **RLS** — `select * from moviebox_sessions` with the anon key | 0 rows or permission denied, never a token |
| **56** | **Shared cache** — A resolves `/resources`, B requests the same title | B never receives a URL minted under A's session (cache key includes `user_id`, or URLs are not cached) |
| **57** | **Access provisioning** — a brand-new principal's first request | `moviebox_access` row exists with `is_active = true`, `device_limit = 2`; no 403 |
| **58** | **`probe` without a JWT** | 401, no upstream login |
| **59** | **Reinstall, email path** — uninstall, reinstall, sign in with the same address and password | same `auth.uid()`; **no email sent on sign-in** — mail is signup and reset only |
| **60** | **Resend cooldown** — tap "resend" twice within 60 s, on the signup code and on the reset code | second tap refused client-side with a countdown; no second email |
| **61** | **Enumeration** — `signUp` for an already-registered address, and `resetPasswordForEmail` for an unknown one | identical "check your email" copy either way; the signup response is a decoy user and the reset response is the same success — the UI never says whether the account exists |

Tests 10 and 16 are the ones that would have ended the TribalFlix 407 investigation in a single cycle: both are wire-level facts that were assumed. Tests 18–24 come from the external review and cover ways the design fails *under load or partial outage* rather than on the happy path. Tests 7, 8, 17, 20 and 35 are withdrawn with the install-signing layer (decision A); the numbers are left as gaps so earlier references still resolve.

Tests 26–28 changed meaning in v5 and must not be read from an older copy. 26 used to assert refusal at a hard cap; it now asserts eviction with no refusal. 28 used to assert the opposite of the current rule — that a third install is *still allowed* because dead rows are not counted — which was true only while `device_limit` was a soft, unenforced setting. With eviction it is the third install that *causes* the eviction, and the assertion is that the live count stays at the limit.

Tests 42–45 are the free-tier contract. If 42 or 43 fails, "IPTV works without signing in" is false and the scoping argument in §1 collapses.

Tests 46–51 are the v5.1–v5.2 review passes: 46 and 47 cover the two ways the install/principal model can be wrong (reinstall orphaning a row, account switch leaking one), 48 pins the quota unit that was previously emergent, 49 covers the per-IP mint limit that the risk table cited before it existed, 50 covers the escape hatch that makes 27's 403 survivable, and 51 covers the collision that (ii-b) would otherwise turn into a silent two-user outage.

Tests 52–58 are the v5.3 pass, and they are the ones that would have caught the spec bugs rather than the design ones: 52 and 58 are missing-input paths, 53 is a backoff that was written but never read, 54 is a lifetime that was assumed rather than parsed, 55 is a security control that was described in prose but never issued, 56 is a cache that was shared without asking what it contained, and 57 is a row that nothing created.

Tests 59–61 are the v6.1 pass and were **rewritten in v6.3**, because passwordless moved email onto the login path and v6.3 moved it back off: 59 is now the reinstall cost with **no email at all** (sign-in is password-based), 60 is the send-rate abuse on the signup and reset resends, and 61 is the enumeration oracle — now over `signUp` (a decoy user) and `resetPasswordForEmail` (a success), both of which must show the identical copy.

---

## 12. Risks and open questions

### Structural risk — named plainly

**The whole approach depends on an extracted upstream secret and on pooled impersonated identities.** Everything in §5–§8 is engineering around a dependency we do not control:

- the upstream can **rotate the secret or cert fingerprint** at any time, and every session in the pool dies at once;
- it can **change its fingerprinting or handshake** in an update, invalidating the port regardless of how faithfully it matches today;
- there is **terms-of-service and takedown exposure** that no amount of quotas or rate limiting addresses — those controls manage our own users, not the counterparty.

The engineering mitigations below are real, but they are mitigations of operational risk, not of the structural one. A design that survives an upstream change would need to not depend on a secret we extracted. Worth deciding explicitly how much is invested before that dependency is tested.

### Operational risks

| Risk | Severity | Handling |
|---|---|---|
| MD5 unavailable in Deno breaks the whole approach | **Blocking** | Phase 0 gate; vendored implementation + vectors |
| Upstream secret/fingerprint rotation kills every session at once | **High** | not mitigable by design; the mint circuit breaker at least fails loudly instead of hammering |
| Upstream limits by egress IP, not token → pool gains nothing | Medium | measure in Phase 0; if IP-bound, consider rotating egress or accept isolation-only |
| Sticky routing leaves one heavy user on one token | Low–Med | rotate-on-429 in Phase 4 |
| Backend becomes a single attractive target replacing a distributed risk | Medium | quotas, revocation, kill switch, no secrets to steal |
| Mint storms / orphan sessions | Medium | claim-then-mint + leases + mint rate limit + breaker + `moviebox_mint_log` |
| **Pool bound stated as a rule with no enforcement mechanism** | **High** | count + evict + claim in one transaction under `pg_advisory_xact_lock`; test 26 |
| **`device_limit` never checked in the pipeline** | **High** | §8 step 5; test 27 |
| **`device_limit` counting dead rows shrinks allowance permanently** | Medium | count `minting` or (`active` and unexpired); test 28 |
| **`minting` rows have `expires_at IS NULL` → excluded by a naive count** | **High** | explicit `status='minting' OR (...)` predicate; §7 rules |
| **RLS described in prose but never issued in the DDL** | **Critical** | `alter table … enable row level security` + `revoke` on every table; test 55 |
| **`moviebox_access` row never created for a new principal** | **High** | `after insert on auth.users` trigger, `security definer`; test 57 |
| **`expires_at` from our rotation policy, not the JWT's `exp`** | **High** | `least(jwt.exp, now() + rotation)`; test 54 |
| **`failed` lease written but never read by the claim branch** | **High** | `status='failed' AND lease_expires_at < now()`; test 53 |
| **`probe` is an unauthenticated mint endpoint** | **High** | `verify_jwt = true`; delete after Phase 0; test 58 |
| **Missing `X-Install-Id` → a new row per request** | **High** | 400 before any write; test 52 |
| **Shared cache can serve a session-bound URL across principals** | Medium | cache metadata, never credentials; test 25 + 56 |
| **Resend without a verified domain can only mail the account owner** | **Blocking** for the email path | verify a domain, or use Brevo's verified-sender mode. **Not** policy B — since v6.1 that means deleting the email provider, which abandons the no-GMS path this revision exists to ship |
| **Polling amplification on cold start** | Medium | 150 ms × 13 cap; test 31 |
| **Sweep silently failing → unbounded live sessions, no symptom** | **High** | alert on row count, not just job failure; test 36 |
| **Platform wall-clock limit unverified** (review cites ~150 s) | Medium | own 20 s budget regardless; test 33 |
| Quota check failing open | Medium | fails closed; cache hits bypass quota so outages degrade rather than break |
| Visitor JWTs plaintext at rest | Low (anonymous, 90-day, revocable) | Vault/pgsodium if you want better |
| Cold starts 200–500 ms | Low | cache absorbs repeats; optional warm cron |
| Supabase free plan ~500k invocations/month | Low for personal use | usage table gives early warning |
| Install id is client-supplied → sybil minting | Medium | requires a principal **and** `device_limit`; `POOL_SIZE` bounds total |
| **Free accounts ⇒ sign-in is a scanner filter, not a sybil wall** | **High** | `device_limit` + per-IP mint limit (§7) + `POOL_SIZE`. The per-IP number is only a backstop while the signup controls hold. **CAPTCHA is not currently enabled** (§10) and cannot be until the app can answer the challenge, so the signup-side controls are today the 60 s per-address cooldown and `rate_limit_email_sent` |
| **No cap ⇒ live upstream sessions grow linearly with installs** | **High** | `POOL_SIZE` eviction is the only bound; monitor live count |
| **One global advisory lock serialises every claim** | Low now, **High** if usage grows | fine at cold-start frequency; shard to per-install + short pool lock if it ever contends (§7) |
| **Keystore rotation changes every install's `ANDROID_ID`** | **High** if done after launch | rotate before the first public build; afterwards it is a migration, not a routine change (§9) |
| **`ANDROID_ID` is spoofable on rooted devices** | Low | it is a routing key, not a credential; the pool bound does not depend on it |
| **`ANDROID_ID` collides across devices ⇒ two strangers share one slot, silently** | Low–Med, **High impact** | client denylist for known-bad values; `takeover` outcome + distinct-principal alert; per-principal fingerprint fallback deferred to Phase 4 (§7) |
| **Per-IP mint limit false-positives on carrier NAT** | Medium | 300/hour hard, 50 alert; account-scoped controls are the real bounds; IP from the trusted header, not `X-Forwarded-For[0]` (§7) |
| **SMTP unconfigured ⇒ the no-GMS path is dead** | **Blocking** | configure a provider before Phase 1; test 45 |
| **Email provider free-tier quota was the real user ceiling** | **Low now** | **re-read under v6.3**: mail is one message per signup plus occasional resets, not one per sign-in, so the ceiling is roughly the number of *signups*, not the number of users. A reinstall wave or a launch day still bites (§10) |
| **`/auth/v1/signup` and `/auth/v1/recover` are email-bombing vectors** | **High** | 60 s per-address cooldown on both resends, `rate_limit_email_sent` raised only as needed, and CAPTCHA once the app can answer the challenge; test 60 |
| **Reinstall costs an email** | **None now** | **withdrawn under v6.3**: sign-in is password-based, so uninstall → reinstall → sign in sends no mail. Mail is paid at signup and at reset only |
| **Fresh signup mail lands in Spam** | Medium | **observed 2026-11-23.** A deliverability and domain-reputation problem, not a functional one — the code arrives and the flow completes. Worth monitoring before a launch; it is not blocking Phase 1. A verified sending domain (Resend) is the lever |
| **Enabling CAPTCHA before the app can answer it breaks every signup and reset** | **High** if flipped casually | the app has **no Turnstile/hCaptcha widget**. Order: widget in the app → verified on device → then the dashboard switch (§10) |
| **No breached-password check (HIBP) on the current plan** | Medium | Supabase Pro only, confirmed 2026-11-23. The client-side rule (8–72, letters + digits) is the whole policy here, so a password reused from a breach is not refused. Not worth chasing on this plan; it is the residual cost of passwords over passwordless |
| **Unverified-email auto-linking ⇒ account takeover** | **High** | policy A chosen (OTP-verified email + auto-link); never the mixed default |
| **Leaked release keystore ⇒ anyone can ship an APK your project accepts** | **High** | rotate the keystore, move passwords to secrets, re-register SHA-1; test 41 |
| **POPIA — emails are personal information** | Medium | privacy note, delete-account path, no email logging; steer privacy-conscious users to email + password, not Google |
| **Free-tier IPTV users still cost 2 PostgREST calls per launch** | Low–Med | cache curated playlists + flags locally with a TTL |
| Replacing VidSrc loses a working feature if the upstream degrades | Medium | `enableVod` flag; git history retains VidSrc for rollback |
| 6-hour TTLs on `/resources` and `/captions` assumed, not measured | **Closed 2026-11-25** | `/resources` is **not cached at all** — its `resourceLink` values carry their own `sign` and `t`, so a cached link expires in the cache (§8 Endpoints). `/captions` is not implemented, so it cannot leak a dead link; if it is added, the same no-cache rule applies with it |

### Decisions taken from the second review

1. ~~Cap past 100 — refuse, plus a cleanup job so phantom rows do not consume it.~~ **Superseded in v5.** The cap is removed. `POOL_SIZE` (default 500) evicts the stalest row instead of refusing, and the sweep is now a correctness control rather than hygiene. The reviewer's point survives in a different form: 100 was too low *without* cleanup, and eviction is what makes cleanup unnecessary for correctness.
2. Rotation — **90 days**, configurable. Weekly rotation at `POOL_SIZE` 500 costs ~71 logins/day for no security gain; blast radius is already bounded by revocation.
3. Token at rest — **encrypt** (pgsodium/Vault where the tier allows; otherwise app-level with a key held in function secrets).
4. Client caching — **yes** for `/search` and `/details`, same TTLs, Room with `fetched_at`. `/play-info` is deleted with DASH, so there is nothing to cache.
5. Build scope — **stop after Phase 0** until the concurrency measurement returns.

### Decided — install signing: option A (drop it)

Adam chose **A**. The cost argument is the one above, but the stronger argument is scope: once the Supabase JWT authenticates the principal, a per-install key only narrows revocation from "this user" to "this device." At this scale with `device_limit` default 2, that is the difference between signing a user out and revoking one install — not worth wiping an issuance endpoint, a nonce table, and a Kotlin↔Deno canonicalization contract that must stay byte-identical forever.

A leaked JWT and a leaked install key are also extracted from the same SharedPreferences by the same device compromise, so B's marginal protection covers only a JWT leaking *without* the device being compromised (a logging bug, a crash reporter) — which the plan already defends against separately: never log JWTs, and `jwt_expiry = 3600`.

Consequences, all applied above: §8 pipeline loses the signature step; `moviebox_install_keys` and `moviebox_nonces` are withdrawn; `X-Ts` / `X-Nonce` / `X-Sig` drop from the app; `X-Install-Id` downgrades to a plain routing key; revocation is principal-level; tests 7, 8, 17, 20 and 35 are withdrawn.

### Deferred — option C, with a hardware caveat

If per-device revocation is ever genuinely needed, the right shape is an Android Keystore keypair (C), not a shared secret in prefs. Deferred to Phase 4, and **evaluate it against whatever device is actually being defended by then, not this one**: the Huawei Y7 is exactly the class of hardware where StrongBox-backed Keystore is least likely to be present, so the property that makes C better than B — a private key that stays un-extractable even under root — may not hold on the current test device.

### Decided — DASH removed

DASH was removed from the app. Consequences: no `media3-exoplayer-dash` dependency, no DASH panel, direct MP4 is the only playback path, and `/play-info` plus the Edge-Cache/CloudFront cookie parsers are **deleted** from the proxy, not kept dormant.

### Decided in v5 — no cap, gated Movies, two providers

| Decision | Choice | Consequence |
|---|---|---|
| Session cap | **Removed.** No refusal for pool exhaustion | `POOL_SIZE` eviction replaces it; the sweep becomes a correctness control |
| `POOL_SIZE` default | **500** | bounds concurrent upstream sessions, not users. It never refuses anyone; over size it evicts the stalest |
| Movies access | **Sign-in required**, browse included | No unauthenticated catalog endpoint; the Movies tab is a gate, not a teaser |
| IPTV access | **Free, anonymous** | The app must run with no Supabase session and with blank Supabase config |
| Identity | Google **and** email/password | Two client paths, one server contract; SMTP is mandatory for the email path |
| Linking | **Policy A** (confirm + auto-link) | One principal per person; a forgotten password is recoverable |
| `device_limit` | **Enforced**, per principal, with eviction | It is now the primary per-account bound, not a decorative setting |

**What this costs, stated once.** The app is now a public, attributable proxy to MovieBox for anyone who can create a free account. That is a different posture from "me and a few friends," and it is the posture the no-cap + public-APK decision produces. The controls above bound *resources*; they do not bound *intent*. If that becomes a problem, the lever is not a bigger cap — it is closing signup, which is a one-line change in the dashboard and should be documented as the emergency stop.

### What revocation does not do

`moviebox_access.is_active = false` stops the **next** resolve. It does not stop a stream already running, and it cannot reach a file already downloaded — video bytes never traverse the backend, which is the whole point of the design. A revoked principal keeps whatever was in flight and keeps every file already saved.

That is not a bug to fix; it is the price of not proxying bytes. Say it in the UI copy ("signing out stops new titles; it does not stop playback already started") rather than implying a kill switch. The only real levers are short-lived signed URLs, which the upstream controls, and client-side checks, which are bypassable.

### Review passes v5.1–v5.3 — what changed and why

| # | Finding | Disposition |
|---|---|---|
| 1 | Account switch leaked: the `user_id` filter was on the lookup only; the claim branches conflicted on `install_fingerprint` alone, so B either got A's row or 503'd for 90 days | **Fixed.** New branch (ii-b) force-retires a live row owned by a different principal; the poll filters `user_id`. Composite unique rejected — it would put two live sessions on one device |
| 2 | `device_limit` eviction could not distinguish "under the limit" from "at the limit, all fresh" — both are 0 rows affected | **Fixed.** One CTE returns `(live_count, evicted)`; the function interprets the pair. `POOL_SIZE` keeps the bare UPDATE because it never refuses |
| 3 | Same-day reinstall at the cap 403'd: `last_used_at` is recent, so staleness did not identify a dead row | **Fixed at the source.** Install id is `ANDROID_ID`, which survives uninstall, so a reinstall is not a new install. `POST /sign-out-others` covers the cases it cannot (factory reset, lost device) |
| 4 | Quota keyed per `(user_id, install_fingerprint)` silently doubles a principal's rate limit | **Made explicit.** Per-device is the intended unit; column renamed `rate_limit_per_hour_per_device`; principal ceiling documented as `device_limit × N` |
| 5 | Risk table cited a "per-IP mint rate limit" that was not designed anywhere | **Designed.** `moviebox_mint_log.ip_hash` + `MINT_PER_IP_HOUR` (default 10, retuned in #7). Distinct from Supabase's `[auth.rate_limit]`, which bounds signup, not mint |
| 6 | `ANDROID_ID` can collide across physical devices on non-compliant ROMs — exactly the budget/no-GMS population targeted. Two strangers would silently round-robin one slot through (ii-b), each seeing their session die | **Detected, not prevented.** Client denylist for known-bad values; (ii-b) logged as its own `takeover` outcome; alert on many distinct principals per fingerprint. Per-principal fingerprint fallback deferred to Phase 4 until a collision is actually observed |
| 7 | `MINT_PER_IP_HOUR = 10` would throttle genuine strangers behind carrier-grade NAT, which is common on Southern African mobile networks | **Raised to 300, alert at 50.** The per-IP limit is a backstop against one naive host, not a control; `device_limit` and the global mint breaker are the real bounds and have no false-positive mode. IP taken from the platform's trusted header, not `X-Forwarded-For[0]` |
| 8 | **RLS was described in prose but never issued.** `moviebox_sessions` holds live JWTs, sits in `public`, and PostgREST exposes `public` to `anon` — so the anon key in the APK could read the whole pool | **Fixed.** `alter table … enable row level security` + `revoke all … from anon, authenticated` on every table, in the DDL, not the commentary. Test 55 |
| 9 | **Nothing created the `moviebox_access` row.** §8 step 2 checked `is_active` on a row that a new principal does not have — so either every new user 403'd or the check silently defaulted to allow | **Fixed.** `after insert on auth.users` trigger, `security definer` (the trigger runs as `supabase_auth_admin`). Test 57 |
| 10 | **`expires_at` came from our rotation policy, not the JWT's `exp`.** If the upstream shortens the lifetime, every row serves a dead token until the first 401 | **Fixed.** `least(jwt.exp, now() + rotation)`; rotation is a ceiling, not the source. Test 54 |
| 11 | **The `failed` 30 s lease was written but never read.** Branch (ii) matched `status='failed'` unconditionally, so a persistent upstream failure retried `visitor-login` on every request | **Fixed.** `(status='failed' AND lease_expires_at < now())`. Test 53 |
| 12 | **`probe` was an unauthenticated mint endpoint.** It calls `visitor-login`; only `moviebox-proxy` had `verify_jwt` set | **Fixed.** `verify_jwt = true` for all three functions; delete `probe` after Phase 0. Test 58 |
| 13 | **Missing `X-Install-Id` was undefined.** A server-generated fallback would create a row per request | **Fixed.** 400 before any write. Test 52 |
| 14 | **The cache is shared across principals.** A session-bound URL minted for A would be served to B on a hit | **Rule added.** Cache metadata, never credentials; key by `user_id` or do not cache. Test 56 |
| 15 | **Revocation was implied to be a kill switch.** It is not: bytes never traverse the backend, so it stops the next resolve only | **Stated.** §12 "What revocation does not do"; UI copy must match |
| 16 | **Resend without a verified domain can only mail the account owner** | **Open — needs Adam.** Verify a domain, or use Brevo's verified-sender mode. **Not** policy B — since v6.1 that means deleting the email provider, which abandons the no-GMS path this revision exists to ship |
| 17 | **The Edge Runtime serves only about TWO concurrent invocations of `vod-proxy` on this plan, and the number MOVES** — 546 `WORKER_RESOURCE_LIMIT`, or 504 `IDLE_TIMEOUT` at 150 s. Measured across 2026-11-25: two concurrent requests were served 8/8 in one run and **0/2 in the next**; four were served 2/4 on one run and **0/4** on another; eight were served 4/8. So "two" is an order of magnitude, not a constant: this project's capacity for the function was saturated on every run, and the refusals are load-dependent rather than a fixed line. (An earlier note here said "two, reliably", which was false precision — the 8/8 was one wave of one run.) | **Open — needs Adam, and it is a launch constraint, not a test artefact.** Real traffic is refused exactly the way the suite is, and the workers belong to the project rather than to a device, so the budget is shared between users: two people searching at the same moment can exceed it. Confirm the plan tier and decide whether to upgrade before the first invited user; and the app must never fire parallel `/search` calls (retry once on 546). **The HTTP suite therefore asserts over the requests that were ANSWERED**, and reports the refusals instead of failing on them, because a suite that goes red because the platform was busy is measuring the platform. The pool's own race and eviction accounting are proved by the **database** suite, where no worker ceiling exists |
| 18 | **`POOL_SIZE` is a soft target under simultaneous cold starts, not a hard real-time ceiling.** Measured 2026-11-25 at the database layer: ten concurrent claims on ten distinct installs with `pool_size=5` left `live: 10, retired: 0`. The eviction victim must be an `active` row, and a row that is still `minting` belongs to a request in flight and cannot be taken away — so with nothing settled to give up, the pool overshoots. The overshoot is bounded by the concurrency and is never unbounded, and the bound is re-asserted on the next claim once rows settle | **Open — a design question, not a defect.** Holding the bound *during* a burst needs a claim that waits for a slot rather than a row to evict, which changes the claim/poll contract and belongs in this plan's review process rather than in a patch. Until then the two findings cancel: row 17's ceiling of TWO concurrent invocations means the pool can never see a burst big enough to overshoot `POOL_SIZE=500`, so the soft bound is unreachable in production today — which is an argument for measuring the ceiling again before changing the bound, not after |

---

## 13. Sequencing

| Phase | Deliverable | Gate to proceed |
|---|---|---|
| 0 | MD5 + signing port + `/probe` + concurrency measurement | probe returns 200, parity tests green |
| **0.5** | **Auth spike: Google ID token → Supabase session; email + password → code → session** | ✅ **CLOSED 2026-11-23** — A1–A8 green with evidence (§5.5) |
| **1** | Migrations, session pool (claim-then-mint, LRU eviction), proxy, quotas, `device_limit` | ✅ **BUILT, DEPLOYED, CI-GREEN as of 2026-11-25** — the pool's safety properties are proven at the database layer (§14 v6.6) |
| **1.5** | **Operator dashboard: revoke / restore / flag / status, behind Cloudflare Access, with `vod_admin_audit`** | **revoke and `enable_vod = false` work from a browser; every write lands in the audit table** |
| 2 | App auth UI (two providers, GMS detection) + `VodRepository` | **BUILT AND CI-GREEN 2026-11-26** — the scope narrowed to **email + password only** (Google stays in the spike): `AuthSessionStore` (plain SharedPreferences, `tribal_tv_session`), `VodSignInViewModel` + `VodSignInScreen`, `GotrueClient.refreshSession`, and the proxy-side `enable_vod` kill switch pulled forward from Phase 1.5. The refresh is **single-flighted** under a `Mutex`, because GoTrue rotates the refresh token. **The kill switch is ONE switch now, not two defaults:** VidSrc was removed the same day, so the VOD screen is the only Movies tab and "absent ⇒ off" would leave the app with no movies at all. Both sides read absent as **enabled**, and `{"enabled": false}` is the kill switch |
| 3 | Replace VidSrc, direct-MP4 playback wiring | **BUILT 2026-11-27, awaiting CI**: VidSrc IS REMOVED (the `movies/` package, its WebView player, its layout and its test are deleted, and the Movies tab is the VOD screen), the upstream's `/resource` list is **resolved** by the proxy into `direct[]` of playable links with the session's own User-Agent (including the `resource-position/v2` recovery call for a placeholder `resourceLink`, whose query must be **percent-decoded before it is signed** or it 403s looking exactly like a bad token), and the app has a **details view** (poster, synopsis, genres, cast) with a **Play button** that resolves the stream and plays it. **Direct MP4, confirmed** — so the Edge Function is **not in the segment path** and the ~2-concurrent ceiling does **not** apply during playback. The player is a **separate VOD screen** (not the IPTV one, whose live-stream machinery would mark a FILM as a dead channel) but it uses the **same service-backed controller**, so the notification, the lock-screen controls and PiP all work. **The media id is NOT the URL** — a VOD URL is a signed bearer capability and the media id reaches the lock screen. Remaining: the first real play |
| 4 | Rotate-on-429, anomaly detection, attestation, encryption at rest | after real usage |

Phase 0 is small and disposable by design. If MD5-in-Deno fails, or the parity test disagrees with `client.py`, or the concurrency measurement shows the upstream rejects a second identity, the entire architecture changes — and it is far cheaper to learn that from one function than after building schemas, screens and a session pool.

Phase 0.5 is the same idea applied to auth: two throwaway screens and one `/whoami` function, before any schema or UI depends on a principal existing. It is also where the two failures that would invalidate this revision surface — an unstable signing SHA-1 (A8) and a non-native confirmation email (A4). **It closed on 2026-11-23 with all eight green**, so Phase 1 may now be built. (The `/whoami` function itself was never needed: the equivalent check was run from the app against GoTrue with the real device token — §5.5 A5.)

Phase 1.5 exists because the controls in §7 and §8 are only real if they can be used without a laptop. It depends on Phase 1's schema and nothing else, so it can run in parallel with Phase 2 — but it must land before the first invited user, not after. A revocation path that requires `psql` on a phone is a revocation path that will not be used at 2 a.m.

---

## 14. Review history

| Revision | Change | Source |
|---|---|---|
| v1 | Initial plan | — |
| v2 | Claim-then-mint replaces optimistic-guard (both paths leaked minted tokens; orphans were invisible to the cap). Global mint rate limit + circuit breaker. Quota/nonce fail closed; cache hits bypass quota. `key_hash` → derived key, no key material at rest. Constant-time compare + canonicalized signed payload. Nonce retention 15 min. LRU sharing dropped in favour of refusal. 403 loop guard. `/resources` and `/captions` TTLs flagged as unverified. `SESSION_ROTATION_DAYS` reclassified as config. Structural-dependency risk added. | External review + `FINDINGS.md` §3 for 403 semantics |
| v3 | Claim split into three branches (insert / reclaim / poll) — the single `ON CONFLICT DO NOTHING` deadlocked on every expired, retired and failed row. `failed` rows now keep a 30 s lease instead of a NULL one. Cap enforced by count + `pg_advisory_xact_lock` in the claim transaction. `device_limit` added to the pipeline and defined to count live rows only. `moviebox_quota_windows` added — the quota statement had no table to run against. Nonce PK added. Polling bounded to 150 ms × 13. Upstream 429 defined as do-not-retire. Per-host 5 s / total 20 s budget. Canonical separator `\|` → `\n`. `updated_at` added. Tests 26–36. | Second external review |
| v4 | **Install signing dropped entirely (decision A).** `moviebox_install_keys` and `moviebox_nonces` withdrawn; `X-Ts`/`X-Nonce`/`X-Sig` removed; `X-Install-Id` reclassified as a plain routing key; revocation is account-level; `INSTALL_KEY_MASTER` removed from secrets. This deletes four defects rather than fixing them (issuance path, nonce PK, separator collision, UTF-8 byte-length vectors) and withdraws tests 7, 8, 17, 20, 35. **DASH removed from the app**: no `media3-exoplayer-dash`, `/play-info` and the Edge-Cache/CloudFront cookie parsers withdrawn as dead code, direct MP4 is the only playback path. Option C (Keystore) deferred to Phase 4 with a StrongBox caveat for the Y7. | Adam's decisions |
| v5 | **100-session cap removed; global LRU pool (`POOL_SIZE`, default 500) evicts instead of refusing.** **Movies gated behind sign-in; IPTV free and anonymous** — the no-login requirement is withdrawn and recorded as a reversal. **Two identity providers**: Google Sign-In (Credential Manager → `signInWithIdToken`) and email + password with OTP confirmation for no-GMS Huawei devices. `device_limit` promoted to the primary per-account bound and enforced in §8 step 5 with per-principal eviction; new step 5b for the global bound. The two-clock affinity lease proposed in the previous turn is dropped as unnecessary without a cap. §8's "no Google Play Services" claim corrected — the Y7 has the Play Store, so Play Integrity is deferred on distribution grounds, not hardware. `/play-info` and the cookie parsers deleted rather than dormant. New Phase 0.5 auth gate. Test 26 repurposed (eviction, not refusal), 28 corrected (it asserted the opposite), 37–45 added. `AUDIT.md` C1 escalated to blocking: a leaked release keystore now forges an app identity that Google and Supabase accept. | Adam's decisions + repo verification |
| v5.1 | **Review pass on v5.** Account switch fixed at the claim layer, not just the lookup: new branch (ii-b) force-retires a live row owned by a different principal, and the poll filters `user_id`. `device_limit` eviction rewritten as a CTE returning `(live_count, evicted)` so "under the limit" and "at the limit, nothing stale" are distinguishable. Install id changed from a random UUID to `ANDROID_ID`, which survives uninstall — same-day reinstall no longer orphans a row; `POST /sign-out-others` added as the escape hatch for genuinely dead devices. Quota unit made explicit: per-device, `rate_limit_per_hour_per_device`, principal ceiling `device_limit × N`. Per-IP mint limit actually designed on `moviebox_mint_log.ip_hash`. Global advisory-lock ceiling noted. `verifyOtp` returns the session; `signInWithPassword` removed from the signup flow. Tests 46–50. | Third review pass |
| v5.2 | **`ANDROID_ID` collision handling.** The v5.1 fix traded a visible orphan for an invisible collision: two devices sharing a broken `ANDROID_ID` would round-robin one slot through (ii-b) and each see their session die with no error. Added a client denylist for known-bad values (`9774d56d682e549c`, null, empty, all-zeros, all-`f`s) falling back to the persisted UUID; (ii-b) now logs `outcome='takeover'` so the pattern is alertable; per-principal fingerprint fallback documented as a Phase 4 option, not built. **Per-IP mint limit retuned** from 10 to 300/hour with a 50/hour alert, because carrier-grade NAT on Southern African mobile networks shares one IPv4 across hundreds of subscribers — 10 would have throttled genuine strangers while barely inconveniencing a scripted actor. IP must come from the platform's trusted header, not `X-Forwarded-For[0]`. Test 49 updated, 51 added. | Fourth review pass |
| v5.3 | **Spec bugs, not design bugs.** RLS was asserted in prose and never issued in the DDL — `moviebox_sessions` was readable with the anon key that ships in the APK. Nothing created the `moviebox_access` row, so a new principal either 403'd forever or the check defaulted to allow. `expires_at` came from our rotation policy instead of the JWT's `exp`, so a shortened upstream lifetime would serve dead tokens. The `failed` 30 s lease was written and never read, so a persistent upstream failure retried `visitor-login` on every request. `probe` was an unauthenticated mint endpoint. A missing `X-Install-Id` was undefined. The shared cache could hand a session-bound URL to a different principal. Revocation was implied to be a kill switch when it only stops the next resolve. All fixed in the spec; tests 52–58 added. **Open:** Resend without a verified domain can only mail the account owner — needs a domain or Brevo's verified-sender mode. Policy B is no longer an option: since v6.1 it means deleting the email provider, which abandons the no-GMS path. | Fifth review pass |
| v6 | **Greenfield rebuild.** v5 is the design reference; the app is rebuilt around it rather than patched. **IPTV code is reused verbatim and never edited** — `app/` currently contains zero occurrences of the upstream's name, so the copy is clean. The shell (`MainActivity`, `IptvApp`) and the VidSrc `movies/` package are not carried over; a new shell routes the Movies tab to `vod/`. **Every identifier is renamed to `vod`** — tables, function, routes, secrets, classes, log tags, notification channels, WorkManager names, error codes. **Downloads, multi-quality and multi-language subtitles are added** as a client-side feature: the backend gains no download endpoint, no ticket, no Storage and no state table, because bytes never traverse it. It gains three requirements on the existing resolve path — return *all* streams, return `expiresAt`, and bound the cache TTL by it — plus one number that must change (`rate_limit_per_hour_per_device`, because a resume is a resolve). See §15. | Adam's decisions |
| v6.1 | **Email path is passwordless OTP, not password + confirmation.** `signInWithOtp({ email, shouldCreateUser = true })` → code → `verifyOtp(type = EMAIL)` → session. No `signUp`, no `signInWithPassword`, no reset flow, no password policy, no HIBP call. This is what gives Huawei users without GMS parity with Google users: both prove control of an identity provider and get a session. Consequences recorded: every sign-in is an email, so deliverability is on the login critical path; reinstall costs an email; the email provider's free tier (~3,000/month) becomes the binding user ceiling, not Supabase's; `signInWithOtp` is an email-bombing vector, so CAPTCHA and a 60 s per-address cooldown are required; `otp_expiry` drops to 600 s. Linking policy A is restated as OTP-verified email + auto-link, and policy B is now "no email path", which fails the Huawei requirement. `MovieBoxRepository` → `VodRepository` in §9 and §13. Tests 59–61 added. | Adam's decision |
| v6.2 | **Resend chosen; SMTP is hosted-only.** `supabase/config.toml` gains `enable_signup = true` in both blocks, `otp_expiry = 600`, `otp_length = 6`, and the Magic Link template wired to `supabase/templates/magic_link.html`; `site_url` becomes `https://example.invalid` because `tribal.tv` was a placeholder and is not owned. **No `[auth.email.smtp]`** — local dev keeps Inbucket, so a local sign-in cannot burn the provider's quota. The hosted project is configured by `scripts/apply-auth-smtp.sh`, which reads the key from `~/.resend_key` (600) and the token from `~/.supabase_token` (600), never from argv or a tracked file. `20261117000001_vod_access.sql` creates `vod_access`, the `after insert on auth.users` trigger (`security definer`, pinned `search_path`), a backfill for pre-existing principals, and RLS with `revoke all` from `public`/`anon`/`authenticated`. **Owner-read policies dropped:** `revoke all` plus a policy `to authenticated` is a contradiction — the policy can never fire without a `SELECT` grant — and nothing reads the table directly; a `/vod/me` proxy route is the replacement if it is ever needed. **Resend free tier is 3,000/month *and* 100/day; the daily cap binds first and fails as silence**, indistinguishable from "the email never arrived", so it is a monitor, not an error path. See §17. | Adam's decision |
| v6.3 | **Password auth replaces passwordless OTP — the v6.1 decision is superseded.** Signup is `signUp(email, password)` → `enable_confirmations` withholds the session → a mailed code → `verifyOtp(type = signup)` → session. Sign-in is `signInWithPassword` → `POST /auth/v1/token?grant_type=password`, **no email round-trip**. Reset is `resetPasswordForEmail` → code → `verifyOtp(type = recovery)` → the session that authorises `updateUser`. Two live facts forced it: a first-time signup hit the unfixed link-based **Confirm Signup** template and every brand-new user was blocked, and `/auth/v1/signup` was confirmed live to bypass every OTP-specific abuse control. Mail drops from one message per sign-in to one per signup plus occasional resets, so email volume is no longer on the login critical path and the free-tier daily cap stops being the binding ceiling. `signInWithOtp` is retired with **no caller** — kept in the client only as the record of why. Client rules: email trimmed+lowercased before every call, password 8–72 with letters+digits, confirm-match, a 60 s per-address resend cooldown on both code screens, and **identical "check your email" copy** for signup and reset because GoTrue answers an unknown address exactly as it answers a known one. Tests 45, 59–61 rewritten; §10's dashboard table and SMTP reasoning re-based on the new model. | Adam's decision (`PASSWORD_AUTH_DECISION.md`, 2026-11-22) |
| v6.4 | **v6.3 verified end-to-end; Phase 0.5 closed and Phase 1 unblocked.** A1–A8 all green with evidence (§5.5): a fresh signup → code → session with `uid`/`provider` confirmed against GoTrue; identity surviving uninstall → reinstall → password login with the same `uid`; a real Huawei reporting `SERVICE_INVALID`, proving the no-GMS path; and two CI runs ~8 h apart with the same signing SHA-1. **Two template bugs found and fixed**: both Confirm Signup and Reset Password had `{{ .Token }}` wrapped in `<a href="...">`, so the code was never visible as text and both flows broke while the templates *looked* fixed — the lesson is that a template change is proved by the delivered email, never by reading the template source. **CAPTCHA/Attack Protection deliberately deferred** (it needs an hCaptcha/Turnstile account and site key that does not exist yet), with the trap recorded in §10 and §12: the app has **no challenge widget**, so enabling it in the dashboard before the app can answer it breaks every signup and reset. HIBP confirmed to require Supabase's Pro plan, so the password policy stays length + letters/digits and the residual risk is logged. `site_url` off `localhost:3000`; the unused `resend-email` edge function deleted; `search_path` hardened on the three `updated_at` triggers (migration `20261122000001`). Fresh signups land in **Spam** — a deliverability/domain-reputation problem, worth monitoring before a launch, not blocking Phase 1. The disposable `whoami` function was never built; the equivalent check was run from the app against GoTrue. | Adam's device + dashboard verification, 2026-11-23 |
| v6.5 | **Phase 1 built; the live-row predicate verified by hand and carried byte-for-byte.** The schema (`vod_sessions`, `vod_quota_windows`, `vod_cache`, `vod_usage`, `vod_mint_log` plus three `app_config` rows) was applied live out of band on 2026-11-23 so the pool could be tested against the real table before any function depended on it; `20261124000001_vod_phase1_schema.sql` records it, and `20261124000002_vod_cron_jobs.sql` adds the three `pg_cron` jobs. **The pool's live-row predicate is `status='minting' OR (status='active' AND expires_at > now())`**, checked by hand against the live table before the code existed — a 'minting' row has `expires_at IS NULL`, so the shorter-looking `status IN ('active','minting') AND expires_at > now()` excludes every in-flight mint, and ten concurrent cold starts would all pass the bound and all mint. It is now a single exported constant, pinned by a unit test. **The function reaches Postgres through the Supavisor pooler on port 6543, never a direct 5432 connection**: an Edge Function is serverless, and one backend connection per invocation exhausts the project's connection limit within minutes. The advisory lock stays correct because transaction mode binds a whole transaction to one connection, and the lock is taken, used and released inside one transaction with no network call inside it — the mint happens after the commit. **The proxy's order is §8's**: gateway, principal, `X-Install-Id` (400 before any write), cache (bypasses quota), quota (fails closed), the claim under one advisory lock, signed dispatch with host failover, normalisation, cache write. `/captions` and `/recover` are left out because §8 leaves their TTLs unverified, and **`/resources` is not cached at all** until `scripts/capture-upstream.ts` proves its responses carry no expiry-bearing fields. The concurrency suite (tests 18, 19, 26, 27, 28) runs in CI against the deployed function, because it has to make REAL upstream calls to be worth anything. | Adam's decisions + the live schema, 2026-11-23/24 |
| v6.6 | **Phase 1 is deployed, and the pool's safety properties are proven — five defects found by the first live runs, all of them in the test harness, the port or the sweep, none of them in the pool's SQL.** (1) **The upstream's `{ data: ... }` envelope was never unwrapped.** Both reference clients unwrap it in their transport before any caller sees the body (`client.py:303-308`, `MovieBoxClient.kt:479-483`); the port moved `request()` into `dispatchSigned` and left the step behind, so `visitor-login` returned a live HTTP 200 and the mint still found no token. **Phase 0's parity vectors could not have caught this** — they pin REQUEST bytes, and nothing pinned the response shape; the probe's extractor was deleted without being carried into `upstream.ts`. Fixed by a ported `unwrapEnvelope`, pinned by a fixture test; a mint failure now reports the response's **shape** (`keys: code:number, message:string, data:object{…}`) instead of a bare status. (2) **`make_interval(days => double precision)` does not exist** — `days` is INTEGER and only `secs` is double precision — so the device-limit eviction CTE and the expiry cap were invalid SQL and could never have run. (3) **A bind parameter the query never references** (`$1` in a statement numbered `$2..$4`) made Postgres answer "could not determine data type of parameter $1". (4) **The suite's own fake install ids collided**: the helper hashed a seed character at a time and sliced to 64 characters, which discarded every seed's ninth character, so "test-26-0" and "test-26-1" were BYTE-IDENTICAL — all eight installs were one install, the device limit was never once asked to refuse anything, and the suite reported three failures while proving nothing about the pool. The property is now asserted on every push. (5) **The sweep could never reap a corpse.** A row left at 'minting' by a worker that died between the claim's commit and the mint's fill-in has `expires_at IS NULL`, so it matched neither the sweep's `status in ('retired','failed')` branch nor its `expires_at < now() - interval '8 days'` branch — and the live predicate counts 'minting' rows, so it held a device-limit slot and a pool slot indefinitely, with nothing in the system able to tell the user why. The sweep now also reaps rows at 'minting' for more than two minutes, which is far beyond the 30-second lease and the 20-second mint budget, so a live mint is never reaped. The sweep's own header had claimed it was "the only thing retiring abandoned sessions" — it was blind to exactly the class that mattered. **What the safety properties now rest on** (CI-green, no platform dependency): ten simultaneous claims on one install yield exactly one row and one winner with nine told to poll; a live lease is not stolen and a dead one is reclaimed; **the device limit refuses a second install while the first is fresh**; **at the global bound the stalest active row is evicted and the bound holds** (`live: 5, retired: 1`); and a burst of ten overshoots to `live: 10` — the **soft bound**, measured on every run: a row that is still minting cannot be evicted, so the overshoot is bounded by the concurrency and never unbounded. **The HTTP suite is split**: an offline half that runs on every push and provably mints nothing (asserted against the mint log), and a minting half that is `ignore`d unless `VOD_LIVE=1`, set by a manual dispatch — because a run that depends on a third party cannot tell you whether YOUR code is broken, and the 2026-11-25 red was three causes at once. **The capacity ceiling is now a launch question** (§12 #17). **Tests 19, 26, 27 and 28 now pass over HTTP against the real upstream**, with distinct installs: the device limit's 403 end to end, eight installs evicting down to the bound, the lease reclaimed, the reinstall reusing its row. Test 18 is bounded by the platform rather than by the pool — about two concurrent invocations are served, and that number moves (§12 #17). | Adam's decisions + the live runs of 2026-11-24/25 |
| v6.7 | **The tier-wide kill switch was written, committed-looking, and NOT DEPLOYED — the source and the artifact were different things.** The `enable_vod` enforcement (proxy step 1b → 503 `tier_disabled`, `VodConfig.enableVod`, `boolFromConfig`, the `loadConfig()` read, and the offline flip-and-restore test) was written on 2026-11-25 to make the tier stoppable from the moment real users exist, rather than waiting for the Phase 1.5 dashboard. **The function serving traffic did not have it.** The deployed bundle was version 7 from 02:44 UTC; the backend's `admin/main` was last pushed at 13:26:42 UTC — 11 pushes and 10h42m later — and the enforcement was sitting in the working tree, unstaged. **Nothing failed and nothing was red**: the source said one thing, the plan said the switch existed, the app read the row and hid its tab, and the proxy ignored the row and served every request — so flipping it off stopped nothing at all. The gap was invisible from inside the repo, and the push script's own "not being published" listing FILTERED OUT the modified files that would have shown it. Three changes follow. (1) **A push is not a deploy**, and the script now says so: the function still serving traffic is the last deployed bundle, and it is only replaced when a deploy workflow RUNS — which a push only starts if it touched the function's own paths. (2) **`scripts/verify-kill-switch-deployed.sh`** asks the deployed ARTIFACT through the Management API and greps it, because "the code says it" is not "the deployment has it"; it compares the bundle against the local source and names the stale deployment in those words, and it never prints the bundle, which carries the upstream's hosts. (3) **The working-tree listing shows modified files again.** Also recorded: **the config cache is per ISOLATE, not per project** — a module-level cache in each warm Deno isolate, so the tier-wide worst case is 30s plus the slowest warm isolate's request interval, and "30s, guaranteed" would be wrong; and **§11's test now covers BOTH halves** — off → 503 `tier_disabled`, and absent → served, proved with a malformed install id (refused at step 3, after the switch and before any row or mint) rather than a real one, which would have reached the upstream. **The first implementation of that test got the second half right and the FIRST half wrong, and the run caught it.** The "off" half still polled with a REAL install id, so during the ~19 s the config cache took to converge the poll's early requests were served by a warm isolate still holding `enabled: true` — they went past the kill switch at step 1b, past the install-id rule at step 3, and reached the claim: **the test created a pool row and burned a real upstream mint on every run, while the suite's own header claims the offline half "provably mints nothing".** The new row assertion caught it (`actual 1, expected 0`). Both halves now poll with the malformed id, so the poll is harmless in BOTH cache states — 400 at step 3 while the cache is stale, 503 at step 1b once the switch lands, and the *transition* between them is the proof the switch landed. The test also now asserts, at both ends, that it created no row and made no mint attempt at all (`mintAttemptCount()`, every outcome — not `mintOkCount()`, which would miss a mint that reached the pool and failed upstream). **Lesson: a test that polls across an eventual-consistency window must use an input that is harmless in EVERY state of that window, or "waiting for the change to land" quietly becomes "performing the action the change was meant to prevent".** | Adam's review of the deployed bundle and the first run of the new test, 2026-11-26 |
| v6.8 | **VidSrc is removed from the app, and the switch collapses to one meaning.** Adam: "no i want VidSrc gone, from the app as soon as possible". The `movies/` package — the VidSrc feed repository, its models, the URL builder, `MoviesViewModel`, `MoviesScreen`, the `VidSrcPlayerActivity` WebView and its layout, plus `VidSrcUrlBuilderTest` — is deleted, and the manifest entry with it. The Movies tab is the VOD screen, unconditionally. **The consequence is stated rather than discovered later: the app now has NO movie playback at all.** The VOD screen has no play button on purpose, so the tab can search a real catalogue and open a detail view, and cannot play anything, until Phase 3. The live IPTV side is untouched. **The `enable_vod` asymmetry therefore collapses.** It existed because the app's flag chose between the VidSrc tab and an unproven VOD one, so "absent ⇒ off" was the safe default while VidSrc could still catch the fall. With VidSrc gone that default means an app with no Movies tab, so **the app's default flips to ON and both sides now read absent as enabled** — one switch, `{"enabled": false}`, with one meaning: the proxy answers 503 `tier_disabled` and the screen says so rather than the tab vanishing. The shape contract is unchanged and still only OBJECT-valued rows are read by the app. The push script grew a **`DELETE_FILES` half**, because a deletion cannot be staged with `git add`: the path is gone, the existence check calls it MISSING, and the script aborts — so removals are named separately, taken out with `git rm`, and checked against what actually ends up staged, exactly as `FILES` is. | Adam's decision, 2026-11-26 |

---

## 15. v6 — Greenfield rebuild

**Status:** in progress. The **auth half is implemented and verified** — the Phase 0.5 gate closed 2026-11-23 with A1–A8 green (§5.5) — and the client-side `vod/` package now exists with the v6.3 auth flows (`VodSignIn.kt`). The VOD backend, the proxy function, the operator dashboard and the new app shell are **not** built.
**Relationship to v5:** §1–§14 describe the design and use the upstream's name. v6 keeps the design and renames every identifier. Where §15 and an earlier section disagree on a **name**, §15 wins. Where they disagree on **behaviour**, the earlier section wins unless §15 says otherwise.
**Why a rebuild rather than a patch:** the Movies tab is a VidSrc WebView (`movies/VidSrcPlayerActivity.kt`, launched at `MainActivity.kt:121-126`). There is no native movie player to add a download button to. The shell also owns the Movies tab, so it cannot be reused unchanged.

### 15.1 Reuse boundary

| Category | Files | Treatment |
|---|---|---|
| **IPTV domain — reuse** | `IptvViewModel.kt`, `ChannelListScreen.kt`, `ChannelDisplay.kt`, `PlayerScreen.kt`, `PlaybackService.kt`, `PlaybackTuning.kt`, `PlaybackErrorText.kt`, `player/*`, `playlist/*`, `epg/*`, `FavouritesStore.kt`, `RecentsStore.kt`, `DeadChannelStore.kt`, `PlaylistStore.kt`, `SettingsDialog.kt`, `SettingsStore.kt`, `Theme.kt`, `Icons.kt`, `ImageLoaderSetup.kt`, `supabase/*`, `TribalTvApplication.kt` | **Copied verbatim. Not one character changed.** Verified: zero occurrences of the upstream's name in `app/`, so the copy leaks nothing |
| **Shell — replaced** | `MainActivity.kt`, `IptvApp.kt` | Not copied. `IptvApp` owns `showMovies` and the Movies tab, so it cannot be reused without editing. New `TribalTvApp.kt` reproduces the ~40 lines that are genuinely shell (`attachToPlayingOrResume`, the `onMediaItemTransition` listener, `vm.back(player)` before leaving IPTV) and routes Movies to `vod/` |
| **VOD — replaced** | `movies/*` (VidSrc) | Not copied. New `vod/` package |
| **New** | `vod/`, `download/` | See §15.5, §15.6 |

Because no file moves, no `package` line changes. The Kotlin package stays `com.example.iptvapp`; `applicationId` stays `com.tribaltv.app`.

**New settings go in new files.** `SettingsStore.kt` and `supabase/AppConfig.kt` are copied untouched. `download/DownloadSettings.kt` uses its own prefs file (`tribal_tv_downloads`); `vod/VodFlags.kt` reads `enable_vod` from the same `app_config` table itself. Duplication is cheaper than an edit here.

**R8 is off, and that is deliberate.** `app/build.gradle.kts` has `isMinifyEnabled = false`. It cannot simply be flipped on: `PlayerScreen.kt`'s `videoInfoText()` reflects on the player —

```kotlin
player.javaClass.getMethod("getVideoFormat")
format.javaClass.getField("height")
format.javaClass.getField("bitrate")
```

— and R8 renames methods and fields, so those lookups throw `NoSuchMethodException` / `NoSuchFieldException`. The failure is **silent**: the whole function is wrapped in `runCatching`, and the fallback is the string `"audio only"`. A minified build would therefore show "audio only" for every stream, including video, with no crash and no log.

Two ways out, and only one is worth taking:

- **Keep rules.** `-keepclassmembers` on the Media3 format classes. Works, but it is a moving target across Media3 versions, and it defeats the shrinking it was meant to buy.
- **Drop the reflection.** `player.currentTracks.groups` → the group with `type == C.TRACK_TYPE_VIDEO` → `getTrackFormat(0)` → `format.height` / `format.bitrate`. Public API, no reflection, and it reports the *selected* track rather than a convenience getter that may be null.

For v1, leave R8 off. The app holds no secret, so minification buys a size reduction and a speed bump against a decompiler — neither of which is the threat. Record the reason here so a future "let's enable minify" does not silently turn the bitrate display into "audio only". If R8 is ever wanted, do the `currentTracks` change **in the copy** first, and leave the original IPTV file untouched.

### 15.2 Two repositories

| Repo | Visibility | Contains |
|---|---|---|
| `~/tribal tv` (GitHub `adamsmoke092-afk/tribal-tv`) | **private** as of 2026-11-24 | the app, `supabase/migrations/` (the **VOD** schema and the app's own tables), `supabase/templates/`, `supabase/config.toml` with `[functions] enabled = false`, `scripts/`, and the APK CI workflow. **No `supabase/functions/`** — the functions live in the backend repo because their source names the upstream's hosts |
| `~/tribal-tv-admin` (GitHub `adamsmoke092-afk/tribal-tv-admin`) | **private** | `supabase/functions/` (the signing port, the pool, the proxy), the **catalogue** migrations, `docs/`, and the console's source |
| GitHub `adamsmoke092-afk/Tribal-tv-backend` | **public** | the catalogue console's **public deployment copy** (Pages/Vercel). Despite the name it is NOT the VOD backend, and the full plan does not belong there |
| `~/private` | not a repo, `chmod 700` | the v5 docs, the findings, the PoCs |

**The invariant, restated for where the code actually is.** The upstream's name appears in the **backend repo's function source** — which is private, and has to be: the function carries the hostnames and the signing algorithm — and in `~/private/`. It appears in **neither** public repo, and the app repo's `~/push-tribaltv.sh` enforces that with a leak-pattern scan on the index. That scan is why the functions are not in the app repo at all: moving them there would abort every push.

**Why the split is not optional.** The app can be published; the function cannot. If the function lived in a publishable repo, the rename would be decoration.

**The migrations are split too, and that is a known mess rather than a decision.** The VOD schema is in the app repo; the catalogue schema is in the backend repo; both target the same project. The backend repo's `supabase/config.toml` says so in as many words, and notes that this is **not** a `supabase db push` setup — the CLI tracks applied versions in `supabase_migrations.schema_migrations`, and the history is not reconciled. Until it is, migrations are applied by hand and the tracked files are the record of what was applied.

**The secret finding.** `BFF_MOVIEBOX_IMPLEMENTATION.md` lines 407–410 contain the literal 30-byte HMAC secret as a hex array, and line 399 contains the upstream's signing-cert SHA-256. The repo has never been pushed, so it is not burned. But:

- that file must never be committed, to either repo;
- the secret must never appear in a migration, a test fixture, a comment, or a chat;
- the new backend reads it from Supabase secrets only (`VOD_SIGNING_SECRET`, `VOD_CERT_SHA256`), and `scripts/set-vod-secrets.sh` puts it there without the value ever reaching argv, a log line, or a chat;
- if it is ever pasted into a public place, it cannot be rotated — it is the upstream's key, not yours. The only remedy is to stop using that identity.

### 15.3 Naming discipline

`vod` is the domain. "The upstream" is the prose. Nothing else.

| Surface | Never | Use |
|---|---|---|
| Kotlin package | `…moviebox` | `com.example.iptvapp.vod` |
| Classes | `MovieBoxClient` | `VodApiClient`, `VodRepository`, `VodResolver`, `VodPlayer`, `VodSession` |
| Models | `Subject`, `subjectId`, `resourceLink`, `extCaptions`, `lanName`, `maxEp`, `se` | `VodTitle`, `id`, `url`, `captions`, `language`, `episodeCount`, `season` |
| Room DB | `moviebox.db` | `tribal_tv_downloads.db` |
| Tables | `moviebox_sessions` | `vod_sessions`, `vod_cache`, `vod_access`, `vod_quota_windows`, `vod_mint_log`, `vod_usage` |
| Edge Function | `moviebox-proxy` | `vod-proxy` |
| Routes | `/moviebox/*` | `/vod/search`, `/vod/details`, `/vod/streams`, `/vod/captions` |
| Secrets | `MOVIEBOX_SECRET_BYTES` | `VOD_SIGNING_SECRET`, `VOD_CERT_SHA256`, `VOD_HOST_POOL` |
| Log tag | `MovieBox` | `Vod` |
| Notification channel | `moviebox_downloads` | `downloads` |
| WorkManager | `moviebox-…` | `download:<subjectId>:<season>:<episode>:<resourceId>` |
| Error text | "MovieBox rejected…" | "The catalog service rejected the request" |
| Keystore CN | `CN=MovieBox` | `CN=Tribal TV` |
| Upstream status | `407` passed through | `502` — 407 is the upstream's tamper signal and a fingerprint |

**Porting rule.** From TribalFlix, port the *mechanics* only:

| Port | Never port |
|---|---|
| `subtitles/SubtitleConverter.kt` (verbatim) | `api/MovieBoxClient.kt` |
| the download loop shape (rewritten) | `crypto/MovieBoxCrypto.kt` |
| `qualityOptions()` sort/dedupe logic (rewritten) | `api/SessionCache.kt` |
| the `MergingMediaSource` shape (replaced, see §15.6) | `generateDeviceProfile()` |
| | `DEFAULT_SECRET_BYTES`, `STREAM_REFERER`, the host pool |
| | `x-tr-signature` / `x-client-token` / `x-client-build` construction |

`generateDeviceProfile()` is the trap. It builds the upstream's expected payload — package name, app version, model — so porting it puts the upstream's identity in a string literal in the APK. It is generated **server-side**, in the function, and never sent to the client.

**Normalize the vocabulary, not just the shape.** The proxy maps `subjectId → id`, `resourceLink → url`, `extCaptions → captions`, `lanName → language`, `maxEp → episodeCount`, `se → season`. Upstream response headers are dropped. Upstream error bodies become `{"error":"upstream_rejected"}`. Otherwise the app's JSON keys are a fingerprint even when its class names are clean.

**The app's entire network layer is one file:** `vod/VodApiClient.kt`, calling `https://<project>.supabase.co/functions/v1/vod-proxy/…` with a Bearer token. If the upstream's protocol appears anywhere in the APK, the backend was pointless.

**Honest limit.** The rename hides the *name*, not the *source*. Poster and stream URLs point at the upstream's CDNs, so anyone watching the phone's traffic sees them; hiding that means proxying images and bytes, which the architecture forbids. The upstream can identify the proxy from its own side — same egress IPs, same UA, same cert hash, same signing secret. What the rename buys: a casual decompile, a repo read, or a screenshot teaches nothing, and the app does not advertise. That is worth having and it is free. It is not secrecy from the party that matters.

### 15.4 How downloads fit the Supabase backend

**They add no backend feature.** The backend's job is unchanged: authenticate, authorize, resolve a title to URLs, cache metadata, rate-limit. It never carries bytes. A download is a resolve whose consumer keeps the URL for twenty minutes instead of twenty seconds.

Three requirements on the existing resolve path, and one number that changes.

**1. `/vod/streams` returns every stream, not the best one.**

```json
{
  "streams": [
    { "resourceId": "…", "resolution": "1080p", "codec": "h264",
      "sizeBytes": 2147483648, "url": "https://…", "userAgent": "…",
      "expiresAt": "2026-11-16T14:05:00Z" }
  ],
  "captions": [
    { "language": "English", "url": "https://…", "size": 48213,
      "expiresAt": "2026-11-16T14:05:00Z" }
  ]
}
```

**2. `expiresAt` is load-bearing.** The CDN URLs are signed. Playback uses one within seconds; a download queue may hold it for hours. If the proxy does not say when the URL dies, the app cannot decide whether to queue or resolve-at-start, and the failure is a 403 at 3 a.m. with no explanation. Parse it from the URL (`Expires=` / `Policy=`), or return `null` — and `null` means "resolve immediately before every attempt, never queue".

**3. Cache TTL is bounded by URL expiry.** `/vod/streams` must not be cached longer than the shortest `expiresAt` it contains. If `expiresAt` is unknown, cache **metadata only** (title, poster, year, stream labels) and resolve URLs fresh. Otherwise a cache hit hands the app a dead URL and the download fails at byte 0 with a 403 that looks like a downloader bug.

**The one number.** Quota counts **resolves**, not bytes. A download is one resolve. A resume is another. A 10-episode season is ten, plus resumes. `rate_limit_per_hour_per_device` must be sized for that — 60/hour is comfortable, 10/hour makes the feature 429 itself on first use. This is the only existing control downloads force you to revisit.

**What the backend must not grow:**

| Tempting | Why not |
|---|---|
| A download ticket / signed URL | The CDN is the upstream's. You cannot mint a URL it accepts. A ticket would be a credential for *your* function, and your function does not serve bytes — nothing to protect |
| A `/download` endpoint | Same. It means proxying bytes, which is the one invariant the architecture has |
| Supabase Storage | A bandwidth bill, a second copy of the catalog, and the same invariant broken |
| A `downloads` table | Progress lives on the phone. The backend does not know or care what is on disk |
| Cross-device "continue on tablet" | Requires Storage. Explicitly not a feature |

**RLS.** Unchanged, renamed. `vod_sessions`, `vod_cache`, `vod_mint_log`, `vod_quota_windows` — RLS on, no policies, `revoke` from `anon`/`authenticated`. `vod_access` — owner read. Downloads add **no table and no policy**.

**One new risk, same shape as playback.** A running download outlives the session. Revocation stops the next resolve, not the transfer. A 2 GB file makes that more visible than a 90-minute stream. Decide: sign-out deletes `.part` files (recommend yes), keeps completed files (recommend yes), and the Downloads screen offers "delete all".

### 15.5 App structure

Single `:app` module, package boundaries. Multi-module Gradle costs build time that cannot be paid locally and buys nothing at this size.

```
app/src/main/java/com/example/iptvapp/
  MainActivity.kt              NEW shell
  TribalTvApp.kt               NEW shell (nav: IPTV | Movies | Downloads)
  TribalTvApplication.kt       copied
  Theme.kt  Icons.kt  ImageLoaderSetup.kt
  PlaybackService.kt  PlaybackTuning.kt  PlaybackErrorText.kt
  PlayerScreen.kt  ChannelListScreen.kt  ChannelDisplay.kt
  IptvViewModel.kt
  SettingsDialog.kt  SettingsStore.kt
  FavouritesStore.kt  RecentsStore.kt  DeadChannelStore.kt  PlaylistStore.kt
  player/  playlist/  epg/  supabase/     copied
  vod/                                    NEW
  download/                               NEW
```

`vod/`: `VodApiClient.kt`, `VodModels.kt`, `VodRepository.kt`, `VodResolver.kt`, `VodPlayer.kt`, `VodSignIn.kt`, `VodFlags.kt`, `VodScreen.kt`, `VodDetailsScreen.kt`, `VodPlayerScreen.kt`, `QualitySheet.kt`.

`download/`: `DownloadEntity.kt`, `DownloadDao.kt`, `DownloadDatabase.kt`, `DownloadRequest.kt`, `DownloadManager.kt`, `DownloadWorker.kt`, `SubtitleDownloader.kt`, `DownloadSettings.kt`, `DownloadsScreen.kt`.

### 15.6 Transfer module

Input is a plain value, so the module has no auth dependency and is testable before Phase 0:

```kotlin
data class DownloadRequest(
    val key: String,          // "<subjectId>:<season>:<episode>:<resourceId>"
    val title: String,
    val url: String,
    val headers: Map<String, String>,   // User-Agent only; never Referer
    val totalBytes: Long?,              // hint, not truth
    val captions: List<CaptionRef>
)
```

**Separate database.** `tribal_tv_downloads.db`, its own `@Database`, **no** `fallbackToDestructiveMigration()`. `playlist/AppDatabase.kt` is v4 with a destructive fallback and a comment saying its tables are re-fetchable caches. That is correct for channels and EPG and wrong for a download library: a future schema bump would silently delete the index of the user's files. Two databases in one process is normal.

**Composite PK** `(subjectId, season, episode, resourceId)`. `resourceId` identifies a file; `subjectId` alone collides across episodes and across qualities.

**Eight invariants, each one a test:**

1. `startByte = tempFile.length()` — the file is the resume offset. Room's `downloadedBytes` is display-only. `FileOutputStream(file, true)` writes at EOF, not at `startByte`; use `RandomAccessFile.seek()`.
2. Require `206` when `startByte > 0`. A `200` means `Range` was ignored — truncate and restart, never append.
3. Send `If-Range: <etag>`; a mismatch returns `200` and you restart instead of splicing two encodes.
4. `Accept-Encoding: identity` on download requests. OkHttp's transparent gzip makes byte offsets meaningless.
5. Parse `Content-Range: bytes N-M/T` for the total and assert `N == startByte`. Do not compute `total = Content-Length + startByte`.
6. `shutdown()` must cancel the `Call`. `job.cancel()` on a scope the work does not run in is a no-op.
7. Completed row + missing file → reset to 0, or `Range: bytes=<total>-` returns 416.
8. Verify `downloaded == total` before renaming `.part`. The Python PoC renames truncated files as complete.

Plus: exact quality match (`"${q}p"`, not substring — `-q 80` currently matches `1080p`), and subtitles written as `.vtt`, not `.srt` (ExoPlayer cannot parse sidecar SRT; TribalFlix converts in memory, which fails offline).

**WorkManager.** `CoroutineWorker`, `setForeground`, unique name `download:<key>`, `ExistingWorkPolicy.KEEP`. `POST_NOTIFICATIONS` on API 33+, `FOREGROUND_SERVICE_DATA_SYNC` on API 34+. `targetSdk` 34, so Android 15's 6-hour `dataSync` cap does not apply yet.

**Storage.** `getExternalFilesDir(DIRECTORY_DOWNLOADS)/TribalTV/<subjectId>/<title>_<resolution>.mp4`. App-private, no permission, removed on uninstall. The per-`subjectId` directory prevents two titles with the same name from colliding.

**Reconcile on launch.** A `completed` row whose file is gone resets to `queued`. The uninstall-first install habit makes this the common case, not the edge case.

**Offline playback.** `MediaItem.Builder().setSubtitleConfigurations(...)` with `MimeTypes.TEXT_VTT` and `file://` URIs. `DefaultMediaSourceFactory` builds the merge itself, so no `SingleSampleMediaSource` and no `SubtitleDataSourceFactory` — which also means the Media3 1.3.1 API note in the TribalFlix notes does not apply here.

### 15.7 Backend files

```
supabase/
  config.toml
  templates/magic_link.html
  migrations/
    20261117000001_vod_access.sql      written
    20261116000001_vod_schema.sql      Phase 1
    20261116000002_vod_rls.sql         Phase 1
    20261116000004_vod_flags.sql       Phase 1
  functions/
    _shared/{md5,sign,normalize,errors}.ts
    vod-proxy/index.ts
    vod-probe/index.ts
scripts/apply-auth-smtp.sh             written
.github/workflows/deploy.yml
VOD_BACKEND_PLAN.md
```

`VOD_BACKEND_PLAN.md` is short — schema, pipeline, invariants. The long v5 doc stays in `~/private/` and is not committed anywhere.

### 15.8 Verification

| Step | Check |
|---|---|
| Reuse | `assembleDebug` green; IPTV channels, EPG, favourites, recents, PiP, background play behave exactly as before; `git diff` against the copied source is empty for every IPTV file |
| Leak gate | plant a test string in a staged file → push script aborts and prints `file:line` without the pattern; remove it → proceeds. Put the name in a `strings.xml` value → CI gate fails |
| Transfer | JVM tests for all eight invariants, quality match, SRT→VTT, PK uniqueness, filename sanitisation; Robolectric for the new DB |
| Resume | download ~20 MB, kill the process at 50%, resume, **SHA-256 equals a clean full download**. This is the only test that catches the offset bug |
| Backend | `vod-probe` 200; `/vod/streams` returns the full list with `expiresAt`; anon key `select * from vod_sessions` returns 0 rows; a new principal's first request finds a `vod_access` row |
| UI | two qualities of one title → two rows, two files; S02E03 and S02E04 → two rows; airplane mode mid-download → `paused`, resume after reconnect; delete the file → row resets; subtitles play offline from the local `.vtt` |
| Ops | stop the sweep → row-count alert fires within the hour |

### 15.9 Decisions

1. **Single `:app` module, package boundaries.** Multi-module Gradle costs build time that cannot be paid locally.
2. **IPTV files are copied, never moved.** Moving them changes `package` lines, which is editing them.
3. **`IptvApp.kt` and `MainActivity.kt` are not copied.** They are the shell, and the shell is what is being replaced.
4. **`movies/` is not copied.** VidSrc is being replaced; carrying it over leaves a dead provider and a second Movies entry.
5. **The long design doc stays in `~/private/`.** The backend repo gets a short `VOD_BACKEND_PLAN.md` written in the codename from the start. A `sed` rewrite of 1,100 lines would miss cases and leave a half-scrubbed doc, which is worse than either extreme.
6. **`vod` is the codename.** Accurate (video on demand), boring, unguessable. Prose says "the upstream".

### 15.10 Still open

- Whether the CDN accepts a generic `User-Agent`. If it does, the app never sends the upstream's UA and the wire leaks nothing. If it does not, the UA comes from the proxy and is visible to the CDN and anyone on the path — unavoidable without proxying bytes. `vod-probe` can answer this in Phase 0.
- Whether `/vod/streams` URLs carry a parseable expiry. If not, `expiresAt` is always `null` and every download resolves immediately before starting — correct, just less queueable.
- Whether the old `tribal tv` directory is deleted after the copy, or kept as the private reference. Keeping it means two copies of the IPTV code drift; deleting it means the v5 docs must move first.

---

## 16. Operator dashboard (Cloudflare Workers)

The plan has three operator controls and, until now, no interface for them. Revocation is a SQL console on a phone. That is not a control; it is a hope that nothing needs revoking at 2 a.m.

### Shape

One Worker, one static page, Cloudflare Access in front. No framework, no build step — the same constraint as everything else here.

**Not to be confused with the other admin system (confirmed 2026-11-23).** The hosted project also carries `admin_users`, `admin_audit_log` and catalogue tables that belong to a **separate IPTV-catalogue admin system**. They are unrelated to this plan, correctly locked down by design, and **not a defect to be fixed here**. This dashboard's tables are `vod_access` and `vod_admin_audit`; anything named `admin_*` is not ours.

```
admin.tribal.tv  ──►  Cloudflare Access (email OTP / Google)
                        │  Cf-Access-Jwt-Assertion
                        ▼
                      Worker  ──►  Supabase REST (service-role key, Worker secret)
                        │
                        └─►  vod_admin_audit (append-only)
```

### Auth

Cloudflare Access, not a second password. The Worker verifies the `Cf-Access-Jwt-Assertion` header against the Access team's JWKS on every request and rejects anything without it. The dashboard inherits Access's session, MFA and allow-list, and there is no admin credential of its own to leak.

### Secrets

| Name | Where |
|---|---|
| `SUPABASE_URL` | Worker secret |
| `SUPABASE_SERVICE_ROLE_KEY` | Worker secret — **never** in the page, never in the repo, never in a `VITE_` / `NEXT_PUBLIC_` variable |
| `ACCESS_TEAM_DOMAIN`, `ACCESS_AUD` | Worker vars |

The service-role key is the whole security model of this page. If it reaches the browser, the dashboard is a public database console.

### Actions

| Route | Does | Writes |
|---|---|---|
| `POST /revoke` | `update vod_access set is_active = false where user_id = $1` | audit |
| `POST /restore` | `is_active = true` | audit |
| `POST /flag` | upsert `app_config` for `enable_vod`, `pool_size`, `session_rotation_days`, `device_stale_days` | audit |
| `GET /status` | live session count, mints last hour, distinct principals per fingerprint (the collision alert), top quota consumers | — |

`GET /status` returns **counts only**. It must not select `vod_sessions.token`. An admin UI that can dump live JWTs is a bigger target than the database it administers, and it turns one compromised Access session into the whole pool.

### Audit

```sql
create table if not exists vod_admin_audit (
    id uuid primary key default gen_random_uuid(),
    actor text not null,          -- Access identity email
    action text not null,         -- revoke | restore | flag
    target text,                  -- user_id or config key
    before jsonb,
    after jsonb,
    created_at timestamptz not null default now()
);
alter table vod_admin_audit enable row level security;
revoke all on vod_admin_audit from anon, authenticated;
```

Append-only, service-role-only, no update or delete path in the Worker. If an action is not in this table, it did not happen.

### The emergency stop

`POST /flag { "key": "enable_vod", "value": false }` makes `vod-proxy` return 503 for every Movies request without touching the app, the store listing, or the session pool. That is the lever §12 refers to. It should be the first button on the page, not a form field.

### What it must not become

- **Not a second public proxy.** It talks to Postgres, never to the upstream. No route forwards a title, a stream or a caption.
- **Not a token viewer.** Counts, not values.
- **Not a bulk export.** No "download all users". If that is ever needed, it is a `psql` session on a laptop, not a web page behind one stolen session.

### Cost

Workers free tier is 100k requests/day; Access is free for small teams. This is well inside both, and it is the cheapest way to make the controls in §7 and §8 real.

---

## 17. Resend — what is written, and what is waiting

**Written now, with placeholders:**

| File | State |
|---|---|
| `supabase/migrations/20261117000001_vod_access.sql` | complete. `vod_access`, the `after insert on auth.users` trigger, the backfill, RLS on, `revoke all` from `public`/`anon`/`authenticated`, `grant all` to `service_role` |
| `supabase/migrations/20261122000001_harden_updated_at_trigger_search_path.sql` | complete. Pins `search_path = ''` on the three `updated_at` trigger functions (`update_updated_at_column`, `update_app_config_updated_at`, `update_vod_access_updated_at`), so a schema an authenticated role can create cannot shadow `now()` inside a trigger. **Applied live on 2026-11-21 by hand**; the file exists so the tracked history matches what is deployed. Re-running it is harmless |
| `supabase/templates/magic_link.html` | complete. `{{ .Token }}` only — no `{{ .ConfirmationURL }}`, no link. **Now unused by the app**: `signInWithOtp` is retired (v6.3), so the live templates are **Confirm Signup** and **Reset Password**, both fixed in the dashboard on 2026-11-23. The file stays as the reference for how a template is written — **as plain text, never inside an `<a href>`** (§5.5) |
| `supabase/config.toml` | `enable_signup = true` (both blocks), `otp_expiry = 600`, `otp_length = 6`, `site_url = https://example.invalid`, Magic Link template wired to the file. **No `[auth.email.smtp]`** — see the comment in the file |
| `scripts/apply-auth-smtp.sh` | complete. `--get`, `--check`, apply. Reads `~/.supabase_token` and `~/.resend_key`; the key never reaches argv or a tracked file |

**Waiting on the domain:**

| Placeholder | Where | Replace with |
|---|---|---|
| `__PROJECT_REF__` | `scripts/apply-auth-smtp.sh` | the 20-char project ref, or pass `SUPABASE_PROJECT_REF` |
| `__SENDER_EMAIL__` | `scripts/apply-auth-smtp.sh` | the verified sending address, or pass `VOD_SENDER_EMAIL` |
| `https://example.invalid` | `supabase/config.toml` `site_url` | the real origin, once it exists |
| `~/.resend_key` | not in the repo | the sending-only key, `chmod 600` |
| `~/.supabase_token` | not in the repo | a personal access token, `chmod 600` |

**Order, when the domain is live:**

1. Resend shows the domain `Verified`. Copy the sending address it displays.
2. Create a **sending-only** key restricted to that domain. `~/.resend_key`, `chmod 600`.
3. `~/.supabase_token`, `chmod 600`.
4. `bash scripts/apply-auth-smtp.sh --get` — proves the token works and shows the project's real field names.
5. `SUPABASE_PROJECT_REF=<ref> VOD_SENDER_EMAIL=<address> bash scripts/apply-auth-smtp.sh --check` — the payload, key redacted.
6. Same command without `--check` — applies it.
7. `signUp` from the app to your own address. The confirmation code should arrive from the verified sender. Test 45.

If step 6 returns 400, the body names the field it rejected. `--get` shows the exact shape for this project; the script's field names are the documented ones, not guesses.

**Until the domain is verified**, Resend's sandbox sender (`onboarding@resend.dev`) only delivers to the address on the Resend account. That was enough to run Phase 0.5 A3/A4 end to end without waiting for DNS — set the sender to the sandbox address, send to yourself, confirm the code arrives and `verifyOtp(type = signup)` returns a session. It is not enough for a second user, so it never closed Phase 0.5 on its own. **Phase 0.5 did close on 2026-11-23, with a verified sender and the code delivered to a real inbox** (§5.5) — and the code landed in **Spam**, which is a deliverability problem to watch before a launch, not a functional one.

**The daily cap is the thing to watch.** 100/day, and it fails as silence, not as an error. See §10.
