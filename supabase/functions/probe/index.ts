/**
 * Phase 0 gate, retained as a canary.
 *
 * Phase 0 asks one question: can Deno reproduce MovieBox's handshake? This
 * function answers it by performing a visitor-login against the host pool
 * using the ports in _shared/moviebox.ts, and reporting the outcome per host.
 *
 * It is NOT deleted once Phase 0 passes. The parity tests in probe.test.ts
 * prove that this port agrees with client.py; they cannot prove that client.py
 * still agrees with the upstream. If the HMAC secret is rotated, the APK
 * certificate changes, or a header is added to the handshake, the parity tests
 * stay green and every real request starts failing with a 403 that reads like
 * an expired token. A 200 from this function is the only evidence that the
 * signing material is still valid, so it stays as the canary that detects
 * exactly that.
 *
 * It never returns the visitor JWT. The token is a live credential against the
 * upstream; the only thing this needs to tell you is whether one was issued.
 *
 * Required env:
 *   MOVIEBOX_SECRET_BYTES   base64 of the 30-byte secret
 *   MOVIEBOX_CERT_SHA256    APK certificate fingerprint
 *   PROBE_TOKEN             caller gate, sent as x-probe-token
 *
 * PROBE_TOKEN is required rather than optional. Every successful call mints a
 * real upstream session, so an unauthenticated probe is a free quota drain and
 * an oracle for "is my secret right". The gateway's verify_jwt is off, set
 * explicitly in supabase/config.toml, because the boundary here is the token
 * header and not a Supabase user session. The comparison below is a plain
 * string compare, which is adequate for a gate over a random token and is not
 * a boundary being relied on for anything else.
 *
 * Because each call mints a session, the canary's schedule is a quota decision,
 * not a monitoring preference: it egresses from the same IPs as real users and
 * counts against the same per-IP mint limit (plan §7). Daily is enough to catch
 * a rotation; every minute is a self-inflicted rate limit.
 */

import {
  buildHeaders,
  generateDeviceProfile,
  HOSTS,
  randomSpoofedIp,
  VLOGIN_PATH,
} from "../_shared/moviebox.ts";

const TIMEOUT_MS = 8000;

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function decodeSecret(name: string): Uint8Array | null {
  const b64 = Deno.env.get(name);
  if (!b64) return null;
  try {
    return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  } catch {
    return null;
  }
}

interface Attempt {
  host: string;
  status: number;
  ms: number;
  tokenPresent?: boolean;
  error?: string;
}

Deno.serve(async (req) => {
  if (req.method !== "POST") {
    return json({ ok: false, error: "POST only" }, 405);
  }

  const gate = Deno.env.get("PROBE_TOKEN");
  if (!gate) {
    return json(
      { ok: false, error: "PROBE_TOKEN is not set; refusing to mint upstream sessions" },
      500,
    );
  }
  if (req.headers.get("x-probe-token") !== gate) {
    return json({ ok: false, error: "forbidden" }, 403);
  }

  const secret = decodeSecret("MOVIEBOX_SECRET_BYTES");
  const certSha256 = Deno.env.get("MOVIEBOX_CERT_SHA256");

  // Narrow on the values themselves. Collecting names into `missing` and then
  // testing `missing.length` reads the same but tells the compiler nothing, so
  // `secret` stays `Uint8Array | null` at the call site below.
  if (!secret || !certSha256) {
    const missing: string[] = [];
    if (!secret) missing.push("MOVIEBOX_SECRET_BYTES");
    if (!certSha256) missing.push("MOVIEBOX_CERT_SHA256");
    return json({ ok: false, error: "missing secret(s)", missing }, 500);
  }

  // One device profile and one spoofed IP per probe run: the upstream treats a
  // changing profile mid-session as less plausible, not more.
  const profile = generateDeviceProfile();
  const spoofedIp = randomSpoofedIp();
  const body = "{}";

  const tried: Attempt[] = [];

  for (const host of HOSTS) {
    const url = `${host}${VLOGIN_PATH}`;
    const tsMs = Date.now();
    const started = performance.now();

    const controller = new AbortController();
    const timer = setTimeout(
      () => controller.abort(new Error(`timeout after ${TIMEOUT_MS}ms`)),
      TIMEOUT_MS,
    );

    try {
      const response = await fetch(url, {
        method: "POST",
        headers: buildHeaders({
          method: "POST",
          url,
          body,
          tsMs,
          secret,
          certSha256,
          profile,
          spoofedIp,
          rand: Math.floor(Math.random() * 1000),
        }),
        body,
        signal: controller.signal,
      });

      const ms = Math.round(performance.now() - started);

      let tokenPresent = false;
      let userId: string | null = null;
      try {
        const payload = await response.json();
        const data = payload?.data ?? payload;
        tokenPresent = typeof data?.token === "string" && data.token.length > 0;
        userId = data?.uid ?? data?.userId ?? null;
      } catch {
        // A non-JSON body is a failure signal by itself; leave tokenPresent false.
      }

      tried.push({ host, status: response.status, ms, tokenPresent });

      if (response.status === 200 && tokenPresent) {
        return json({
          ok: true,
          status: 200,
          host,
          ms,
          tokenPresent,
          userId,
          tried,
        });
      }
    } catch (e) {
      tried.push({
        host,
        status: 0,
        ms: Math.round(performance.now() - started),
        error: String(e),
      });
    } finally {
      clearTimeout(timer);
    }
  }

  return json(
    { ok: false, status: 0, error: "all hosts failed", tried },
    502,
  );
});