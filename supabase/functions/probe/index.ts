/**
 * Phase 0 gate.
 *
 * Phase 0 asks one question: can Deno reproduce MovieBox's handshake? This
 * function answers it by performing a visitor-login against the host pool
 * using the ports in _shared/moviebox.ts, and reporting the outcome per host.
 *
 * It is disposable, per plan §5: it exists to satisfy acceptance test 5 and is
 * deleted once Phase 0 is green. What carries forward is probe.test.ts, which
 * proves the port agrees with client.py on every signed header and runs in CI
 * without touching the network.
 *
 * It never returns the visitor JWT. The token is a live credential against the
 * upstream; the only thing this needs to tell you is whether one was issued.
 *
 * Required env:
 *   MOVIEBOX_SECRET_BYTES   base64 of the 30-byte secret
 *   MOVIEBOX_CERT_SHA256    APK certificate fingerprint
 *   PROBE_TOKEN             caller gate, sent as x-probe-token
 *
 * Two gates, not one. The gateway's verify_jwt is on (supabase/config.toml),
 * because this endpoint calls visitor-login and must not be reachable without a
 * credential — plan §5 rates that High. PROBE_TOKEN is the second gate: it
 * keeps an authenticated caller from turning the endpoint into a free quota
 * drain or an oracle for "is my secret right".
 *
 * Every successful call mints a real upstream session against the same per-IP
 * limit real users hit (plan §7), so this is meant to be called by hand, a few
 * times, during Phase 0. The token comparison below is a plain string compare,
 * which is adequate for a gate over a random token and is not a boundary being
 * relied on for anything else.
 */

import {
  buildHeaders,
  generateDeviceProfile,
  HOSTS,
  randomSpoofedIp,
  VLOGIN_PATH,
} from "../_shared/moviebox.ts";
import { runConcurrencyMeasurement } from "./measure.ts";

const TIMEOUT_MS = 8000;

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

// Bounds the measurement, which is the only thing here that takes a caller
// supplied number. An unbounded `n` from a query string is a way to make one
// request cost a hundred upstream mints.
function clampInt(raw: string | null, fallback: number, min: number, max: number): number {
  const parsed = Number.parseInt(raw ?? "", 10);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.min(max, Math.max(min, parsed));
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

  // Phase 0's concurrency measurement (plan §5). Opt-in by query string so the
  // gate keeps exactly one default behaviour. Deleted with the probe.
  const params = new URL(req.url).searchParams;
  if (params.get("measure") === "concurrency") {
    return json(
      await runConcurrencyMeasurement({
        n: clampInt(params.get("n"), 10, 1, 50),
        sessions: clampInt(params.get("sessions"), 1, 1, 3),
        keyword: params.get("keyword") || "avatar",
        secret,
        certSha256,
        timeoutMs: TIMEOUT_MS,
      }),
    );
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