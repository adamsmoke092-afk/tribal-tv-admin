/**
 * Phase 0.5 A5 gate: does a function see a principal?
 *
 * Phase 0.5 asks whether a real device can get a Supabase JWT by both routes
 * and whether the backend can tell who it is. This is the second half of that
 * question, and the only part of it that lives in a function. If this cannot
 * name the caller, the session pool in §7 has no key to hang sessions on.
 *
 * Deliberately a passthrough to GoTrue rather than a local JWT decode. Local
 * verification against the project JWKS is one fewer round trip, but a deleted
 * user's token stays valid until `exp` — up to an hour — which makes "did the
 * principal survive?" (A6) answerable with a token that no longer maps to an
 * account. GET /auth/v1/user is authoritative and immediate.
 *
 * Disposable. Deleted when Phase 0.5 closes, along with the spike screen.
 *
 * Required env: none to set by hand — SUPABASE_URL and a publishable key are
 * injected into every function by the platform. The key lookup is defensive
 * because the injected name differs between legacy and new API keys.
 */

const TIMEOUT_MS = 5000;

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function apiKeyFromEnv(): string | undefined {
  return Deno.env.get("SUPABASE_ANON_KEY") ??
    Deno.env.get("SUPABASE_PUBLISHABLE_KEY") ??
    undefined;
}

Deno.serve(async (req) => {
  if (req.method !== "POST") {
    return json({ ok: false, error: "POST only" }, 405);
  }

  const header = req.headers.get("authorization") ?? "";
  if (!header.toLowerCase().startsWith("bearer ")) {
    return json({ ok: false, error: "missing bearer token" }, 401);
  }

  const token = header.slice("bearer ".length).trim();
  if (!token) {
    return json({ ok: false, error: "empty bearer token" }, 401);
  }

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  if (!supabaseUrl) {
    return json({ ok: false, error: "SUPABASE_URL is not set" }, 500);
  }

  const controller = new AbortController();
  const timer = setTimeout(
    () => controller.abort(new Error(`timeout after ${TIMEOUT_MS}ms`)),
    TIMEOUT_MS,
  );

  try {
    const headers: Record<string, string> = { Authorization: `Bearer ${token}` };
    const apiKey = apiKeyFromEnv();
    if (apiKey) headers.apikey = apiKey;

    const response = await fetch(`${supabaseUrl}/auth/v1/user`, {
      headers,
      signal: controller.signal,
    });

    if (!response.ok) {
      // 401/403 here is the answer, not a fault: the token is not a live user
      // session. Reported as 401 so the caller sees one meaning.
      return json(
        { ok: false, error: "token rejected", upstreamStatus: response.status },
        401,
      );
    }

    const user = await response.json();

    return json({
      ok: true,
      uid: user?.id ?? null,
      email: user?.email ?? null,
      // 'google' | 'email' | null — this is what distinguishes A1 from A3
      // without trusting anything the caller claims.
      provider: user?.app_metadata?.provider ?? null,
      emailConfirmedAt: user?.email_confirmed_at ?? null,
      isAnonymous: user?.is_anonymous ?? null,
    });
  } catch (e) {
    return json({ ok: false, error: String(e) }, 502);
  } finally {
    clearTimeout(timer);
  }
});