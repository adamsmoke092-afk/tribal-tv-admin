/**
 * Phase 0's concurrency measurement (plan §5, "Optional but valuable
 * measurement in Phase 0"). Temporary: deleted with the probe.
 *
 * The question is architectural. Every request egresses from the same Supabase
 * IPs however many sessions the pool holds, so if the upstream limits by IP the
 * pool cannot buy throughput — it can only isolate identities. If it limits by
 * session, the pool is a throughput mechanism and §7's sizing changes.
 *
 * One run cannot separate those cases. Two can:
 *
 *   sessions=1, n=10   a limit shows up as 429s on a single token
 *   sessions=2, n=10   the same count split across two tokens stays clean
 *                      (per-session limit) or 429s anyway (per-IP, or tight
 *                      enough that rotation does not help)
 *
 * Nothing here retries, and that is deliberate: client.py swallows every
 * non-2xx and moves to the next host, which is correct for a client and fatal
 * for a measurement. A 429 that gets retried into a 200 is a 429 we learn
 * nothing about. These requests record the status they were given, on the host
 * the session was minted against.
 *
 * Cost caution: every request here is a real upstream request against the same
 * per-IP budget real users hit (plan §7). Run it a handful of times, not on a
 * schedule, and keep `n` small.
 */

import {
  buildHeaders,
  compactJson,
  type DeviceProfile,
  generateDeviceProfile,
  HOSTS,
  randomSpoofedIp,
  SEARCH_PATH,
  VLOGIN_PATH,
} from "../_shared/moviebox.ts";

const DEFAULT_TIMEOUT_MS = 8000;

export interface MeasurementOptions {
  n: number;
  sessions: number;
  keyword: string;
  secret: Uint8Array;
  certSha256: string;
  timeoutMs?: number;
}

interface Session {
  host: string;
  token: string;
  userId: string | null;
  // One profile and one spoofed IP per session, matching client.py: a device
  // whose profile changes between requests is less plausible, not more.
  profile: DeviceProfile;
  spoofedIp: string;
  mintMs: number;
}

interface Attempt {
  status: number;
  ms: number;
  body: string;
}

type MintOutcome =
  | { ok: true; session: Session }
  | { ok: false; tries: Array<{ host: string; status: number; ms: number }> };

async function postWithTimeout(
  url: string,
  body: string,
  headers: Record<string, string>,
  timeoutMs: number,
): Promise<Attempt> {
  const controller = new AbortController();
  const timer = setTimeout(
    () => controller.abort(new Error(`timeout after ${timeoutMs}ms`)),
    timeoutMs,
  );
  const started = performance.now();
  try {
    const response = await fetch(url, {
      method: "POST",
      headers,
      body,
      signal: controller.signal,
    });
    return {
      status: response.status,
      ms: Math.round(performance.now() - started),
      body: await response.text(),
    };
  } catch (e) {
    return {
      status: 0,
      ms: Math.round(performance.now() - started),
      body: String(e),
    };
  } finally {
    clearTimeout(timer);
  }
}

async function mintSession(
  secret: Uint8Array,
  certSha256: string,
  timeoutMs: number,
): Promise<MintOutcome> {
  const profile = generateDeviceProfile();
  const spoofedIp = randomSpoofedIp();
  const body = "{}";
  const tries: Array<{ host: string; status: number; ms: number }> = [];

  for (const host of HOSTS) {
    const url = `${host}${VLOGIN_PATH}`;
    const tsMs = Date.now();
    const attempt = await postWithTimeout(
      url,
      body,
      buildHeaders({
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
      timeoutMs,
    );

    tries.push({ host, status: attempt.status, ms: attempt.ms });
    if (attempt.status !== 200) continue;

    try {
      const payload = JSON.parse(attempt.body);
      const data = payload?.data ?? payload;
      const token = data?.token;
      if (typeof token === "string" && token.length > 0) {
        return {
          ok: true,
          session: {
            host,
            token,
            userId: data?.uid ?? data?.userId ?? null,
            profile,
            spoofedIp,
            mintMs: attempt.ms,
          },
        };
      }
    } catch {
      // A non-JSON 200 is not a token; try the next host.
    }
  }

  return { ok: false, tries };
}

export async function runConcurrencyMeasurement(opts: MeasurementOptions) {
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;

  const minted: Session[] = [];
  const mintTries: Array<Array<{ host: string; status: number; ms: number }>> = [];

  // Sequential, not parallel: the second mint is exactly the "can one IP hold
  // two identities" question, and racing them would muddy which failed.
  for (let i = 0; i < opts.sessions; i++) {
    const outcome = await mintSession(opts.secret, opts.certSha256, timeoutMs);
    if (!outcome.ok) {
      return {
        ok: false,
        measurement: "concurrency",
        error: `session ${i + 1} of ${opts.sessions} could not be minted`,
        sessionsMinted: minted.length,
        mintTries,
        failedMintTries: outcome.tries,
      };
    }
    minted.push(outcome.session);
    mintTries.push([{ host: outcome.session.host, status: 200, ms: outcome.session.mintMs }]);
  }

  // Compact, matching json.dumps(separators=(",", ":")) in client.py. The same
  // string is both signed and sent.
  const body = compactJson({
    keyword: opts.keyword,
    page: 1,
    perPage: 15,
    subjectType: 0,
  });

  const startedAll = performance.now();
  const attempts = await Promise.all(
    Array.from({ length: opts.n }, (_, i) => {
      const session = minted[i % minted.length];
      const url = `${session.host}${SEARCH_PATH}`;
      const tsMs = Date.now();
      return postWithTimeout(
        url,
        body,
        buildHeaders({
          method: "POST",
          url,
          body,
          tsMs,
          secret: opts.secret,
          certSha256: opts.certSha256,
          profile: session.profile,
          spoofedIp: session.spoofedIp,
          rand: Math.floor(Math.random() * 1000),
          token: session.token,
        }),
        timeoutMs,
      );
    }),
  );
  const wallMs = Math.round(performance.now() - startedAll);

  const statuses: Record<string, number> = {};
  for (const attempt of attempts) {
    const key = String(attempt.status);
    statuses[key] = (statuses[key] ?? 0) + 1;
  }

  const latencies = attempts.map((a) => a.ms).sort((x, y) => x - y);
  const mid = Math.floor(latencies.length / 2);

  let responseWithData = 0;
  for (const attempt of attempts) {
    if (attempt.status !== 200) continue;
    try {
      const payload = JSON.parse(attempt.body);
      if ((payload?.data ?? payload) != null) responseWithData++;
    } catch {
      // Counted as a 200 with no usable payload.
    }
  }

  return {
    ok: true,
    measurement: "concurrency",
    n: opts.n,
    sessions: opts.sessions,
    keyword: opts.keyword,
    sessionsMinted: minted.map((s) => ({
      host: s.host,
      userId: s.userId,
      mintMs: s.mintMs,
    })),
    mintTries,
    statuses,
    responseWithData,
    latencyMs: {
      min: latencies[0] ?? null,
      median: latencies[mid] ?? null,
      max: latencies[latencies.length - 1] ?? null,
    },
    wallMs,
    // First few non-200 bodies, truncated. A 429 usually says what it counted.
    non200Samples: attempts
      .filter((a) => a.status !== 200)
      .slice(0, 3)
      .map((a) => ({ status: a.status, ms: a.ms, sample: a.body.slice(0, 240) })),
  };
}