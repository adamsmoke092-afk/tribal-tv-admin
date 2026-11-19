# Phase 0 results — signing port and live handshake

Date: 2026-11-19
Status: **closed.** All five acceptance tests in plan §5 ran and passed against
the live upstream.

## Acceptance test 5 — live handshake

The `probe` Edge Function was deployed from CI and called once:

```json
{
  "ok": true,
  "status": 200,
  "host": "https://api6.aoneroom.com",
  "ms": 798,
  "tokenPresent": true,
  "userId": "2967583590080572472",
  "tried": [
    { "host": "https://api6.aoneroom.com", "status": 200, "ms": 798, "tokenPresent": true }
  ]
}
```

Tests 1–4 ran as `deno test --allow-env`: **19 tests, 0 failed, 0 ignored**,
including the three HMAC signature vectors derived from `client.py` by
`~/gen-signing-vectors.py`. Not skipped — an absent secret would have shown as
an `ignored` count.

**Scope limit on test 5.** The probe returns on the first host that answers, so
`tried` holding one entry means the other six hosts were never contacted.
Failover across the pool is **unverified**; only the primary host is known good.

## Concurrency measurement (plan §5, "optional but valuable")

**Method.** `POST /probe?measure=concurrency` minted one or two visitor
sessions, then fired ten concurrent signed searches at
`/wefeed-mobile-bff/subject-api/search/v2` on those sessions. Nothing retried:
`client.py` treats any non-2xx as "try the next host", which is right for a
client and useless here, because a 429 retried into a 200 is a 429 that was
never observed. Statuses were recorded as given.

Every request is a real upstream call against the same per-IP budget real users
hit (plan §7). This was run twice, by hand, never on a schedule.

### Results

| | `sessions=1`, `n=10` | `sessions=2`, `n=10` |
|---|---|---|
| Statuses | `{"200": 10}` | `{"200": 10}` |
| Responses with data | 10 | 10 |
| Sessions minted | 1 | 2 (`...912311240`, `...5840970768`) |
| Mint latency | 128 ms | 134 ms, 144 ms |
| Search latency min / median / max | 307 / 425 / 526 ms | 287 / 348 / 389 ms |
| Wall clock for all 10 | 529 ms | 390 ms |

The wall clock is barely above the slowest single request, so the ten ran
concurrently rather than being serialised upstream-side.

### What it establishes

1. **Two identities can exist from one egress IP.** Both mints returned 200
   with distinct `userId`s. This was the likeliest way the pool design could
   have been dead on arrival.
2. **Ten concurrent searches on one session are not throttled**, and neither
   are ten across two sessions.
3. **The search endpoint accepts our signature.** Until this run only
   `visitor-login` had been signed against a live host. `search/v2` is a POST
   with a JSON body — the shape where the content-type class of bug lives — and
   it returned data on all ten calls.

### What it does not establish

1. **Per-session versus per-IP is unanswered.** Both runs were clean, so no
   limit appeared to distinguish the two dimensions. The second run was meant
   to separate them; it could not, because the first showed nothing to separate.
2. **The ceiling above ten is unknown.** Ten is far below the concurrency a
   500-session pool (§7) implies, so "no limit" here means "no limit at ten".
3. **`x-forwarded-for` handling is untested as a variable.** Each session
   carried its own spoofed IP. If the upstream keys limits on that header, the
   second run tested two *different claimed* IPs and could not have observed a
   per-IP limit. Within the first run all ten shared one claimed IP plus the
   real egress IP, so the ten-concurrent result holds under either
   interpretation.

### Implication for §7

Nothing here refutes a session pool, and nothing here justifies sizing one for
throughput. The defensible reading is **isolation**: many identities, each used
lightly. Throughput remains an open question to be answered under real load,
not by this measurement.

## Removal

The `probe` function and its deploy job are removed now that Phase 0 is closed,
per plan §5 (lines 829, 1038, 1127). Two separate things had to go, and only one
of them is in git:

- **Source**: `probe/index.ts` and `probe/measure.ts` deleted; the deploy job
  removed from `.github/workflows/deno.yml`. `probe/probe.test.ts` is kept — the
  vectors are the part that carries forward.
- **The deployed function**: deleting source does **not** undeploy anything. The
  function had to be removed from the project separately, or an endpoint capable
  of minting upstream sessions would have stayed live. Plan §5 rates that High.

`PROBE_TOKEN` becomes inert once the function is gone and should be deleted from
both GitHub and the project's function secrets. `MOVIEBOX_SECRET_BYTES` must
stay in GitHub — the parity tests read it.