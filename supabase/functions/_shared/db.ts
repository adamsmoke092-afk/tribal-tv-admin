/**
 * Postgres access for the VOD functions.
 *
 * Why a raw Postgres client rather than PostgREST: the session pool's claim
 * step needs a transaction that holds `pg_advisory_xact_lock` across a count,
 * two evictions and a write. PostgREST cannot express that -- every call is
 * its own transaction -- so the lock would be released between the count and
 * the write, and N concurrent cold starts could all pass the bound.
 *
 * Why the POOLER and not a direct connection: an Edge Function is serverless.
 * Every invocation is its own process, and Postgres has a hard connection limit
 * (a few hundred on the hosted plan). A direct connection at 5432 means one
 * backend connection per concurrent invocation, and the limit is reached in
 * minutes. The Supavisor pooler at 6543 multiplexes many client connections
 * onto few backend connections, which is what serverless needs.
 *
 * Transaction mode (port 6543) is safe for the advisory lock, and the reason
 * is worth stating precisely: transaction mode guarantees that every statement
 * in ONE transaction runs on ONE backend connection. The lock is acquired,
 * used and released inside that transaction, with no network call inside it --
 * the upstream mint happens AFTER the transaction commits. A lock that is
 * acquired on one backend connection and released on another would be two
 * different locks, but transaction mode makes that impossible.
 *
 * `prepare: false` is mandatory, not a preference. Named prepared statements
 * are not supported by the transaction-mode pooler, and postgres.js enables
 * them by default; leaving them on produces "prepared statement does not
 * exist" errors that look like a schema problem.
 */

import postgres from "npm:postgres@3.4.5";

export type Sql = ReturnType<typeof postgres>;

let client: Sql | null = null;

/**
 * Refuse a connection string that is not the transaction-mode pooler.
 *
 * The failure this prevents is not hypothetical: a direct 5432 connection
 * works fine in a single request and then exhausts the project's connection
 * limit under concurrent load, which presents as the function failing
 * intermittently with no obvious cause. The check is here rather than only in
 * the setup script because the script is run once and the function is run
 * forever.
 */
export function assertPoolerUrl(url: string): void {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error("VOD_DB_URL is not a valid URL");
  }

  const host = parsed.hostname;
  const port = parsed.port || "5432";

  if (port !== "6543" || !host.includes("pooler.supabase.com")) {
    throw new Error(
      `VOD_DB_URL must point at the Supavisor transaction pooler ` +
        `(host ...pooler.supabase.com, port 6543), but it points at ${host}:${port}. ` +
        `A direct connection at 5432 exhausts the project's connection limit ` +
        `under concurrent serverless invocations.`,
    );
  }
}

/**
 * The shared client for one invocation.
 *
 * `max: 1` because a serverless invocation is short-lived and the pooler is
 * the thing that does the pooling: opening several connections per invocation
 * would defeat it. The lock and the timeouts are per connection, and
 * transaction mode gives each transaction a whole backend connection for its
 * duration, so the lock is never shared across connections by accident.
 */
export function db(): Sql {
  if (client) return client;

  // NOT "SUPABASE_DB_URL": Supabase reserves the SUPABASE_ prefix for its own
  // secrets, and the API refuses to set a secret whose name starts with it
  // ("Secret name must not start with the SUPABASE_ prefix"). The name carries
  // the VOD_ prefix like the rest of this function's secrets.
  const url = Deno.env.get("VOD_DB_URL");
  if (!url) {
    throw new Error("VOD_DB_URL is not set");
  }
  assertPoolerUrl(url);

  client = postgres(url, {
    max: 1,
    // Named prepared statements do not survive transaction-mode pooling.
    prepare: false,
    ssl: "require",
    connect_timeout: 10,
    idle_timeout: 5,
    connection: {
      // A stuck transaction holding the advisory lock would block every other
      // claim in the system, so both timers are bounded. The claim holds the
      // lock for a few statements; 10s is far above that and far below "the
      // pool is wedged until someone notices".
      statement_timeout: 15_000,
      lock_timeout: 10_000,
    },
  });

  return client;
}
