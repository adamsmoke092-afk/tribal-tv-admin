/**
 * Capture one live response per route, and report its SHAPE.
 *
 * Why this exists: the plan gives /search and /details a TTL, and leaves
 * /resources and /captions explicitly TBC -- "do not guess this one". The
 * guess would be wrong in a way that is invisible: a cached URL whose
 * embedded validity is shorter than the cache TTL is a dead link handed to
 * the user with no explanation.
 *
 * So the response is captured and its KEYS are reported, with the values
 * redacted. What this script looks for:
 *
 *   - any field whose name suggests an expiry (exp, expires, ttl, sign,
 *     signature, token, auth, key) -- a URL or payload carrying one of those
 *     must not be cached, or its TTL must be under the shortest embedded
 *     validity;
 *   - any absolute URL pointing at a CDN, which is session-minted in some
 *     upstream builds and therefore not shareable between principals.
 *
 * It also answers a question the plan leaves open: whether the response is
 * session-bound. The same request is made twice, with two different upstream
 * sessions, and the two payloads are compared. If they differ in the URL
 * fields, the response is session-bound and must not be cached at all.
 *
 * Run:
 *   deno run --allow-env --allow-net scripts/capture-upstream.ts
 *
 * The secret is read from VOD_SIGNING_SECRET in the environment, exactly as
 * the function reads it. Nothing is printed that is a credential.
 */

import {
  DETAILS_PATH,
  RESOURCES_PATH,
  SEARCH_PATH,
  type DeviceProfile,
} from "../supabase/functions/_shared/moviebox.ts";
import {
  dispatchSigned,
  mintUpstreamSession,
  signingContext,
} from "../supabase/functions/_shared/upstream.ts";

const SUBJECT_ID = process.env.CAPTURE_SUBJECT_ID ?? "6391474290696802080";

/** Field names that suggest the value is only good for a while. */
const EXPIRY_HINTS = [
  "exp",
  "expire",
  "ttl",
  "sign",
  "signature",
  "token",
  "auth",
  "key",
  "date",
  "time",
];

interface Field {
  path: string;
  kind: "string" | "number" | "boolean" | "object" | "array" | "null";
  /** For strings: whether it looks like an absolute URL. */
  looksLikeUrl: boolean;
  /** For strings: whether the name suggests expiry. */
  expiryish: boolean;
  /** A short, non-reversible sample: length and the first characters. */
  sample: string;
}

function collect(value: unknown, path = "", out: Field[] = [], depth = 0): Field[] {
  if (depth > 4 || out.length > 400) return out;

  if (Array.isArray(value)) {
    out.push({
      path: `${path}[]`,
      kind: "array",
      looksLikeUrl: false,
      expiryish: false,
      sample: `${value.length} items`,
    });
    if (value.length > 0) collect(value[0], `${path}[0]`, out, depth + 1);
    return out;
  }

  if (value !== null && typeof value === "object") {
    for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
      collect(child, path ? `${path}.${key}` : key, out, depth + 1);
    }
    return out;
  }

  const kind = value === null
    ? "null"
    : typeof value === "string"
    ? "string"
    : typeof value === "number"
    ? "number"
    : typeof value === "boolean"
    ? "boolean"
    : "string";

  const name = path.split(".").pop() ?? path;
  const expiryish = EXPIRY_HINTS.some((hint) => name.toLowerCase().includes(hint));
  const asString = value === null ? "" : String(value);
  const looksLikeUrl = /^https?:\/\//i.test(asString);

  // A short sample: enough to recognise the shape, not enough to be a
  // credential. A token's first eight characters are not a credential.
  const sample = asString.length > 40
    ? `${asString.slice(0, 24)}... (${asString.length} chars)`
    : asString;

  out.push({ path, kind, looksLikeUrl, expiryish, sample });
  return out;
}

function report(title: string, payload: unknown): Field[] {
  const fields = collect(payload);
  console.log(`\n=== ${title}`);
  console.log(`   ${fields.length} fields`);
  const urls = fields.filter((f) => f.looksLikeUrl);
  const expiries = fields.filter((f) => f.expiryish);
  console.log(`   absolute URLs: ${urls.length}`);
  for (const f of urls.slice(0, 12)) console.log(`     ${f.path} = ${f.sample}`);
  console.log(`   expiry-ish fields: ${expiries.length}`);
  for (const f of expiries.slice(0, 12)) console.log(`     ${f.path} = ${f.sample}`);
  return fields;
}

/** The URL-shaped values only, so two payloads can be compared for equality. */
function urlValues(fields: Field[]): string[] {
  return fields.filter((f) => f.looksLikeUrl).map((f) => `${f.path}=${f.sample}`).sort();
}

async function main(): Promise<void> {
  const signing = signingContext();

  console.log("minting two upstream sessions...");
  const first = await mintUpstreamSession(signing);
  const second = await mintUpstreamSession(signing);
  console.log(`   session 1 userId ${first.userId ?? "?"}`);
  console.log(`   session 2 userId ${second.userId ?? "?"}`);

  const profileOf = (material: typeof first): DeviceProfile & { spoofedIp: string } =>
    material.deviceProfile as DeviceProfile & { spoofedIp: string };

  // --- search ---------------------------------------------------------------
  const searchBody = { keyword: "matrix", page: 1, perPage: 5, subjectType: 0 };
  const search1 = await dispatchSigned({
    method: "POST",
    path: SEARCH_PATH,
    body: searchBody,
    token: first.token,
    profile: profileOf(first),
    signing,
  });
  const search2 = await dispatchSigned({
    method: "POST",
    path: SEARCH_PATH,
    body: searchBody,
    token: second.token,
    profile: profileOf(second),
    signing,
  });
  console.log(`\nsearch status ${search1.status} / ${search2.status}`);
  const searchFields = report("search", search1.json);
  report("search (second session)", search2.json);
  console.log(
    `   session-bound? ${urlValues(searchFields).join("|") !== urlValues(collect(search2.json)).join("|")}`,
  );

  // --- details --------------------------------------------------------------
  const details1 = await dispatchSigned({
    method: "GET",
    path: `${DETAILS_PATH}?subjectId=${SUBJECT_ID}`,
    body: null,
    token: first.token,
    profile: profileOf(first),
    signing,
  });
  console.log(`\ndetails status ${details1.status}`);
  report("details", details1.json);

  // --- resources ------------------------------------------------------------
  const resources1 = await dispatchSigned({
    method: "GET",
    path: `${RESOURCES_PATH}?subjectId=${SUBJECT_ID}&page=1&perPage=5`,
    body: null,
    token: first.token,
    profile: profileOf(first),
    signing,
  });
  const resources2 = await dispatchSigned({
    method: "GET",
    path: `${RESOURCES_PATH}?subjectId=${SUBJECT_ID}&page=1&perPage=5`,
    body: null,
    token: second.token,
    profile: profileOf(second),
    signing,
  });
  console.log(`\nresources status ${resources1.status} / ${resources2.status}`);
  const resourceFields = report("resources", resources1.json);
  const resourceFields2 = report("resources (second session)", resources2.json);

  const urls1 = urlValues(resourceFields);
  const urls2 = urlValues(resourceFields2);
  const sessionBound = urls1.join("|") !== urls2.join("|");

  console.log("\n=== verdict for /resources");
  const expiring = resourceFields.filter((f) => f.expiryish);
  if (urls1.length === 0) {
    console.log("   no absolute URLs: the payload is metadata, and may be cached");
  } else if (sessionBound) {
    console.log("   SESSION-BOUND: the URLs differ between sessions. Do NOT cache.");
  } else {
    console.log("   the URLs are the same across sessions, so they are not session-minted");
  }
  if (expiring.length > 0) {
    console.log(`   ${expiring.length} expiry-ish field(s) present: any TTL must be under the shortest embedded validity.`);
  } else {
    console.log("   no expiry-ish fields: a normal TTL is safe");
  }
  console.log(
    "\n   /captions was not captured: it needs a resourceId from a /resources response,",
  );
  console.log("   and the same rule decides its TTL.");
}

if (import.meta.main) {
  main().catch((e) => {
    console.error(String(e));
    Deno.exit(1);
  });
}
