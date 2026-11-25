/**
 * A redacted description of a JSON payload's SHAPE -- keys, kinds and short
 * samples, never a whole value.
 *
 * WHY THIS EXISTS. The first live mint failure (2026-11-25) reported
 * `https://api6.aoneroom.com:200` and nothing else, so "the token is inside a
 * wrapper" could not be told apart from "the body was not JSON", "the body was
 * empty", or "the field is named something else". The status code was the only
 * evidence, and it was the one piece of evidence that did not help. A shape
 * line would have named the cause on the first run.
 *
 * It lives here, in `_shared/`, rather than in the capture script that
 * originally grew it, so that the function and the script describe a payload
 * the same way. `scripts/capture-upstream.ts` imports this; nothing here reads
 * the environment or the network, so both can.
 *
 * Everything returned is safe to log: a sample is the first 24 characters of a
 * string, which is enough to recognise a shape and not enough to be a
 * credential.
 */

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

/** How deep to walk, and how many fields to collect before giving up. */
const MAX_DEPTH = 4;
const MAX_FIELDS = 400;

/** The longest string printed in full; longer ones are truncated. */
const SAMPLE_LIMIT = 40;

export interface ShapeField {
  path: string;
  kind: "string" | "number" | "boolean" | "object" | "array" | "null";
  /** For strings: whether it looks like an absolute URL. */
  looksLikeUrl: boolean;
  /** For strings: whether the name suggests expiry. */
  expiryish: boolean;
  /** A short, non-reversible sample: length and the first characters. */
  sample: string;
}

/**
 * Every field in the payload, to MAX_DEPTH, in document order.
 *
 * Arrays are reported once as `path[]` and then their first element is walked,
 * because a 200-item result list has one shape, not two hundred.
 */
export function describeShape(
  value: unknown,
  path = "",
  out: ShapeField[] = [],
  depth = 0,
): ShapeField[] {
  if (depth > MAX_DEPTH || out.length > MAX_FIELDS) return out;

  if (Array.isArray(value)) {
    out.push({
      path: `${path}[]`,
      kind: "array",
      looksLikeUrl: false,
      expiryish: false,
      sample: `${value.length} items`,
    });
    if (value.length > 0) describeShape(value[0], `${path}[0]`, out, depth + 1);
    return out;
  }

  if (value !== null && typeof value === "object") {
    for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
      describeShape(child, path ? `${path}.${key}` : key, out, depth + 1);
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

  // Enough to recognise the shape, not enough to be a credential. A token's
  // first eight characters are not a credential.
  const sample = asString.length > SAMPLE_LIMIT
    ? `${asString.slice(0, 24)}... (${asString.length} chars)`
    : asString;

  out.push({ path, kind, looksLikeUrl, expiryish, sample });
  return out;
}

/**
 * One line naming the top-level keys and the first level inside each object.
 *
 * This is the version that goes into an error message, so it is deliberately
 * terse and never prints a scalar's value -- only its type. A visitor-login
 * body reads back as:
 *
 *   keys: code:number, message:string, data:object{token,uid}
 *
 * which is exactly the line that would have ended this morning's guessing.
 */
export function shapeSummary(payload: unknown, limit = 12): string {
  if (payload === null) return "body: null";
  if (Array.isArray(payload)) return `body: array(${payload.length})`;
  if (typeof payload !== "object") {
    return typeof payload === "string"
      ? `body: string(${payload.length} chars)`
      : `body: ${typeof payload}`;
  }

  const body = payload as Record<string, unknown>;
  const keys = Object.keys(body);
  const parts = keys.slice(0, limit).map((key) => {
    const value = body[key];
    if (value === null) return `${key}:null`;
    if (Array.isArray(value)) return `${key}:array(${value.length})`;
    if (typeof value === "object") {
      const inner = Object.keys(value as Record<string, unknown>).slice(0, limit);
      return `${key}:object{${inner.join(",")}}`;
    }
    return `${key}:${typeof value}`;
  });

  return `keys: ${parts.join(", ")}${keys.length > limit ? ",..." : ""}`;
}
