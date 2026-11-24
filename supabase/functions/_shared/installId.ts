/**
 * The X-Install-Id rule.
 *
 * It lives here rather than in the proxy for one reason: the proxy calls
 * `Deno.serve` at module load, so importing it from a test would start a
 * server. A rule that cannot be imported cannot be tested, and this is a rule
 * worth testing -- it is the gate that stops a malformed request creating a
 * pool row.
 */

/**
 * 32-128 characters of hex or base64url.
 *
 * The client sends the SHA-256 of its ANDROID_ID, which is 64 hex
 * characters, and the server HMACs that again before storing it -- so
 * neither the value on the wire nor the value in the database is the
 * device's identifier.
 *
 * The alphabet covers both shapes: hex is a subset of base64url, and
 * base64url's `-` and `_` are what the range check would otherwise reject.
 */
export function isValidInstallId(value: string | null): value is string {
  if (!value) return false;
  if (value.length < 32 || value.length > 128) return false;
  return /^[A-Za-z0-9_-]+$/.test(value);
}
