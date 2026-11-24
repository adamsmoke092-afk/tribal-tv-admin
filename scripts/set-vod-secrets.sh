#!/data/data/com.termux/files/usr/bin/bash
# Set the VOD function secrets on the hosted project.
#
#   bash scripts/set-vod-secrets.sh            dry run: what would be set
#   bash scripts/set-vod-secrets.sh --apply    apply it
#
# Secrets read from files, never from argv, never echoed:
#   ~/.vod_signing_secret     the upstream's HMAC key, HEX (optional: the
#                             script can extract it from the findings file)
#   ~/.supabase_token         Supabase personal access token (sbp_...)
#   ~/.supabase_db_url        the Supavisor pooler URL, 0600
#
# The signing secret is never printed, never committed, never passed in argv
# and never pasted into a chat. This script prints a SHA-256 FINGERPRINT of it
# so it can be confirmed without being seen, and the value goes to the
# project's function secrets through the Management API.
#
# WHY HEX AND NOT BASE64: the function decodes VOD_SIGNING_SECRET as hex and
# only hex. A 60-character hex string is also valid base64, so a script that
# guessed would decode to the wrong bytes about half the time and the failure
# would appear at the upstream as a 407 -- a signature error, not a format
# error.
#
# The DB URL MUST point at the Supavisor pooler (host ...pooler.supabase.com,
# port 6543), not at a direct connection (db.<ref>:5432). An Edge Function is
# serverless: a direct connection per invocation exhausts the project's
# connection limit within minutes, and the symptom is an intermittent failure
# with no obvious cause. This script refuses a non-pooler URL.

set -euo pipefail
export TMPDIR="${TMPDIR:-$HOME/tmp}"
mkdir -p "$TMPDIR"

# The temporary files hold the secret. They are removed on every exit path,
# including the failure paths, so a crash does not leave a copy of the key
# behind in the temp directory.
tmp_secret="$TMPDIR/vod-secret.hex"
payload="$TMPDIR/vod-secrets.json"
cfg="$TMPDIR/curl-mgmt.cfg"
trap 'rm -f "$tmp_secret" "$payload" "$cfg"' EXIT

PROJECT_REF="${SUPABASE_PROJECT_REF:-jigzoerxsbumpijksveo}"
TOKEN_FILE="$HOME/.supabase_token"
SECRET_FILE="$HOME/.vod_signing_secret"
DB_URL_FILE="$HOME/.supabase_db_url"
FINDINGS_FILE="$HOME/BFF_MOVIEBOX_IMPLEMENTATION.md"

die() { printf 'ABORT: %s\n' "$*" >&2; exit 1; }
step() { printf '\n=== %s\n' "$*"; }

[ -r "$TOKEN_FILE" ] || die "missing $TOKEN_FILE (chmod 600)"

SUPABASE_TOKEN=$(tr -d '\r\n' < "$TOKEN_FILE")
[ -n "$SUPABASE_TOKEN" ] || die "$TOKEN_FILE is empty"
case "$SUPABASE_TOKEN" in
  sbp_*) ;;
  *) die "$TOKEN_FILE does not start with sbp_ -- that is not a personal access token" ;;
esac

case "${1:-}" in
  --apply) APPLY=yes ;;
  "") APPLY=no ;;
  *) die "usage: bash scripts/set-vod-secrets.sh [--apply]" ;;
esac

# --- the signing secret ----------------------------------------------------
#
# Three sources, in order of preference. The dedicated file wins because it is
# the one that can be rotated without touching a document.
SECRET_HEX=""
SECRET_SOURCE=""

if [ -r "$SECRET_FILE" ]; then
  SECRET_HEX=$(tr -d ' \t\r\n' < "$SECRET_FILE" | tr 'A-F' 'a-f')
  SECRET_SOURCE="$SECRET_FILE"
elif [ -r "$FINDINGS_FILE" ]; then
  # The findings document holds the key as a literal byte array. It is read
  # with a pattern, never printed: the extraction writes the hex to a
  # temporary file and nothing echoes it.
  #
  # The `if !` form matters: with `set -e`, a failing command outside a
  # condition aborts the script, so the error message below would never run.
  if ! python3 - "$FINDINGS_FILE" "$tmp_secret" <<'PY'
import re, sys

src, out = sys.argv[1], sys.argv[2]
text = open(src, encoding="utf-8", errors="replace").read()

# A 30-byte key as a list of byte values, or as a hex string, in either
# case. Both shapes appear in documents of this kind.
bytes_list = re.findall(r"\[(?:\s*0x[0-9a-fA-F]{2}\s*,){29}\s*0x[0-9a-fA-F]{2}\s*\]", text)
hexes = re.findall(r"\b[0-9a-fA-F]{60}\b", text)

value = b""
if bytes_list:
    value = bytes(int(b, 16) for b in re.findall(r"0x([0-9a-fA-F]{2})", bytes_list[0]))
elif hexes:
    value = bytes.fromhex(hexes[0])

if not value:
    sys.exit("could not find the 30-byte key in the findings document")

open(out, "w", encoding="utf-8").write(value.hex())
PY
  then
    die "could not extract the signing secret from $FINDINGS_FILE"
  fi
  SECRET_HEX=$(tr -d ' \t\r\n' < "$tmp_secret")
  SECRET_SOURCE="$FINDINGS_FILE"
  rm -f "$tmp_secret"
fi

[ -n "$SECRET_HEX" ] || die "no signing secret found (looked in $SECRET_FILE and $FINDINGS_FILE)"
case "$SECRET_HEX" in
  *[!0-9a-f]*) die "the signing secret is not hex" ;;
esac
[ $(( ${#SECRET_HEX} % 2 )) -eq 0 ] || die "the signing secret has an odd number of hex digits"

# --- the cert fingerprint ---------------------------------------------------
CERT_SHA256=""
if [ -r "$FINDINGS_FILE" ]; then
  CERT_SHA256=$(grep -o -E '\b[0-9a-fA-F]{64}\b' "$FINDINGS_FILE" | head -n 1 || true)
fi
[ -n "$CERT_SHA256" ] || die "could not find the signing-certificate fingerprint in $FINDINGS_FILE"

# --- the pooler URL --------------------------------------------------------
[ -r "$DB_URL_FILE" ] || die "missing $DB_URL_FILE (chmod 600) -- the pooler connection string"
DB_URL=$(tr -d '\r\n' < "$DB_URL_FILE")
[ -n "$DB_URL" ] || die "$DB_URL_FILE is empty"

case "$DB_URL" in
  postgresql://*|postgres://*) ;;
  *) die "$DB_URL_FILE does not contain a postgres:// URL" ;;
esac
case "$DB_URL" in
  *pooler.supabase.com:6543/*) ;;
  *:6543/*) ;;
  *)
    die "$DB_URL_FILE does not point at the Supavisor pooler on port 6543. A direct connection (port 5432) exhausts the project's connection limit under concurrent serverless invocations. Expected: postgresql://postgres.<ref>:<password>@aws-0-<region>.pooler.supabase.com:6543/postgres"
    ;;
esac

# --- the salts --------------------------------------------------------------
#
# Generated once and kept in 0600 files, so the install fingerprint and the
# IP hash are stable across invocations. A salt that changed per invocation
# would make every install look new on every request.
MINT_SALT_FILE="$HOME/.vod_mint_ip_salt"
INSTALL_SALT_FILE="$HOME/.vod_install_salt"

read_or_make_salt() {
  _file="$1"
  if [ -r "$_file" ]; then
    tr -d ' \t\r\n' < "$_file"
    return
  fi
  _salt=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
  ( umask 077; printf '%s' "$_salt" > "$_file" )
  printf '%s' "$_salt"
}

MINT_IP_SALT=$(read_or_make_salt "$MINT_SALT_FILE")
INSTALL_SALT=$(read_or_make_salt "$INSTALL_SALT_FILE")

# --- the fingerprint, so the secret can be confirmed without being seen -----
FINGERPRINT=$(printf '%s' "$SECRET_HEX" | sha256sum | cut -c1-16)

step "what would be set"
printf '   project            %s\n' "$PROJECT_REF"
printf '   secret source      %s\n' "$SECRET_SOURCE"
printf '   VOD_SIGNING_SECRET %s hex chars, sha256[:16] %s\n' "${#SECRET_HEX}" "$FINGERPRINT"
printf '   VOD_CERT_SHA256    %s chars\n' "${#CERT_SHA256}"
printf '   SUPABASE_DB_URL    pooler, port 6543\n'
printf '   MINT_IP_SALT       %s chars (from %s)\n' "${#MINT_IP_SALT}" "$MINT_SALT_FILE"
printf '   INSTALL_SALT       %s chars (from %s)\n' "${#INSTALL_SALT}" "$INSTALL_SALT_FILE"

if [ "$APPLY" != "yes" ]; then
  printf '\nDry run. Nothing was sent. Re-run with --apply.\n'
  exit 0
fi

# --- apply ------------------------------------------------------------------
#
# The values go into a 0600 JSON file and curl reads it with @file, so no
# secret is ever in argv (and therefore never in the process list) and never
# in a shell history.
( umask 077; cat > "$payload" <<JSON
[
  {"name": "VOD_SIGNING_SECRET", "value": "$SECRET_HEX"},
  {"name": "VOD_CERT_SHA256", "value": "$CERT_SHA256"},
  {"name": "SUPABASE_DB_URL", "value": "$DB_URL"},
  {"name": "MINT_IP_SALT", "value": "$MINT_IP_SALT"},
  {"name": "INSTALL_SALT", "value": "$INSTALL_SALT"}
]
JSON
)
chmod 600 "$payload"

( umask 077; printf 'header = "Authorization: Bearer %s"\n' "$SUPABASE_TOKEN" > "$cfg" )
chmod 600 "$cfg"

step "applying"
response=$(curl -sS -w '\n%{http_code}' -X POST \
  -K "$cfg" \
  -H 'Content-Type: application/json' \
  --data "@$payload" \
  "https://api.supabase.com/v1/projects/$PROJECT_REF/secrets")

status=$(printf '%s' "$response" | tail -n 1)
body=$(printf '%s' "$response" | sed '$d')

if [ "$status" != "200" ] && [ "$status" != "201" ]; then
  printf '%s\n' "$body" >&2
  die "setting the secrets failed (HTTP $status)"
fi

printf '   set 5 secrets on %s\n' "$PROJECT_REF"
printf '   VOD_SIGNING_SECRET sha256[:16] %s\n' "$FINGERPRINT"
printf '\nThe function needs a deploy to pick them up:\n'
printf '   bash scripts/deploy-vod-proxy.sh   (or the Deploy job in CI)\n'
