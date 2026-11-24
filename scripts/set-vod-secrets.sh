#!/data/data/com.termux/files/usr/bin/bash
# Set the VOD function secrets on the hosted project.
#
#   bash scripts/set-vod-secrets.sh            dry run: what would be set
#   bash scripts/set-vod-secrets.sh --apply    apply it
#
# Secrets read from files, never from argv, never echoed:
#   ~/.supabase_token         Supabase personal access token (sbp_...)
#   ~/BFF_MOVIEBOX_IMPLEMENTATION.md
#                             the findings document: the upstream's HMAC key
#                             and its signing-certificate fingerprint
#   ~/.vod_signing_secret     optional, and takes precedence over the document
#   ~/.supabase_db_url        optional; the pooler URL is derived from the
#                             Management API when this file is absent
#
# YOU SUPPLY NOTHING. The key and the fingerprint come out of the findings
# document, the pooler URL comes out of the Management API, and the two salts
# are generated here and kept in 0600 files.
#
# The signing secret is never printed, never committed, never passed in argv
# and never pasted into a chat. This script prints a SHA-256 FINGERPRINT of it
# so it can be confirmed without being seen, and the value goes to the
# project's function secrets through the Management API.
#
# AND IT IS PROVEN BEFORE IT IS SENT: the extracted key must reproduce the
# parity test's known signature, and the extracted fingerprint must be the one
# the signing port was proven against. "It looked like a key" is not "it is the
# key", and a document is full of things that look like keys.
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
pooler_json="$TMPDIR/pooler.json"
project_json="$TMPDIR/project.json"
trap 'rm -f "$tmp_secret" "$payload" "$cfg" "$pooler_json" "$project_json"' EXIT

PROJECT_REF="${SUPABASE_PROJECT_REF:-jigzoerxsbumpijksveo}"
TOKEN_FILE="$HOME/.supabase_token"
SECRET_FILE="$HOME/.vod_signing_secret"
DB_URL_FILE="$HOME/.supabase_db_url"
DB_PASSWORD_FILE="$HOME/.supabase_db_password"
TOKEN_DB_FILE="$HOME/.supabase_token_db"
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

# The Management API credential goes into a 0600 config file, so the token is
# never in argv (and therefore never in the process list) and never in a shell
# history. It is needed twice: to read the project's pooler details, and to
# set the secrets.
( umask 077; printf 'header = "Authorization: Bearer %s"\n' "$SUPABASE_TOKEN" > "$cfg" )
chmod 600 "$cfg"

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
  # The `|| extract_ok=0` form matters, twice over. With `set -e`, a failing
  # command outside a condition aborts the script, so an `if ! cmd` would have
  # to be used -- and `if ! cmd <<'EOF' ... EOF` followed by `then` is the one
  # shape where the heredoc terminator and the `then` can be read ambiguously.
  # Putting the `||` on the heredoc's opening line leaves no doubt.
  extract_ok=1
  python3 - "$FINDINGS_FILE" "$tmp_secret" <<'PY' || extract_ok=0
import re, sys

src, out = sys.argv[1], sys.argv[2]
text = open(src, encoding="utf-8", errors="replace").read()

# A 30-byte key as a list of byte values, or as a hex string, in either
# case. All three shapes appear in documents of this kind.
bytes_list = re.findall(r"\[(?:\s*0x[0-9a-fA-F]{2}\s*,){29}\s*0x[0-9a-fA-F]{2}\s*\]", text)
decimal_list = re.findall(r"\[(?:\s*\d{1,3}\s*,){29}\s*\d{1,3}\s*\]", text)
hexes = re.findall(r"\b[0-9a-fA-F]{60}\b", text)

value = b""
if bytes_list:
    value = bytes(int(b, 16) for b in re.findall(r"0x([0-9a-fA-F]{2})", bytes_list[0]))
elif decimal_list:
    value = bytes(int(b) for b in re.findall(r"\d{1,3}", decimal_list[0]))
elif hexes:
    value = bytes.fromhex(hexes[0])

if not value:
    sys.exit("could not find the 30-byte key in the findings document")

open(out, "w", encoding="utf-8").write(value.hex())
PY
  [ "$extract_ok" = "1" ] ||
    die "could not extract the signing secret from $FINDINGS_FILE"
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

# --- PROOF that the extracted bytes are the signing key ---------------------
#
# "It looked like a 30-byte key" is not "it is the key". The findings document
# is a document: it may hold other hex, other byte arrays, and more than one
# fingerprint. So both values are checked against things that are already
# proven:
#
#   1. The key must reproduce the parity test's known signature over its known
#      canonical string. That is a proof that these bytes are THE signing key
#      and not some other 30 bytes that happened to be nearby.
#   2. The certificate fingerprint must equal the one the signing port was
#      proven against, which is a literal in the parity test.
#
# Neither check prints the key, neither needs the network, and a failure here
# is a good failure: it happens BEFORE the secret reaches the project.
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PROBE_TEST="$REPO_ROOT/supabase/functions/probe/probe.test.ts"

[ -r "$PROBE_TEST" ] || die "missing $PROBE_TEST -- it holds the parity vectors this check needs"

verify_ok=1
python3 - "$SECRET_HEX" "$CERT_SHA256" "$PROBE_TEST" <<'PY' || verify_ok=0
import base64, hashlib, hmac, re, sys

secret_hex, cert, probe_path = sys.argv[1], sys.argv[2], sys.argv[3]

text = open(probe_path, encoding="utf-8").read()

# The canonical string and the signature the reference implementation
# produced for it. Both are read from the test file rather than written here,
# so the check cannot drift from the vectors it is checking against.
canon = re.search(r'canonical_post:\s*"((?:[^"\\]|\\.)*)"', text, re.S)
sig = re.search(r'signature_post:\s*"[^|]*\|[^|]*\|([^"]+)"', text)
cert_lit = re.search(r'CERT_SHA256\s*=\s*"([0-9a-fA-F]{64})"', text)

if not (canon and sig and cert_lit):
    sys.exit("could not read the parity vectors out of the test file")

canonical = canon.group(1).encode().decode("unicode_escape")
expected = sig.group(1)

key = bytes.fromhex(secret_hex)
produced = base64.b64encode(
    hmac.new(key, canonical.encode(), hashlib.md5).digest()
).decode()

if produced != expected:
    sys.exit(
        "the extracted bytes do not produce the known signature -- they are not "
        "the signing key (or the key has been rotated)"
    )

if cert_lit.group(1).lower() != cert.lower():
    sys.exit(
        "the extracted certificate fingerprint is not the one the signing port "
        "was proven against"
    )
PY
  [ "$verify_ok" = "1" ] ||
    die "the extracted secret did not verify against the parity vectors. Nothing was sent."

# --- the pooler URL --------------------------------------------------------
#
# Two sources, and the first is preferred because it needs nothing from you:
#
#   1. The Management API's pooler endpoint, with the PAT this script already
#      has: GET /v1/projects/{ref}/pooler answers with the pooler host, the
#      project's database password and the database name. The URL is assembled
#      from those, so no region has to be read off the dashboard and no
#      password has to be typed into a file.
#   2. ~/.supabase_db_url, for when the API cannot answer.
#   3. ~/.supabase_token_db, if it happens to hold a connection string rather
#      than a token.
#
# EITHER WAY the result must be the transaction pooler on 6543. A direct
# connection at 5432 works in one request and then exhausts the project's
# connection limit under concurrent serverless invocations, which presents as
# an intermittent failure with no obvious cause.
DB_URL=""
DB_SOURCE=""

if [ -r "$DB_URL_FILE" ]; then
  DB_URL=$(tr -d '\r\n' < "$DB_URL_FILE")
  DB_SOURCE="$DB_URL_FILE"
elif [ -r "$TOKEN_DB_FILE" ] &&
  [ "$(head -c 11 "$TOKEN_DB_FILE" 2>/dev/null || true)" = "postgresql:" ]; then
  # Some setups keep the connection string in the database-token file. It is
  # used only if it really IS a postgres URL, because a PAT in that file must
  # not be mistaken for one.
  DB_URL=$(tr -d '\r\n' < "$TOKEN_DB_FILE")
  DB_SOURCE="$TOKEN_DB_FILE"
else
  # Where the pooler details come from, in order:
  #
  #   1. GET /v1/projects/{ref}/pooler answers with the pooler host and the
  #      database password. It is the best source -- but a PAT without the
  #      scope for it gets a 404, not a 403, so it cannot be the only way.
  #   2. GET /v1/projects/{ref} answers with the REGION, which is what the
  #      pooler host is built from (aws-0-<region>.pooler.supabase.com). Its
  #      password field may be masked as "********", in which case it is not a
  #      password and must not be used as one.
  #   3. ~/.supabase_token_db, when it holds a password rather than a token.
  #
  # The retry matters: a phone loses DNS and Wi-Fi often enough that failing
  # on the first attempt would make this script look broken when it is fine.
  # And the status is captured WITHOUT the `|| echo "000"` that used to be
  # here, because that appended a second 000 to curl's own 000 and produced the
  # nonsense code "000000".
  api_get() {
    _out="$1"; _path="$2"
    _code=$(curl -sS -o "$_out" -w '%{http_code}' \
      --retry 3 --retry-delay 2 --retry-connrefused \
      --connect-timeout 15 --max-time 60 \
      -K "$cfg" \
      "https://api.supabase.com$_path" 2>/dev/null) || _code=""
    [ -n "$_code" ] || _code="000"
    printf '%s' "$_code"
  }

  pooler_code=$(api_get "$pooler_json" "/v1/projects/$PROJECT_REF/pooler")
  project_code=$(api_get "$project_json" "/v1/projects/$PROJECT_REF")

  if [ "$pooler_code" = "000" ] && [ "$project_code" = "000" ]; then
    die "could not reach api.supabase.com at all. The device may have no network, or the host may be blocked. Write the pooler URL to $DB_URL_FILE (chmod 600) instead:
  postgresql://postgres.<ref>:<password>@aws-0-<region>.pooler.supabase.com:6543/postgres"
  fi

  if [ "$pooler_code" = "200" ]; then
    DB_URL=$(python3 - "$pooler_json" "$PROJECT_REF" <<'PY'
import json, sys

path, ref = sys.argv[1], sys.argv[2]
d = json.load(open(path, encoding="utf-8"))

host = d.get("pooler_host") or ""
password = d.get("db_password") or ""
name = d.get("db_name") or "postgres"

if not host or not password:
    sys.exit("the pooler endpoint did not answer with a host and a password")

# The TRANSACTION pooler (6543) wants the username in the
# postgres.<project-ref> form, and the transaction mode is the one that binds
# a whole transaction to one backend connection -- which is what makes the
# advisory lock behave.
print("postgresql://postgres.%s:%s@%s:6543/%s" % (ref, password, host, name))
PY
    ) && DB_SOURCE="the Management API's pooler endpoint" || DB_URL=""
  fi

  # The project object: the region is the part that is always readable.
  if [ -z "$DB_URL" ] && [ "$project_code" = "200" ]; then
    REGION=$(python3 -c '
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
print(d.get("region") or "")
' "$project_json")
    PROJECT_PASSWORD=$(python3 -c '
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
pw = d.get("database_password") or ""
# The API masks the password as "********" for a token that may not read it.
# A masked value is NOT a password and must never be used as one.
print("" if set(pw) <= {"*"} else pw)
' "$project_json")

    DB_PASSWORD="$PROJECT_PASSWORD"
    DB_PASSWORD_SOURCE="the project object"

    # The dashboard's "DB password" field, on its own. The whole URI is one
    # field to copy too, but the password is the one that is always visible,
    # and the region above is what the host is built from.
    if [ -z "$DB_PASSWORD" ] && [ -r "$DB_PASSWORD_FILE" ]; then
      DB_PASSWORD=$(tr -d '\r\n' < "$DB_PASSWORD_FILE")
      # Not `[ -n … ] && …`: under `set -e` a failing test at the end of an
      # && chain aborts the script, and an empty password file is exactly the
      # case that would make it fail.
      if [ -n "$DB_PASSWORD" ]; then
        DB_PASSWORD_SOURCE="$DB_PASSWORD_FILE"
      else
        DB_PASSWORD=""
      fi
    fi

    if [ -z "$DB_PASSWORD" ] && [ -r "$TOKEN_DB_FILE" ]; then
      # The database-token file, when it holds a password rather than a token
      # or a URL. A PAT starts with sbp_, and a connection string starts with
      # postgres, so both are excluded by shape.
      candidate=$(tr -d '\r\n' < "$TOKEN_DB_FILE")
      case "$candidate" in
        sbp_*|postgresql:*|postgres:*) ;;
        "")
          candidate=""
          ;;
        *)
          DB_PASSWORD="$candidate"
          DB_PASSWORD_SOURCE="$TOKEN_DB_FILE"
          ;;
      esac
    fi

    if [ -n "$REGION" ] && [ -n "$DB_PASSWORD" ]; then
      DB_NAME=$(python3 -c '
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
print(d.get("database_name") or "postgres")
' "$project_json")
      DB_URL="postgresql://postgres.$PROJECT_REF:$DB_PASSWORD@aws-0-$REGION.pooler.supabase.com:6543/$DB_NAME"
      DB_SOURCE="the project region ($REGION) and the password from $DB_PASSWORD_SOURCE"
    fi
  fi
fi

[ -n "$DB_URL" ] || die "could not work out the pooler URL.
  The pooler endpoint answered HTTP ${pooler_code:-000} and the project endpoint HTTP ${project_code:-000}
  (a 404 on the pooler means the PAT cannot see it; a 401 means the PAT is wrong).
  Write the pooler URL to $DB_URL_FILE (chmod 600) in this shape:
  postgresql://postgres.<ref>:<password>@aws-0-<region>.pooler.supabase.com:6543/postgres"

case "$DB_URL" in
  postgresql://*|postgres://*) ;;
  *) die "the pooler URL does not look like a postgres:// URL" ;;
esac
case "$DB_URL" in
  *pooler.supabase.com:6543/*) ;;
  *:6543/*) ;;
  *)
    die "the pooler URL does not point at the Supavisor pooler on port 6543. A direct connection (port 5432) exhausts the project's connection limit under concurrent serverless invocations. Expected: postgresql://postgres.<ref>:<password>@aws-0-<region>.pooler.supabase.com:6543/postgres"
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
printf '   SUPABASE_DB_URL    pooler, port 6543 (from %s)\n' "$DB_SOURCE"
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
  {"name": "VOD_DB_URL", "value": "$DB_URL"},
  {"name": "VOD_MINT_IP_SALT", "value": "$MINT_IP_SALT"},
  {"name": "VOD_INSTALL_SALT", "value": "$INSTALL_SALT"}
]
JSON
)
chmod 600 "$payload"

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
  case "$body" in
    *missing_permissions*)
      die "the personal access token is missing a scope. Edit the token in the
  Supabase dashboard (Account Preferences -> Personal Access Tokens) and add:
    edge_functions_secrets_write   (and edge_functions_secrets_read, to read them back)
  The scopes it already has are enough for everything else this script does.
  Nothing was sent."
      ;;
    *)
      die "setting the secrets failed (HTTP $status)"
      ;;
  esac
fi

printf '   set 5 secrets on %s\n' "$PROJECT_REF"
printf '   VOD_SIGNING_SECRET sha256[:16] %s\n' "$FINGERPRINT"
printf '\nThe secrets are read per request, so no redeploy is needed for them to\n'
printf 'take effect. To deploy the function itself:\n'
printf '   gh workflow run vod-deploy.yml --repo adamsmoke092-afk/tribal-tv-admin\n'
printf '   (or push a change to the function source, which triggers it)\n'
