#!/data/data/com.termux/files/usr/bin/bash
# One address, one principal.
#
# WHAT THIS PROVES. The pool keys its rows on user_id, and the device limit is
# counted per principal. So if one email address can end up with TWO
# principals, two things go wrong:
#
#   (a) a signup attempt on a stranger's address becomes a working login --
#       the account-takeover risk the plan rates High; and
#   (b) one person signing in with two of their own identities fights over
#       one install's slot through the account-switch branch, each seeing
#       their session die for no reason.
#
# WHY IT IS SEPARATE FROM ~/verify-linking-policy.sh. That script tests the
# same property against a GOOGLE-only account, which is the strongest case,
# but it needs two things this project does not have: a Google-only principal
# (the app's Google button needs play-services and the device has no GMS --
# A7), and a six-digit code from an emailed recovery message, which is
# interactive by nature. The half that matters for the pool -- a signup
# attempt on an existing address must not leave a working password, and must
# not create a second principal -- needs neither, so it lives here and runs
# unattended.
#
# IT IS THE CODE-FREE HALF. The recover half -- a forgotten password must be
# recoverable on the SAME principal -- is still only covered by the
# interactive script, and only against a Google-only account. That half is a
# convenience property (a lost password is recoverable), not a takeover risk,
# but it is not covered here and this script does not pretend otherwise.
#
# HOW IT COUNTS PRINCIPALS WITHOUT ADMIN ACCESS. It cannot: the Management
# API's user list answers 404 to this PAT (the same 404 the plan records for
# GET /v1/projects/{ref}/pooler), and its query endpoint serves PUBLIC tables
# but answers 404 for a query on auth.users. So it counts the project's
# vod_access rows instead: the `after insert on auth.users` trigger creates
# one per principal, vod_access is public, and the concurrency suite already
# reads and writes that table over the same endpoint on every push. The
# COUNT BEFORE and AFTER the signup attempt is the measurement -- a signup
# that forks the address adds a row, and a decoy does not.
#
#   bash scripts/verify-one-principal-per-email.sh <existing-email>
#
# Reads:
#   SUPABASE_ACCESS_TOKEN     a project PAT, for the Management API's SQL
#   SUPABASE_PUBLISHABLE_KEY  the publishable key, for signup and password login
#   VOD_TEST_PASSWORD         the password of the account at <existing-email>,
#                             so the script can sign in as it and know its uid
#
# It makes ONE signup attempt against the address and ONE password login with
# a probe password. BOTH are expected to FAIL. If the login succeeds, the
# address is not safe and this exits non-zero.
#
# Credentials stay out of argv: curl reads the headers from 0600 config files,
# because a key in argv is visible in the process list and in shell history.

set -euo pipefail
export TMPDIR="${TMPDIR:-$HOME/tmp}"
mkdir -p "$TMPDIR"

PROJECT_REF="${SUPABASE_PROJECT_REF:-jigzoerxsbumpijksveo}"
AUTH="https://$PROJECT_REF.supabase.co/auth/v1"
MGMT="https://api.supabase.com/v1/projects/$PROJECT_REF"
QUERY_URL="$MGMT/database/query"
PROBE_PASSWORD="${PROBE_PASSWORD:-probe-pass-1}"

die() { printf 'ABORT: %s\n' "$*" >&2; exit 1; }
step() { printf '\n=== %s\n' "$*"; }
note() { printf '   %s\n' "$*"; }

usage() {
  cat >&2 <<'EOF'
usage: bash scripts/verify-one-principal-per-email.sh <existing-email>

  The address must already be an account in the project.
  SUPABASE_ACCESS_TOKEN, SUPABASE_PUBLISHABLE_KEY and VOD_TEST_PASSWORD must
  be in the environment.
EOF
  exit 2
}

[ $# -ge 1 ] || usage
EMAIL="${1:-}"
[ -n "$EMAIL" ] || usage
EMAIL="$(printf '%s' "$EMAIL" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
case "$EMAIL" in
  *@*.*) ;;
  *) die "that does not look like an email address: $EMAIL" ;;
esac
# The address is interpolated into SQL below, so it is restricted to characters
# that cannot end a string literal.
case "$EMAIL" in
  *[!A-Za-z0-9._%+-@]*) die "the address contains characters that are not valid in an email: $EMAIL" ;;
esac

[ -n "${SUPABASE_ACCESS_TOKEN:-}" ] || die "SUPABASE_ACCESS_TOKEN is not set"
[ -n "${SUPABASE_PUBLISHABLE_KEY:-}" ] || die "SUPABASE_PUBLISHABLE_KEY is not set"
PASSWORD="${VOD_TEST_PASSWORD:-}"
[ -n "$PASSWORD" ] || die "VOD_TEST_PASSWORD is not set"
if [ "$PASSWORD" = "$PROBE_PASSWORD" ]; then
  die "the probe password must differ from the account's own password, or the login in step 3 would succeed for the wrong reason"
fi

cfg="$TMPDIR/linking-anon.cfg"
( umask 077; printf 'header = "apikey: %s"\n' "$SUPABASE_PUBLISHABLE_KEY" > "$cfg" )
chmod 600 "$cfg"
trap 'rm -f "$cfg" "$TMPDIR"/linking-*.json' EXIT

# call <method> <url> [body] -> writes the body to $TMPDIR/linking-body.json and
# echoes the HTTP status code.
call() {
  _method="$1"; _url="$2"; _body="${3:-}"
  _out="$TMPDIR/linking-body.json"
  _args=(-sS -o "$_out" -w '%{http_code}' -X "$_method" -K "$cfg")
  if [ -n "$_body" ]; then
    _args+=(-H 'Content-Type: application/json' --data "$_body")
  fi
  curl "${_args[@]}" "$_url"
}

# Run SQL through the Management API -- the same endpoint and the same PAT the
# concurrency suite uses on every push.
query_sql() {
  local q="$1"
  _out="$TMPDIR/linking-query.json"
  curl -sS -o "$_out" -w '%{http_code}' -X POST "$QUERY_URL" \
    -H "Authorization: Bearer $SUPABASE_ACCESS_TOKEN" \
    -H 'Content-Type: application/json' \
    --data "$(python3 -c 'import json,sys; print(json.dumps({"query": sys.argv[1]}))' "$q")"
}

# One number, or die with the status the endpoint answered.
#
# The endpoint answers 201 for a query, not 200 -- the concurrency suite has
# never noticed because its check is "is this ok", which is 2xx. Demanding
# exactly 200 is how this script managed to call a working endpoint broken.
#
# The value is read as "the first value of the first row" rather than by
# column name, for the same reason: the suite does the same, because the
# endpoint's column naming is not worth relying on.
scalar_sql() {
  local q="$1" status
  status=$(query_sql "$q")
  case "$status" in
    2*) : ;;
    *) die "the SQL endpoint answered HTTP ${status:-no answer} for: $q" ;;
  esac
  python3 -c '
import json, sys
rows = json.load(open(sys.argv[1], encoding="utf-8"))
if not isinstance(rows, list) or not rows:
    print(0)
    sys.exit(0)
first = rows[0]
if isinstance(first, dict):
    values = list(first.values())
    print(values[0] if values else 0)
elif isinstance(first, list):
    print(first[0] if first else 0)
else:
    print(first)
' "$TMPDIR/linking-query.json"
}

# How many principals the project has. One vod_access row per principal, by
# the trigger -- so this is the count that moves if a signup forks an address.
principals_count() {
  scalar_sql "select count(*)::int as n from vod_access"
}

# The uid of the principal that owns this address, found by signing in as it.
own_uid() {
  local status
  status=$(call POST "$AUTH/token?grant_type=password" \
    "$(printf '{"email":"%s","password":"%s"}' "$EMAIL" "$PASSWORD")")
  case "$status" in
    2*) : ;;
    *) die "could not sign in as $EMAIL with its own password (HTTP ${status:-no answer}). The premise of this test is that the address already has an account." ;;
  esac
  python3 -c '
import base64, json, sys
body = json.load(open(sys.argv[1], encoding="utf-8"))
token = body.get("access_token") or ""
part = token.split(".")[1]
part += "=" * ((4 - len(part) % 4) % 4)
print(json.loads(base64.urlsafe_b64decode(part)).get("sub", ""))
' "$TMPDIR/linking-body.json"
}

step "0. the account as it is RIGHT NOW"
OWN_UID=$(own_uid)
[ -n "$OWN_UID" ] || die "the sign-in returned no uid"
note "uid        $OWN_UID"

BEFORE=$(principals_count)
note "principals $BEFORE"

step "1. a signup attempt on that address"
status=$(call POST "$AUTH/signup" \
  "$(printf '{"email":"%s","password":"%s"}' "$EMAIL" "$PROBE_PASSWORD")")
note "HTTP $status"
SIGNUP_UID=$(python3 -c '
import json, sys
try:
    d = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    print("")
    sys.exit(0)
print(d.get("id") or "")
' "$TMPDIR/linking-body.json")
if [ -n "$SIGNUP_UID" ]; then
  if [ "$SIGNUP_UID" = "$OWN_UID" ]; then
    note "-> the existing principal came back. No new account."
  else
    note "-> a DIFFERENT uid came back ($SIGNUP_UID). Whether that is GoTrue's decoy or a"
    note "   real second principal is what the counts below decide."
  fi
else
  note "-> no user object came back"
fi

step "2. the principals that exist NOW"
AFTER=$(principals_count)
note "principals $AFTER"

step "3. can the probe password sign in?"
status=$(call POST "$AUTH/token?grant_type=password" \
  "$(printf '{"email":"%s","password":"%s"}' "$EMAIL" "$PROBE_PASSWORD")")
note "HTTP $status"
LOGIN_WORKED=no
# Any 2xx means the credential worked. Demanding exactly 200 here would turn a
# successful login into a false "rejected" -- and a false PASS is the one
# outcome this script must never produce.
case "$status" in
  2*) LOGIN_WORKED=yes ;;
esac
if [ "$LOGIN_WORKED" = "yes" ]; then
  note "-> IT WORKED. The signup left a usable password on that address."
else
  note "-> rejected. The signup left no usable password on that address."
fi

step "VERDICT"
VERDICT=ok
if [ "$AFTER" != "$BEFORE" ]; then
  VERDICT=fail
  note "FAIL: the address forked. The project had $BEFORE principals before the signup"
  note "      attempt and $AFTER after it. A second principal for one address is exactly"
  note "      what the pool's user_id keying cannot survive."
fi
if [ "$LOGIN_WORKED" = "yes" ]; then
  VERDICT=fail
  note "FAIL: the signup left a password that signs in. That is the account-takeover case."
fi

if [ "$VERDICT" = "ok" ]; then
  note "PASS: one address, one principal, and no password the signup left behind."
  exit 0
fi

note ""
note "The account is left as it was found apart from any principal the attempt"
note "created. If a uid was printed above, delete it by hand:"
note "  DELETE https://api.supabase.com/v1/projects/$PROJECT_REF/auth/users/<uid>"
exit 1
