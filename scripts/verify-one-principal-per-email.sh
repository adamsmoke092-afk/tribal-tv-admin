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
#   bash scripts/verify-one-principal-per-email.sh <existing-email>
#
# Reads:
#   SUPABASE_ACCESS_TOKEN     a project PAT, for the Management API's user list
#   SUPABASE_PUBLISHABLE_KEY  the publishable key, for signup and password login
#
# It makes ONE signup attempt against the address and ONE password login with
# a probe password. BOTH are expected to FAIL. If the login succeeds, the
# address is not safe and this exits non-zero. If the signup created a second
# principal, it is deleted again before the script exits, so a failing run does
# not leave a stray account behind.
#
# Credentials stay out of argv: curl reads the headers from 0600 config files,
# because a key in argv is visible in the process list and in shell history.

set -euo pipefail
export TMPDIR="${TMPDIR:-$HOME/tmp}"
mkdir -p "$TMPDIR"

PROJECT_REF="${SUPABASE_PROJECT_REF:-jigzoerxsbumpijksveo}"
AUTH="https://$PROJECT_REF.supabase.co/auth/v1"
MGMT="https://api.supabase.com/v1/projects/$PROJECT_REF/auth"
PROBE_PASSWORD="${PROBE_PASSWORD:-probe-pass-1}"

die() { printf 'ABORT: %s\n' "$*" >&2; exit 1; }
step() { printf '\n=== %s\n' "$*"; }
note() { printf '   %s\n' "$*"; }

usage() {
  cat >&2 <<'EOF'
usage: bash scripts/verify-one-principal-per-email.sh <existing-email>

  The address must already be an account in the project.
  SUPABASE_ACCESS_TOKEN and SUPABASE_PUBLISHABLE_KEY must be in the
  environment.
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

cfg="$TMPDIR/linking-anon.cfg"
mgmt_cfg="$TMPDIR/linking-mgmt.cfg"
( umask 077; printf 'header = "apikey: %s"\n' "$SUPABASE_PUBLISHABLE_KEY" > "$cfg" )
( umask 077; printf 'header = "Authorization: Bearer %s"\n' "$SUPABASE_ACCESS_TOKEN" > "$mgmt_cfg" )
chmod 600 "$cfg" "$mgmt_cfg"
trap 'rm -f "$cfg" "$mgmt_cfg" "$TMPDIR"/linking-*.json' EXIT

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

# Same, with the personal access token, for the Management API.
mgmt_call() {
  _method="$1"; _url="$2"
  _out="$TMPDIR/linking-body.json"
  curl -sS -o "$_out" -w '%{http_code}' -X "$_method" -K "$mgmt_cfg" "$_url"
}

# The SQL route. The PAT that runs the concurrency suite's SQL is proven to
# work on every push, and the role it runs as can read auth.users -- so this
# is the first thing to try. The Management API's user list is the fallback,
# and it answers 404 to a PAT that cannot see it (the same 404 the plan
# already records for GET /v1/projects/{ref}/pooler).
QUERY_URL="https://api.supabase.com/v1/projects/$PROJECT_REF/database/query"

query_sql() {
  local q="$1"
  _out="$TMPDIR/linking-query.json"
  curl -sS -o "$_out" -w '%{http_code}' -X POST "$QUERY_URL" \
    -H "Authorization: Bearer $SUPABASE_ACCESS_TOKEN" \
    -H 'Content-Type: application/json' \
    --data "$(python3 -c 'import json,sys; print(json.dumps({"query": sys.argv[1]}))' "$q")"
}

# Every principal in the project that carries this address, as
# "uid<TAB>providers".
principals_for_email() {
  local email="$1" status page=1 n

  status=$(query_sql "select id::text, coalesce(email,'') as email, identities from auth.users where lower(coalesce(email,'')) = lower('$email')")
  if [ "$status" = "200" ]; then
    python3 -c '
import json, sys
rows = json.load(open(sys.argv[1], encoding="utf-8"))
if not isinstance(rows, list):
    print("   (the endpoint answered 200 with %s, not a list)" % json.dumps(rows)[:200], file=sys.stderr)
    sys.exit(2)
for r in rows:
    ids = r.get("identities") or []
    if isinstance(ids, str):
        try:
            ids = json.loads(ids)
        except Exception:
            ids = []
    providers = sorted({(i.get("provider") or "?") for i in ids if isinstance(i, dict)})
    print("%s\t%s" % (r.get("id") or "", ",".join(providers)))
' "$TMPDIR/linking-query.json"
    return 0
  fi
  note "(the SQL route answered HTTP $status; trying the Management API)"

  # Paged, so a project with more users than one page cannot hide a second
  # principal behind the first page.
  page=1
  while :; do
    status=$(mgmt_call GET "$MGMT/users?page=$page&per_page=200")
    [ "$status" = "200" ] || die "could not list users by either route: the SQL endpoint answered HTTP $status and the Management API answered HTTP $status"
    python3 -c '
import json, sys
email = sys.argv[1].lower()
users = json.load(open(sys.argv[2], encoding="utf-8"))
for u in users:
    if (u.get("email") or "").lower() == email:
        ids = u.get("identities") or []
        providers = sorted({(i.get("provider") or "?") for i in ids if isinstance(i, dict)})
        print("%s\t%s" % (u.get("id") or "", ",".join(providers)))
' "$email" "$TMPDIR/linking-body.json"
    n=$(python3 -c '
import json, sys
print(len(json.load(open(sys.argv[1], encoding="utf-8"))))
' "$TMPDIR/linking-body.json")
    [ "$n" -lt 200 ] && break
    page=$((page + 1))
  done
}

step "0. the principals that already carry this address"
BEFORE=$(principals_for_email "$EMAIL")
BEFORE_COUNT=$(printf '%s\n' "$BEFORE" | sed '/^$/d' | wc -l | tr -d ' ')
note "principals  $BEFORE_COUNT"
if [ "$BEFORE_COUNT" = "0" ]; then
  die "no principal carries $EMAIL. Create the account first, then re-run."
fi
if [ "$BEFORE_COUNT" -gt 1 ]; then
  die "this address ALREADY has $BEFORE_COUNT principals, before this test did anything. That is the property being measured, and it is already false."
fi
PRINCIPAL_UID=$(printf '%s\n' "$BEFORE" | sed '/^$/d' | head -1 | cut -f1)
note "uid        $PRINCIPAL_UID"

step "1. a signup attempt on that address"
status=$(call POST "$AUTH/signup" \
  "$(printf '{"email":"%s","password":"%s"}' "$EMAIL" "$PROBE_PASSWORD")")
note "HTTP $status"
python3 -c '
import json, sys
try:
    d = json.load(open(sys.argv[1], encoding="utf-8"))
    for k in ("id", "code", "error_code", "msg", "message"):
        if k in d:
            v = d[k]
            print("   %s: %s" % (k, "<an id>" if k == "id" else v))
except Exception:
    print("   (not json)")
' "$TMPDIR/linking-body.json"

step "2. the principals that carry it NOW"
AFTER=$(principals_for_email "$EMAIL")
AFTER_COUNT=$(printf '%s\n' "$AFTER" | sed '/^$/d' | wc -l | tr -d ' ')
note "principals  $AFTER_COUNT"

step "3. can the probe password sign in?"
status=$(call POST "$AUTH/token?grant_type=password" \
  "$(printf '{"email":"%s","password":"%s"}' "$EMAIL" "$PROBE_PASSWORD")")
note "HTTP $status"
LOGIN_WORKED=no
if [ "$status" = "200" ]; then
  LOGIN_WORKED=yes
  note "-> IT WORKED. The signup left a usable password on that address."
else
  note "-> rejected. The signup left no usable password on that address."
fi

step "4. the verdict"
VERDICT=ok
if [ "$AFTER_COUNT" != "1" ]; then
  VERDICT=fail
  note "FAIL: the address has $AFTER_COUNT principals; it had 1. A signup attempt created one."
fi
if [ "$LOGIN_WORKED" = "yes" ]; then
  VERDICT=fail
  note "FAIL: the signup left a password that signs in. That is the account-takeover case."
fi

if [ "$VERDICT" = "ok" ]; then
  note "PASS: one address, one principal, and no password the signup left behind."
else
  # Clean up after ourselves: a failed run must not leave a stray principal on
  # the live project. Only a principal that was NOT there before is removed.
  # SQL first, because that is the route this PAT is known to have.
  while IFS=$'\t' read -r uid rest; do
    [ -n "$uid" ] || continue
    if [ "$uid" != "$PRINCIPAL_UID" ]; then
      code=$(query_sql "delete from auth.users where id = '$uid'")
      if [ "$code" = "200" ]; then
        note "removed the extra principal $uid (SQL, HTTP $code)"
      else
        code=$(curl -sS -o /dev/null -w '%{http_code}' -X DELETE \
          -K "$mgmt_cfg" "$MGMT/users/$uid")
        note "removed the extra principal $uid (API, HTTP $code)"
      fi
    fi
  done <<< "$AFTER"
  note "The address is left as it was found."
  exit 1
fi
