#!/data/data/com.termux/files/usr/bin/bash
# Is the tier-wide kill switch actually DEPLOYED?
#
#   bash scripts/verify-kill-switch-deployed.sh            the current version
#   bash scripts/verify-kill-switch-deployed.sh --version 7   one specific version
#
# WHY THIS EXISTS. On 2026-11-25 the `enable_vod` enforcement was written in
# this repo, committed, pushed -- and the DEPLOYED function did not have it.
# The source was correct, the app was correct, the plan said the switch
# existed, and the function still serving traffic had no switch in it at all.
# Nothing failed; the row was simply read by the app and ignored by the
# proxy, so flipping it off stopped nothing.
#
# That gap is invisible from inside the repo. "The code says it" is not "the
# deployment has it". So this asks the DEPLOYED ARTIFACT directly, through
# the Management API, and greps it.
#
# WHAT IT CHECKS. Two string literals that can only be in the bundle if the
# enforcement is in it:
#
#   enable_vod      the row key, in the SQL that reads app_config
#   tier_disabled   the error code the refusal carries
#
# `enableVod` is reported too, but it is a PROPERTY NAME rather than a string
# literal, so it is the one marker a future bundler could rename. The gate is
# the two literals.
#
# AND IT COMPARES AGAINST THE LOCAL SOURCE. If the source has the switch and
# the deployed bundle does not, the script says so in those words, because
# "the deployment is stale" is the diagnosis and "a token is missing" is not.
#
# THE BUNDLE IS NEVER PRINTED. It carries the upstream's hosts and the
# signing algorithm. Only the token names, the counts and the line numbers
# are printed.
#
# The token is read from ~/.supabase_token and goes to curl through a 0600
# config file, so it is never in argv and never in a process list.

set -euo pipefail
export TMPDIR="${TMPDIR:-$HOME/tmp}"
mkdir -p "$TMPDIR"

PROJECT_REF="${SUPABASE_PROJECT_REF:-jigzoerxsbumpijksveo}"
FUNCTION_SLUG="vod-proxy"
TOKEN_FILE="$HOME/.supabase_token"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

list_json="$TMPDIR/kill-switch-functions.json"
body_txt="$TMPDIR/kill-switch-body.txt"
src_txt="$TMPDIR/kill-switch-source.txt"
cfg="$TMPDIR/kill-switch-curl.cfg"
trap 'rm -f "$list_json" "$body_txt" "$src_txt" "$cfg"' EXIT

die() { printf 'ABORT: %s\n' "$*" >&2; exit 1; }
step() { printf '\n=== %s\n' "$*"; }

VERSION=""
case "${1:-}" in
  "") ;;
  --version)
    [ -n "${2:-}" ] || die "usage: bash scripts/verify-kill-switch-deployed.sh [--version N]"
    VERSION="$2"
    ;;
  *) die "usage: bash scripts/verify-kill-switch-deployed.sh [--version N]" ;;
esac

[ -r "$TOKEN_FILE" ] || die "missing $TOKEN_FILE (chmod 600) -- a Supabase personal access token"
TOKEN=$(tr -d '\r\n' < "$TOKEN_FILE")
[ -n "$TOKEN" ] || die "$TOKEN_FILE is empty"
case "$TOKEN" in
  sbp_*) ;;
  *) die "$TOKEN_FILE does not start with sbp_ -- that is not a personal access token" ;;
esac

( umask 077; printf 'header = "Authorization: Bearer %s"\n' "$TOKEN" > "$cfg" )
chmod 600 "$cfg"

# The status is captured WITHOUT `|| echo "000"`: curl prints its own 000 on a
# transport failure and exits non-zero, and appending another 000 to that
# produced the nonsense code "000000".
api_get() {
  _out="$1"; _path="$2"
  _code=$(curl -sS -o "$_out" -w '%{http_code}' \
    --retry 3 --retry-delay 2 --retry-connrefused \
    --connect-timeout 15 --max-time 60 \
    -H 'Accept: application/json' \
    -K "$cfg" \
    "https://api.supabase.com$_path" 2>/dev/null) || _code=""
  [ -n "$_code" ] || _code="000"
  printf '%s' "$_code"
}

step "the deployed functions on $PROJECT_REF"
code=$(api_get "$list_json" "/v1/projects/$PROJECT_REF/functions")
case "$code" in
  200) ;;
  401|403)
    die "the Management API answered HTTP $code for the function list. The token needs edge_functions:read (OAuth scope or the fine-grained permission)." ;;
  000) die "could not reach api.supabase.com. The phone may have no network, or the host may be blocked." ;;
  *) die "the Management API answered HTTP $code for the function list" ;;
esac

# The list gives the version, the status and `updated_at` (an int64 epoch --
# there is no deployed_at field). The epoch is printed in UTC so it can be
# compared with a run's own timestamp.
python3 - "$list_json" "$FUNCTION_SLUG" <<'PY'
import json, sys, datetime

path, slug = sys.argv[1], sys.argv[2]
rows = json.load(open(path, encoding="utf-8"))
mine = [r for r in rows if (r.get("slug") or "") == slug]

if not mine:
    print("   no function with the slug %r exists on this project" % slug)
    sys.exit(1)

def when(value):
    try:
        v = int(value)
    except (TypeError, ValueError):
        return "?"
    # Supabase's epoch is milliseconds when it is large enough to be so.
    if v > 100_000_000_000:
        v = v // 1000
    try:
        return datetime.datetime.fromtimestamp(v, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        return "?"

for r in sorted(mine, key=lambda x: int(x.get("version") or 0)):
    print("   version %-4s status %-9s updated %s" % (
        r.get("version"), r.get("status"), when(r.get("updated_at"))))
PY

if [ -n "$VERSION" ]; then
  TARGET="$VERSION"
else
  TARGET=$(python3 - "$list_json" "$FUNCTION_SLUG" <<'PY'
import json, sys

path, slug = sys.argv[1], sys.argv[2]
rows = json.load(open(path, encoding="utf-8"))
mine = [r for r in rows if (r.get("slug") or "") == slug]
active = [r for r in mine if (r.get("status") or "") == "ACTIVE"] or mine
if not active:
    sys.exit(1)
print(max(int(r.get("version") or 0) for r in active))
PY
  ) || die "no deployed version of $FUNCTION_SLUG to check"
fi

step "the bundle for version $TARGET"
code=$(api_get "$body_txt" "/v1/projects/$PROJECT_REF/functions/$FUNCTION_SLUG/body?version=$TARGET")
case "$code" in
  200) ;;
  401|403) die "the Management API answered HTTP $code for the function body" ;;
  404) die "version $TARGET does not exist on this project" ;;
  000) die "could not reach api.supabase.com" ;;
  *) die "the Management API answered HTTP $code for the function body" ;;
esac

# The body endpoint's response shape is NOT documented -- the published
# schema is an empty object -- so the extractor handles every shape it could
# be: a JSON object wrapping the source in body/source/code, a JSON object
# with no such key, a JSON array, or raw text.
python3 - "$body_txt" <<'PY' > "$src_txt"
import json, sys

raw = open(sys.argv[1], encoding="utf-8", errors="replace").read()


def strings(value, out):
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for v in value.values():
            strings(v, out)
    elif isinstance(value, list):
        for v in value:
            strings(v, out)


text = raw
try:
    parsed = json.loads(raw)
except Exception:
    parsed = None

if parsed is not None:
    candidates = []
    if isinstance(parsed, dict):
        for key in ("body", "source", "code", "bundle", "content"):
            value = parsed.get(key)
            if isinstance(value, str):
                candidates.append(value)
    if not candidates:
        found = []
        strings(parsed, found)
        if found:
            candidates.append(max(found, key=len))
    if candidates:
        text = max(candidates, key=len)

sys.stdout.write(text)
PY

SRC="$src_txt"
bytes=$(wc -c < "$SRC" | tr -d ' ')
printf '   the bundle is %s bytes\n' "$bytes"

step "the markers"
#
# `-a` ON EVERY GREP OVER THE BUNDLE, and it is not cosmetic. The bundle is
# esbuild output and can carry a NUL byte, which makes grep decide the file is
# BINARY: it then prints "binary file matches" instead of the lines, and `-n`
# yields nothing, so the line numbers -- the part that makes a stale-deploy
# report actionable -- come back empty. The counts and the verdict are
# unaffected either way (`-c` and `-q` still count and still match); `-a` is
# what keeps the OUTPUT useful.
failed=0
for token in enable_vod tier_disabled enableVod; do
  hits=$(grep -ac -- "$token" "$SRC" || true)
  # The line numbers, joined with commas. `tr` rather than `paste`, because
  # paste's bundled-flag argument reads differently on different builds and
  # this script must not depend on which one the phone has.
  lines=$(grep -an -- "$token" "$SRC" | cut -d: -f1 | tr '\n' ',' | sed 's/,$//' || true)
  [ -n "$lines" ] || lines="-"
  if [ "$hits" = "0" ]; then
    printf '   %-14s NOT IN THE DEPLOYED BUNDLE\n' "$token"
  else
    printf '   %-14s %s hit(s), at line(s) %s\n' "$token" "$hits" "$lines"
  fi
done

for token in enable_vod tier_disabled; do
  if ! grep -aq -- "$token" "$SRC"; then
    failed=1
  fi
done

step "the local source"
for f in "supabase/functions/vod-proxy/index.ts" "supabase/functions/_shared/config.ts"; do
  path="$REPO_ROOT/$f"
  if [ -f "$path" ]; then
    if grep -aq -- "enable_vod\|tier_disabled" "$path"; then
      printf '   %-52s has the switch\n' "$f"
    else
      printf '   %-52s does NOT have the switch\n' "$f"
    fi
  else
    printf '   %-52s (not on this device)\n' "$f"
  fi
done

step "verdict"
if [ "$failed" = "0" ]; then
  printf '   PASS: version %s of %s HAS the tier-wide kill switch.\n' "$TARGET" "$FUNCTION_SLUG"
  printf '   Flipping enable_vod to false will stop the tier.\n'
  exit 0
fi

printf '   FAIL: version %s of %s does NOT have the tier-wide kill switch.\n' "$TARGET" "$FUNCTION_SLUG"
if grep -rq -- "enable_vod\|tier_disabled" "$REPO_ROOT/supabase/functions" 2>/dev/null; then
  printf '   The SOURCE has it, so the DEPLOYMENT IS STALE -- the code is right and the\n'
  printf '   function serving traffic is not. Run the deploy, then run this again.\n'
else
  printf '   The SOURCE does not have it either, so this is a code problem, not a\n'
  printf '   deployment problem.\n'
fi
exit 1
