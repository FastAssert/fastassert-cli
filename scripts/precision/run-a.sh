#!/usr/bin/env bash
# cli#21 Addenda A and C: build, smoke-test and dump the drawn registry servers with Docker (user-run).
#
#   bash scripts/precision/run-a.sh <out-dir>
#
# <out-dir> holds draw.json (draw.py resolve); a relative path is taken from the top of the main
# checkout, e.g. ../plans/precision-a. Per tier, in draw order, it runs servers until 5 pass, then
# adds one passing server per tier at a time until the HIGH count is at least 50 or a tier has tried
# all its candidates (draw.py resolve --per-tier); a tier is never filled from another.
# It uses $FASTASSERT if set (Addendum C: a clean build of the rules commit, plans/run-c.sh), else
# a fastassert built from the main checkout (clean, on branch main). Writes results/, unused/,
# swap-log.json, run-a.log, labeller-input.jsonl (neutral ids a-01... or c-01..., from draw.json)
# and the private id-map.json, and prints the sha256 of each file written.
# Exit: 0 done; 1 a tier ended with fewer than 5 servers (labeller input is not built: the founder
# rules first); 2 refused; anything else a crash or an infrastructure abort (labeller input not built).
set -euo pipefail

[ $# -eq 1 ] || { echo "usage: run-a.sh <out-dir>" >&2; exit 2; }
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
main_top() {
  local common
  common="$(git -C "$here" rev-parse --path-format=absolute --git-common-dir)"
  git -C "$(dirname "$common")" rev-parse --show-toplevel
}
case "$1" in
  /*) out="$1" ;;
  *) out="$(main_top)/$1" ;;
esac
[ -d "$out" ] || { echo "no directory $out" >&2; exit 2; }
out="$(cd "$out" && pwd)"
draw="$out/draw.json"
[ -f "$draw" ] || { echo "no $draw; run draw.py resolve first" >&2; exit 2; }
for d in results unused swap-log.json labeller-input.jsonl id-map.json; do
  [ ! -e "$out/$d" ] || { echo "$out/$d exists; move it away first" >&2; exit 2; }
done
docker info >/dev/null 2>&1 || { echo "docker is not running" >&2; exit 2; }

python3 -I -B "$here/harness.py" check --servers "$draw"

if [ -z "${FASTASSERT:-}" ]; then
  main_repo="$(main_top)"
  branch="$(git -C "$main_repo" branch --show-current)"
  [ "$branch" = "main" ] || { echo "$main_repo is on '$branch', not main" >&2; exit 2; }
  [ -z "$(git -C "$main_repo" status --porcelain)" ] || { echo "$main_repo has local changes" >&2; exit 2; }
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  go -C "$main_repo" build -o "$tmp/fastassert" ./cmd/fastassert
  FASTASSERT="$tmp/fastassert"
  echo "main $(git -C "$main_repo" rev-parse HEAD)"
fi
"$FASTASSERT" version

set +e
python3 -I -B "$here/harness.py" swap "$FASTASSERT" "$out" --servers "$draw" 2>&1 | tee "$out/run-a.log"
rc=${PIPESTATUS[0]}
set -e
if [ "$rc" -gt 1 ] || [ ! -f "$out/swap-log.json" ]; then
  echo "swap exit $rc (crash or infrastructure abort; see run-a.log and swap-log.json): labeller input not built" >&2
  exit "$(( rc > 1 ? rc : 4 ))"
fi
if [ "$rc" -eq 0 ]; then
  python3 -I -B "$here/harness.py" labeller-input "$out/results" "$out/labeller-input.jsonl" --id-map "$out/id-map.json"
fi
python3 -I -B -c 'import hashlib, os, sys
for p in sys.argv[1:]:
    if os.path.isfile(p):
        print(hashlib.sha256(open(p, "rb").read()).hexdigest() + "  " + p)' "$draw" "$out/swap-log.json" "$out/labeller-input.jsonl" "$out/id-map.json"
[ "$rc" -eq 0 ] || echo "swap exit 1: a tier ended with fewer than 5 servers (see swap-log.json); labeller input not built until the founder rules" >&2
exit "$rc"
