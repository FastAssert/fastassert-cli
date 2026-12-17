#!/usr/bin/env bash
# Tests for scripts/release/check-tag.sh (cli#6): which tags may become a release (D5) and the
# --on-main ancestry check, with lightweight and annotated tags in a temp repo.
# shellcheck disable=SC2317 # test_* functions are invoked indirectly
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="$HERE/check-tag.sh"

fail() { printf '    %s\n' "$@"; exit 1; }
run() { rc=0; out="$("$@" 2>&1)" || rc=$?; }

test_accepts_release_tags() {
  local t
  for t in v0.1.0 v1.2.3 v10.20.30; do run sh "$SCRIPT" "$t"; [ "$rc" -eq 0 ] && [ "$out" = "prerelease=false" ] || fail "$t: rc=$rc out=$out"; done
}
test_accepts_prerelease_tags() {
  local t
  for t in v0.1.0-rc.1 v1.0.0-alpha v1.0.0-x-y.2; do run sh "$SCRIPT" "$t"; [ "$rc" -eq 0 ] && [ "$out" = "prerelease=true" ] || fail "$t: rc=$rc out=$out"; done
}
test_refuses_malformed_tags() {
  local t nl
  nl="$(printf '\nx')"; nl="${nl%x}"
  # shellcheck disable=SC2016 # the $(id) tag is a literal, never expanded
  for t in v0.1 0.1.0 v0.1.0+meta 'v0.1.0 x' v01.0.0 v0.01.0 v0.1.00 v0.1.0-.. v0.1.0- 'v0.1.0/..' "v0.1.0${nl}" "" V0.1.0 v0.1.0-rc..1 'v0.1.0-$(id)'; do
    run sh "$SCRIPT" "$t"; [ "$rc" -ne 0 ] || fail "accepted '$t'"
  done
}
# repo: main has one commit; a side branch has another.
mkrepo() {
  cd "$TEST_ROOT" && git init -q -b main r && cd r || exit 1
  g() { git -c user.email=t@t -c user.name=t -c commit.gpgsign=false -c tag.gpgsign=false "$@"; }
  g commit -q --allow-empty -m one
  git update-ref refs/remotes/origin/main HEAD
  g checkout -q -b side && g commit -q --allow-empty -m two
  g checkout -q main
}
test_on_main_accepts_lightweight_and_annotated() {
  mkrepo
  git tag v1.0.0 main; git -c user.email=t@t -c user.name=t -c tag.gpgsign=false tag -a -m a v1.0.1 main
  run sh "$SCRIPT" --on-main v1.0.0; [ "$rc" -eq 0 ] || fail "lightweight: $out"
  run sh "$SCRIPT" --on-main v1.0.1; [ "$rc" -eq 0 ] || fail "annotated: $out"
}
test_on_main_refuses_side_branch_tags() {
  mkrepo
  git tag v2.0.0 side; git -c user.email=t@t -c user.name=t -c tag.gpgsign=false tag -a -m a v2.0.1 side
  run sh "$SCRIPT" --on-main v2.0.0; [ "$rc" -ne 0 ] && [[ "$out" == *"not on origin/main"* ]] || fail "lightweight: rc=$rc $out"
  run sh "$SCRIPT" --on-main v2.0.1; [ "$rc" -ne 0 ] && [[ "$out" == *"not on origin/main"* ]] || fail "annotated: rc=$rc $out"
}
test_on_main_refuses_missing_tag() { mkrepo; run sh "$SCRIPT" --on-main v9.9.9; [ "$rc" -ne 0 ] || fail "accepted a missing tag"; }

FILTER="${1:-}"
pass=0; failed=0
echo "check-tag.sh tests"
for t in $(compgen -A function test_); do
  case "$t" in *"$FILTER"*) ;; *) continue ;; esac
  TEST_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/fa-checktag-test.XXXXXX")"
  if result="$( ( trap 'rm -rf "$TEST_ROOT"' EXIT; "$t" ) 2>&1 )"; then pass=$((pass + 1)); printf '  PASS  %s\n' "$t"
  else failed=$((failed + 1)); printf '  FAIL  %s\n' "$t"; printf '%s\n' "$result" | head -n 20 | sed 's/^/        /'; fi
done
echo "passed=$pass failed=$failed"
[ "$failed" -eq 0 ]
