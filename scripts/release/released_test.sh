#!/usr/bin/env bash
# Tests for scripts/release/released.sh (cli#6): a fake `gh` on PATH serves the paginated
# releases list (`gh api --paginate … --jq …` output, one `<id>\t<tag>\t<draft>` per line).
# shellcheck disable=SC2317 # test_* functions are invoked indirectly
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="$HERE/released.sh"

fail() { printf '    %s\n' "$@"; exit 1; }
# gh_serves RC LINES…: the fake gh prints LINES (tab-separated fields given with |) and exits RC.
gh_serves() {
  local rc="$1"; shift
  mkdir -p "$TEST_ROOT/bin"
  printf '%s\n' "$@" | tr '|' '\t' > "$TEST_ROOT/gh.out"
  printf '#!/bin/sh\nprintf "%%s\\n" "$*" >> "%s/gh.args"\ncat "%s/gh.out"\nexit %s\n' "$TEST_ROOT" "$TEST_ROOT" "$rc" > "$TEST_ROOT/bin/gh"
  chmod +x "$TEST_ROOT/bin/gh"
}
run() { rc=0; out="$(PATH="$TEST_ROOT/bin:$PATH" GITHUB_REPOSITORY=o/r sh "$SCRIPT" "$@" 2>&1)" || rc=$?; }

test_no_releases_is_clear() { gh_serves 0; run v1.0.0; [ "$rc" -eq 0 ] && [ -z "$out" ] || fail "rc=$rc out=$out"; }
test_draft_for_tag_prints_its_id() {
  gh_serves 0 "11|v1.0.0|true" "12|v0.9.0|false" "13|v1.0.0|true"
  run v1.0.0; [ "$rc" -eq 0 ] && [ "$out" = "$(printf '11\n13')" ] || fail "rc=$rc out=$out"
}
test_published_release_for_tag_fails() {
  gh_serves 0 "11|v1.0.0|true" "12|v1.0.0|false"
  run v1.0.0; [ "$rc" -eq 1 ] && [[ "$out" == *"already published"* ]] || fail "rc=$rc out=$out"
}
test_published_release_for_other_tag_is_clear() { gh_serves 0 "12|v1.0.0|false"; run v1.0.1; [ "$rc" -eq 0 ] || fail "rc=$rc out=$out"; }
test_prefix_tag_is_not_a_match() { gh_serves 0 "12|v1.0.0-rc.1|false"; run v1.0.0; [ "$rc" -eq 0 ] || fail "rc=$rc out=$out"; }
test_api_error_fails_closed() { gh_serves 1 "boom"; run v1.0.0; [ "$rc" -eq 2 ] || fail "rc=$rc out=$out"; }
test_malformed_line_fails_closed() { gh_serves 0 "not a release line"; run v1.0.0; [ "$rc" -eq 2 ] || fail "rc=$rc out=$out"; }
test_uses_paginated_list() {
  gh_serves 0; run v1.0.0
  grep -q -- "--paginate" "$TEST_ROOT/gh.args" || fail "no --paginate: $(cat "$TEST_ROOT/gh.args")"
  grep -q "repos/o/r/releases" "$TEST_ROOT/gh.args" || fail "wrong endpoint: $(cat "$TEST_ROOT/gh.args")"
}

FILTER="${1:-}"
pass=0; failed=0
echo "released.sh tests"
for t in $(compgen -A function test_); do
  case "$t" in *"$FILTER"*) ;; *) continue ;; esac
  TEST_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/fa-released-test.XXXXXX")"
  if result="$( ( trap 'rm -rf "$TEST_ROOT"' EXIT; "$t" ) 2>&1 )"; then pass=$((pass + 1)); printf '  PASS  %s\n' "$t"
  else failed=$((failed + 1)); printf '  FAIL  %s\n' "$t"; printf '%s\n' "$result" | head -n 20 | sed 's/^/        /'; fi
done
echo "passed=$pass failed=$failed"
[ "$failed" -eq 0 ]
