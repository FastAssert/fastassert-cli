#!/usr/bin/env bash
# Tests for scripts/release/notes.sh (cli#6): release notes come from CHANGELOG.md's `## <tag>`
# section, and a tag without one cannot be released.
# shellcheck disable=SC2317 # test_* functions are invoked indirectly
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="$HERE/notes.sh"

fail() { printf '    %s\n' "$@"; exit 1; }
run() { rc=0; out="$(CHANGELOG="$TEST_ROOT/CHANGELOG.md" sh "$SCRIPT" "$@" 2>&1)" || rc=$?; }
log() { printf '%s\n' "$@" > "$TEST_ROOT/CHANGELOG.md"; }

test_present_section_printed() {
  log "# Changelog" "" "## v1.1.0" "" "- newer" "" "## v1.0.0" "" "- first line" "- second line" "" "## v0.9.0" "- old"
  run v1.0.0
  [ "$rc" -eq 0 ] || fail "rc=$rc $out"
  [ "$out" = "$(printf -- '- first line\n- second line')" ] || fail "got: $out"
}
test_last_section_printed() { log "## v1.0.0" "- only"; run v1.0.0; [ "$out" = "- only" ] || fail "got: $out"; }
test_missing_section_fails() { log "## v1.0.0" "- x"; run v2.0.0; [ "$rc" -ne 0 ] && [[ "$out" == *"no section"* ]] || fail "rc=$rc $out"; }
test_empty_section_fails() { log "## v1.0.0" "" "   " "## v0.9.0" "- x"; run v1.0.0; [ "$rc" -ne 0 ] && [[ "$out" == *"empty"* ]] || fail "rc=$rc $out"; }
test_rc_heading_not_matched_by_final() { log "## v1.0.0-rc.1" "- rc"; run v1.0.0; [ "$rc" -ne 0 ] || fail "matched the rc section: $out"; }
test_final_heading_not_matched_by_rc() { log "## v1.0.0" "- final"; run v1.0.0-rc.1; [ "$rc" -ne 0 ] || fail "matched the final section: $out"; }
test_dots_are_literal() { log "## v1x0x0" "- wrong"; run v1.0.0; [ "$rc" -ne 0 ] || fail "dots matched as wildcards"; }
test_heading_with_trailing_text_is_not_the_section() { log "## v1.0.0 (draft)" "- x"; run v1.0.0; [ "$rc" -ne 0 ] || fail "matched a heading with trailing text"; }
test_missing_changelog_fails() { run v1.0.0; [ "$rc" -ne 0 ] || fail "no CHANGELOG but exit 0"; }

FILTER="${1:-}"
pass=0; failed=0
echo "notes.sh tests"
for t in $(compgen -A function test_); do
  case "$t" in *"$FILTER"*) ;; *) continue ;; esac
  TEST_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/fa-notes-test.XXXXXX")"
  if result="$( ( trap 'rm -rf "$TEST_ROOT"' EXIT; "$t" ) 2>&1 )"; then pass=$((pass + 1)); printf '  PASS  %s\n' "$t"
  else failed=$((failed + 1)); printf '  FAIL  %s\n' "$t"; printf '%s\n' "$result" | head -n 20 | sed 's/^/        /'; fi
done
echo "passed=$pass failed=$failed"
[ "$failed" -eq 0 ]
