#!/usr/bin/env bash
# Tests for scripts/release/smoke.sh (cli#107): the nightly runs it against the installed release
# binary, so it is tested here on every PR against a binary built from this tree and stamped like a
# release, with CI=true and GITHUB_ACTIONS=true exported as on a runner. Stubs prove that each step
# fails when the binary misbehaves, at the step meant to catch it.
#
# `bash scripts/release/smoke_test.sh [filter]` from anywhere; needs go on PATH.
# shellcheck disable=SC2317 # test_* functions are invoked indirectly
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
SCRIPT="$HERE/smoke.sh"
TAG=v0.0.0-smoke

fail() { printf '    %s\n' "$@"; exit 1; }
# As on a runner: CI variables set, a colour terminal type, NO_COLOR unset.
run() { rc=0; out="$(env -u NO_COLOR CI=true GITHUB_ACTIONS=true TERM=xterm-256color sh "$SCRIPT" "$@" 2>&1)" || rc=$?; }

# stub NAME BODY: an executable sh script at $TEST_ROOT/NAME whose case on "$1 $2" is BODY.
stub() {
  mkdir -p "$TEST_ROOT"
  # shellcheck disable=SC2016 # $1 and $2 belong to the stub, not to this script
  printf '#!/bin/sh\ncase "$1 ${2:-}" in\n%s\nesac\nexit 0\n' "$2" > "$TEST_ROOT/$1"
  chmod +x "$TEST_ROOT/$1"
}
# A stub that passes the version checks, keeps the last stdin envelope as its "lockfile" (refused
# in CI, as the real one is), and exits 0 for everything else.
GOOD_VERSION="'version ') echo 'fastassert $TAG' ;;
'version --json') echo '{\"product\":\"fastassert-mcp\",\"version\":\"$TAG\"}' ;;
'surface --stdin') cat > .fastassert/stub.json ;;
'lock --update') [ -n \"\${CI:-}\" ] && exit 4; cp .fastassert/stub.json fastassert.lock ;;"
# wrap BODY: a sh script at $TEST_ROOT/fa that runs BODY, then the real binary with its arguments.
wrap() {
  mkdir -p "$TEST_ROOT"
  printf '#!/bin/sh\n%s\nexec "%s" "$@"\n' "$1" "$BIN" > "$TEST_ROOT/fa"
  chmod +x "$TEST_ROOT/fa"
}

test_release_build_passes() {
  [ -x "$BIN" ] || fail "no binary at $BIN"
  run "$BIN" "$TAG"
  [ "$rc" -eq 0 ] || fail "rc=$rc" "$out"
}
test_wrong_version_fails_at_version() {
  [ -x "$BIN" ] || fail "no binary at $BIN"
  run "$BIN" v9.9.9
  [ "$rc" -ne 0 ] && [[ "$out" == *"smoke: version"* ]] || fail "rc=$rc" "$out"
}
test_wrong_version_json_fails() {
  stub fa "'version ') echo 'fastassert $TAG' ;;
'version --json') echo '{\"version\":\"$TAG\"}' ;;"
  run "$TEST_ROOT/fa" "$TAG"
  [ "$rc" -ne 0 ] && [[ "$out" == *"smoke: version --json"* ]] || fail "rc=$rc" "$out"
}
test_no_lockfile_fails_at_lock() {
  stub fa "'version ') echo 'fastassert $TAG' ;;
'version --json') echo '{\"product\":\"fastassert-mcp\",\"version\":\"$TAG\"}' ;;"
  run "$TEST_ROOT/fa" "$TAG"
  [ "$rc" -ne 0 ] && [[ "$out" == *"lock --update wrote no fastassert.lock"* ]] || fail "rc=$rc" "$out"
}
test_gate_that_never_fails_is_caught() {
  stub fa "$GOOD_VERSION"
  run "$TEST_ROOT/fa" "$TAG"
  [ "$rc" -ne 0 ] && [[ "$out" == *"smoke: gate with an added tool: exit 0, expected 1"* ]] || fail "rc=$rc" "$out"
}
# A binary whose gate ignores --base and compares the surface with the working lockfile: it
# finds no change, and exits 1 only for the added tool's HIGH finding, without naming the tool.
test_gate_ignoring_the_base_is_caught() {
  [ -x "$BIN" ] || fail "no binary at $BIN"
  mkdir -p "$TEST_ROOT"
  # shellcheck disable=SC2016 # $1 and $@ belong to the wrapper, not to this script
  printf '#!/bin/sh\nif [ "$1" = audit ]; then exec env -u CI "%s" audit; fi\nexec "%s" "$@"\n' "$BIN" "$BIN" > "$TEST_ROOT/fa"
  chmod +x "$TEST_ROOT/fa"
  run "$TEST_ROOT/fa" "$TAG"
  [ "$rc" -ne 0 ] && [[ "$out" == *"smoke: gate with an added tool: exit 0, expected 1"* ]] || fail "rc=$rc" "$out"
}
# A gate that exits 1 for the added tool but does not name it.
test_gate_not_naming_the_tool_is_caught() {
  stub fa "$GOOD_VERSION
'audit --ci') exit 1 ;;"
  run "$TEST_ROOT/fa" "$TAG"
  [ "$rc" -ne 0 ] && [[ "$out" == *"smoke: the gate did not name the added tool"* ]] || fail "rc=$rc" "$out"
}
# A gate that always fails.
test_gate_always_failing_is_caught() {
  [ -x "$BIN" ] || fail "no binary at $BIN"
  # shellcheck disable=SC2016 # $1 and $@ belong to the wrapper
  wrap 'if [ "$1 $2" = "audit --ci" ]; then "'"$BIN"'" "$@"; exit 1; fi'
  run "$TEST_ROOT/fa" "$TAG"
  [ "$rc" -ne 0 ] && [[ "$out" == *"smoke: gate on the base surface: exit 1, expected 0"* ]] || fail "rc=$rc" "$out"
}
# lock --update that writes once and then does nothing.
test_lock_update_noop_is_caught() {
  [ -x "$BIN" ] || fail "no binary at $BIN"
  # shellcheck disable=SC2016 # $1 and $2 belong to the wrapper
  wrap 'if [ "$1 $2" = "lock --update" ] && [ -f fastassert.lock ] && [ -z "${CI:-}" ]; then exit 0; fi'
  run "$TEST_ROOT/fa" "$TAG"
  [ "$rc" -ne 0 ] && [[ "$out" == *"smoke: lock --update did not add the tool to fastassert.lock"* ]] || fail "rc=$rc" "$out"
}
# lock --update that writes in CI.
test_lock_update_in_ci_is_caught() {
  [ -x "$BIN" ] || fail "no binary at $BIN"
  # shellcheck disable=SC2016 # $1 and $2 belong to the wrapper
  wrap 'if [ "$1 $2" = "lock --update" ]; then exec env -u CI -u GITHUB_ACTIONS "'"$BIN"'" "$@"; fi'
  run "$TEST_ROOT/fa" "$TAG"
  [ "$rc" -ne 0 ] && [[ "$out" == *"smoke: lock --update in CI: exit 0, expected 4"* ]] || fail "rc=$rc" "$out"
}
# A binary whose static rules report nothing (an embedded rule pack that did not load): local
# audit passes a tool with a free path string.
test_audit_without_rules_is_caught() {
  [ -x "$BIN" ] || fail "no binary at $BIN"
  # shellcheck disable=SC2016 # $1 and $@ belong to the wrapper
  wrap 'if [ "$1" = audit ] && [ -z "${CI:-}" ]; then "'"$BIN"'" "$@" | grep -v path-unbounded; exit 0; fi'
  run "$TEST_ROOT/fa" "$TAG"
  [ "$rc" -ne 0 ] && [[ "$out" == *"smoke: audit with a free path string: exit 0, expected 1"* ]] || fail "rc=$rc" "$out"
}
# The same, with the exit code kept: the finding must be named.
test_audit_not_naming_the_rule_is_caught() {
  [ -x "$BIN" ] || fail "no binary at $BIN"
  # shellcheck disable=SC2016 # $1 and $@ belong to the wrapper
  wrap 'if [ "$1" = audit ] && [ -z "${CI:-}" ]; then rc=0; "'"$BIN"'" "$@" > "$0.out" || rc=$?; grep -v path-unbounded "$0.out"; exit $rc; fi'
  run "$TEST_ROOT/fa" "$TAG"
  [ "$rc" -ne 0 ] && [[ "$out" == *"smoke: audit did not report the path-unbounded finding"* ]] || fail "rc=$rc" "$out"
}
# lock --update that adds a tool but never removes one.
test_lock_update_never_removing_is_caught() {
  [ -x "$BIN" ] || fail "no binary at $BIN"
  # shellcheck disable=SC2016 # $1 and $2 belong to the wrapper
  wrap 'if [ "$1 $2" = "lock --update" ] && [ -z "${CI:-}" ] && grep -F smoke_added_tool fastassert.lock >/dev/null 2>&1; then exit 0; fi'
  run "$TEST_ROOT/fa" "$TAG"
  [ "$rc" -ne 0 ] && [[ "$out" == *"smoke: lock --update did not remove the tool from fastassert.lock"* ]] || fail "rc=$rc" "$out"
}
# A version command that fails shows its stderr.
test_version_failure_shows_stderr() {
  stub fa "'version ') echo 'no build for this platform' >&2; exit 3 ;;"
  run "$TEST_ROOT/fa" "$TAG"
  [ "$rc" -ne 0 ] && [[ "$out" == *"  | no build for this platform"* ]] && [[ "$out" == *"smoke: version: exit 3"* ]] || fail "rc=$rc" "$out"
}
test_usage() {
  run; [ "$rc" -eq 2 ] && [[ "$out" == *"usage: smoke.sh BIN TAG"* ]] || fail "rc=$rc" "$out"
}

FILTER="${1:-}"
BUILD="$(mktemp -d "${TMPDIR:-/tmp}/fa-smoke-bin.XXXXXX")"
trap 'rm -rf "$BUILD"' EXIT
BIN="$BUILD/fastassert"
# Built as .goreleaser.yaml builds a release.
(cd "$ROOT" && CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=$TAG" -o "$BIN" ./cmd/fastassert) \
  || { echo "smoke_test: go build failed"; exit 1; }
pass=0; failed=0
echo "smoke.sh tests"
for t in $(compgen -A function test_); do
  case "$t" in *"$FILTER"*) ;; *) continue ;; esac
  TEST_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/fa-smoke-test.XXXXXX")"
  if result="$( ( trap 'rm -rf "$TEST_ROOT"' EXIT; "$t" ) 2>&1 )"; then pass=$((pass + 1)); printf '  PASS  %s\n' "$t"
  else failed=$((failed + 1)); printf '  FAIL  %s\n' "$t"; printf '%s\n' "$result" | head -n 20 | sed 's/^/        /'; fi
done
echo "passed=$pass failed=$failed"
[ "$failed" -eq 0 ]
