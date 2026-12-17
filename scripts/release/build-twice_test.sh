#!/usr/bin/env bash
# Tests for scripts/release/build-twice.sh (cli#6): the comparison that decides whether two
# release builds are byte-identical, the clean-tree refusal in --release mode, and the tag read
# from GoReleaser's metadata.json. The GoReleaser runs themselves are exercised by
# `make release-check` (they need the module proxy and take minutes); these tests need neither.
#
# `bash scripts/release/build-twice_test.sh <filter>` runs only matching tests.
# shellcheck disable=SC2317,SC2016 # test_* functions are invoked indirectly; inner bash -c scripts expand their own args
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="$HERE/build-twice.sh"

fail() { printf '    %s\n' "$@"; exit 1; }
run() { rc=0; out="$("$@" 2>&1)" || rc=$?; }
passes() { [ "$rc" -eq 0 ] || fail "expected exit 0, got $rc" "$out"; }
fails_with() { [ "$rc" -ne 0 ] || fail "expected a failure" "$out"; [[ "$out" == *"$1"* ]] || fail "output lacks: $1" "$out"; }

# dist DIR: two archives and their SHA256SUMS (content is arbitrary; only equality matters here).
dist() {
  mkdir -p "$1"
  printf 'aaa' > "$1/fastassert_v1.0.0_linux_amd64.tar.gz"
  printf 'bbb' > "$1/fastassert_v1.0.0_darwin_arm64.tar.gz"
  (cd "$1" && for f in fastassert_*.tar.gz; do printf '%064d  %s\n' 0 "$f"; done > SHA256SUMS)
}
# shellcheck disable=SC2016 # the inner script expands its own positional args
compare() { run env BUILD_TWICE_LIB=1 bash -c '. "$1"; compare_dists "$2" "$3"' _ "$SCRIPT" "$@"; }

# assets DIR: the 13 assets release.yml publishes for v1.0.0 (cli#107).
assets() {
  mkdir -p "$1"
  for p in linux_amd64 linux_arm64 darwin_amd64 darwin_arm64; do
    a="$1/fastassert_v1.0.0_$p.tar.gz"; : > "$a"; : > "$a.sigstore.json"; : > "$a.sbom.cdx.json"
  done
  : > "$1/SHA256SUMS"
}
release_assets() { run env BUILD_TWICE_LIB=1 bash -c '. "$1"; release_assets "$2" v1.0.0' _ "$SCRIPT" "$1"; }

test_release_assets_exact_set_passes() { assets "$TEST_ROOT/p"; release_assets "$TEST_ROOT/p"; passes; }
test_release_assets_extra_file_fails() {
  assets "$TEST_ROOT/p"; : > "$TEST_ROOT/p/notes.txt"; release_assets "$TEST_ROOT/p"; fails_with "notes.txt"
}
test_release_assets_dotfile_fails() {
  assets "$TEST_ROOT/p"; : > "$TEST_ROOT/p/.hidden"; release_assets "$TEST_ROOT/p"; fails_with ".hidden"
}
test_release_assets_missing_file_fails() {
  assets "$TEST_ROOT/p"; rm "$TEST_ROOT/p/fastassert_v1.0.0_linux_arm64.tar.gz.sbom.cdx.json"
  release_assets "$TEST_ROOT/p"; fails_with "other than the 13"
}
test_release_assets_other_tag_fails() {
  assets "$TEST_ROOT/p"; run env BUILD_TWICE_LIB=1 bash -c '. "$1"; release_assets "$2" v1.0.1' _ "$SCRIPT" "$TEST_ROOT/p"
  fails_with "other than the 13"
}
test_release_assets_directory_in_place_of_a_file_fails() {
  assets "$TEST_ROOT/p"; rm "$TEST_ROOT/p/SHA256SUMS"; mkdir "$TEST_ROOT/p/SHA256SUMS"
  release_assets "$TEST_ROOT/p"; fails_with "SHA256SUMS"
}
test_release_assets_symlink_in_place_of_a_file_fails() {
  assets "$TEST_ROOT/p"; rm "$TEST_ROOT/p/SHA256SUMS"; ln -s /etc/hosts "$TEST_ROOT/p/SHA256SUMS"
  release_assets "$TEST_ROOT/p"; fails_with "SHA256SUMS"
}
test_release_assets_missing_dir_fails() { release_assets "$TEST_ROOT/none"; fails_with "none"; }

test_compare_equal_dirs_passes() {
  dist "$TEST_ROOT/a"; dist "$TEST_ROOT/b"; compare "$TEST_ROOT/a" "$TEST_ROOT/b"; passes
}
test_one_byte_difference_names_archive() {
  dist "$TEST_ROOT/a"; dist "$TEST_ROOT/b"; printf 'bbX' > "$TEST_ROOT/b/fastassert_v1.0.0_darwin_arm64.tar.gz"
  compare "$TEST_ROOT/a" "$TEST_ROOT/b"; fails_with "fastassert_v1.0.0_darwin_arm64.tar.gz"
}
test_sums_difference_fails() {
  dist "$TEST_ROOT/a"; dist "$TEST_ROOT/b"; printf '%064d  x\n' 1 >> "$TEST_ROOT/b/SHA256SUMS"
  compare "$TEST_ROOT/a" "$TEST_ROOT/b"; fails_with "SHA256SUMS"
}
test_missing_sums_fails() {
  dist "$TEST_ROOT/a"; dist "$TEST_ROOT/b"; rm "$TEST_ROOT/b/SHA256SUMS"
  compare "$TEST_ROOT/a" "$TEST_ROOT/b"; fails_with "SHA256SUMS"
}
test_missing_archive_in_second_build_fails() {
  dist "$TEST_ROOT/a"; dist "$TEST_ROOT/b"; rm "$TEST_ROOT/b/fastassert_v1.0.0_linux_amd64.tar.gz"
  compare "$TEST_ROOT/a" "$TEST_ROOT/b"; fails_with "fastassert_v1.0.0_linux_amd64.tar.gz"
}
test_release_mode_refuses_dirty_tree() {
  local r="$TEST_ROOT/repo"
  mkdir -p "$r" && cd "$r" && git init -q && git -c user.email=t@t -c user.name=t -c commit.gpgsign=false commit -q --allow-empty -m init || exit 1
  printf 'x\n' > untracked.txt
  run sh "$SCRIPT" --release v1.0.0; fails_with "not clean"
}
test_print_tag_reads_metadata() {
  mkdir -p "$TEST_ROOT/d"
  printf '{"project_name":"fastassert","tag":"v0.1.0-rc.1","previous_tag":"","version":"0.1.0-rc.1"}' > "$TEST_ROOT/d/metadata.json"
  run sh "$SCRIPT" --print-tag "$TEST_ROOT/d"; passes
  [ "$out" = "v0.1.0-rc.1" ] || fail "printed '$out'"
}
test_print_tag_without_metadata_fails() {
  mkdir -p "$TEST_ROOT/d"; run sh "$SCRIPT" --print-tag "$TEST_ROOT/d"; fails_with "metadata.json"
}
# Both builds use exactly go.mod's toolchain (GOTOOLCHAIN=go<version>): `local` would refuse when
# PATH's go is older, and auto could pick a newer one.
test_toolchain_is_go_mod_version() {
  printf 'module x\n\ngo 1.26.10\n\nrequire y v1.0.0\n' > "$TEST_ROOT/go.mod"
  run env BUILD_TWICE_LIB=1 bash -c '. "$1"; go_toolchain "$2"' _ "$SCRIPT" "$TEST_ROOT/go.mod"; passes
  [ "$out" = "go1.26.10" ] || fail "got '$out'"
}
test_toolchain_without_go_line_fails() {
  printf 'module x\n' > "$TEST_ROOT/go.mod"
  run env BUILD_TWICE_LIB=1 bash -c '. "$1"; go_toolchain "$2"' _ "$SCRIPT" "$TEST_ROOT/go.mod"
  [ "$rc" -ne 0 ] || fail "accepted a go.mod without a go line"
}
# --release names its tag: with v0.1.0-rc.1 and v0.1.0 on one commit, GoReleaser's own pick
# (git tag --points-at --sort=-version:refname) is the rc, so the workflow passes the tag through.
test_release_mode_requires_a_tag() { run sh "$SCRIPT" --release; fails_with "usage"; }
test_unknown_flag_fails() { run sh "$SCRIPT" --bogus; fails_with "usage"; }

FILTER="${1:-}"
pass=0; failed=0
echo "build-twice.sh tests"
for t in $(compgen -A function test_); do
  case "$t" in *"$FILTER"*) ;; *) continue ;; esac
  TEST_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/fa-buildtwice-test.XXXXXX")"
  if result="$( ( trap 'rm -rf "$TEST_ROOT"' EXIT; "$t" ) 2>&1 )"; then pass=$((pass + 1)); printf '  PASS  %s\n' "$t"
  else failed=$((failed + 1)); printf '  FAIL  %s\n' "$t"; printf '%s\n' "$result" | head -n 20 | sed 's/^/        /'; fi
done
echo "passed=$pass failed=$failed"
[ "$failed" -eq 0 ]
