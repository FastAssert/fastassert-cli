#!/usr/bin/env bash
# Tests for scripts/release/npm-pack.sh (cli#6): the five npm tarballs built from the release
# archives. Fixture archives hold a stand-in `fastassert` script; npm-pack.sh never runs it.
# `bash scripts/release/npm-pack_test.sh <filter>` runs only matching tests.
# shellcheck disable=SC2317 # test_* functions are invoked indirectly
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="$HERE/npm-pack.sh"
TAG="v9.9.9"
PLATFORMS="linux_amd64 linux_arm64 darwin_amd64 darwin_arm64"
export npm_config_cache="${TMPDIR:-/tmp}/fa-npm-cache" npm_config_update_notifier=false npm_config_fund=false npm_config_audit=false
export COPYFILE_DISABLE=1

fail() { printf '    %s\n' "$@"; exit 1; }
run() { rc=0; out="$("$@" 2>&1)" || rc=$?; }
passes() { [ "$rc" -eq 0 ] || fail "expected exit 0, got $rc" "$out"; }
fails_with() { [ "$rc" -ne 0 ] || fail "expected a failure" "$out"; [[ "$out" == *"$1"* ]] || fail "output lacks: $1" "$out"; }

fixture() {
  local d="$TEST_ROOT/dist" p
  mkdir -p "$d" "$TEST_ROOT/src"
  printf 'license\n' > "$TEST_ROOT/src/LICENSE"; printf 'readme\n' > "$TEST_ROOT/src/README.md"
  for p in $PLATFORMS; do
    printf '#!/bin/sh\necho %s\n' "$p" > "$TEST_ROOT/src/fastassert"; chmod 755 "$TEST_ROOT/src/fastassert"
    tar -czf "$d/fastassert_${TAG}_${p}.tar.gz" -C "$TEST_ROOT/src" fastassert LICENSE README.md
  done
}
packed() { fixture; run sh "$SCRIPT" "$TEST_ROOT/dist" "$TAG" "$TEST_ROOT/out"; passes; }
# pkgjson TGZ EXPR: evaluate a JS expression over the packed package.json (bound to `p`).
pkgjson() { tar -xzOf "$1" package/package.json | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const p=JSON.parse(s);process.stdout.write(String(eval(process.argv[1])))})' "$2"; }

test_packs_five_tarballs() {
  packed
  local n; n="$(find "$TEST_ROOT/out" -maxdepth 1 -name '*.tgz' | wc -l | tr -d ' ')"
  [ "$n" = 5 ] || fail "expected 5 tarballs, got $n" "$(ls "$TEST_ROOT/out")"
  [ -f "$TEST_ROOT/out/fastassert-9.9.9.tgz" ] || fail "no wrapper tarball" "$(ls "$TEST_ROOT/out")"
  [ -f "$TEST_ROOT/out/fastassert-mcp-cli-linux-x64-9.9.9.tgz" ] || fail "no linux-x64 tarball" "$(ls "$TEST_ROOT/out")"
}
test_platform_binary_mode_0755() {
  packed
  local t
  for t in "$TEST_ROOT"/out/fastassert-mcp-cli-*.tgz; do
    tar -tvzf "$t" package/bin/fastassert | grep '^-rwxr-xr-x' >/dev/null || fail "$t: bin/fastassert is not 0755" "$(tar -tvzf "$t")"
  done
}
test_platform_binary_is_that_platform() {
  packed
  [ "$(tar -xzOf "$TEST_ROOT/out/fastassert-mcp-cli-darwin-arm64-9.9.9.tgz" package/bin/fastassert | tail -n 1)" = "echo darwin_arm64" ] || fail "darwin-arm64 holds the wrong binary"
}
test_no_scripts_anywhere() {
  packed
  local t
  for t in "$TEST_ROOT"/out/*.tgz; do [ "$(pkgjson "$t" '"scripts" in p')" = false ] || fail "$t has scripts"; done
}
test_versions_are_the_tag() {
  packed
  local t
  for t in "$TEST_ROOT"/out/*.tgz; do [ "$(pkgjson "$t" 'p.version')" = 9.9.9 ] || fail "$t version"; done
}
test_optional_dependencies_exact() {
  packed
  [ "$(pkgjson "$TEST_ROOT/out/fastassert-9.9.9.tgz" 'JSON.stringify(p.optionalDependencies)')" = \
    '{"@fastassert/mcp-cli-darwin-arm64":"9.9.9","@fastassert/mcp-cli-darwin-x64":"9.9.9","@fastassert/mcp-cli-linux-arm64":"9.9.9","@fastassert/mcp-cli-linux-x64":"9.9.9"}' ] \
    || fail "optionalDependencies: $(pkgjson "$TEST_ROOT/out/fastassert-9.9.9.tgz" 'JSON.stringify(p.optionalDependencies)')"
}
test_wrapper_has_bin_and_launcher() {
  packed
  [ "$(pkgjson "$TEST_ROOT/out/fastassert-9.9.9.tgz" 'p.bin.fastassert')" = bin/fastassert ] || fail "wrapper bin"
  tar -tvzf "$TEST_ROOT/out/fastassert-9.9.9.tgz" package/bin/fastassert | grep '^-rwxr-xr-x' >/dev/null || fail "launcher not 0755"
  tar -tzf "$TEST_ROOT/out/fastassert-9.9.9.tgz" | grep test/ >/dev/null && fail "tests were packed"
  return 0
}
test_platform_has_no_bin_field() {
  packed
  [ "$(pkgjson "$TEST_ROOT/out/fastassert-mcp-cli-linux-arm64-9.9.9.tgz" '"bin" in p')" = false ] || fail "platform package has bin"
}
test_platform_os_cpu() {
  packed
  [ "$(pkgjson "$TEST_ROOT/out/fastassert-mcp-cli-linux-x64-9.9.9.tgz" 'p.os+"/"+p.cpu+"/"+p.preferUnplugged')" = "linux/x64/true" ] || fail "linux-x64 os/cpu"
  [ "$(pkgjson "$TEST_ROOT/out/fastassert-mcp-cli-darwin-arm64-9.9.9.tgz" 'p.os+"/"+p.cpu')" = "darwin/arm64" ] || fail "darwin-arm64 os/cpu"
}
test_repository_url_in_all() {
  packed
  local t
  for t in "$TEST_ROOT"/out/*.tgz; do
    [ "$(pkgjson "$t" 'p.repository.url')" = "git+https://github.com/FastAssert/fastassert-cli.git" ] || fail "$t repository"
  done
}
# Registries and scanners (npmjs.com, Socket) show a package without a homepage or README as
# unmaintained; every package names the site, and each platform package says what it is for.
test_homepage_in_all() {
  packed
  local t
  for t in "$TEST_ROOT"/out/*.tgz; do
    [ "$(pkgjson "$t" 'p.homepage')" = "https://mcp.fastassert.ai" ] || fail "$t homepage: $(pkgjson "$t" 'p.homepage')"
  done
}
test_platform_readme_says_what_it_is() {
  packed
  local p goos cpu t r
  for p in $PLATFORMS; do
    goos="${p%_*}"; cpu="${p#*_}"; [ "$cpu" = amd64 ] && cpu=x64
    t="$TEST_ROOT/out/fastassert-mcp-cli-$goos-$cpu-9.9.9.tgz"
    r="$(tar -xzOf "$t" package/README.md 2>/dev/null)" || fail "$t has no README.md" "$(tar -tzf "$t")"
    [ "$(printf '%s\n' "$r" | head -n 1)" = "# @fastassert/mcp-cli-$goos-$cpu" ] || fail "$t README heading" "$r"
    [[ "$r" == *"for $goos/$cpu"* ]] || fail "$t README does not name $goos/$cpu" "$r"
    # shellcheck disable=SC2016 # backticks are Markdown, matched literally
    [[ "$r" == *'install [`fastassert`](https://www.npmjs.com/package/fastassert) instead'* ]] || fail "$t README does not point at fastassert" "$r"
    [[ $'\n'"$r"$'\n' == *$'\n'"FastAssert is the contract lockfile and CI gate for what your MCP server exposes to each agent role:"$'\n'* ]] \
      || fail "$t README lacks the product line" "$r"
    [[ "$r" == *"https://mcp.fastassert.ai."* ]] || fail "$t README lacks the homepage" "$r"
    [[ "$r" == *"https://github.com/FastAssert/fastassert-cli."* ]] || fail "$t README lacks the source link" "$r"
    # The same words check-readme.sh refuses in the README: this README is public on npmjs.com too.
    local lc; lc="$(printf '%s' "$r" | tr '[:upper:]' '[:lower:]')"
    [[ ! "$lc" =~ scanner|policy\ compiler|enforceable\ allow-?list|allow\ list ]] || fail "$t README makes a claim check-readme refuses" "$r"
  done
}
test_missing_platform_fails() {
  fixture; rm "$TEST_ROOT/dist/fastassert_${TAG}_linux_arm64.tar.gz"
  run sh "$SCRIPT" "$TEST_ROOT/dist" "$TAG" "$TEST_ROOT/out"; fails_with "linux_arm64"
}
# npm pack runs prepack/prepare/postpack, which in npm-publish.yml would sit next to the OIDC
# token: a wrapper with any script is refused before packing, and packing ignores scripts anyway.
test_wrapper_with_scripts_is_refused_before_packing() {
  fixture
  cp -R "$HERE/../../npm/fastassert" "$TEST_ROOT/wrap"
  node -e 'const f=process.argv[1];const p=require(f);p.scripts={prepack:"touch "+process.argv[2]};require("fs").writeFileSync(f,JSON.stringify(p))' \
    "$TEST_ROOT/wrap/package.json" "$TEST_ROOT/ran"
  rc=0; out="$(NPM_PACK_WRAPPER="$TEST_ROOT/wrap" sh "$SCRIPT" "$TEST_ROOT/dist" "$TAG" "$TEST_ROOT/out" 2>&1)" || rc=$?
  fails_with "scripts"
  [ ! -e "$TEST_ROOT/ran" ] || fail "a lifecycle script ran"
}
test_stale_tarballs_are_removed() {
  fixture; mkdir -p "$TEST_ROOT/out"; printf 'old' > "$TEST_ROOT/out/fastassert-0.0.1.tgz"
  run sh "$SCRIPT" "$TEST_ROOT/dist" "$TAG" "$TEST_ROOT/out"; passes
  [ ! -e "$TEST_ROOT/out/fastassert-0.0.1.tgz" ] || fail "a stale tarball was kept"
}
test_traversal_tag_fails() { fixture; run sh "$SCRIPT" "$TEST_ROOT/dist" "v1/../../x" "$TEST_ROOT/out"; fails_with "tag"; }
test_bad_tag_fails() { fixture; run sh "$SCRIPT" "$TEST_ROOT/dist" "9.9.9" "$TEST_ROOT/out"; fails_with "tag"; }

FILTER="${1:-}"
pass=0; failed=0
echo "npm-pack.sh tests"
for t in $(compgen -A function test_); do
  case "$t" in *"$FILTER"*) ;; *) continue ;; esac
  TEST_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/fa-npmpack-test.XXXXXX")"
  if result="$( ( trap 'rm -rf "$TEST_ROOT"' EXIT; "$t" ) 2>&1 )"; then pass=$((pass + 1)); printf '  PASS  %s\n' "$t"
  else failed=$((failed + 1)); printf '  FAIL  %s\n' "$t"; printf '%s\n' "$result" | head -n 20 | sed 's/^/        /'; fi
done
echo "passed=$pass failed=$failed"
[ "$failed" -eq 0 ]
