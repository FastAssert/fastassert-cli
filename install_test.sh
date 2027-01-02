#!/usr/bin/env bash
# Tests for install.sh — the script that runs on a stranger's machine via `curl | sh`.
#
# install.sh calls `main "$@"` on its last line (deliberately — a truncated pipe must not execute
# half a script), so these tests source a copy with that final line stripped, then override the
# two network functions to serve a local fixture. That keeps the tested code identical to the
# shipped code apart from the entry point.
#
# A second, end-to-end layer runs the pinned script exactly the way `curl | sh` does:
# `cat install.pinned.sh | env -i … sh`, with a fake `curl` and a fake `uname` first on PATH. The
# fake curl serves files from a fixture dir, logs its argv and every URL, and treats any URL
# outside https://github.com/FastAssert/fastassert-cli/releases/download/<ver>/ as a failure.
# Nothing here touches the network or opens a port, and install.sh has no test hook: the fakes
# on PATH are the only seam.
#
# Each check is a test_* function run in its own subshell. `bash install_test.sh <filter>` runs
# only the tests whose name contains <filter>. The last line is `passed=N failed=M skipped=K`.
# Bash 3.2 compatible (stock macOS).
# shellcheck disable=SC2317 # test_* functions are invoked indirectly (shellcheck 0.9 flags them)
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALLER="$HERE/install.sh"
VERSION="v9.9.9"
PREFIX="https://github.com/FastAssert/fastassert-cli/releases/download/${VERSION}/"
export COPYFILE_DISABLE=1 # no macOS AppleDouble members in fixture archives

# --- shells ----------------------------------------------------------------------------------
# Every end-to-end scenario runs once per distinct shell: sh, dash if present, and bash --posix
# on Linux (where sh is usually dash). Paths are resolved so the same binary never runs twice.
resolve_cmd() {
  local p l
  p="$(command -v "$1")" || return 1
  while [ -L "$p" ]; do
    l="$(readlink "$p")"
    case "$l" in /*) p="$l" ;; *) p="$(dirname "$p")/$l" ;; esac
  done
  printf '%s/%s\n' "$(cd "$(dirname "$p")" && pwd -P)" "$(basename "$p")"
}
SHELLS=()
seen=" "
for cand in sh dash; do
  r="$(resolve_cmd "$cand")" || continue
  case "$seen" in *" $r "*) continue ;; esac
  seen="$seen$r "
  SHELLS+=("$r")
done
if [ "$(uname -s)" = "Linux" ] && r="$(resolve_cmd bash)"; then
  SHELLS+=("$r --posix")
fi
SH="${SHELLS[0]}"

# --- assertions --------------------------------------------------------------------------------
# Each test runs in a subshell, so `fail` ends only that test.
fail() { printf '    %s\n' "$@"; exit 1; }
skip() { printf '%s\n' "$*"; exit 77; }
show() { printf '%s\n' "--- [$SH] rc=$rc" "$out" "--- curl log:"; cat "$w/curl.log" 2>/dev/null; }
has() { [[ "$out" == *"$1"* ]] || fail "output lacks: $1" "$(show)"; }
lacks() { [[ "$out" != *"$1"* ]] || fail "output must not contain: $1" "$(show)"; }
rc_nonzero() { [ "$rc" -ne 0 ] || fail "expected a non-zero exit" "$(show)"; }
rc_zero() { [ "$rc" -eq 0 ] || fail "expected exit 0" "$(show)"; }
empty_dir() { [ -z "$(ls -A "$1" 2>/dev/null)" ] || fail "$1 is not empty: $(ls -A "$1")" "$(show)"; }
nothing_installed() { empty_dir "$w/out"; }
no_requests() { [ ! -s "$w/curl.log" ] || fail "curl was called" "$(show)"; }
requests() { grep '^URL ' "$w/curl.log" 2>/dev/null | sed "s|^URL ${PREFIX}||"; }
# requests_are NAME... : exactly these requests, in this order
requests_are() {
  local want got
  want="$(printf '%s\n' "$@")"
  got="$(requests)"
  [ "$got" = "$want" ] || fail "requests were:" "$got" "expected:" "$want" "$(show)"
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  else shasum -a 256 "$1" | awk '{print $1}'; fi
}

# --- work dir and fakes ------------------------------------------------------------------------
new_work() {
  w="$(mktemp -d "$TEST_ROOT/w.XXXXXX")" && w="$(cd "$w" && pwd -P)" || exit 1
  mkdir -p "$w/bin" "$w/home" "$w/tmp" "$w/out" "$w/release"
  : > "$w/curl.log"
  ln -s "$FAKES/curl" "$w/bin/curl"
  ln -s "$FAKES/uname" "$w/bin/uname"
}

# write_fakes DIR — written once per suite run and symlinked into each work dir: macOS checks every
# newly written executable on its first run, which costs about half a second per fresh copy.
write_fakes() {
  cat > "$1/curl" <<'EOF'
#!/bin/sh
# Fake curl: serves $FAKE_RELEASE/<name> for $FAKE_PREFIX<name>, never touches the network.
printf 'ARGV %s\n' "$*" >> "$FAKE_LOG"
dest=""; prev=""; url=""
for a in "$@"; do
  [ "$prev" = "-o" ] && dest="$a"
  prev="$a"; url="$a"
done
printf 'URL %s\n' "$url" >> "$FAKE_LOG"
name="${url#"$FAKE_PREFIX"}"
case "$url" in "$FAKE_PREFIX"*) ;; *) name="" ;; esac
case "$name" in
  ""|*/*) printf 'UNEXPECTED_URL %s\n' "$url" >> "$FAKE_LOG"; printf '000'; exit 6 ;;
esac
if [ -n "${FAKE_CURL_FAIL:-}" ]; then printf '000'; exit "$FAKE_CURL_FAIL"; fi
f="$FAKE_RELEASE/$name"
if [ ! -f "$f" ]; then printf '404'; exit 0; fi
if [ "${FAKE_CURL_MIDBODY:-}" = "$name" ]; then
  size="$(wc -c < "$f")"
  head -c "$((size / 2))" "$f" > "$dest"
  printf '200'
  exit 18
fi
cp "$f" "$dest"
printf '200'
EOF
  cat > "$1/uname" <<'EOF'
#!/bin/sh
# Fake uname: -s from FAKE_UNAME_S, -m from FAKE_UNAME_M (unset -> Linux / x86_64).
printf '%s\n' "$*" >> "$FAKE_UNAME_LOG"
case "${1:-}" in
  -m) printf '%s\n' "${FAKE_UNAME_M-x86_64}" ;;
  *)  printf '%s\n' "${FAKE_UNAME_S-Linux}" ;;
esac
EOF
  chmod +x "$1/curl" "$1/uname"
}

# run_installer SCRIPT [VAR=value ...] — pipes SCRIPT into a clean `$SH`, the way `curl | sh` does.
# Sets $out (stdout+stderr) and $rc (the shell's exit code).
# RUN_UNSET="NAME ..." leaves those default variables out of the environment entirely.
run_installer() {
  local script="$1" kv base=()
  shift
  for kv in "HOME=$w/home" "PATH=$w/bin:/usr/bin:/bin" "TMPDIR=$w/tmp" "FAKE_LOG=$w/curl.log" \
            "FAKE_UNAME_LOG=$w/uname.log" "FAKE_RELEASE=$w/release" "FAKE_PREFIX=$PREFIX" \
            "FASTASSERT_INSTALL_DIR=$w/out"; do
    case " ${RUN_UNSET:-} " in *" ${kv%%=*} "*) continue ;; esac
    base+=("$kv")
  done
  # shellcheck disable=SC2086 # $SH may be "bash --posix"
  out="$(cat "$script" | env -i "${base[@]}" "$@" $SH 2>&1; exit "${PIPESTATUS[1]}")"
  rc=$?
}

# pin_installer VERSION HASH OUT — runs the pin recipe documented inside install.sh (between the
# `>>> pin recipe` and `<<< pin recipe` comment lines), exactly as the site repo will.
pin_recipe() {
  sed -n '/^# >>> pin recipe$/,/^# <<< pin recipe$/p' "$INSTALLER" | sed -e '1d' -e '$d' -e 's/^#   //'
}
pin_installer() {
  local recipe
  recipe="$(pin_recipe)"
  [ -n "$recipe" ] || { echo "install.sh documents no pin recipe" >&2; return 1; }
  v="$1" h="$2" in="$INSTALLER" out="$3" sh -c "$recipe"
}
# force_pin VERSION HASH OUT — bypasses the recipe's validation, to prove check_pin refuses too.
force_pin() {
  sed -e "s/^PINNED_VERSION=''\$/PINNED_VERSION='$1'/" \
      -e "s/^PINNED_SUMS_SHA256=''\$/PINNED_SUMS_SHA256='$2'/" "$INSTALLER" > "$3"
}

# make_release [VARIANT] [OS] [ARCH] — a fixture release in $w/release: one archive and a
# SHA256SUMS over it, plus $w/install.pinned.sh pinned to v9.9.9 and that SUMS.
# Sets ARCHIVE (path), ARCHIVE_NAME, EXPECTED_BIN, SUMS_HASH, PINNED.
make_release() {
  local variant="${1:-clean}" os="${2:-linux}" arch="${3:-amd64}" b="$w/build"
  ARCHIVE_NAME="fastassert_${VERSION}_${os}_${arch}.tar.gz"
  ARCHIVE="$w/release/$ARCHIVE_NAME"
  rm -rf "$b"; mkdir -p "$b/sub"
  printf '#!/bin/sh\necho "fastassert v9.9.9"\n' > "$b/sub/fastassert"
  chmod +x "$b/sub/fastassert"
  EXPECTED_BIN="$w/expected-fastassert"
  cp -p "$b/sub/fastassert" "$EXPECTED_BIN"
  case "$variant" in
    clean) (cd "$b/sub" && tar -czf "$ARCHIVE" fastassert) ;;
    license) # GoReleaser's default archive layout
      printf 'Apache-2.0\n' > "$b/sub/LICENSE"; printf '# fastassert\n' > "$b/sub/README.md"
      (cd "$b/sub" && tar -czf "$ARCHIVE" LICENSE README.md fastassert) ;;
    traversal) # ../escape next to a good binary; the source is removed so a write would show
      printf 'escaped\n' > "$b/escape"
      (cd "$b/sub" && tar -czPf "$ARCHIVE" ../escape fastassert) && rm "$b/escape" ;;
    absolute)
      printf 'escaped\n' > "$b/abs-escape"
      (cd "$b/sub" && tar -czPf "$ARCHIVE" "$b/abs-escape" fastassert) && rm "$b/abs-escape" ;;
    symlink-binary)
      rm "$b/sub/fastassert"; ln -s /bin/sh "$b/sub/fastassert"
      (cd "$b/sub" && tar -czf "$ARCHIVE" fastassert) ;;
    any-symlink)
      ln -s /etc/passwd "$b/sub/link"
      (cd "$b/sub" && tar -czf "$ARCHIVE" fastassert link) ;;
    hardlink) # `a` first, so the `fastassert` member is stored as a hard link to it
      mv "$b/sub/fastassert" "$b/sub/a"; ln "$b/sub/a" "$b/sub/fastassert"
      (cd "$b/sub" && tar -czf "$ARCHIVE" a fastassert) ;;
    readme-only)
      printf '# fastassert\n' > "$b/sub/README.md"
      (cd "$b/sub" && tar -czf "$ARCHIVE" README.md) ;;
    nested)
      mkdir "$b/sub/x"; mv "$b/sub/fastassert" "$b/sub/x/fastassert"
      (cd "$b/sub" && tar -czf "$ARCHIVE" x) ;;
    garbage) printf 'this is not a gzip archive\n%.0s' 1 2 3 4 5 6 7 8 > "$ARCHIVE" ;;
    *) echo "unknown variant $variant" >&2; return 1 ;;
  esac || return 1
  write_sums "$ARCHIVE_NAME"
  repin
}
# write_sums NAME — SHA256SUMS over the archive, two spaces between hash and name.
write_sums() { printf '%s  %s\n' "$(sha256 "$ARCHIVE")" "$1" > "$w/release/SHA256SUMS"; }
# repin — pin $w/install.pinned.sh to the current SHA256SUMS.
repin() {
  SUMS_HASH="$(sha256 "$w/release/SHA256SUMS")"
  PINNED="$w/install.pinned.sh"
  pin_installer "$VERSION" "$SUMS_HASH" "$PINNED"
}

# =============================================================================================
# Task 1: identity and pin
# =============================================================================================

test_main_is_last_line() {
  [ "$(tail -n 1 "$INSTALLER")" = 'main "$@"' ] || fail "last line is not main \"\$@\""
  [ "$(tail -c 1 "$INSTALLER" | od -An -c | tr -d ' ')" = '\n' ] || fail "no trailing newline"
}

test_no_legacy_references() {
  local hits
  # Bracketed letters so the pattern never matches this file itself. Since cli#98 the legacy
  # repos carry a "legacy-" prefix and FastAssert/fastassert-cli is this product's repo.
  hits="$(grep -nE 'FastAssert/[l]egacy-|FastAssert/fastassert-[m]cp-|get\.fastassert\.ai|fastassert-[r]unner|runner (install|run)' "$INSTALLER" "$HERE/install_test.sh")"
  [ -z "$hits" ] || fail "legacy references:" "$hits"
}

test_pin_placeholders_present_once() {
  [ "$(grep -c "^PINNED_VERSION=''\$" "$INSTALLER")" = 1 ] || fail "PINNED_VERSION placeholder not exactly once"
  [ "$(grep -c "^PINNED_SUMS_SHA256=''\$" "$INSTALLER")" = 1 ] || fail "PINNED_SUMS_SHA256 placeholder not exactly once"
}

test_harness_fakes_active() {
  new_work
  local got
  got="$(env -i PATH="$w/bin:/usr/bin:/bin" sh -c 'command -v curl; command -v uname')"
  [ "$got" = "$(printf '%s\n%s' "$w/bin/curl" "$w/bin/uname")" ] || fail "fakes not first on PATH: $got"
}

test_unpinned_copy_refuses() {
  for SH in "${SHELLS[@]}"; do
    new_work; make_release || fail "fixture"
    run_installer "$INSTALLER"
    rc_nonzero; has "not pinned"; no_requests; nothing_installed
  done
}

test_malformed_pin_refuses() {
  local good bad v h
  for SH in "${SHELLS[@]}"; do
    new_work; make_release || fail "fixture"
    good="$SUMS_HASH"
    for bad in "v1 foo|$good" "1.0.0|$good" "v1;rm|$good" "$VERSION|${good%?}" \
               "$VERSION|$(printf '%s' "$good" | tr 'a-f' 'A-F')" "$VERSION|"; do
      v="${bad%%|*}"; h="${bad#*|}"
      force_pin "$v" "$h" "$w/bad.sh"
      grep -qxF "PINNED_VERSION='$v'" "$w/bad.sh" || fail "force_pin did not apply: $bad"
      run_installer "$w/bad.sh"
      rc_nonzero; has "not pinned"; no_requests; nothing_installed
    done
  done
}

test_pin_recipe_refuses_injection() {
  new_work; make_release || fail "fixture"
  local v nl
  nl='
'
  for v in "v1\$(touch $w/pwned)" "v1\`touch $w/pwned\`" "v1/x" "v1&x" "v1${nl}touch $w/pwned" "v1'x" ""; do
    if pin_installer "$v" "$SUMS_HASH" "$w/inj.sh" 2>/dev/null; then fail "recipe accepted version: $v"; fi
  done
  for v in "$SUMS_HASH\$(touch $w/pwned)" "${SUMS_HASH}${nl}x" "${SUMS_HASH%?}/" "${SUMS_HASH%?}&" ""; do
    if pin_installer "$VERSION" "$v" "$w/inj.sh" 2>/dev/null; then fail "recipe accepted hash: $v"; fi
  done
  [ ! -e "$w/pwned" ] || fail "an injected command ran"
  pin_installer "$VERSION" "$SUMS_HASH" "$w/ok.sh" || fail "recipe refused a valid pin"
  [ "$(grep -c "^PINNED_VERSION='$VERSION'\$" "$w/ok.sh")" = 1 ] || fail "version not pinned once"
  [ "$(grep -c "^PINNED_SUMS_SHA256='$SUMS_HASH'\$" "$w/ok.sh")" = 1 ] || fail "hash not pinned once"
  [ "$(diff "$INSTALLER" "$w/ok.sh" | grep -c '^[<>]')" = 4 ] || fail "the recipe changed more than the two pin lines"
}

test_env_cannot_override_pin() {
  for SH in "${SHELLS[@]}"; do
    new_work; make_release || fail "fixture"
    printf '%s  %s\n' "$(sha256 "$ARCHIVE")" "extra.tar.gz" >> "$w/release/SHA256SUMS"
    run_installer "$PINNED" PINNED_VERSION=v6.6.6 PINNED_SUMS_SHA256="$(sha256 "$w/release/SHA256SUMS")"
    rc_nonzero; has "does not match the hash pinned"; nothing_installed
    requests_are SHA256SUMS
    grep -qF "URL ${PREFIX}SHA256SUMS" "$w/curl.log" || fail "v9.9.9 not requested" "$(show)"
  done
}

test_fastassert_version_env_refused() {
  for SH in "${SHELLS[@]}"; do
    new_work; make_release || fail "fixture"
    run_installer "$PINNED" FASTASSERT_VERSION=v1.0.0
    rc_nonzero; has "pinned to v9.9.9"; no_requests; nothing_installed
  done
}

test_downloads_only_from_new_repo() {
  for SH in "${SHELLS[@]}"; do
    new_work; make_release || fail "fixture"
    run_installer "$PINNED"
    rc_zero
    ! grep -q 'UNEXPECTED_URL' "$w/curl.log" || fail "unexpected URL" "$(show)"
    ! grep -q 'api\.github\.com' "$w/curl.log" || fail "api.github.com requested" "$(show)"
    [ "$(grep -c '^URL ' "$w/curl.log")" = "$(grep -c "^URL ${PREFIX}" "$w/curl.log")" ] || fail "URL outside the new repo" "$(show)"
  done
}

test_clean_install() {
  for SH in "${SHELLS[@]}"; do
    new_work; make_release || fail "fixture"
    run_installer "$PINNED"
    rc_zero; has "installed fastassert v9.9.9 to $w/out/fastassert"
    requests_are SHA256SUMS "$ARCHIVE_NAME"
    cmp -s "$EXPECTED_BIN" "$w/out/fastassert" || fail "installed binary differs" "$(show)"
    [ -x "$w/out/fastassert" ] || fail "not executable"
    [ "$(ls -A "$w/out")" = "fastassert" ] || fail "extra files in out/: $(ls -A "$w/out")"
  done
}

test_install_dir_with_spaces() {
  local d
  for SH in "${SHELLS[@]}"; do
    new_work; make_release || fail "fixture"
    d="$w/out/my dir/with  spaces"
    run_installer "$PINNED" FASTASSERT_INSTALL_DIR="$d"
    rc_zero; has "installed fastassert v9.9.9 to $d/fastassert"
    cmp -s "$EXPECTED_BIN" "$d/fastassert" || fail "binary not installed in the spaced dir" "$(show)"
  done
}

test_temp_dir_removed() {
  for SH in "${SHELLS[@]}"; do
    new_work; make_release || fail "fixture"
    run_installer "$PINNED"
    rc_zero; empty_dir "$w/tmp"
    printf 'tampered' >> "$ARCHIVE"
    run_installer "$PINNED"
    rc_nonzero; empty_dir "$w/tmp"
  done
}

# =============================================================================================
# Task 2: unsupported platform refuses
# =============================================================================================

# load_lib SCRIPT — source SCRIPT without its last line (`main "$@"`), into the current subshell.
load_lib() {
  sed '$ d' "$1" > "$w/lib.sh"
  # shellcheck disable=SC1091
  . "$w/lib.sh"
}

test_platform_mapping() {
  new_work
  local pair got
  for pair in "Linux x86_64=linux amd64" "Linux amd64=linux amd64" "Linux aarch64=linux arm64" \
              "Linux arm64=linux arm64" "Darwin arm64=darwin arm64" "Darwin x86_64=darwin amd64"; do
    got="$( load_lib "$INSTALLER"
      FAKE_S="${pair%% *}"; FAKE_M="${pair#* }"; FAKE_M="${FAKE_M%%=*}"
      # shellcheck disable=SC2317,SC2329
      uname() { if [ "$1" = "-s" ]; then echo "$FAKE_S"; else echo "$FAKE_M"; fi; }
      detect_platform 2>&1 )"
    [ "$got" = "${pair#*=}" ] || fail "${pair%%=*} mapped to '$got', want '${pair#*=}'"
  done
}

test_unsupported_arch_refuses() {
  local m
  for SH in "${SHELLS[@]}"; do
    new_work; make_release || fail "fixture"
    for m in armv7l armv6l i386 i686 ppc64le s390x riscv64 mips64 "" "x86_64;touch $w/pwned"; do
      run_installer "$PINNED" FAKE_UNAME_M="$m"
      rc_nonzero; has "unsupported architecture"; no_requests; nothing_installed
      [ ! -e "$w/pwned" ] || fail "uname output was executed"
    done
  done
}

test_unsupported_os_refuses() {
  local s
  for SH in "${SHELLS[@]}"; do
    new_work; make_release || fail "fixture"
    for s in MINGW64_NT-10.0 MSYS_NT-10.0 CYGWIN_NT-10.0 FreeBSD SunOS "" "Linux "; do
      run_installer "$PINNED" FAKE_UNAME_S="$s"
      rc_nonzero; has "unsupported operating system"; has "Windows"; no_requests; nothing_installed
    done
  done
}

# Windows users get a way forward, not just a refusal (cli#6, D1): WSL now, native in v0.1.x.
test_windows_message_names_wsl() {
  local s
  for SH in "${SHELLS[@]}"; do
    new_work; make_release || fail "fixture"
    for s in MINGW64_NT-10.0 MSYS_NT-10.0 CYGWIN_NT-10.0; do
      run_installer "$PINNED" FAKE_UNAME_S="$s"
      rc_nonzero; has "WSL"; has "v0.1.x"; no_requests; nothing_installed
    done
  done
}

test_unsupported_platform_downloads_nothing() {
  for SH in "${SHELLS[@]}"; do
    new_work; make_release || fail "fixture"
    run_installer "$PINNED" FAKE_UNAME_M=armv7l
    rc_nonzero; no_requests; nothing_installed; empty_dir "$w/tmp"
    grep -qx -- '-m' "$w/uname.log" || fail "the fake uname was not consulted" "$(show)"
  done
}

# =============================================================================================
# Task 3: checksums
# =============================================================================================

test_tampered_archive_aborts() {
  for SH in "${SHELLS[@]}"; do
    new_work; make_release || fail "fixture"
    # Corrupt the archive AFTER the sums were computed — exactly the substituted-artifact case.
    printf 'tampered' >> "$ARCHIVE"
    run_installer "$PINNED"
    rc_nonzero; has "CHECKSUM MISMATCH"; nothing_installed
    requests_are SHA256SUMS "$ARCHIVE_NAME"
  done
}

test_tampered_sums_aborts() {
  for SH in "${SHELLS[@]}"; do
    new_work; make_release || fail "fixture"
    # An attacker who controls the release swaps the archive AND rewrites SHA256SUMS to match.
    printf 'tampered' >> "$ARCHIVE"
    write_sums "$ARCHIVE_NAME"
    run_installer "$PINNED"
    rc_nonzero; has "does not match the hash pinned"; nothing_installed
    requests_are SHA256SUMS
  done
}

test_sums_without_entry_aborts() {
  for SH in "${SHELLS[@]}"; do
    new_work; make_release || fail "fixture"
    printf '%s  %s\n' "$(sha256 "$ARCHIVE")" "fastassert_${VERSION}_darwin_arm64.tar.gz" > "$w/release/SHA256SUMS"
    repin || fail "repin"
    run_installer "$PINNED"
    rc_nonzero; has "has no build for linux/amd64"; nothing_installed
    requests_are SHA256SUMS
  done
}

test_sums_malformed_fails_closed() {
  local h line cr variant
  cr="$(printf '\r')"
  for SH in "${SHELLS[@]}"; do
    for variant in duplicate nonhex short crlf star empty; do
      new_work; make_release || fail "fixture"
      h="$(sha256 "$ARCHIVE")"; line="$h  $ARCHIVE_NAME"
      case "$variant" in
        duplicate) printf '%s\n%s\n' "$line" "$line" ;;
        nonhex) printf '%s  %s\n' "$(printf '%s' "$h" | tr '0-9' 'g-p')" "$ARCHIVE_NAME" ;;
        short) printf '%s  %s\n' "${h%?}" "$ARCHIVE_NAME" ;;
        crlf) printf '%s%s\n' "$line" "$cr" ;;
        star) printf '%s *%s\n' "$h" "$ARCHIVE_NAME" ;;
        empty) : ;;
      esac > "$w/release/SHA256SUMS"
      repin || fail "repin"
      run_installer "$PINNED"
      [ "$rc" -ne 0 ] || fail "malformed SHA256SUMS ($variant) installed" "$(show)"
      case "$variant" in
        duplicate|nonhex|short) has "duplicate or malformed entry" ;;
        *) has "has no build for linux/amd64" ;; # crlf, star, empty: no line ends in "  <archive>"
      esac
      requests_are SHA256SUMS
      nothing_installed
    done
  done
}

test_sums_404_refuses() {
  for SH in "${SHELLS[@]}"; do
    new_work; make_release || fail "fixture"
    rm "$w/release/SHA256SUMS"
    run_installer "$PINNED"
    rc_nonzero; has "could not download SHA256SUMS"; nothing_installed
    requests_are SHA256SUMS
  done
}

test_midbody_failure_installs_nothing() {
  for SH in "${SHELLS[@]}"; do
    new_work; make_release || fail "fixture"
    run_installer "$PINNED" FAKE_CURL_MIDBODY="$ARCHIVE_NAME"
    rc_nonzero; has "could not reach github.com"; nothing_installed; empty_dir "$w/tmp"
  done
}

test_no_sha_tool_refuses_before_download() {
  new_work; make_release || fail "fixture"
  out="$( load_lib "$PINNED"
    # shellcheck disable=SC2317,SC2329
    # (no `case` here: bash 3.2 misparses a case inside a function inside $(...))
    command() { if [ "$2" = sha256sum ] || [ "$2" = shasum ]; then return 1; fi; builtin command "$@"; }
    # shellcheck disable=SC2317,SC2329
    http_get() { echo "HTTP_GET_CALLED $1"; printf '200'; }
    # shellcheck disable=SC2317,SC2329
    uname() { if [ "$1" = "-s" ]; then echo Linux; else echo x86_64; fi; }
    unset FASTASSERT_VERSION
    TMPDIR="$w/tmp" FASTASSERT_INSTALL_DIR="$w/out" main 2>&1 )"
  rc=$?
  rc_nonzero; has "no sha256 tool"; lacks "HTTP_GET_CALLED"; nothing_installed; empty_dir "$w/tmp"
}

# =============================================================================================
# Task 4: hostile archive
# =============================================================================================

# fixture_has REGEX [long] — the fixture archive really holds the hostile entry (names, or the
# `tar -tv` long listing). If the local tar sanitised it when creating the archive, the test
# FAILS instead of passing vacuously.
fixture_has() {
  local listing
  if [ "${2:-}" = long ]; then listing="$(tar -tvzf "$ARCHIVE" 2>&1)"; else listing="$(tar -tzf "$ARCHIVE" 2>&1)"; fi
  printf '%s\n' "$listing" | grep -E -- "$1" >/dev/null || fail "fixture lacks the hostile entry /$1/; listing:" "$listing"
}

test_archive_path_traversal_refused() {
  for SH in "${SHELLS[@]}"; do
    new_work; make_release traversal || fail "fixture"
    fixture_has '^\.\./escape$'
    run_installer "$PINNED"
    rc_nonzero; has "unsafe entry"; nothing_installed
  done
}

# Function level, with $tmp kept after the call: inspect_archive refuses the traversal entry, and
# even a direct extract_binary writes only the `fastassert` member, never $tmp/x/../escape.
test_archive_traversal_not_written() {
  new_work; make_release traversal || fail "fixture"
  fixture_has '^\.\./escape$'
  mkdir "$w/kept"
  out="$( load_lib "$PINNED"; tmp="$w/kept"
    rc=0; inspect_archive "$ARCHIVE" || rc=$?
    echo "inspect=$rc"
    rc=0; extract_binary "$ARCHIVE" "$tmp/x" || rc=$?
    echo "extract=$rc" )"
  rc=$?
  has "inspect=2"
  [ ! -e "$w/kept/escape" ] && [ ! -e "$w/kept/x/../escape" ] || fail "../escape was written" "$(ls -la "$w/kept")"
  [ "$(ls -A "$w/kept/x" 2>/dev/null)" = "fastassert" ] || fail "extract_binary wrote more than fastassert: $(ls -A "$w/kept/x")"
}

test_archive_absolute_path_refused() {
  for SH in "${SHELLS[@]}"; do
    new_work; make_release absolute || fail "fixture"
    fixture_has "^/.*/abs-escape\$"
    run_installer "$PINNED"
    rc_nonzero; has "unsafe entry"; nothing_installed
    [ ! -e "$w/build/abs-escape" ] || fail "the absolute entry was written"
  done
}

test_archive_symlink_binary_refused() {
  for SH in "${SHELLS[@]}"; do
    new_work; make_release symlink-binary || fail "fixture"
    fixture_has '^l.* fastassert -> /bin/sh$' long
    run_installer "$PINNED"
    rc_nonzero; has "unsafe entry"; nothing_installed
    [ ! -L "$w/out/fastassert" ] || fail "a symlink was installed"
  done
}

test_archive_any_symlink_refused() {
  for SH in "${SHELLS[@]}"; do
    new_work; make_release any-symlink || fail "fixture"
    fixture_has '^l.* link -> /etc/passwd$' long
    run_installer "$PINNED"
    rc_nonzero; has "unsafe entry"; nothing_installed
  done
}

test_archive_hardlink_refused() {
  for SH in "${SHELLS[@]}"; do
    new_work; make_release hardlink || fail "fixture"
    fixture_has '^h.* fastassert link to a$' long
    run_installer "$PINNED"
    rc_nonzero; has "unsafe entry"; nothing_installed
  done
}

test_archive_without_binary_refused() {
  local variant
  for SH in "${SHELLS[@]}"; do
    for variant in readme-only nested; do
      new_work; make_release "$variant" || fail "fixture"
      [ "$variant" = nested ] && fixture_has '^x/fastassert$'
      run_installer "$PINNED"
      rc_nonzero; has "no top-level 'fastassert'"; nothing_installed
    done
  done
}

test_archive_not_gzip_refused() {
  for SH in "${SHELLS[@]}"; do
    new_work; make_release garbage || fail "fixture"
    run_installer "$PINNED"
    rc_nonzero; has "could not read"; nothing_installed
  done
}

test_archive_with_license_readme_ok() {
  for SH in "${SHELLS[@]}"; do
    new_work; make_release license || fail "fixture"
    fixture_has '^LICENSE$'; fixture_has '^README\.md$'
    run_installer "$PINNED"
    rc_zero; has "installed fastassert v9.9.9"
    [ "$(ls -A "$w/out")" = "fastassert" ] || fail "only fastassert may land in out/: $(ls -A "$w/out")"
    cmp -s "$EXPECTED_BIN" "$w/out/fastassert" || fail "installed binary differs"
  done
}

# =============================================================================================
# Task 5: install dir and the existing binary
# =============================================================================================

no_staging_leftover() {
  local left
  left="$(find "$w/out" -name '.fastassert.install.*' 2>/dev/null)"
  [ -z "$left" ] || fail "staging file left behind: $left"
}

test_unwritable_dir_refuses_without_sudo() {
  [ "$(id -u)" -ne 0 ] || skip "root can write a 555 dir"
  for SH in "${SHELLS[@]}"; do
    new_work; make_release || fail "fixture"
    chmod 555 "$w/out"
    run_installer "$PINNED"
    chmod 755 "$w/out"
    rc_nonzero; has "never calls sudo"; nothing_installed
  done
}

test_install_dir_is_a_file_refuses() {
  for SH in "${SHELLS[@]}"; do
    new_work; make_release || fail "fixture"
    printf 'keep me\n' > "$w/afile"; cp "$w/afile" "$w/afile.orig"
    run_installer "$PINNED" FASTASSERT_INSTALL_DIR="$w/afile"
    rc_nonzero; has "not a directory"
    cmp -s "$w/afile" "$w/afile.orig" || fail "the file was changed"
  done
}

test_directory_at_target_refuses() {
  for SH in "${SHELLS[@]}"; do
    new_work; make_release || fail "fixture"
    mkdir "$w/out/fastassert"
    run_installer "$PINNED"
    rc_nonzero; has "is a directory"
    [ -z "$(ls -A "$w/out/fastassert")" ] || fail "something was moved into the directory"
    no_staging_leftover
  done
}

test_existing_binary_untouched_on_failure() {
  local scenario extra
  for SH in "${SHELLS[@]}"; do
    for scenario in tampered-archive tampered-sums no-entry traversal no-binary midbody unwritable; do
      new_work
      case "$scenario" in
        traversal) make_release traversal ;;
        no-binary) make_release readme-only ;;
        *) make_release ;;
      esac || fail "fixture"
      extra="FAKE_UNUSED=1"
      case "$scenario" in
        tampered-archive) printf 'tampered' >> "$ARCHIVE" ;;
        tampered-sums) printf 'tampered' >> "$ARCHIVE"; write_sums "$ARCHIVE_NAME" ;;
        no-entry) printf '%s  other.tar.gz\n' "$(sha256 "$ARCHIVE")" > "$w/release/SHA256SUMS"; repin || fail "repin" ;;
        midbody) extra="FAKE_CURL_MIDBODY=$ARCHIVE_NAME" ;;
        unwritable) [ "$(id -u)" -ne 0 ] || continue ;;
      esac
      printf '#!/bin/sh\necho sentinel\n' > "$w/out/fastassert"; chmod 755 "$w/out/fastassert"
      cp -p "$w/out/fastassert" "$w/sentinel"
      [ "$scenario" = unwritable ] && chmod 555 "$w/out"
      run_installer "$PINNED" "$extra"
      chmod 755 "$w/out"
      [ "$rc" -ne 0 ] || fail "$scenario: expected a non-zero exit" "$(show)"
      cmp -s "$w/sentinel" "$w/out/fastassert" || fail "$scenario: the existing binary changed" "$(show)"
      [ "$(ls -A "$w/out")" = "fastassert" ] || fail "$scenario: leftovers in out/: $(ls -A "$w/out")"
    done
  done
}

test_existing_binary_not_executed() {
  for SH in "${SHELLS[@]}"; do
    new_work; make_release || fail "fixture"
    printf '#!/bin/sh\ntouch "%s/ran"\n' "$w" > "$w/out/fastassert"; chmod 755 "$w/out/fastassert"
    run_installer "$PINNED"
    rc_zero; has "replacing existing"
    [ ! -e "$w/ran" ] || fail "the existing binary was executed"
    cmp -s "$EXPECTED_BIN" "$w/out/fastassert" || fail "the upgrade did not replace the binary"
    [ -x "$w/out/fastassert" ] || fail "not executable after upgrade"
    no_staging_leftover
  done
}

test_off_path_hint() {
  for SH in "${SHELLS[@]}"; do
    new_work; make_release || fail "fixture"
    run_installer "$PINNED"
    rc_zero; has "export PATH=\"$w/out:\$PATH\""
    run_installer "$PINNED" PATH="$w/bin:$w/out:/usr/bin:/bin"
    rc_zero; lacks "export PATH="
  done
}

# A relative install dir is reported, and put in the PATH hint, as an absolute path: the hint goes
# into a shell profile, where a relative one would depend on the current directory. "-" and "-x"
# must not be read as the previous directory or as an option.
test_relative_install_dir() {
  local d
  for SH in "${SHELLS[@]}"; do
    for d in bin ./bin "a b/bin" - -x; do
      new_work; make_release || fail "fixture"
      mkdir "$w/cwd"; cd "$w/cwd" || fail "fixture"
      run_installer "$PINNED" FASTASSERT_INSTALL_DIR="$d" OLDPWD="$w/home" CDPATH="$w/home"
      rc_zero
      cmp -s "$EXPECTED_BIN" "$w/cwd/$d/fastassert" || fail "$d: not installed in $w/cwd/$d" "$(show)"
      has "installed fastassert v9.9.9 to $w/cwd/${d#./}/fastassert"
      has "export PATH=\"$w/cwd/${d#./}:\$PATH\""
      empty_dir "$w/home"
    done
  done
}

# The folder that is checked is the folder installed into, as the system resolves it: in link/../bin
# the ".." follows the link. A shell's own `cd` would drop "link/.." as text and go elsewhere.
test_install_dir_dotdot_after_symlink() {
  local d
  for SH in "${SHELLS[@]}"; do
    new_work; make_release || fail "fixture"
    mkdir -p "$w/cwd/bin" "$w/other/real" "$w/other/bin"; ln -s ../other/real "$w/cwd/link"
    cd "$w/cwd" || fail "fixture"
    for d in link/../bin "$w/cwd/link/../bin"; do
      run_installer "$PINNED" FASTASSERT_INSTALL_DIR="$d"
      rc_zero; empty_dir "$w/cwd/bin"
      cmp -s "$EXPECTED_BIN" "$w/other/bin/fastassert" || fail "$d: not installed in other/bin" "$(show)"
      rm "$w/other/bin/fastassert"
    done
    # A current folder reached through a link, whose name the caller's PWD holds.
    cd "$w/cwd/link" || fail "fixture"
    run_installer "$PINNED" FASTASSERT_INSTALL_DIR=../new PWD="$w/cwd/link"
    rc_zero; [ ! -e "$w/cwd/new" ] || fail "installed next to the link" "$(show)"
    cmp -s "$EXPECTED_BIN" "$w/other/new/fastassert" || fail "../new: not installed in other/new" "$(show)"
    run_installer "$PINNED" FASTASSERT_INSTALL_DIR=.. PWD="$w/cwd/link"
    rc_zero; cmp -s "$EXPECTED_BIN" "$w/other/fastassert" || fail "..: not installed in other" "$(show)"
  done
}

# In a folder that was deleted, a shell's PWD is empty or whatever the caller passed: a relative
# install dir would become /<dir>, or a folder somewhere else.
test_install_dir_current_folder_gone() {
  local d p
  for SH in "${SHELLS[@]}"; do
    for d in fastassert-gone/bin .; do
      for p in A=b PWD= PWD=. PWD=@/cwd PWD=@/home; do
        new_work; make_release || fail "fixture"
        mkdir "$w/cwd"; cd "$w/cwd" || fail "fixture"; rmdir "$w/cwd"
        run_installer "$PINNED" FASTASSERT_INSTALL_DIR="$d" "${p/@/$w}"
        [ "$rc" -ne 0 ] || fail "$d, $p: installed from a deleted folder" "$(show)"
        has "cannot tell the current folder"; empty_dir "$w/home"
        [ ! -e "$w/cwd" ] || fail "$d, $p: made the deleted folder again" "$(show)"
        [ ! -s "$w/curl.log" ] || fail "$d, $p: downloaded before refusing" "$(show)"
      done
    done
    run_installer "$PINNED"
    rc_zero; cmp -s "$EXPECTED_BIN" "$w/out/fastassert" || fail "an absolute folder needs no current one" "$(show)"
  done
}

# Tab completion ends a folder with a slash; PATH usually does not.
test_install_dir_trailing_slash() {
  local d
  for SH in "${SHELLS[@]}"; do
    for d in bin/ ./bin// "@/bin/"; do
      new_work; make_release || fail "fixture"
      mkdir "$w/cwd"; cd "$w/cwd" || fail "fixture"
      run_installer "$PINNED" FASTASSERT_INSTALL_DIR="${d/@/$w/cwd}" PATH="$w/bin:/usr/bin:/bin:$w/cwd/bin"
      rc_zero; has "installed fastassert v9.9.9 to $w/cwd/bin/fastassert"; lacks "not on your PATH"
    done
  done
}

# A control character in the folder's name could draw a PATH line of its own in the messages.
test_install_dir_control_character() {
  local d
  for SH in "${SHELLS[@]}"; do
    for d in $'x\ny' $'x\033y' $'x\ry'; do
      new_work; make_release || fail "fixture"
      mkdir "$w/$d"; cd "$w/$d" || fail "fixture"
      run_installer "$PINNED" FASTASSERT_INSTALL_DIR=bin
      [ "$rc" -ne 0 ] || fail "installed into a folder with a control character" "$(show)"
      has "control character"; lacks "$d"; empty_dir "$w/$d"
      [ ! -s "$w/curl.log" ] || fail "downloaded before refusing" "$(show)"
    done
    # At the end of the name, where a command substitution would drop it and install elsewhere.
    run_installer "$PINNED" FASTASSERT_INSTALL_DIR="$w/nl"$'\n'
    [ "$rc" -ne 0 ] || fail "dropped a newline at the end of the folder's name" "$(show)"
    has "control character"; [ ! -e "$w/nl" ] || fail "made a folder with another name"
  done
}

# The current folder, named in the ways people write it, and a PWD the caller made up.
test_install_dir_current_folder() {
  local d
  for SH in "${SHELLS[@]}"; do
    for d in . ./; do
      new_work; make_release || fail "fixture"
      mkdir "$w/cwd"; cd "$w/cwd" || fail "fixture"
      run_installer "$PINNED" FASTASSERT_INSTALL_DIR="$d" PWD="$w/home"
      rc_zero; has "installed fastassert v9.9.9 to $w/cwd/fastassert"; empty_dir "$w/home"
    done
  done
}

# The PATH line is for pasting, and the current folder's name may be someone else's: a name the
# shell would act on, or that PATH would split, gives no line to paste.
test_path_hint_never_pastes_code() {
  local d
  for SH in "${SHELLS[@]}"; do
    # shellcheck disable=SC2016 # the names are literal
    for d in 'x$(id)' 'x`id`' 'x"y' 'x\y' 'x!y' 'a:b'; do
      new_work; make_release || fail "fixture"
      mkdir "$w/$d"; cd "$w/$d" || fail "fixture"
      run_installer "$PINNED" FASTASSERT_INSTALL_DIR=bin
      rc_zero; has "not on your PATH"; lacks "export PATH="
      cmp -s "$EXPECTED_BIN" "$w/$d/bin/fastassert" || fail "$d: not installed there" "$(show)"
    done
    new_work; make_release || fail "fixture"
    mkdir "$w/José B"; cd "$w/José B" || fail "fixture"
    run_installer "$PINNED" FASTASSERT_INSTALL_DIR=bin
    rc_zero; has "export PATH=\"$w/José B/bin:\$PATH\""
  done
}

# A relative install dir already on PATH, also through a symlink, gives no PATH warning.
test_relative_install_dir_on_path() {
  for SH in "${SHELLS[@]}"; do
    new_work; make_release || fail "fixture"
    mkdir -p "$w/cwd/real"; ln -s real "$w/cwd/bin"; cd "$w/cwd" || fail "fixture"
    run_installer "$PINNED" FASTASSERT_INSTALL_DIR=bin PATH="$w/bin:/usr/bin:/bin:$w/cwd/bin"
    rc_zero; lacks "not on your PATH"
  done
}

# =============================================================================================
# Task 6: downloader
# =============================================================================================

test_curl_flags() {
  local argv f
  for SH in "${SHELLS[@]}"; do
    new_work; make_release || fail "fixture"
    run_installer "$PINNED"
    rc_zero
    [ "$(grep -c '^ARGV ' "$w/curl.log")" = 2 ] || fail "expected 2 curl calls" "$(show)"
    while IFS= read -r argv; do
      for f in "--proto =https " "--proto-redir =https " "--tlsv1.2 " "--connect-timeout 30 " "--max-time 300 " "--max-filesize 104857600 "; do
        [[ "$argv" == *" $f"* ]] || fail "curl call lacks '$f': $argv"
      done
    done < <(grep '^ARGV ' "$w/curl.log")
  done
}

test_wget_flags() {
  new_work
  local got
  # shellcheck disable=SC2034 # tmp is read by the sourced http_get
  got="$( load_lib "$INSTALLER"
    tmp="$w/tmp"
    # shellcheck disable=SC2317,SC2329
    command() { if [ "$2" = "curl" ]; then return 1; fi; return 0; }
    # shellcheck disable=SC2317,SC2329
    wget() { printf '%s\n' "$*" > "$w/wget.args"; return 0; }
    http_get https://example.test/x /dev/null )"
  [ "$got" = "200" ] || fail "wget success must be 200 — got '$got'"
  grep -q -- '--https-only' "$w/wget.args" || fail "no --https-only: $(cat "$w/wget.args")"
  grep -q -- '--timeout=30' "$w/wget.args" || fail "no --timeout=30: $(cat "$w/wget.args")"
}

# --- the REAL http_get, with the downloader binaries stubbed (legacy tests 17..20) -------------
# Earlier tests replaced http_get itself, so its two fallback arms — the `|| printf 000` under curl
# and the exit-code mapping under wget — were never executed. Both were wrong, in exactly the
# scenarios this file exists to cover. These drive the real function.

test_curl_transport_failure_is_000() {
  new_work
  local got
  # shellcheck disable=SC2034 # tmp is read by the sourced http_get
  got="$( load_lib "$INSTALLER"; tmp="$w/tmp"
    # curl prints 000 on stdout ITSELF when the transfer fails, and also exits non-zero.
    # shellcheck disable=SC2317,SC2329
    curl() { printf '000'; return 6; }
    http_get https://example.invalid /dev/null )"
  [ "$got" = "000" ] || fail "curl transport failure must yield exactly 000 (not 000000) — got '$got'"
}

test_curl_status_passthrough() {
  new_work
  local got
  # shellcheck disable=SC2034 # tmp is read by the sourced http_get
  got="$( load_lib "$INSTALLER"; tmp="$w/tmp"
    # shellcheck disable=SC2317,SC2329
    curl() { printf '404'; return 0; }
    http_get https://example.test/x /dev/null )"
  [ "$got" = "404" ] || fail "curl status passthrough — got '$got'"
}

test_wget_exit8_is_ERR() {
  new_work
  local got
  # shellcheck disable=SC2034 # tmp is read by the sourced http_get
  got="$( load_lib "$INSTALLER"; tmp="$w/tmp"
    # shellcheck disable=SC2317,SC2329
    command() { if [ "$2" = "curl" ]; then return 1; fi; return 0; }
    # GNU wget exits 8 for ANY http error and never says which.
    # shellcheck disable=SC2317,SC2329
    wget() { return 8; }
    http_get https://example.test/x /dev/null )"
  [ "$got" = "ERR" ] || fail "wget exit 8 must be ERR, never a false 'unreachable' — got '$got'"
}

test_wget_exit4_is_000() {
  new_work
  local got
  # shellcheck disable=SC2034 # tmp is read by the sourced http_get
  got="$( load_lib "$INSTALLER"; tmp="$w/tmp"
    # shellcheck disable=SC2317,SC2329
    command() { if [ "$2" = "curl" ]; then return 1; fi; return 0; }
    # shellcheck disable=SC2317,SC2329
    wget() { return 4; }
    http_get https://example.test/x /dev/null )"
  [ "$got" = "000" ] || fail "wget network exit 4 must be 000 — got '$got'"
}

# A wget that cannot enforce HTTPS refuses through main, before any download.
test_busybox_wget_refuses_before_download() {
  new_work; make_release || fail "fixture"
  out="$( load_lib "$PINNED"
    # shellcheck disable=SC2317,SC2329
    command() { if [ "$2" = "curl" ]; then return 1; fi; builtin command "$@"; }
    # busybox wget: no --https-only
    # shellcheck disable=SC2317,SC2329
    wget() { echo "BusyBox v1.36 multi-call binary. Usage: wget [-cqS] [-O FILE] URL" >&2; return 1; }
    # shellcheck disable=SC2317,SC2329
    http_get() { echo "HTTP_GET_CALLED $1"; printf '200'; }
    # shellcheck disable=SC2317,SC2329
    uname() { if [ "$1" = "-s" ]; then echo Linux; else echo x86_64; fi; }
    unset FASTASSERT_VERSION
    TMPDIR="$w/tmp" FASTASSERT_INSTALL_DIR="$w/out" main 2>&1 )"
  rc=$?
  rc_nonzero; has "--https-only"; has "Install curl"; lacks "HTTP_GET_CALLED"; nothing_installed; empty_dir "$w/tmp"
}

test_archive_404_named() {
  for SH in "${SHELLS[@]}"; do
    new_work; make_release || fail "fixture"
    rm "$ARCHIVE"
    run_installer "$PINNED"
    rc_nonzero; has "incomplete"; has "${PREFIX}${ARCHIVE_NAME}"; nothing_installed
    requests_are SHA256SUMS "$ARCHIVE_NAME"
  done
}

test_unreachable_named() {
  for SH in "${SHELLS[@]}"; do
    new_work; make_release || fail "fixture"
    run_installer "$PINNED" FAKE_CURL_FAIL=6
    rc_nonzero; has "could not reach github.com"; nothing_installed
  done
}

test_timeout_names_slow_link() {
  for SH in "${SHELLS[@]}"; do
    new_work; make_release || fail "fixture"
    run_installer "$PINNED" FAKE_CURL_FAIL=28
    rc_nonzero; has "could not reach github.com"; has "timed out"; has "slow"; nothing_installed
  done
}

# =============================================================================================
# Task 7: a truncated download executes nothing
# =============================================================================================

# run_prefix KIND N — pipes the first N lines (KIND=lines) or bytes (KIND=bytes) of the pinned
# script into a clean $SH with the fakes, the way a dropped `curl | sh` connection would.
run_prefix() {
  local cut=-c
  [ "$1" = lines ] && cut=-n
  # shellcheck disable=SC2086 # $SH may be "bash --posix"
  head "$cut" "$2" "$PINNED" | env -i HOME="$w/home" PATH="$w/bin:/usr/bin:/bin" TMPDIR="$w/tmp" \
    FAKE_LOG="$w/curl.log" FAKE_UNAME_LOG="$w/uname.log" FAKE_RELEASE="$w/release" \
    FAKE_PREFIX="$PREFIX" FASTASSERT_INSTALL_DIR="$w/out" $SH > "$w/prefix.out" 2>&1
}
# did_nothing — no request, nothing installed, no temp dir; checked with globs (no forks).
did_nothing() {
  local f
  [ ! -s "$w/curl.log" ] || return 1
  for f in "$w"/out/* "$w"/out/.[!.]* "$w"/tmp/* "$w"/tmp/.[!.]*; do
    [ -e "$f" ] || [ -L "$f" ] && return 1
  done
  return 0
}

test_truncated_download_executes_nothing() {
  local size lines n b cutoff
  new_work; make_release || fail "fixture"
  size="$(wc -c < "$PINNED")"; size=$((size))
  lines="$(wc -l < "$PINNED")"; lines=$((lines))
  [ "$(tail -n 1 "$PINNED")" = 'main "$@"' ] || fail "pinned script does not end in main \"\$@\""
  # The last line is `main "$@"\n` (10 bytes). The prefix ending in `mai` (size-7 bytes) is the
  # longest that must do nothing; the one ending in `main` (size-6) runs main.
  cutoff=$((size - 7))
  for SH in "${SHELLS[@]}"; do
    n=1
    while [ "$n" -lt "$lines" ]; do
      run_prefix lines "$n"
      did_nothing || fail "[$SH] the first $n lines did something" "$(cat "$w/prefix.out")" "$(cat "$w/curl.log")"
      n=$((n + 1))
    done
    b=0
    while [ "$b" -le "$cutoff" ]; do
      run_prefix bytes "$b"
      did_nothing || fail "[$SH] the first $b bytes did something" "$(cat "$w/prefix.out")" "$(cat "$w/curl.log")"
      b=$((b + 61))
    done
    b=$((cutoff - 11))
    while [ "$b" -le "$cutoff" ]; do
      run_prefix bytes "$b"
      did_nothing || fail "[$SH] the first $b bytes did something" "$(cat "$w/prefix.out")" "$(cat "$w/curl.log")"
      b=$((b + 1))
    done
    # Positive controls in the same harness: one byte more, and the whole file, do run main.
    for b in $((size - 6)) "$size"; do
      run_prefix bytes "$b"
      [ -s "$w/curl.log" ] && [ -f "$w/out/fastassert" ] \
        || fail "[$SH] positive control: the first $b of $size bytes did not install" "$(cat "$w/prefix.out")"
      rm -f "$w/out/fastassert"; : > "$w/curl.log"
    done
  done
}

# sig_run SIG — source the installer's functions, make a temp dir, install the traps, signal
# ourselves. Sets out and rc.
sig_run() {
  sed '$ d' "$INSTALLER" > "$w/lib.sh"
  # shellcheck disable=SC2016,SC2086 # expanded by the inner shell; $SH may be "bash --posix"
  out="$(TMPDIR="$w/tmp" $SH -c '. "$1"; tmp="$(mktemp -d "$TMPDIR/t.XXXXXX")"; echo "TMP=$tmp"; install_traps; kill -'"$1"' $$; echo AFTER' sh "$w/lib.sh" 2>&1)"
  rc=$?
}

test_term_exits_after_cleanup() {
  for SH in "${SHELLS[@]}"; do
    new_work
    sig_run TERM
    has "TMP="; lacks "AFTER"; empty_dir "$w/tmp"
    [ "$rc" -eq 143 ] || fail "exit status $rc, want 143" "$(show)"
  done
}

test_int_exits_after_cleanup() {
  for SH in "${SHELLS[@]}"; do
    # A non-interactive shell cannot trap a signal ignored on entry (e.g. under `nohup` or `&`).
    # shellcheck disable=SC2016,SC2086
    [ "$($SH -c 'trap "echo caught" INT; kill -INT $$; echo after' 2>&1)" = "$(printf 'caught\nafter')" ] \
      || skip "SIGINT is ignored on entry in this environment ($SH), so it cannot be trapped; TERM is tested instead"
    new_work
    sig_run INT
    has "TMP="; lacks "AFTER"; empty_dir "$w/tmp"
    [ "$rc" -eq 130 ] || fail "exit status $rc, want 130" "$(show)"
  done
}

# =============================================================================================
# Task 8: provenance and next steps
# =============================================================================================

# One link, not a block of commands nobody reads (cli#9); the security page has the commands.
test_prints_verify_link() {
  for SH in "${SHELLS[@]}"; do
    new_work; make_release || fail "fixture"
    run_installer "$PINNED"
    rc_zero
    has "To check who built it: https://mcp.fastassert.ai/security#verify"
    lacks "cosign"; lacks "gh attestation"; lacks "sigstore"
  done
}

test_prints_next_steps() {
  for SH in "${SHELLS[@]}"; do
    new_work; make_release || fail "fixture"
    run_installer "$PINNED"
    rc_zero; has "fastassert version"; lacks "runner"; lacks "daemon"
  done
}

# =============================================================================================
# Fix round 1
# =============================================================================================

# Variables the traps read must not be inherited: `stage=… tmp=…` in the caller's environment
# would otherwise be removed by the EXIT trap of a run that dies before assigning them.
test_env_stage_tmp_not_removed() {
  local scenario
  for SH in "${SHELLS[@]}"; do
    for scenario in tampered ok; do
      new_work; make_release || fail "fixture"
      [ "$scenario" = tampered ] && printf 'tampered' >> "$ARCHIVE"
      printf 'victim\n' > "$w/victim"; mkdir "$w/victimdir"
      run_installer "$PINNED" stage="$w/victim" tmp="$w/victimdir"
      if [ "$scenario" = tampered ]; then rc_nonzero; has "CHECKSUM MISMATCH"; else rc_zero; fi
      [ -f "$w/victim" ] || fail "$scenario: inherited \$stage was removed" "$(show)"
      [ -d "$w/victimdir" ] || fail "$scenario: inherited \$tmp was removed" "$(show)"
    done
  done
}

test_home_unset_refuses_before_download() {
  local u
  for SH in "${SHELLS[@]}"; do
    for u in unset empty; do
      new_work; make_release || fail "fixture"
      if [ "$u" = unset ]; then RUN_UNSET="HOME FASTASSERT_INSTALL_DIR" run_installer "$PINNED"
      else RUN_UNSET="FASTASSERT_INSTALL_DIR" run_installer "$PINNED" HOME=; fi
      rc_nonzero; has "HOME is not set"; lacks "parameter not set"; no_requests; empty_dir "$w/tmp"
    done
    # With an explicit install dir, HOME is not needed at all.
    new_work; make_release || fail "fixture"
    RUN_UNSET="HOME" run_installer "$PINNED"
    rc_zero; has "installed fastassert v9.9.9"
  done
}

test_wget_tries() {
  new_work
  # shellcheck disable=SC2034 # tmp is read by the sourced http_get
  ( load_lib "$INSTALLER"; tmp="$w/tmp"
    # shellcheck disable=SC2329
    command() { if [ "$2" = "curl" ]; then return 1; fi; return 0; }
    # shellcheck disable=SC2329
    wget() { printf '%s\n' "$*" > "$w/wget.args"; return 0; }
    http_get https://example.test/x /dev/null ) >/dev/null
  grep -q -- '--tries=2' "$w/wget.args" || fail "no --tries=2: $(cat "$w/wget.args")"
}

test_on_path_quotes_pattern() {
  new_work
  out="$( load_lib "$INSTALLER"
    PATH="/usr/bin:/a*b:/bin"
    on_path "/a*b" && echo "literal=yes"
    on_path "/a" && echo "glob=yes"
    PATH="/usr/bin:/axyzb:/bin"
    on_path "/a*b" && echo "wild=yes"
    echo end )"
  rc=0
  has "literal=yes"; lacks "glob=yes"; lacks "wild=yes"
}

# =============================================================================================
# runner
# =============================================================================================

FILTER="${1:-}"
pass=0; fail=0; skipped=0
echo "install.sh tests (shells: ${SHELLS[*]})"
start=$SECONDS
FAKES="$(mktemp -d "${TMPDIR:-/tmp}/fa-install-fakes.XXXXXX")" || exit 1
trap 'rm -rf "$FAKES"' EXIT
write_fakes "$FAKES"
for t in $(compgen -A function test_); do
  case "$t" in *"$FILTER"*) ;; *) continue ;; esac
  TEST_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/fa-install-test.XXXXXX")"
  result="$( ( trap 'chmod -R u+w "$TEST_ROOT" 2>/dev/null; rm -rf "$TEST_ROOT"' EXIT; "$t" ) 2>&1 )"
  code=$?
  case "$code" in
    0) pass=$((pass + 1)); printf '  PASS  %s\n' "$t" ;;
    77) skipped=$((skipped + 1)); printf '  SKIP  %s: %s\n' "$t" "$(printf '%s\n' "$result" | tail -n 1)" ;;
    *) fail=$((fail + 1)); printf '  FAIL  %s\n' "$t"; printf '%s\n' "$result" | head -n 60 | sed 's/^/        /' ;;
  esac
done
echo
echo "($((SECONDS - start)) s)"
echo "passed=$pass failed=$fail skipped=$skipped"
[ "$fail" -eq 0 ]
