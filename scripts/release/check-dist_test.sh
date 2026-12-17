#!/usr/bin/env bash
# Tests for scripts/release/check-dist.sh, the release-asset contract (cli#6) that install.sh,
# the npm packaging and the Action all rely on. Each test_* function builds or mutates a fixture
# dist in its own temp dir and runs the checker against it.
#
# Fixture binaries are real Go builds of cmd/fastassert with the release flags, made once per
# run. Archives are written with Python's tarfile so owner, mode and entry type (symlink, hard
# link, directory) are exact on GNU tar and bsdtar hosts alike; check-dist.sh itself uses only
# POSIX sh, tar, awk and go.
#
# `bash scripts/release/check-dist_test.sh <filter>` runs only the tests whose name contains
# <filter>. The last line is `passed=N failed=M skipped=K`.
# shellcheck disable=SC2317 # test_* functions are invoked indirectly
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
CHECK="$HERE/check-dist.sh"
TAG="v9.9.9"
PLATFORMS="linux_amd64 linux_arm64 darwin_amd64 darwin_arm64"

case "$(uname -s)" in Darwin) HOST_OS=darwin ;; Linux) HOST_OS=linux ;; *) HOST_OS=other ;; esac
case "$(uname -m)" in x86_64|amd64) HOST_ARCH=amd64 ;; arm64|aarch64) HOST_ARCH=arm64 ;; *) HOST_ARCH=other ;; esac
HOST="${HOST_OS}_${HOST_ARCH}"
# A platform that is not the host: its binary gets the weak (string) version check.
OTHER=linux_arm64
[ "$HOST" = linux_arm64 ] && OTHER=darwin_amd64

fail() { printf '    %s\n' "$@"; exit 1; }
skip() { printf '%s\n' "$*"; exit 77; }

# --- fixture builds (once per run) ---------------------------------------------------------------
BIN="$(mktemp -d "${TMPDIR:-/tmp}/fa-checkdist-bin.XXXXXX")" || exit 1
trap 'rm -rf "$BIN"' EXIT

# build OUT GOOS GOARCH VERSION [extra go build flags…]: the release flags unless overridden.
build() {
  local out="$1" goos="$2" goarch="$3" ver="$4"; shift 4
  (cd "$ROOT" && CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" GOFLAGS='' go build "$@" \
    -ldflags "-s -w -X main.version=$ver" -o "$out" ./cmd/fastassert)
}
build_release() {
  local p
  for p in $PLATFORMS; do
    build "$BIN/$p" "${p%_*}" "${p#*_}" "$TAG" -trimpath -buildvcs=false || exit 1
  done
}
build_release

# mktar ARCHIVE SPEC…: SPEC is name:src:mode[:uid[:type[:uname]]] with type file|dir|symlink|hardlink.
mktar() {
  python3 -I - "$@" <<'PY'
import sys, tarfile, io, gzip
out, specs = sys.argv[1], sys.argv[2:]
with open(out, "wb") as raw:
    with gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as t:
            for spec in specs:
                parts = spec.split(":")
                name, src, mode = parts[0], parts[1], int(parts[2], 8)
                uid = int(parts[3]) if len(parts) > 3 and parts[3] else 0
                kind = parts[4] if len(parts) > 4 else "file"
                ti = tarfile.TarInfo(name)
                ti.mode, ti.uid, ti.gid, ti.mtime = mode, uid, uid, 1700000000
                ti.uname = ti.gname = "root" if uid == 0 else "user"
                if len(parts) > 5 and parts[5]: ti.uname = ti.gname = parts[5]
                if kind == "file":
                    data = open(src, "rb").read()
                    ti.size = len(data)
                    t.addfile(ti, io.BytesIO(data))
                else:
                    ti.type = {"dir": tarfile.DIRTYPE, "symlink": tarfile.SYMTYPE, "hardlink": tarfile.LNKTYPE}[kind]
                    ti.linkname = src
                    t.addfile(ti)
PY
}

# good_dist DIR: four conforming archives plus SHA256SUMS.
good_dist() {
  local d="$1" p
  mkdir -p "$d"
  printf 'license\n' > "$d/LICENSE.src"; printf 'readme\n' > "$d/README.src"
  for p in $PLATFORMS; do
    archive_with "$d" "$p" "$BIN/$p"
  done
  rm -f "$d/LICENSE.src" "$d/README.src"
  write_sums "$d"
}
# archive_with DIR PLATFORM BINARY [extra specs…]
archive_with() {
  local d="$1" p="$2" b="$3"; shift 3
  [ -f "$d/LICENSE.src" ] || printf 'license\n' > "$d/LICENSE.src"
  [ -f "$d/README.src" ] || printf 'readme\n' > "$d/README.src"
  mktar "$d/fastassert_${TAG}_${p}.tar.gz" "fastassert:$b:755" "LICENSE:$d/LICENSE.src:644" \
    "README.md:$d/README.src:644" "$@" || exit 1
}
write_sums() {
  local d="$1" p h
  : > "$d/SHA256SUMS"
  for p in $PLATFORMS; do
    h="$(sha256 "$d/fastassert_${TAG}_${p}.tar.gz")"
    printf '%s  %s\n' "$h" "fastassert_${TAG}_${p}.tar.gz" >> "$d/SHA256SUMS"
  done
}
sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'; else shasum -a 256 "$1" | awk '{print $1}'; fi; }

run_check() { rc=0; out="$(sh "$CHECK" "$@" 2>&1)" || rc=$?; }
passes() { [ "$rc" -eq 0 ] || fail "expected exit 0, got $rc" "$out"; }
fails_with() { [ "$rc" -ne 0 ] || fail "expected a failure" "$out"; [[ "$out" == *"$1"* ]] || fail "output lacks: $1" "$out"; }
need_host() { case "$PLATFORMS" in *"$HOST"*) ;; *) skip "host $HOST is not a release platform" ;; esac; }

# =============================================================================================
# SHA256SUMS
# =============================================================================================

test_good_dist_passes() { good_dist "$TEST_ROOT/d"; run_check "$TEST_ROOT/d" "$TAG"; passes; }

test_crlf_sums_fails() {
  good_dist "$TEST_ROOT/d"; sed 's/$/\r/' "$TEST_ROOT/d/SHA256SUMS" > "$TEST_ROOT/s" && mv "$TEST_ROOT/s" "$TEST_ROOT/d/SHA256SUMS"
  run_check "$TEST_ROOT/d" "$TAG"; fails_with "carriage return"
}
test_star_marker_fails() {
  good_dist "$TEST_ROOT/d"; sed 's/  /  */' "$TEST_ROOT/d/SHA256SUMS" > "$TEST_ROOT/s" && mv "$TEST_ROOT/s" "$TEST_ROOT/d/SHA256SUMS"
  run_check "$TEST_ROOT/d" "$TAG"; fails_with "malformed line"
}
test_uppercase_hex_fails() {
  good_dist "$TEST_ROOT/d"; awk '{ printf "%s  %s\n", toupper($1), $2 }' "$TEST_ROOT/d/SHA256SUMS" > "$TEST_ROOT/s" && mv "$TEST_ROOT/s" "$TEST_ROOT/d/SHA256SUMS"
  run_check "$TEST_ROOT/d" "$TAG"; fails_with "malformed line"
}
test_extra_sums_line_fails() {
  good_dist "$TEST_ROOT/d"
  printf '%064d  %s\n' 0 "fastassert_${TAG}_linux_amd64.tar.gz.sbom.cdx.json" >> "$TEST_ROOT/d/SHA256SUMS"
  run_check "$TEST_ROOT/d" "$TAG"; fails_with "SHA256SUMS"
}
test_missing_platform_fails() {
  good_dist "$TEST_ROOT/d"; grep -v darwin_arm64 "$TEST_ROOT/d/SHA256SUMS" > "$TEST_ROOT/s" && mv "$TEST_ROOT/s" "$TEST_ROOT/d/SHA256SUMS"
  run_check "$TEST_ROOT/d" "$TAG"; fails_with "darwin_arm64"
}
test_duplicate_line_fails() {
  good_dist "$TEST_ROOT/d"; head -n 1 "$TEST_ROOT/d/SHA256SUMS" > "$TEST_ROOT/first"; cat "$TEST_ROOT/first" >> "$TEST_ROOT/d/SHA256SUMS"
  run_check "$TEST_ROOT/d" "$TAG"; fails_with "SHA256SUMS"
}
test_hash_mismatch_fails() {
  good_dist "$TEST_ROOT/d"; printf 'x' >> "$TEST_ROOT/d/fastassert_${TAG}_linux_amd64.tar.gz"
  run_check "$TEST_ROOT/d" "$TAG"; fails_with "hash mismatch"
}
test_no_trailing_newline_fails() {
  good_dist "$TEST_ROOT/d"; printf '%s' "$(cat "$TEST_ROOT/d/SHA256SUMS")" > "$TEST_ROOT/s" && mv "$TEST_ROOT/s" "$TEST_ROOT/d/SHA256SUMS"
  run_check "$TEST_ROOT/d" "$TAG"; fails_with "newline"
}

# =============================================================================================
# archive contents
# =============================================================================================

# mutate PLATFORM SPEC…: rebuild one archive with extra entries, or with a different binary.
mutate() { local p="$1"; shift; archive_with "$TEST_ROOT/d" "$p" "$@"; write_sums "$TEST_ROOT/d"; }

test_wrapped_dir_fails() {
  good_dist "$TEST_ROOT/d"
  mktar "$TEST_ROOT/d/fastassert_${TAG}_linux_amd64.tar.gz" "pkg/:x:755:0:dir" "pkg/fastassert:$BIN/linux_amd64:755" || exit 1
  write_sums "$TEST_ROOT/d"; run_check "$TEST_ROOT/d" "$TAG"; fails_with "linux_amd64"
}
test_symlink_entry_fails() {
  good_dist "$TEST_ROOT/d"; mutate linux_amd64 "$BIN/linux_amd64" "evil:/etc/passwd:777:0:symlink"
  run_check "$TEST_ROOT/d" "$TAG"; fails_with "linux_amd64"
}
test_hardlink_entry_fails() {
  good_dist "$TEST_ROOT/d"; mutate linux_amd64 "$BIN/linux_amd64" "evil:fastassert:755:0:hardlink"
  run_check "$TEST_ROOT/d" "$TAG"; fails_with "linux_amd64"
}
test_extra_file_fails() {
  good_dist "$TEST_ROOT/d"; printf 'x\n' > "$TEST_ROOT/x"; mutate linux_amd64 "$BIN/linux_amd64" "NOTES:$TEST_ROOT/x:644"
  run_check "$TEST_ROOT/d" "$TAG"; fails_with "linux_amd64"
}
test_binary_not_executable_fails() {
  good_dist "$TEST_ROOT/d"
  mktar "$TEST_ROOT/d/fastassert_${TAG}_linux_amd64.tar.gz" "fastassert:$BIN/linux_amd64:644" \
    "LICENSE:$BIN/linux_amd64:644" "README.md:$BIN/linux_amd64:644" || exit 1
  write_sums "$TEST_ROOT/d"; run_check "$TEST_ROOT/d" "$TAG"; fails_with "mode"
}
test_non_root_owner_fails() {
  good_dist "$TEST_ROOT/d"
  mktar "$TEST_ROOT/d/fastassert_${TAG}_linux_amd64.tar.gz" "fastassert:$BIN/linux_amd64:755:501" \
    "LICENSE:$BIN/linux_amd64:644" "README.md:$BIN/linux_amd64:644" || exit 1
  write_sums "$TEST_ROOT/d"; run_check "$TEST_ROOT/d" "$TAG"; fails_with "owner"
}
# POSIX tar extracting as root resolves the owner by name before uid: uid 0 named "ubuntu" would
# leave the binary owned by an unprivileged user. Names must be root too.
test_root_uid_but_user_name_fails() {
  good_dist "$TEST_ROOT/d"
  mktar "$TEST_ROOT/d/fastassert_${TAG}_linux_amd64.tar.gz" "fastassert:$BIN/linux_amd64:755:0:file:ubuntu" \
    "LICENSE:$BIN/linux_amd64:644" "README.md:$BIN/linux_amd64:644" || exit 1
  write_sums "$TEST_ROOT/d"; run_check "$TEST_ROOT/d" "$TAG"; fails_with "owner"
}
# The binary must be built with exactly go.mod's toolchain (CHECK_DIST_GOMOD is a test seam).
test_other_toolchain_fails() {
  good_dist "$TEST_ROOT/d"; printf 'module x\n\ngo 1.20.0\n' > "$TEST_ROOT/go.mod"
  rc=0; out="$(CHECK_DIST_GOMOD="$TEST_ROOT/go.mod" sh "$CHECK" "$TEST_ROOT/d" "$TAG" 2>&1)" || rc=$?
  fails_with "toolchain"
}
test_oversize_binary_fails() {
  good_dist "$TEST_ROOT/d"; rc=0
  out="$(CHECK_DIST_MAX_BYTES=1000 sh "$CHECK" "$TEST_ROOT/d" "$TAG" 2>&1)" || rc=$?
  fails_with "bytes"
}

# =============================================================================================
# binaries
# =============================================================================================

test_no_trimpath_fails() {
  good_dist "$TEST_ROOT/d"; build "$TEST_ROOT/b" "${OTHER%_*}" "${OTHER#*_}" "$TAG" -buildvcs=false || exit 1
  mutate "$OTHER" "$TEST_ROOT/b"; run_check "$TEST_ROOT/d" "$TAG"; fails_with "trimpath"
}
test_dev_version_fails() {
  need_host
  good_dist "$TEST_ROOT/d"; build "$TEST_ROOT/b" "$HOST_OS" "$HOST_ARCH" dev -trimpath -buildvcs=false || exit 1
  mutate "$HOST" "$TEST_ROOT/b"; run_check "$TEST_ROOT/d" "$TAG"; fails_with "version"
}
# A VCS-stamped binary carries the main module's pseudo-version (v0.0.0-<date>-<hash>), which
# looks like an rc of a v0.0.0 snapshot and ties the bytes to git state: release builds use
# -buildvcs=false, and the checker requires it.
test_vcs_stamped_binary_fails() {
  good_dist "$TEST_ROOT/d"; build "$TEST_ROOT/b" "${OTHER%_*}" "${OTHER#*_}" "$TAG" -trimpath || exit 1
  mutate "$OTHER" "$TEST_ROOT/b"; run_check "$TEST_ROOT/d" "$TAG"; fails_with "buildvcs"
}
# A dependency pinned at a pseudo-version (v0.0.0-<14 digits>-<12 hex>) puts `<TAG>-…` into the
# binary of a v0.0.0 snapshot; that is not an rc build and must not fail the check.
test_dependency_pseudo_version_is_not_an_rc() {
  good_dist "$TEST_ROOT/d"; cp "$BIN/$OTHER" "$TEST_ROOT/b"
  printf 'dep\tgolang.org/x/example\t%s-20251104123456-abcdef123456\n' "$TAG" >> "$TEST_ROOT/b"
  mutate "$OTHER" "$TEST_ROOT/b"; run_check "$TEST_ROOT/d" "$TAG"; passes
}
# Go's post-tag pseudo-version form (<TAG>-0.<14 digits>-<12 hex>) is a dependency, not an rc.
test_post_tag_pseudo_version_is_not_an_rc() {
  good_dist "$TEST_ROOT/d"; cp "$BIN/$OTHER" "$TEST_ROOT/b"
  printf 'dep\texample.com/m\t%s-0.20251104123456-abcdef123456\n' "$TAG" >> "$TEST_ROOT/b"
  mutate "$OTHER" "$TEST_ROOT/b"; run_check "$TEST_ROOT/d" "$TAG"; passes
}
# The first snapshot of a repo with no tags is v0.0.0 (GoReleaser's fallback): it must pass.
test_v0_0_0_snapshot_passes() {
  local p
  for p in $PLATFORMS; do build "$TEST_ROOT/bin-$p" "${p%_*}" "${p#*_}" v0.0.0 -trimpath -buildvcs=false || exit 1; done
  TAG=v0.0.0
  mkdir -p "$TEST_ROOT/d"
  for p in $PLATFORMS; do archive_with "$TEST_ROOT/d" "$p" "$TEST_ROOT/bin-$p"; done
  write_sums "$TEST_ROOT/d"; run_check "$TEST_ROOT/d" v0.0.0; passes
}
test_wrong_goarch_fails() {
  good_dist "$TEST_ROOT/d"; mutate linux_arm64 "$BIN/linux_amd64"
  run_check "$TEST_ROOT/d" "$TAG"; fails_with "GOARCH"
}
test_rc_binary_in_release_archive_fails() {
  good_dist "$TEST_ROOT/d"; build "$TEST_ROOT/b" "${OTHER%_*}" "${OTHER#*_}" "${TAG}-rc.1" -trimpath -buildvcs=false || exit 1
  mutate "$OTHER" "$TEST_ROOT/b"; run_check "$TEST_ROOT/d" "$TAG"; fails_with "version"
}
test_tag_dots_are_literal() {
  good_dist "$TEST_ROOT/d"; build "$TEST_ROOT/b" "${OTHER%_*}" "${OTHER#*_}" "v9x9x9" -trimpath -buildvcs=false || exit 1
  mutate "$OTHER" "$TEST_ROOT/b"; run_check "$TEST_ROOT/d" "$TAG"; fails_with "version"
}
# The host binary runs with an empty environment: a release job's OIDC request token and
# GITHUB_TOKEN must never reach a binary under check. The canary binary prints the right version
# but exits 1 if it can see CANARY_SECRET.
test_binary_runs_with_empty_env() {
  need_host
  mkdir -p "$TEST_ROOT/canary"
  cat > "$TEST_ROOT/canary/main.go" <<'GO'
package main

import (
	"fmt"
	"os"
)

var version = "dev"

func main() {
	if os.Getenv("CANARY_SECRET") != "" {
		fmt.Println("saw the secret")
		os.Exit(1)
	}
	if len(os.Args) > 2 {
		fmt.Printf("{\"product\":\"fastassert-mcp\",\"version\":%q}\n", version)
		return
	}
	fmt.Println("fastassert " + version)
}
GO
  printf 'module canary\n\ngo %s\n' "$(awk '$1 == "go" { print $2 }' "$ROOT/go.mod")" > "$TEST_ROOT/canary/go.mod"
  (cd "$TEST_ROOT/canary" && CGO_ENABLED=0 GOFLAGS='' go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=$TAG" -o "$TEST_ROOT/b" .) || exit 1
  good_dist "$TEST_ROOT/d"; mutate "$HOST" "$TEST_ROOT/b"
  rc=0; out="$(CANARY_SECRET=leak sh "$CHECK" "$TEST_ROOT/d" "$TAG" 2>&1)" || rc=$?
  passes
}

# --no-exec never runs any binary: the jobs that hold id-token/contents-write tokens use it,
# because a same-user process can read its parent's environment from /proc even under env -i.
# The canary writes a marker when run; with --no-exec the marker must not exist and the dist
# still passes on the string checks.
test_no_exec_never_runs_binary() {
  need_host
  mkdir -p "$TEST_ROOT/canary"
  cat > "$TEST_ROOT/canary/main.go" <<'GO'
package main

import (
	"fmt"
	"os"
)

var version = "dev"
var marker = ""

func main() {
	_ = os.WriteFile(marker, []byte("ran"), 0o600)
	fmt.Println("fastassert " + version)
}
GO
  printf 'module canary\n\ngo %s\n' "$(awk '$1 == "go" { print $2 }' "$ROOT/go.mod")" > "$TEST_ROOT/canary/go.mod"
  (cd "$TEST_ROOT/canary" && CGO_ENABLED=0 GOFLAGS='' go build -trimpath -buildvcs=false \
    -ldflags "-s -w -X main.version=$TAG -X main.marker=$TEST_ROOT/ran" -o "$TEST_ROOT/b" .) || exit 1
  good_dist "$TEST_ROOT/d"; mutate "$HOST" "$TEST_ROOT/b"
  run_check "$TEST_ROOT/d" "$TAG" --no-exec; passes
  [ ! -e "$TEST_ROOT/ran" ] || fail "--no-exec ran the binary"
}
test_no_exec_still_catches_rc_binary() {
  need_host
  good_dist "$TEST_ROOT/d"; build "$TEST_ROOT/b" "$HOST_OS" "$HOST_ARCH" "${TAG}-rc.1" -trimpath -buildvcs=false || exit 1
  mutate "$HOST" "$TEST_ROOT/b"; run_check "$TEST_ROOT/d" "$TAG" --no-exec; fails_with "version"
}
test_signed_and_no_exec_together() { signed_dist; run_check "$TEST_ROOT/d" "$TAG" --signed --no-exec; passes; }

# =============================================================================================
# signed
# =============================================================================================

signed_dist() {
  local p a
  good_dist "$TEST_ROOT/d"
  for p in $PLATFORMS; do
    a="$TEST_ROOT/d/fastassert_${TAG}_${p}.tar.gz"
    printf '{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}\n' > "$a.sigstore.json"
    printf '{"bomFormat":"CycloneDX"}\n' > "$a.sbom.cdx.json"
  done
}
test_signed_dist_passes() { signed_dist; run_check "$TEST_ROOT/d" "$TAG" --signed; passes; }
test_signed_missing_bundle_fails() {
  signed_dist; rm "$TEST_ROOT/d/fastassert_${TAG}_darwin_amd64.tar.gz.sigstore.json"
  run_check "$TEST_ROOT/d" "$TAG" --signed; fails_with "sigstore.json"
}
test_signed_legacy_bundle_fails() {
  signed_dist; printf '{"base64Signature":"x","cert":"y"}\n' > "$TEST_ROOT/d/fastassert_${TAG}_darwin_amd64.tar.gz.sigstore.json"
  run_check "$TEST_ROOT/d" "$TAG" --signed; fails_with "bundle"
}
test_signed_missing_sbom_fails() {
  signed_dist; rm "$TEST_ROOT/d/fastassert_${TAG}_linux_arm64.tar.gz.sbom.cdx.json"
  run_check "$TEST_ROOT/d" "$TAG" --signed; fails_with "sbom"
}
test_bad_usage_fails() { run_check "$TEST_ROOT"; fails_with "usage"; }

# =============================================================================================
# runner
# =============================================================================================

FILTER="${1:-}"
pass=0; failed=0; skipped=0
echo "check-dist.sh tests (host $HOST)"
start=$SECONDS
for t in $(compgen -A function test_); do
  case "$t" in *"$FILTER"*) ;; *) continue ;; esac
  TEST_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/fa-checkdist-test.XXXXXX")"
  result="$( ( trap 'rm -rf "$TEST_ROOT"' EXIT; "$t" ) 2>&1 )"
  code=$?
  case "$code" in
    0) pass=$((pass + 1)); printf '  PASS  %s\n' "$t" ;;
    77) skipped=$((skipped + 1)); printf '  SKIP  %s: %s\n' "$t" "$(printf '%s\n' "$result" | tail -n 1)" ;;
    *) failed=$((failed + 1)); printf '  FAIL  %s\n' "$t"; printf '%s\n' "$result" | head -n 30 | sed 's/^/        /' ;;
  esac
done
echo
echo "($((SECONDS - start)) s)"
echo "passed=$pass failed=$failed skipped=$skipped"
[ "$failed" -eq 0 ]
