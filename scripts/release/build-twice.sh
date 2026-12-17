#!/bin/sh
# build-twice.sh [--release TAG] — build the release twice and require byte-identical archives (cli#6).
#
# Spec, "Build": CI builds twice in one workflow and compares hashes, which catches
# non-determinism. Two runs in the same place with the same cache would only repeat the link
# and archive steps, so the second run differs in everything that must not matter:
#
#   run A  the working tree copied to $TMP/a/fastassert-cli, the caller's GOCACHE,
#          TZ=UTC, LC_ALL=C, umask 022
#   run B  a copy at $TMP/a-much-longer-path/b/fastassert-cli (proves -trimpath), a fresh
#          empty GOCACHE (compiles everything again), TZ=Pacific/Kiritimati, LC_ALL=C.UTF-8,
#          umask 077
#
# Both copies carry the same .git and the same uncommitted changes, so a local run on a dirty
# tree still compares like with like (GIT_OPTIONAL_LOCKS=0: git status never writes the shared
# index). --release runs `goreleaser release --clean --skip=publish` on a clean tree (it refuses
# otherwise); the default is a snapshot. The two SHA256SUMS files and every archive must be
# equal; run A's dist/ then becomes ./dist, so the release ships the bytes that were compared.
#
# It cannot catch non-determinism tied to the host OS, CPU or runner image (both runs share them);
# the nightly rebuild of the published tag on a different image covers that (cli#6 follow-up).
#
# goreleaser and syft come from $TOOLS (installed by `make release-tools`), never `go run`, so
# run B's empty cache recompiles only fastassert.
#
#   build-twice.sh --print-tag DIST   prints the tag from DIST/metadata.json
#   BUILD_TWICE_LIB=1 . build-twice.sh   defines compare_dists and release_assets without running anything
set -eu

die() { echo "build-twice: $*" >&2; exit 1; }

# compare_dists A B: SHA256SUMS byte-equal, and every archive it lists byte-equal in both.
compare_dists() {
  [ -f "$1/SHA256SUMS" ] || { echo "build-twice: $1/SHA256SUMS is missing" >&2; return 1; }
  [ -f "$2/SHA256SUMS" ] || { echo "build-twice: $2/SHA256SUMS is missing" >&2; return 1; }
  _rc=0
  while IFS= read -r _f; do
    if [ ! -f "$2/$_f" ]; then echo "build-twice: $_f is missing from the second build" >&2; _rc=1
    elif ! cmp -s "$1/$_f" "$2/$_f"; then
      echo "build-twice: $_f differs between the two builds:" >&2
      cmp "$1/$_f" "$2/$_f" >&2 || true
      _rc=1
    fi
  done <<EOF
$(awk '{ print $2 }' "$1/SHA256SUMS")
EOF
  if ! cmp -s "$1/SHA256SUMS" "$2/SHA256SUMS"; then
    echo "build-twice: SHA256SUMS differs between the two builds:" >&2
    diff "$1/SHA256SUMS" "$2/SHA256SUMS" >&2 || true
    _rc=1
  fi
  return "$_rc"
}

# release_assets DIR TAG: DIR holds exactly the 13 assets release.yml publishes for TAG (four
# archives, each with its Sigstore bundle and SBOM, and SHA256SUMS), each a regular file, and
# nothing else (cli#107: the nightly refuses a release with anything attached beside them).
release_assets() {
  [ -d "$1" ] || { echo "build-twice: $1 is not a directory" >&2; return 1; }
  _want="$(for _p in linux_amd64 linux_arm64 darwin_amd64 darwin_arm64; do
    _a="fastassert_${2}_$_p.tar.gz"; printf '%s\n%s.sigstore.json\n%s.sbom.cdx.json\n' "$_a" "$_a" "$_a"
  done; echo SHA256SUMS)"
  _got="$(ls -A "$1")"
  if [ "$(printf '%s\n' "$_got" | LC_ALL=C sort)" != "$(printf '%s\n' "$_want" | LC_ALL=C sort)" ]; then
    echo "build-twice: $1 holds assets other than the 13 release.yml publishes:" >&2
    printf '%s\n' "$_got" >&2
    return 1
  fi
  while IFS= read -r _f; do
    if [ -L "$1/$_f" ] || [ ! -f "$1/$_f" ]; then echo "build-twice: $1/$_f is not a regular file" >&2; return 1; fi
  done <<EOF
$_want
EOF
}

# go_toolchain GOMOD: the exact toolchain go.mod names (`go 1.26.10` -> go1.26.10). Both builds
# run with GOTOOLCHAIN set to it: `local` refuses when PATH's go is older, and auto could choose
# differently on two machines.
go_toolchain() {
  _v="$(awk '$1 == "go" { print $2; exit }' "$1")"
  [ -n "$_v" ] || { echo "build-twice: no go line in $1" >&2; return 1; }
  printf 'go%s\n' "$_v"
}

print_tag() {
  [ -f "$1/metadata.json" ] || die "$1/metadata.json is missing"
  _t="$(sed -n 's/.*"tag": *"\([^"]*\)".*/\1/p' "$1/metadata.json" | head -n 1)"
  [ -n "$_t" ] || die "no tag in $1/metadata.json"
  printf '%s\n' "$_t"
}

[ "${BUILD_TWICE_LIB:-}" = 1 ] && return 0 2>/dev/null

mode=snapshot
case "${1:-}" in
  "") ;;
  --release)
    [ $# -eq 2 ] && [ -n "$2" ] || die "usage: build-twice.sh [--release TAG] | --print-tag DIST"
    mode=release
    # GoReleaser would pick the highest-sorting tag at HEAD, which is the rc when an rc and the
    # final share a commit; the workflow's tag is the one to build.
    GORELEASER_CURRENT_TAG="$2"; export GORELEASER_CURRENT_TAG ;;
  --print-tag) [ $# -eq 2 ] || die "usage: build-twice.sh [--release TAG] | --print-tag DIST"; print_tag "$2"; exit 0 ;;
  *) die "usage: build-twice.sh [--release TAG] | --print-tag DIST" ;;
esac

export GIT_OPTIONAL_LOCKS=0
root="$(git rev-parse --show-toplevel)" || die "not inside a git checkout"
cd "$root"
if [ "$mode" = release ] && [ -n "$(git status --porcelain)" ]; then
  die "the working tree is not clean; a release builds only committed code"
fi

TOOLS="${TOOLS:-${TMPDIR:-/tmp}/fastassert-release-tools}"
PATH="$TOOLS:$PATH"; export PATH
command -v goreleaser >/dev/null 2>&1 || die "goreleaser not found in $TOOLS; run make release-tools"
command -v syft >/dev/null 2>&1 || die "syft not found in $TOOLS; run make release-tools"
GOTOOLCHAIN="$(go_toolchain go.mod)" || exit 1
export GOTOOLCHAIN CGO_ENABLED=0

tmp="$(mktemp -d "${TMPDIR:-/tmp}/build-twice.XXXXXX")"
trap 'chmod -R u+w "$tmp" 2>/dev/null; rm -rf "$tmp"' EXIT INT TERM
a="$tmp/a/fastassert-cli"
b="$tmp/a-much-longer-path/b/fastassert-cli"
mkdir -p "$a" "$b" "$tmp/gocache-b"

# Copy with tar: dotfiles and .git included; previous dists and nested worktrees left out.
for d in "$a" "$b"; do
  tar --exclude=./dist --exclude='./dist-*' --exclude=./.worktrees -cf - . | (cd "$d" && tar -xf -)
done

if [ "$mode" = release ]; then args="release --clean --skip=publish"; else args="release --snapshot --clean --skip=publish"; fi

echo "build-twice: run A ($mode)"
# shellcheck disable=SC2086 # args is a fixed word list
(cd "$a" && umask 022 && TZ=UTC LC_ALL=C goreleaser $args) || die "run A failed"
echo "build-twice: run B ($mode, fresh GOCACHE, other path, TZ, locale and umask)"
# shellcheck disable=SC2086
(cd "$b" && umask 077 && GOCACHE="$tmp/gocache-b" TZ=Pacific/Kiritimati LC_ALL=C.UTF-8 goreleaser $args) || die "run B failed"

compare_dists "$a/dist" "$b/dist" || die "the two builds differ; the release is not reproducible"

rm -rf "$root/dist"
cp -R "$a/dist" "$root/dist"
echo "build-twice: identical ($(print_tag "$root/dist"))"
cat "$root/dist/SHA256SUMS"
