#!/bin/sh
# check-dist.sh DIST TAG [--signed] [--no-exec] — the release-asset contract (cli#6), as a check.
#
# install.sh, the npm packaging and the Action read these assets by exact name and format, and a
# release that drifts from them either makes the installer refuse or ships the wrong bytes. So
# every release job runs this before and after signing, and every PR runs it on a snapshot:
#
#   SHA256SUMS  exactly four lines `<64 lowercase hex><two spaces>fastassert_<TAG>_<os>_<arch>.tar.gz`
#               for linux/darwin x amd64/arm64, LF only, final newline, nothing else listed;
#               each hash compared as a string (as install.sh does, never `sha256sum -c`).
#   archives    exactly the regular files fastassert (0755), LICENSE, README.md (0644) at the top
#               level, owned by uid/gid 0; the binary under CHECK_DIST_MAX_BYTES (40 MB, spec).
#   binaries    `go version -m`: CGO_ENABLED=0, -trimpath=true, no VCS stamp (-buildvcs=false),
#               GOOS/GOARCH as named. The host's binary runs (empty environment) and must print
#               exactly `fastassert <TAG>` and the version JSON; the others must contain the TAG
#               literally and not `<TAG>-…` other than a dependency's pseudo-version (so an rc
#               binary cannot pass as the final).
#   --no-exec   no binary is ever run; every platform gets the string checks. Required in any job
#               that holds a token: env -i clears only the child's environment, and a same-user
#               process can still read its parent's /proc/<pid>/environ.
#   --signed    each archive has a Sigstore bundle (`<archive>.sigstore.json`, bundle media type)
#               and a CycloneDX SBOM (`<archive>.sbom.cdx.json`), both non-empty.
#
# TAG is always compared literally, never used as a regex. Exit 0 = conforms; otherwise one
# `check-dist: <reason>` line per problem on stderr and exit 1 (2 for usage).
set -eu

PLATFORMS="linux_amd64 linux_arm64 darwin_amd64 darwin_arm64"
MAX_BYTES="${CHECK_DIST_MAX_BYTES:-41943040}"

usage() { echo "usage: check-dist.sh DIST TAG [--signed] [--no-exec]" >&2; exit 2; }
[ $# -ge 2 ] || usage
DIST="$1"; TAG="$2"; shift 2
SIGNED=no; EXEC=yes
for a in "$@"; do
  case "$a" in --signed) SIGNED=yes ;; --no-exec) EXEC=no ;; *) usage ;; esac
done
[ -d "$DIST" ] || usage
[ -n "$TAG" ] || usage

problems=0
bad() { echo "check-dist: $*" >&2; problems=$((problems + 1)); }

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  else shasum -a 256 "$1" | awk '{print $1}'; fi
}

case "$(uname -s)" in Darwin) host_os=darwin ;; Linux) host_os=linux ;; *) host_os=none ;; esac
case "$(uname -m)" in x86_64|amd64) host_arch=amd64 ;; arm64|aarch64) host_arch=arm64 ;; *) host_arch=none ;; esac
HOST="${host_os}_${host_arch}"
GOMOD="${CHECK_DIST_GOMOD:-$(cd "$(dirname "$0")/../.." && pwd)/go.mod}"
WANT_GO="go$(awk '$1 == "go" { print $2; exit }' "$GOMOD")"

work="$(mktemp -d "${TMPDIR:-/tmp}/check-dist.XXXXXX")"
trap 'rm -rf "$work"' EXIT INT TERM

# --- SHA256SUMS ---------------------------------------------------------------------------------
sums="$DIST/SHA256SUMS"
if [ ! -f "$sums" ]; then
  bad "SHA256SUMS is missing"
else
  if [ -s "$sums" ] && [ "$(tail -c 1 "$sums" | od -An -c | tr -d ' ')" != '\n' ]; then
    bad "SHA256SUMS does not end with a newline"
  fi
  if LC_ALL=C grep -q "$(printf '\r')" "$sums"; then bad "SHA256SUMS has a carriage return"; fi
  n="$(awk 'END { print NR }' "$sums")"
  [ "$n" -eq 4 ] || bad "SHA256SUMS has $n lines; expected exactly 4 (one per archive, nothing else)"
  # Each line: 64 lowercase hex, two spaces, one of the four exact names. awk compares strings,
  # so the TAG's dots are never regex wildcards.
  LC_ALL=C awk -v tag="$TAG" -v plats="$PLATFORMS" '
    BEGIN { np = split(plats, p, " "); for (i = 1; i <= np; i++) want["fastassert_" tag "_" p[i] ".tar.gz"] = 1 }
    {
      line = $0; sub(/\r$/, "", line)
      hash = substr(line, 1, 64); sep = substr(line, 65, 2); name = substr(line, 67)
      if (length(line) < 68 || hash !~ /^[0-9a-f]+$/ || length(hash) != 64 || sep != "  " || !(name in want)) {
        printf "check-dist: SHA256SUMS line %d is a malformed line: %s\n", NR, line > "/dev/stderr"; bad = 1; next
      }
      if (name in seen) { printf "check-dist: SHA256SUMS lists %s twice\n", name > "/dev/stderr"; bad = 1 }
      seen[name] = 1
    }
    END {
      for (n in want) if (!(n in seen)) { printf "check-dist: SHA256SUMS has no entry for %s\n", n > "/dev/stderr"; bad = 1 }
      exit bad
    }' "$sums" || problems=$((problems + 1))
fi

# --- archives -------------------------------------------------------------------------------------
for p in $PLATFORMS; do
  name="fastassert_${TAG}_${p}.tar.gz"
  a="$DIST/$name"
  if [ ! -f "$a" ]; then bad "$p: $name is missing"; continue; fi

  if [ -f "$sums" ]; then
    want="$(LC_ALL=C awk -v n="$name" 'substr($0, 67) == n { print substr($0, 1, 64); exit }' "$sums")"
    [ -n "$want" ] && [ "$want" != "$(sha256_of "$a")" ] && bad "$p: hash mismatch between SHA256SUMS and $name"
  fi

  if ! tar -tzf "$a" > "$work/names" 2>/dev/null || ! tar -tvzf "$a" > "$work/long" 2>/dev/null \
    || ! tar --numeric-owner -tvzf "$a" > "$work/num" 2>/dev/null; then
    bad "$p: tar cannot read $name"; continue
  fi
  if [ "$(LC_ALL=C sort "$work/names" | tr '\n' ' ')" != "LICENSE README.md fastassert " ]; then
    bad "$p: $name must hold exactly fastassert, LICENSE and README.md at the top level; it holds: $(tr '\n' ' ' < "$work/names")"
    continue
  fi
  # Every entry a regular file with the expected mode. tar -tv starts each line with the type and
  # mode on GNU tar and bsdtar alike; the -t and -tv listings are in the same order.
  paste -d '\t' "$work/names" "$work/long" | awk -F '\t' -v p="$p" '
    { split($2, f, " "); mode = f[1]; want = ($1 == "fastassert") ? "-rwxr-xr-x" : "-rw-r--r--"
      if (mode != want) { printf "check-dist: %s: %s has mode %s, expected %s\n", p, $1, mode, want > "/dev/stderr"; bad = 1 } }
    END { exit bad }' || problems=$((problems + 1))
  # Owner uid/gid 0: GNU prints `0/0` in field 2; bsdtar prints link count, uid, gid in 2-4.
  awk -v p="$p" '
    { o = ($2 ~ /\//) ? $2 : $3 "/" $4
      if (o != "0/0") { printf "check-dist: %s: an entry has owner %s, expected 0/0 (root)\n", p, o > "/dev/stderr"; bad = 1; exit } }
    END { exit bad }' "$work/num" || problems=$((problems + 1))
  # Names too: tar extracting as root resolves the owner by name before uid, so uid 0 named
  # "ubuntu" would leave the binary owned by an unprivileged user.
  awk -v p="$p" '
    { o = ($2 ~ /\//) ? $2 : $3 "/" $4
      if (o != "root/root") { printf "check-dist: %s: an entry has owner %s, expected root/root\n", p, o > "/dev/stderr"; bad = 1; exit } }
    END { exit bad }' "$work/long" || problems=$((problems + 1))

  rm -rf "$work/x"; mkdir "$work/x"
  tar -xzf "$a" -C "$work/x" fastassert 2>/dev/null || { bad "$p: cannot extract fastassert from $name"; continue; }
  bin="$work/x/fastassert"
  size="$(wc -c < "$bin" | tr -d ' ')"
  [ "$size" -lt "$MAX_BYTES" ] || bad "$p: binary is $size bytes; the limit is $MAX_BYTES bytes"

  if ! go version -m "$bin" > "$work/buildinfo" 2>/dev/null; then
    bad "$p: go version -m cannot read the binary"; continue
  fi
  # Exactly go.mod's toolchain (build-twice pins GOTOOLCHAIN to it). CHECK_DIST_GOMOD: tests only.
  got_go="$(head -n 1 "$work/buildinfo" | awk '{ print $NF }')"
  [ "$got_go" = "$WANT_GO" ] || bad "$p: built with toolchain $got_go, expected $WANT_GO (go.mod)"
  setting() { awk -v k="$1" '$1 == "build" && index($2, k "=") == 1 { print substr($2, length(k) + 2); exit }' "$work/buildinfo"; }
  [ "$(setting CGO_ENABLED)" = "0" ] || bad "$p: built without CGO_ENABLED=0"
  [ "$(setting -trimpath)" = "true" ] || bad "$p: built without -trimpath"
  # -buildvcs=false leaves no trace; a stamped build has vcs=, vcs.revision=, vcs.modified= lines.
  if awk '$1 == "build" && $2 ~ /^vcs/ { found = 1 } END { exit !found }' "$work/buildinfo"; then
    bad "$p: built with a VCS stamp; release builds use -buildvcs=false (a stamp carries a v0.0.0-<date>-<hash> pseudo-version and git state)"
  fi
  [ "$(setting GOOS)" = "${p%_*}" ] || bad "$p: GOOS is '$(setting GOOS)', expected ${p%_*}"
  [ "$(setting GOARCH)" = "${p#*_}" ] || bad "$p: GOARCH is '$(setting GOARCH)', expected ${p#*_}"

  if [ "$EXEC" = yes ] && [ "$p" = "$HOST" ]; then
    # Only ever in a job with no tokens (see --no-exec): the empty environment keeps the binary's
    # own environment clean, but it can still read its parent's.
    v="$(cd "$work" && env -i PATH=/usr/bin:/bin HOME="$work" "$bin" version 2>/dev/null)" || v="<exit $?>"
    [ "$v" = "fastassert $TAG" ] || bad "$p: 'fastassert version' printed '$v', expected 'fastassert $TAG'"
    j="$(cd "$work" && env -i PATH=/usr/bin:/bin HOME="$work" "$bin" version --json 2>/dev/null)" || j="<exit $?>"
    [ "$j" = "{\"product\":\"fastassert-mcp\",\"version\":\"$TAG\"}" ] || bad "$p: 'version --json' printed '$j'"
  else
    # Not runnable here: the TAG must appear literally, and never as the prefix of a longer version.
    LC_ALL=C grep -aqF -- "$TAG" "$bin" || bad "$p: the binary does not contain the version $TAG"
    # `<TAG>-…` means an rc build, except a dependency's pseudo-version (<TAG>-[<pre>.]0.<14 digits>-
    # <12 hex> or <TAG>-<14 digits>-<12 hex>, e.g. golang.org/x/… v0.0.0-20251104123456-abcdef123456).
    # A sanity check only: Go packs strings without delimiters, so a v0.1.10 binary would pass for
    # v0.1.1. The exact `fastassert <TAG>` check runs on the build job's host binary, and all four
    # come from one GoReleaser build with one ldflags template.
    esc="$(printf '%s' "$TAG" | sed 's/[][\.*^$+?(){}|/]/\\&/g')"
    ext="$(LC_ALL=C grep -aoE -- "$esc-[0-9A-Za-z.-]+" "$bin" | LC_ALL=C grep -vE -- "^$esc-([0-9A-Za-z-]+\\.)?(0\\.)?[0-9]{14}-[0-9a-f]{12}\$" | head -n 1)" || true
    [ -z "$ext" ] || bad "$p: the binary contains a version that extends $TAG ($ext)"
  fi

  if [ "$SIGNED" = yes ]; then
    if [ ! -s "$a.sigstore.json" ]; then bad "$p: $name.sigstore.json is missing or empty"
    elif ! grep -qF 'application/vnd.dev.sigstore.bundle' "$a.sigstore.json"; then
      bad "$p: $name.sigstore.json is not a Sigstore bundle (no bundle media type; cosign 2.x needs --new-bundle-format)"
    fi
    [ -s "$a.sbom.cdx.json" ] || bad "$p: $name.sbom.cdx.json (sbom) is missing or empty"
  fi
done

if [ "$problems" -ne 0 ]; then
  echo "check-dist: $problems problem(s) in $DIST for $TAG" >&2
  exit 1
fi
echo "check-dist: ok ($DIST, $TAG$( [ "$SIGNED" = yes ] && echo ', signed')$( [ "$EXEC" = no ] && echo ', not executed'))"
