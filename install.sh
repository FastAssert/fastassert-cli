#!/bin/sh
# FastAssert MCP CLI installer.
#
#   curl -fsSL https://mcp.fastassert.ai/install.sh | sh
#
# Everything lives inside main(), called on the LAST line. That is the single most important
# defence in a `curl | sh` installer: if the connection drops mid-transfer, the shell executes
# whatever bytes arrived — and a half-downloaded script that has only defined functions does
# nothing, whereas a half-downloaded sequence of top-level commands does something arbitrary.
#
# POSIX sh, no bashisms: this runs on whatever /bin/sh the machine has; it is tested under dash and
# bash's POSIX mode.
set -eu

REPO="FastAssert/fastassert-cli"

# The pin. This file keeps both values empty and refuses to run that way; the copy served at
# mcp.fastassert.ai/install.sh has them filled in by a reviewed PR to fastassert-site, so the
# SHA256SUMS of the pinned release is checked against a hash that did not come from GitHub. They
# are plain assignments, so an environment variable of the same name cannot override them.
#
# The pin recipe, run by the site repo with v=<tag> and h=<lowercase sha256 of that tag's
# SHA256SUMS>, in=<this file>, out=<pinned copy>. It validates both values before the exact-line
# sed, then checks that each line was substituted exactly once (install_test.sh runs this text):
# >>> pin recipe
#   [ "$(printf '%s' "$v" | LC_ALL=C grep -Ec '^v[0-9][A-Za-z0-9.+-]*$')" = 1 ] && [ "$(printf '%s' "$v" | wc -l)" -eq 0 ] || exit 1
#   [ "$(printf '%s' "$h" | LC_ALL=C grep -Ec '^[0-9a-f]{64}$')" = 1 ] && [ "$(printf '%s' "$h" | wc -l)" -eq 0 ] || exit 1
#   sed -e "s/^PINNED_VERSION=''\$/PINNED_VERSION='$v'/" -e "s/^PINNED_SUMS_SHA256=''\$/PINNED_SUMS_SHA256='$h'/" "$in" > "$out" || exit 1
#   [ "$(grep -c "^PINNED_VERSION='$v'\$" "$out")" = 1 ] && [ "$(grep -c "^PINNED_SUMS_SHA256='$h'\$" "$out")" = 1 ] || exit 1
# <<< pin recipe
PINNED_VERSION=''
PINNED_SUMS_SHA256=''

log()  { printf '%s\n' "$*"; }
err()  { printf 'error: %s\n' "$*" >&2; }
die()  { err "$*"; exit 1; }

# require_downloader fails EARLY and specifically on a wget without --https-only (busybox: alpine,
# many container images), rather than letting every request fail later and be misreported as a
# network problem. Be honest about what that flag buys: GNU wget applies --https-only to links
# followed in recursive mode only, so it does not stop a redirect to http. Integrity never rests on
# the transport: SHA256SUMS must match the hash pinned in this file, and the archive must match
# SHA256SUMS. curl, which can refuse non-HTTPS redirects (--proto-redir), is preferred.
require_downloader() {
  command -v curl >/dev/null 2>&1 && return 0
  if command -v wget >/dev/null 2>&1; then
    if wget --help 2>&1 | grep -q -- "--https-only"; then
      return 0
    fi
    die "this wget does not support --https-only (busybox?), so HTTPS cannot be enforced for the download. Install curl and re-run."
  fi
  die "neither curl nor wget is available"
}

# http_get URL DEST -> writes the body to DEST, prints a status TOKEN on stdout:
#
#   <numeric>  the HTTP status (curl only)
#   ERR        the server returned an error response, but this downloader cannot say which
#              (GNU wget exits 8 for any HTTP error without reporting the code)
#   000        transport failure — DNS, connection refused, TLS, timeout
#
# The token is the point: collapsing everything into "download failed" is what made a fresh
# install print a raw `curl: (56) ... 404` and then a vague message, when the real situation — no
# releases published yet — is specific and worth saying plainly.
#
# curl prints `000` on stdout ITSELF when the transfer fails, so a naive `|| printf '000'` appends
# a second one and yields "000000", which matches no case and reports "unexpected response (HTTP
# 000000)". Capture first, then override on a non-zero exit; that also maps a mid-body failure
# after a 200 to 000, which is the fail-closed direction.
http_get() {
  _err="${tmp:-${TMPDIR:-/tmp}}/http.err"
  if command -v curl >/dev/null 2>&1; then
    # HTTPS only, redirects included; caps so a stalled or endless response cannot hang the pipe.
    _rc=0
    _code="$(curl --proto '=https' --proto-redir '=https' --tlsv1.2 \
      --connect-timeout 30 --max-time 300 --max-filesize 104857600 \
      -sSL -o "$2" -w '%{http_code}' "$1" 2>"$_err")" || _rc=$?
    if [ "$_rc" -ne 0 ]; then
      _code=000
      # The last line of $_err is what transport_detail shows; name the two caps by cause.
      case "$_rc" in
        28) printf 'curl: the download timed out (30 s to connect, 300 s in total); a slow or filtered link can cause this, so retry on a faster connection\n' >>"$_err" 2>/dev/null || true ;;
        63) printf 'curl: the file is larger than the 100 MB limit\n' >>"$_err" 2>/dev/null || true ;;
      esac
    fi
    printf '%s' "${_code:-000}"
    return 0
  fi
  # Capture the exit code explicitly. Under `set -e` an unprotected non-zero wget exits the whole
  # script before the case is ever reached — so on a wget machine an HTTP error killed the
  # installer silently, with no message at all. The curl arm is protected by its `||`; this arm
  # was not, and no test executed it.
  _rc=0
  wget --https-only --timeout=30 --tries=2 -qO "$2" "$1" 2>"$_err" || _rc=$?
  case "$_rc" in
    0) printf '200' ;;
    # GNU wget: 8 = "server issued an error response". It does NOT say which, so claiming the
    # network is unreachable here would be a false diagnosis of the most common case.
    8) printf 'ERR' ;;
    *) printf '000' ;;
  esac
}

# transport_detail returns the downloader's own last error line, if any. A TLS failure (corporate
# MITM) is otherwise indistinguishable from being offline, and it is the one diagnostic worth not
# swallowing on a `curl | sh` installer.
transport_detail() {
  _err="${tmp:-${TMPDIR:-/tmp}}/http.err"
  [ -s "$_err" ] || return 0
  printf '\n  %s' "$(tail -n 1 "$_err")"
}

detect_platform() {
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os" in
    Darwin) os="darwin" ;;
    Linux)  os="linux" ;;
    *)
      die "unsupported operating system: $os. FastAssert ships macOS and Linux binaries. On Windows, run it under WSL; native Windows is planned for v0.1.x."
      ;;
  esac
  case "$arch" in
    x86_64|amd64)  arch="amd64" ;;
    arm64|aarch64) arch="arm64" ;;
    *) die "unsupported architecture: $arch (supported: x86_64/amd64, arm64/aarch64)" ;;
  esac
  printf '%s %s' "$os" "$arch"
}

# Refuse early and clearly if we cannot verify at all, rather than discovering it after a download
# and reporting it as a checksum mismatch.
require_sha_tool() {
  command -v sha256sum >/dev/null 2>&1 && return 0
  command -v shasum >/dev/null 2>&1 && return 0
  die "no sha256 tool found (need sha256sum or shasum). Refusing to install unverified binaries."
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# Compute the digest and STRING-COMPARE it. Deliberately not `sha256sum -c`, whose behaviour on
# input containing no checksum lines is implementation-defined and dangerous here: on stock macOS
# /sbin/sha256sum exits 0 for EMPTY input (verified), so the natural
# `grep " $archive$" sums | sha256sum -c -` silently SUCCEEDS when SHA256SUMS has no entry for the
# archive — a truncated or wrong sums file would install unverified bytes and report success. GNU
# coreutils fails closed; Darwin's does not, and macOS is the primary target. Comparing hex strings
# is immune to every implementation's quirks.
verify_checksum() {
  [ -n "$2" ] && [ "$2" = "$(sha256_of "$1")" ]
}

# lookup_entry SUMS NAME -> prints the hash of NAME's one entry. SHA256SUMS is the authoritative
# list of builds, so it is read before the archive is requested. Exit 1: no entry for NAME (no
# build for this platform). Exit 2: more than one entry, or a hash that is not 64 lowercase hex
# digits. A line counts only as `<hash><two spaces><NAME>`; the binary-mode `*NAME` form, CRLF
# endings and paths do not match, which fails closed.
lookup_entry() {
  _want="  $2"
  _rc=0
  _hash="$(awk -v want="$_want" '
    { w = length(want); l = length($0) }
    l > w && substr($0, l - w + 1) == want { n++; h = substr($0, 1, l - w) }
    END { if (n == 1) print h; else if (n > 1) exit 2; else exit 1 }' "$1")" || _rc=$?
  [ "$_rc" -eq 0 ] || return "$_rc"
  case "$_hash" in
    *[!0123456789abcdef]*|"") return 2 ;;
  esac
  [ "${#_hash}" -eq 64 ] || return 2
  printf '%s' "$_hash"
}

# inspect_archive ARCHIVE — what the archive holds, before anything is extracted. Exit 1: tar
# cannot read it. Exit 2: an unsafe entry (anything but a regular file or a directory, an absolute
# path, a `..` component, or a name tar lists on more than one line). Exit 3: no top-level
# `fastassert`. It does not rely on `set -e` (callers run it as `inspect_archive … || …`, which
# turns set -e off inside it), so every command carries its own `|| return`. Listings go to files,
# never through a pipe that would hide tar's exit status. The checks hold for GNU tar and bsdtar:
# both start a `tar -tv` line with the entry type (`-` file, `d` dir, `l` symlink, `h` hard link).
inspect_archive() {
  tar -tvzf "$1" > "${tmp}/list.long" 2>/dev/null || return 1
  tar -tzf "$1" > "${tmp}/list.names" 2>/dev/null || return 1
  _long="$(awk 'END { print NR }' "${tmp}/list.long")" || return 1
  _names="$(awk 'END { print NR }' "${tmp}/list.names")" || return 1
  [ "$_long" -eq "$_names" ] || return 2
  awk '!/^[-d]/ { bad = 1 } END { exit bad }' "${tmp}/list.long" || return 2
  awk '/^\// || /(^|\/)\.\.(\/|$)/ { bad = 1 } END { exit bad }' "${tmp}/list.names" || return 2
  awk '$0 == "fastassert" { found = 1 } END { exit !found }' "${tmp}/list.names" || return 3
}

# extract_binary ARCHIVE DIR — extracts only the `fastassert` member into the empty DIR and
# requires a non-empty regular file that is not a symlink. Same `|| return` rule as above.
extract_binary() {
  mkdir "$2" || return 1
  tar -xzf "$1" -C "$2" fastassert 2>/dev/null || return 1
  [ -f "$2/fastassert" ] || return 1
  [ ! -L "$2/fastassert" ] || return 1
  [ -s "$2/fastassert" ] || return 1
}

choose_bindir() {
  if [ -n "${FASTASSERT_INSTALL_DIR:-}" ]; then
    printf '%s' "$FASTASSERT_INSTALL_DIR"
  elif [ -w /usr/local/bin ] 2>/dev/null; then
    printf '%s' /usr/local/bin
  else
    printf '%s' "${HOME:-}/.local/bin"
  fi
}

on_path() {
  case ":${PATH}:" in
    *":$1:"*) return 0 ;;
    *) return 1 ;;
  esac
}

# check_pin refuses an unpinned or malformed copy before anything touches the network. Case
# patterns, not `printf | grep`, so a value with a newline cannot pass line by line.
check_pin() {
  case "$PINNED_VERSION" in
    v[0123456789]*) ;;
    *) die "this copy of install.sh is not pinned to a release (PINNED_VERSION is empty or malformed). Use https://mcp.fastassert.ai/install.sh." ;;
  esac
  case "${PINNED_VERSION#v}" in
    *[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.+-]*)
      die "this copy of install.sh is not pinned to a release (PINNED_VERSION is malformed). Use https://mcp.fastassert.ai/install.sh." ;;
  esac
  case "$PINNED_SUMS_SHA256" in
    *[!0123456789abcdef]*|"")
      die "this copy of install.sh is not pinned to a release (PINNED_SUMS_SHA256 is empty or malformed). Use https://mcp.fastassert.ai/install.sh." ;;
  esac
  [ "${#PINNED_SUMS_SHA256}" -eq 64 ] \
    || die "this copy of install.sh is not pinned to a release (PINNED_SUMS_SHA256 is not 64 hex digits). Use https://mcp.fastassert.ai/install.sh."
}

# verify_sums_pin SUMS -> 0 when the file's SHA-256 is the pinned one. A string compare, like
# verify_checksum below.
verify_sums_pin() {
  [ "$(sha256_of "$1")" = "$PINNED_SUMS_SHA256" ]
}

# cleanup removes the temp dir and any half-staged binary. install_traps runs it on exit and on
# INT/TERM. The signals are listed explicitly: not every shell runs an EXIT trap on an untrapped
# signal (dash), which would leak the temp dir. Each signal trap then exits; a trap that only
# cleaned up would let the script carry on after Ctrl-C.
cleanup() {
  if [ -n "${tmp:-}" ]; then rm -rf "$tmp"; fi
  if [ -n "${stage:-}" ]; then rm -f "$stage"; fi
}
install_traps() {
  trap cleanup EXIT
  trap 'cleanup; exit 130' INT
  trap 'cleanup; exit 143' TERM
}

main() {
  # The traps and cleanup read these; never inherit them from the environment, or a run that dies
  # before assigning them would remove whatever path the caller's `stage` or `tmp` named.
  tmp=''
  stage=''
  # Byte-wise character classes and messages, whatever the caller's locale.
  LC_ALL=C
  export LC_ALL

  if [ -n "${FASTASSERT_VERSION+set}" ]; then
    die "FASTASSERT_VERSION is not supported: this installer is pinned to ${PINNED_VERSION:-no release} and can only verify that version. Unset it and re-run."
  fi
  check_pin
  version="$PINNED_VERSION"

  platform="$(detect_platform)"
  os="${platform% *}"
  arch="${platform#* }"

  if [ -z "${FASTASSERT_INSTALL_DIR:-}" ] && [ -z "${HOME:-}" ]; then
    die "HOME is not set, so there is no default install directory. Re-run with FASTASSERT_INSTALL_DIR=<a writable directory>."
  fi

  bindir="$(choose_bindir)"
  while [ "$bindir" != / ] && [ "${bindir%/}" != "$bindir" ]; do bindir="${bindir%/}"; done
  # Absolute, since the PATH line goes into a shell profile, and so that "-x" is no option. Joined as
  # text, not with `cd`: that reads link/../bin differently from mkdir and the checks below. The
  # shell sets PWD itself at the start, but where the current folder was deleted PWD is empty or
  # whatever the caller passed, and `pwd -P` prints nothing. bash 3.2 also keeps a caller's PWD=".".
  case "$bindir" in
    /*) ;;
    *)
      _cwd=''
      case "${PWD:-}" in /*) _cwd="$(pwd -P 2>/dev/null)" || _cwd='' ;; esac
      if [ -z "$_cwd" ]; then
        die "cannot tell the current folder (deleted, or not readable?). Re-run from another folder, or with FASTASSERT_INSTALL_DIR=<an absolute path>."
      fi
      case "$bindir" in
        .) bindir="$PWD" ;;
        *) bindir="${PWD%/}/${bindir#./}" ;;
      esac
      ;;
  esac
  # The messages below print this name, and the current folder's may be someone else's.
  # The variable is checked too: $(choose_bindir) drops a newline at its end.
  case "${FASTASSERT_INSTALL_DIR:-}${bindir}" in
    *[[:cntrl:]]*) die "the install directory's path holds a control character. Re-run with FASTASSERT_INSTALL_DIR=<another directory>." ;;
  esac

  require_downloader
  require_sha_tool

  # An explicit template: BSD mktemp without one may ignore TMPDIR.
  tmp="$(mktemp -d "${TMPDIR:-/tmp}/fastassert-install.XXXXXX")" || die "could not create a temporary directory"
  install_traps

  archive="fastassert_${version}_${os}_${arch}.tar.gz"
  base="https://github.com/${REPO}/releases/download/${version}"

  log "downloading SHA256SUMS for ${version}"
  code="$(http_get "${base}/SHA256SUMS" "${tmp}/SHA256SUMS")"
  case "$code" in
    200) ;;
    000) die "could not reach github.com to download SHA256SUMS — check network access, a proxy, or DNS.$(transport_detail)" ;;
    *)   die "could not download SHA256SUMS for ${version} (HTTP ${code}). Refusing to install an unverified binary." ;;
  esac
  verify_sums_pin "${tmp}/SHA256SUMS" \
    || die "SHA256SUMS for ${version} does not match the hash pinned in this installer. Nothing was installed. The release files changed after the pin was made — do not retry blindly; report it."

  _rc=0
  expected="$(lookup_entry "${tmp}/SHA256SUMS" "$archive")" || _rc=$?
  case "$_rc" in
    0) ;;
    1) die "${version} has no build for ${os}/${arch}: SHA256SUMS lists no ${archive}.
  Published assets for that tag: https://github.com/${REPO}/releases/tag/${version}" ;;
    *) die "SHA256SUMS for ${version} has a duplicate or malformed entry for ${archive}. Nothing was installed — report it." ;;
  esac

  log "downloading ${archive}"
  code="$(http_get "${base}/${archive}" "${tmp}/${archive}")"
  case "$code" in
    200) ;;
    404) die "the ${version} release is incomplete: SHA256SUMS lists ${archive} but it could not be downloaded (HTTP 404).
  ${base}/${archive}" ;;
    ERR) die "github.com returned an error response for ${archive}.
  ${base}/${archive}" ;;
    000) die "could not reach github.com to download ${archive} — check network access, a proxy, or DNS.$(transport_detail)" ;;
    *)   die "downloading ${archive} failed (HTTP ${code}).
  ${base}/${archive}" ;;
  esac

  log "verifying checksum"
  verify_checksum "${tmp}/${archive}" "$expected" \
    || die "CHECKSUM MISMATCH for ${archive}. Nothing was installed. This may mean a corrupted download or a tampered artifact — do not retry blindly; report it."

  _rc=0
  inspect_archive "${tmp}/${archive}" || _rc=$?
  case "$_rc" in
    0) ;;
    1) die "could not read ${archive} as a gzip tar archive. Nothing was installed." ;;
    2) die "${archive} has an unsafe entry (a link, a device, an absolute path or '..'). Nothing was installed — report it." ;;
    *) die "${archive} has no top-level 'fastassert' binary. Nothing was installed." ;;
  esac
  extract_binary "${tmp}/${archive}" "${tmp}/x" \
    || die "could not extract a regular 'fastassert' file from ${archive}. Nothing was installed."
  chmod +x "${tmp}/x/fastassert"

  mkdir -p "$bindir" 2>/dev/null || true
  if [ ! -d "$bindir" ]; then
    die "${bindir} is not a directory. Re-run with FASTASSERT_INSTALL_DIR=<a writable directory>."
  fi
  if [ ! -w "$bindir" ]; then
    die "cannot write to ${bindir}. Re-run with FASTASSERT_INSTALL_DIR=<a writable dir>. This installer never calls sudo for you."
  fi

  target="${bindir}/fastassert"
  if [ -d "$target" ]; then
    die "${target} is a directory. Refusing to continue — mv would move the binary INSIDE it and report success."
  fi
  # Never run the existing target to ask its version: it is whatever was there before, and the
  # installer must not execute it.
  if [ -e "$target" ] || [ -L "$target" ]; then
    log "replacing existing ${target} with ${version}"
  fi

  # Stage INSIDE bindir first. mv is only atomic within one filesystem, and $tmp is usually tmpfs
  # on Linux while $bindir is on the root fs — that cross-device mv degrades to copy+unlink, so an
  # interrupt mid-copy would leave a PARTIAL EXECUTABLE on PATH, the very thing this avoids. Same
  # directory guarantees same filesystem. (cp over the target is also wrong: replacing a running
  # binary that way is ETXTBSY on Linux.) mktemp creates the staging name exclusively, so a file
  # planted at a predictable name cannot redirect the copy.
  stage="$(mktemp "${bindir}/.fastassert.install.XXXXXX")" || die "could not stage into ${bindir}"
  cp "${tmp}/x/fastassert" "$stage" || die "could not stage into ${bindir}"
  chmod 755 "$stage" || die "could not stage into ${bindir}"
  mv -f "$stage" "$target" || die "could not install to ${target}"
  stage=""

  log ""
  log "installed fastassert ${version} to ${target}"

  if ! on_path "$bindir"; then
    log ""
    # No line to paste if the shell would act on a character in it, or PATH would split it.
    case "$bindir" in
      *[\"\$\`\\!:]*) log "${bindir} is not on your PATH." ;;
      *)
        log "${bindir} is not on your PATH. Add it:"
        log "    export PATH=\"${bindir}:\$PATH\""
        ;;
    esac
  fi

  # The installer checks SHA256SUMS against its pin; the page has the commands that check the signer.
  log ""
  log "To check who built it: https://mcp.fastassert.ai/security#verify"
  log ""
  log "Next: run 'fastassert version' to check the install."
}

main "$@"
