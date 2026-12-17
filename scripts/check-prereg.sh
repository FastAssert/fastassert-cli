#!/bin/sh
# The precision report's pre-registrations (cli#21) are reproduced byte for byte in
# docs/precision/v0.1/preregistration/. Each copy's sha256 is pinned here and in the README table, so a
# changed copy needs a visible change to this script; the report must link to the copies and their
# README, and never to the pre-launch tracker (FastAssert/fastassert-mcp-cli, renamed
# fastassert-cli-internal), which stayed private when this repository was published.
set -eu
root="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"
d="$root/docs/precision/v0.1/preregistration"
report="$root/docs/precision/v0.1/REPORT.md"
fail() { echo "check-prereg: $*" >&2; exit 1; }
sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -c1-64; }
[ -f "$d/README.md" ] || fail "$d/README.md is missing"
for pair in \
  addendum-c-1.md:e9b3aa497fd4b81460cf54aa5fd460c57022ee0e015994f80be5c9200382156a \
  addendum-c-2.md:f78d0fbfd2eb7ac0df4a7c61d12e14ff05265dc88188305c1e06e43da94d66ca \
  addendum-d.md:9bfa754fc88fb3d2af0bc210504873f449c7a3e2efd3d9b6c5b8f73fe91df498; do
  f="${pair%%:*}" h="${pair#*:}"
  [ -f "$d/$f" ] || fail "$f is missing"
  [ "$(sha256 "$d/$f")" = "$h" ] || fail "$f is not byte for byte the comment (its sha256 is not $h)"
  grep -F "| [$f]($f) |" "$d/README.md" | grep -F "\`$h\`" >/dev/null || fail "the README table has no row for $f with $h"
  grep -F "(preregistration/$f)" "$report" >/dev/null || fail "REPORT.md does not link to preregistration/$f"
done
grep -F "(preregistration/README.md)" "$report" >/dev/null || fail "REPORT.md does not link to preregistration/README.md"
if grep -niE 'FastAssert/fastassert-(mcp-cli|cli-internal)' "$report"; then fail "REPORT.md links to the private pre-launch tracker"; fi
echo "check-prereg: ok"
