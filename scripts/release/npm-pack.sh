#!/bin/sh
# shellcheck disable=SC2016 # the node -e programs are JavaScript; their ${…} are JS template literals
# npm-pack.sh DIST TAG OUT — the npm packages for a release, built from its archives (cli#6).
#
# npm-publish.yml runs this only after the release's archives have passed check-dist.sh, cosign
# and attestation verification, so npm ships exactly the signed bytes. Output, in OUT:
#
#   @fastassert/mcp-cli-<goos>-<cpu>     one per archive: bin/fastassert (0755) from that archive,
#                                        os/cpu set so npm installs only the matching one, no bin
#                                        field, no scripts, preferUnplugged (Yarn PnP), a README
#                                        saying it is installed by fastassert, the homepage
#   fastassert                           npm/fastassert (the launcher), with the version and exact
#                                        optionalDependencies on the four platform packages
#
# Every package is `npm pack`ed into OUT/*.tgz, then each tarball's package.json is re-read:
# no `scripts` key, and the version is the tag's. Needs node and npm.
set -eu

die() { echo "npm-pack: $*" >&2; exit 1; }
[ $# -eq 3 ] || die "usage: npm-pack.sh DIST TAG OUT"
DIST="$1"; TAG="$2"; OUT="$3"
sh "$(dirname "$0")/check-tag.sh" "$TAG" >/dev/null || die "tag '$TAG' is not a release tag"
VERSION="${TAG#v}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
REPO_URL="git+https://github.com/FastAssert/fastassert-cli.git"
HOMEPAGE="https://mcp.fastassert.ai"
# The wrapper's source; NPM_PACK_WRAPPER is for the tests only.
WRAPPER="${NPM_PACK_WRAPPER:-$ROOT/npm/fastassert}"
PLATFORMS="linux_amd64 linux_arm64 darwin_amd64 darwin_arm64"

for p in $PLATFORMS; do
  [ -f "$DIST/fastassert_${TAG}_${p}.tar.gz" ] || die "no archive for $p in $DIST"
done
# No lifecycle script may exist, let alone run: npm-publish.yml packs next to the OIDC token.
node -e 'const p = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")); process.exit("scripts" in p ? 1 : 0)' \
  "$WRAPPER/package.json" || die "$WRAPPER/package.json has scripts; the npm packages must have none"

rm -rf "$OUT/pkg"
rm -f "$OUT"/*.tgz
mkdir -p "$OUT/pkg"
OUT="$(cd "$OUT" && pwd)"

NAMES="" # the platform package names, for the wrapper's optionalDependencies
for p in $PLATFORMS; do
  goos="${p%_*}"; goarch="${p#*_}"
  case "$goarch" in amd64) cpu=x64 ;; *) cpu="$goarch" ;; esac
  dir="$OUT/pkg/mcp-cli-${goos}-${cpu}"
  NAMES="${NAMES:+$NAMES }@fastassert/mcp-cli-${goos}-${cpu}"
  mkdir -p "$dir/bin"
  tar -xzf "$DIST/fastassert_${TAG}_${p}.tar.gz" -C "$dir/bin" fastassert || die "cannot extract fastassert for $p"
  chmod 0755 "$dir/bin/fastassert"
  cp "$ROOT/LICENSE" "$dir/LICENSE"
  # Registries and scanners flag a package with no README; this one says what the package is for.
  printf '%s\n' \
    "# @fastassert/mcp-cli-${goos}-${cpu}" \
    "" \
    "The \`fastassert\` binary for ${goos}/${cpu}. npm installs it automatically, on matching machines only," \
    "as an optional dependency of the \`fastassert\` package: install [\`fastassert\`](https://www.npmjs.com/package/fastassert) instead." \
    "" \
    "FastAssert is the contract lockfile and CI gate for what your MCP server exposes to each agent role:" \
    "$HOMEPAGE. Source, signed releases and how to verify them: https://github.com/FastAssert/fastassert-cli." \
    > "$dir/README.md"
  NAME="@fastassert/mcp-cli-${goos}-${cpu}" GOOS_="$goos" CPU="$cpu" VERSION="$VERSION" REPO_URL="$REPO_URL" HOMEPAGE="$HOMEPAGE" \
    node -e '
      const e = process.env;
      const pkg = {
        name: e.NAME, version: e.VERSION,
        description: `fastassert binary for ${e.GOOS_}/${e.CPU} (installed by the fastassert package)`,
        license: "Apache-2.0",
        homepage: e.HOMEPAGE,
        repository: { type: "git", url: e.REPO_URL },
        os: [e.GOOS_], cpu: [e.CPU],
        files: ["bin/"],
        preferUnplugged: true,
      };
      require("fs").writeFileSync(process.argv[1], JSON.stringify(pkg, null, 2) + "\n");
    ' "$dir/package.json"
done

wrap="$OUT/pkg/fastassert"
mkdir -p "$wrap/bin"
cp "$WRAPPER/bin/fastassert" "$wrap/bin/fastassert"
chmod 0755 "$wrap/bin/fastassert"
cp "$WRAPPER/README.md" "$wrap/README.md"
cp "$ROOT/LICENSE" "$wrap/LICENSE"
VERSION="$VERSION" NAMES="$NAMES" node -e '
  const fs = require("fs");
  const e = process.env;
  const pkg = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
  pkg.version = e.VERSION;
  pkg.optionalDependencies = {};
  for (const n of e.NAMES.split(" ").sort()) {
    pkg.optionalDependencies[n] = e.VERSION;
  }
  fs.writeFileSync(process.argv[2], JSON.stringify(pkg, null, 2) + "\n");
' "$WRAPPER/package.json" "$wrap/package.json"

for d in "$OUT"/pkg/mcp-cli-* "$wrap"; do
  (cd "$d" && npm pack --ignore-scripts --pack-destination "$OUT" --silent >/dev/null) || die "npm pack failed in $d"
done

for t in "$OUT"/*.tgz; do
  tar -xzOf "$t" package/package.json | VERSION="$VERSION" node -e '
    let s = ""; process.stdin.on("data", (d) => (s += d)).on("end", () => {
      const p = JSON.parse(s);
      if ("scripts" in p) { console.error(`npm-pack: ${p.name} has scripts`); process.exit(1); }
      if (p.version !== process.env.VERSION) { console.error(`npm-pack: ${p.name} is ${p.version}`); process.exit(1); }
    });' || die "$t failed its check"
done
n="$(find "$OUT" -maxdepth 1 -name '*.tgz' | wc -l | tr -d ' ')"
[ "$n" = 5 ] || die "expected 5 tarballs in $OUT, found $n"
echo "npm-pack: 5 tarballs in $OUT for $TAG"
