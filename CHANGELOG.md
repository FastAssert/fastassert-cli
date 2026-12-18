# Changelog

Each release's notes are its `## <tag>` section here; the release workflow refuses a tag without one (`scripts/release/notes.sh`). Every rule change that can turn a previously green gate red, and every change to lockfile bytes, is listed, so a red run after an upgrade can be traced to the upgrade.

## v0.1.2

The npm platform packages (`@fastassert/mcp-cli-<os>-<cpu>`) now carry a short README, saying they are installed by `fastassert` and should not be installed directly, and the project homepage. Built from the same Go source and rules as v0.1.1; only the version string differs. What the release contains: see the [v0.1.0 notes](https://github.com/FastAssert/fastassert-cli/releases/tag/v0.1.0).

**Can turn a green gate red:** nothing.

**Verify the download:** see [Verify a release](https://github.com/FastAssert/fastassert-cli/blob/v0.1.2/docs/guides/verify-a-release.md).

## v0.1.1

The first version on npm. v0.1.0 is on GitHub only: its npm upload stopped before anything was published, because `npm publish npm-out/<file>.tgz` names the tarball as `dir/file`, which npm reads as a GitHub repository. The publish step now passes `./npm-out/<file>.tgz`. Built from the same Go source and rules as v0.1.0; only the version string differs. What the release contains: see the [v0.1.0 notes](https://github.com/FastAssert/fastassert-cli/releases/tag/v0.1.0).

**Can turn a green gate red:** nothing.

**Verify the download:** see [Verify a release](https://github.com/FastAssert/fastassert-cli/blob/v0.1.1/docs/guides/verify-a-release.md).

## v0.1.0

First release: the contract lockfile and CI gate for what your MCP server exposes to each agent role. stdio servers; macOS and Linux (amd64, arm64). On Windows, run it under WSL; native Windows is planned for v0.1.x.

**Overrides:** `overrides:` in `fastassert.yaml` caps a built-in rule's severity, turns it off, or adds and removes words in its lists, with a required reason (cli#117). Read from the base branch in CI; adding or loosening one is `GATE.config-loosened`. A config without `overrides:` behaves as before.

**Can turn a green gate red:** nothing; there is no earlier release.

**For pre-release builds:** once a role's 32,768-finding allowance is spent, a tool's MEDIUM `[file-name]` path summary no longer hides its HIGH exec-name summary at the tool root (cli#117), so a gate that passed on such a server can fail.

**Lockfile bytes (for lockfiles written by pre-release builds):** the secret-redaction boundary now includes the escapes `~0`, `~1`, `~00`, `~01` and `%XX` and the Go escapes written out (`\a`, `\b`, `\f`, `\n`, `\r`, `\t`, `\v`, `\"`, `\\`, `\xNN`, `\uNNNN`, `\UNNNNNNNN`), for lockfile values and the identity refusal alike. A lockfile value cut after such an escape changes (a cut tail becomes `…cut` plus a `description-truncated` record), and `lock --update` now refuses (exit 4) a key, name or evidence key holding a token after one. Lockfiles and surface files also write a `[` right after `##` inside a string as `[` (GitHub's log parser acts on `##[`); a lockfile from an earlier build with a raw `##[` reads as not canonical. Evidence keys of entries whose key is over 189 bytes change: the key is cut to at most 189 bytes and followed by `…` and the sha256 of the whole key, so two prompts or resources whose keys share their first 256 bytes no longer share a record (cli#128); until `lock --update`, audit shows those records as evidence removed and added. For such keys the `tool-name-invalid` and `description-truncated` findings are located at the new evidence key, so a suppression `location` for them and their SARIF fingerprints change, as do the fingerprints of `SURFACE.evidence-*` results and a change's `key` in JSON, and two siblings whose keys share their first 256 bytes give two findings, not one. An invalid tool name whose token lies wholly past byte 189 is written (only the kept 189 bytes and hashes reach the lockfile); before, one within the first 256 bytes was refused. One whose kept 189 bytes end in a token cut short is refused, however far back the token starts, since an OpenAI key's length varies, and so is one whose kept part ends in a plain word that starts like a token (`sk-learn-more…`); output prints such a cut token as `<redacted:cut>`. A prompt or resource `description-truncated` record whose entry is in the run is no longer refused for a token prefix: the entry keeps the whole key, where a whole token is refused; any other record whose key ends in a token cut short is refused. `dump` also stops (exit 4) when an evidence key's kept part ends in the start of a forwarded value. Values and hashes are otherwise unchanged. Re-run your tests or `fastassert dump` first, so `.fastassert/surface/` holds the new keys, then `fastassert lock --update` once, and review the diff.

**Memory:** the binary sets Go's soft memory limit to 896 MiB at startup unless `GOMEMLIMIT` is set; past it the garbage collector works harder, nothing is refused. A lockfile now holds at most 1,048,576 JSON values (was 2,097,152): `lock --update` refuses to write a larger one and `audit` refuses to read one as the working lockfile (exit 4); a larger base lockfile is noted as unreadable, as before. The surface files of one run hold at most 1,048,576 values in their entries together, so several roles each under the per-file cap can now be refused by `lock --update`, `audit` and `dump`. `dump` refuses (exit 4) a role whose kept entries pass 1,048,576 JSON values as soon as they do, instead of after reading every page, and a run whose surface files pass 32 MiB or 1,048,576 values in total as soon as a role takes it past, `--crosscheck` included; a forwarded `env:` value in that role is still named first.

**Scripts and log parsers:** bare `fastassert` now prints the help (exit 0 locally, exit 2 in CI) and never runs `audit`; a script that ran bare `fastassert` should run `fastassert audit`. Stderr messages start with `error:`, `hint:` or `note:` in place of `fastassert: `. The `audit` text output separates its sections with one blank line.

**Colour:** the text output is coloured on a terminal and in GitHub Actions, GitLab and CircleCI logs, and so are the stderr labels `error:`, `hint:` and `note:`; a bare `CI=true` with piped output stays plain. `NO_COLOR=1` or `audit --color never` turns it off. In those three CIs the output is coloured even when piped or redirected; a step that parses or saves it should set `NO_COLOR=1`, pass `audit --color never`, or use `-f json`. Help headings are bold only on a terminal.

**Known limit (precision):** on a pre-registered random sample of public servers, 32 of 39 HIGH findings deserved to block (82.1%), but one server had 5 that did not, so the check failed its per-server line. `path-unbounded` reads names like `path`, `…Paths` and `folder` as file paths when they are URL path segments, crawl filters or a folder object in a collection; constrain them with a pattern, suppress them, or use an override. See [the precision report](https://github.com/FastAssert/fastassert-cli/blob/v0.1.0/docs/precision/v0.1/REPORT.md).

**Verify the download:** see [Verify a release](https://github.com/FastAssert/fastassert-cli/blob/v0.1.0/docs/guides/verify-a-release.md).

## v0.1.0-rc.1

Release candidate for v0.1.0, published as a prerelease to rehearse the release pipeline (draft, signing, provenance, npm with `--tag next`). Same contents as the v0.1.0 notes above; do not use it in CI.
