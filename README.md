# fastassert-cli
[![CI](https://github.com/FastAssert/fastassert-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/FastAssert/fastassert-cli/actions/workflows/ci.yml) [![Nightly rebuild](https://github.com/FastAssert/fastassert-cli/actions/workflows/nightly.yml/badge.svg)](https://github.com/FastAssert/fastassert-cli/actions/workflows/nightly.yml) [![fastassert on npm](https://img.shields.io/npm/v/fastassert?label=fastassert&color=60489D)](https://www.npmjs.com/package/fastassert) [![Docs](https://img.shields.io/badge/docs-mcp.fastassert.ai-252050)](https://mcp.fastassert.ai/docs) [![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-252050)](LICENSE)

FastAssert is the contract lockfile and CI gate for what your MCP server exposes to each agent role.

It records the tool surface your server shows each role in `fastassert.lock`. It fails the build when the surface no longer matches the committed lockfile: a new tool, a looser parameter, a changed description. An intended change is a lockfile diff your reviewers approve. Redaction recognises known key formats (GitHub, GitLab, AWS, Slack, Anthropic, OpenAI, Google, Stripe, npm, Hugging Face, SendGrid, PEM private keys). It does not catch a password inside a `DATABASE_URL` or a bespoke token; keep those out of tool descriptions.

**Status: v0.1. stdio servers only. macOS and Linux; on Windows use WSL (native Windows is planned for v0.1.x).** To check a download's signature and provenance, see [Verify a release](docs/guides/verify-a-release.md). No telemetry: `fastassert` makes no network requests of its own. It reads files, runs git, and starts your server as a child process when you run `dump`.

## Install

```
npm i -D fastassert @fastassert/mcp-test
```

Node 22 or later. This adds the `fastassert` binary and the test helper. If an older binary with the same name is on your `PATH`, use `npx fastassert` or put `node_modules/.bin` first. The test helper looks in `FASTASSERT_BIN`, then `node_modules/.bin/fastassert`, then `PATH`. It refuses a binary whose `fastassert version --json` does not report `"product": "fastassert-mcp"`.

## Two ways in

### A. You have a test suite (vitest or Jest)

Add the helper to your runner config and write one test per role. Setup is in the `@fastassert/mcp-test` README. Run your tests. The first run writes `fastassert.lock` with `.gitattributes` and `.gitignore` entries. Commit them. The helper only compares the surface; `npx fastassert audit` also runs the rules.

### B. You have no test suite

Point `dump` at the command that starts your server. FastAssert starts it, lists its tools and writes the surface. It runs your command with `/bin/sh -c` in the current folder.

```
npx fastassert dump --cmd "node dist/server.js"
```

Then run `npx fastassert lock --update` to write `fastassert.lock`, and commit it. `npx fastassert audit` runs the rules.

For more than one role, list them in `roles:` (lowest first). Give each one its environment under `ci.roleEnv`. `dump` then runs each of them, or one with `--role`:

```yaml
schemaVersion: 1
roles: [viewer, admin]
ci:
  roleEnv:
    viewer: {APP_ROLE: viewer}
    admin: {APP_ROLE: admin}
```

`fastassert.yaml` is optional. Keys include `schemaVersion`, `roles`, `env`, `ignoreTools`, `volatileTools`, `views`, `approvers`, `suppressions`, `overrides` and `ci`. In v0.1 a non-empty `approvers` list in the base config makes every config loosening fail the gate; approvals arrive with the GitHub Action (v0.1.x). `overrides` tunes a built-in rule for one repo (a severity cap or `off`, or words added to or removed from its lists, with a reason); in CI it is read from the base branch.

## When the surface changes

`audit` prints the findings and exits non-zero. If the change is intended, run `npx fastassert lock --update` and commit the lockfile. A description change that only re-indents is marked `(whitespace only)`: a new server runtime can cause it (Python 3.13 strips docstring indentation, and the MCP Python SDK's FastMCP uses docstrings as tool descriptions), so check the runtime before `lock --update`.

## What it checks

- `SURFACE.*`: unbounded pagination, progressive discovery, a lockfile due a cosmetic refresh (INFO).
- `MCP02.roles.*`, `MCP02.schema.*`: role visibility (gained tools, removed roles, destructive tools on low roles) and schema tightness (widened parameters, unbounded paths, URLs and strings).
- `MCP01.secrets.known-token`: a known token format in what a client reads.
- `MCP03.poison.*`: hidden Unicode and markup, encoded runs, sensitive paths, invalid tool names and cut descriptions in what the model reads.

Findings are plain text on stdout: a PASS or FAIL line first, then what fails by severity, coloured on a terminal and in GitHub Actions, GitLab and CircleCI logs (`--color auto|always|never`, `NO_COLOR` honoured; in those CIs even when piped, so a step that parses it sets `NO_COLOR=1` or uses `-f json`). `fastassert audit --format json` (or `sarif`) prints one document on stdout instead, and the verdict on stderr; `--all` applies to text only. In SARIF, INFO findings are notes, and so are suppressed ones, because GitHub ignores SARIF suppressions: dismiss such an alert once in GitHub. GitHub limits SARIF uploads (result count and file size); uploading is the Action's job (v0.1.x). `ci.failOn` sets the lowest severity that fails the run (`high` by default).

## CI (early recipe)

Until the GitHub Action ships, use two jobs. Job 1 runs your code and uploads `.fastassert/`. Job 2 is a fresh checkout that runs none of your code. It installs `fastassert` before the checkout, outside it, and never runs npm or npx inside it. Job 1 runs the PR's code, so its surface is only as honest as the PR's tests and server: review those diffs too.

```yaml
on: pull_request
permissions: {contents: read}
jobs:
  surface:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with: {fetch-depth: 2, persist-credentials: false}
      - run: npm ci && npm test
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with: {name: fastassert, path: .fastassert, include-hidden-files: true}
  audit:
    needs: surface
    if: ${{ !cancelled() }} # runs, and fails, when job 1 failed: a skipped required check passes
    runs-on: ubuntu-latest
    steps:
      - run: test "$SURFACE" = success
        env: {SURFACE: "${{ needs.surface.result }}"}
      - run: cd "$RUNNER_TEMP" && npm i --ignore-scripts --no-save fastassert@0.1.3
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with: {fetch-depth: 2, persist-credentials: false}
      - run: rm -rf .fastassert # a PR could commit it as a symlink
      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
        with: {name: fastassert, path: .fastassert}
      - run: '"$RUNNER_TEMP"/node_modules/.bin/fastassert audit --ci --base HEAD^1'
```

Both jobs need Node 22 or later; add a SHA-pinned `actions/setup-node` if the runner has an older one. This recipe is for `pull_request`. On `push`, use `fetch-depth: 0` and pass the push's `before` SHA (through `env:`) as `--base`; an all-zero or non-ancestor base exits 4.

Without a test suite, build the server in job 1 (`npm ci && npm run build`). Then run `npx fastassert dump --cmd "node dist/server.js" --base HEAD^1` in place of `npm test`.

For the gate to bind (a solo personal repo cannot get the CODEOWNERS part):
- Make both jobs required checks.
- Add CODEOWNERS for `.github/workflows/**`, `fastassert.yaml` and `fastassert.lock`, with "Require review from Code Owners".
- Turn on "Require branches to be up to date" (a merge queue also needs a `merge_group` trigger).

## Exit codes and the full guide

`0` passes. Each command's `--help` lists its exit codes. The full guide is at https://mcp.fastassert.ai/docs.

**Versioning.** Updating within 0.1.x does not turn a passing repository red or change `fastassert.lock` bytes, except for a security fix listed in the changelog, such as a new secret pattern or a closed gap in the gate. Other new rules wait for 0.2.

## Documents

[Rules and severities](rules/core/SCHEMA.md), [security policy](SECURITY.md), [verify a release](docs/guides/verify-a-release.md), [full surface for dispatcher servers](docs/guides/full-surface.md), [precision report](docs/precision/v0.1/REPORT.md), [changelog](CHANGELOG.md), [contributing](CONTRIBUTING.md).

## Development

Go (version in `go.mod`) and `golangci-lint` v2.12.2. Run `make check` for every check CI runs.

That is gofmt, `go vet`, `go mod verify`, golangci-lint, the race-enabled tests, govulncheck, actionlint, shellcheck, the installer tests, a check that every workflow `uses:` is pinned to a commit SHA, and a check that this README matches the code.
