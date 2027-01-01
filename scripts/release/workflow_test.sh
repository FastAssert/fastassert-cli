#!/usr/bin/env bash
# Invariants of the release workflows (cli#6), checked as text. actionlint checks the syntax;
# this checks the properties a signed release depends on, which a well-formed edit can break:
#
#   - release.yml sits at exactly that path (the signer identity names it) and runs only on
#     `push: tags: ["v*"]`; no workflow_dispatch, no pull_request_target anywhere
#   - every workflow starts with `permissions: contents: read`
#   - both release workflows: concurrency with cancel-in-progress: false, a public-repo guard on
#     every job, `id-token: write` only in the jobs that sign or publish, and those jobs declare an
#     environment
#   - npm-publish.yml runs only on `release: types: [published]`, publishes only behind
#     vars.NPM_PUBLISH == 'true', publishes a prerelease with --tag next, and names each tarball
#     as "./<path>" (npm reads a bare dir/file as a GitHub repo)
#   - event values (github.ref_name, github.event.release.tag_name) appear only as a TAG env value
#   - every job that runs gh attestation verify grants attestations: read (or write) (cli#132)
#   - repo-wide (cli#113): no shell script that sets pipefail pipes into a quiet grep
#   - codeql.yml (cli#10): CodeQL analyses the Go code on pull requests and pushes to main and
#     weekly; one job, guarded to this repository, permissions exactly contents: read and
#     security-events: write, the exact step list (checkout without credentials, setup-go, init and
#     analyze pinned to one SHA, `go build ./...`), no secrets or continue-on-error; SECURITY.md
#     links the private reporting form (Scorecard Security-Policy)
#   - dependabot.yml (cli#15): the github-actions entry groups github/codeql-action*, so one pull
#     request bumps init, analyze and upload-sarif together (CodeQL refuses a mixed-version run)
#   - nightly.yml (cli#107): schedule + dispatch only, no write permission, canonical-repo guard,
#     checkouts of refs/tags/<tag> without credentials, GH_TOKEN on steps only and never in the
#     job that runs release binaries, rebuild on another image, the exact signer identity, smoke
#     only after verification
#
# `bash scripts/release/workflow_test.sh` from the repo root (or anywhere).
# shellcheck disable=SC2317 # test_* functions are invoked indirectly
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WF="$ROOT/.github/workflows"
REL="$WF/release.yml"
NPM="$WF/npm-publish.yml"
NIGHTLY="$WF/nightly.yml"
SC="$WF/scorecard.yml"
CQ="$WF/codeql.yml"
DB="$ROOT/.github/dependabot.yml"
GUARD="if: github.event.repository.visibility == 'public' && github.repository == 'FastAssert/fastassert-cli'"

fail() { printf '    %s\n' "$@"; exit 1; }
need() { [ -f "$1" ] || fail "missing $1"; }

# block FILE KEY: the lines of a top-level block (KEY: up to the next top-level key).
block() { awk -v k="$2:" '$0 == k { on = 1; print; next } on && /^[^ #]/ { exit } on { print }' "$1"; }
# jobs FILE: "job<TAB>line" for every line inside jobs:, so a property can be tied to its job.
# A job header may carry a comment; comments are stripped from every emitted line.
jobs() { awk '/^jobs:/ { on = 1; next } on && /^[^ #]/ { exit } on && /^  [A-Za-z0-9_-]+:[ \t]*(#.*)?$/ { j = $1; sub(":.*", "", j); next } on && j != "" { l = $0; sub(/[ \t]+#.*$/, "", l); if (l ~ /^[ \t]*#/) next; print j "\t" l }' "$1"; }

test_release_trigger_is_tags_only() {
  need "$REL"
  [ "$(block "$REL" on | sed 's/[[:space:]]*#.*//' | grep -v '^[[:space:]]*$')" = "$(printf 'on:\n  push:\n    tags: ["v*"]')" ] \
    || fail "release.yml on: must be exactly push: tags: [\"v*\"]" "$(block "$REL" on)"
}
test_no_dispatch_or_pull_request_target() {
  need "$REL"; need "$NPM"
  ! grep -n "workflow_dispatch" "$REL" "$NPM" || fail "workflow_dispatch in a release workflow"
  ! grep -rn "pull_request_target" "$WF" || fail "pull_request_target in a workflow"
}
test_every_workflow_reads_only_by_default() {
  local f
  for f in "$WF"/*.yml; do
    [ "$(block "$f" permissions | sed 's/[[:space:]]*#.*//' | grep -v '^[[:space:]]*$')" = "$(printf 'permissions:\n  contents: read')" ] \
      || fail "$f: top-level permissions must be exactly contents: read" "$(block "$f" permissions)"
  done
}
test_release_concurrency_never_cancels() {
  local f
  for f in "$REL" "$NPM" "$NIGHTLY"; do need "$f"; block "$f" concurrency | grep "cancel-in-progress: false" >/dev/null || fail "$f: cancel-in-progress: false"; done
}
test_every_release_job_is_public_only() {
  local f j
  for f in "$REL" "$NPM"; do
    need "$f"
    for j in $(jobs "$f" | cut -f1 | sort -u); do
      jobs "$f" | awk -F '\t' -v j="$j" '$1 == j { print $2 }' | grep -xF "    $GUARD" >/dev/null || fail "$f: job $j lacks exactly: $GUARD"
    done
  done
}
test_id_token_only_in_signing_jobs() {
  need "$REL"; need "$NPM"
  [ "$(jobs "$REL" | grep 'id-token: write' | cut -f1 | sort -u | tr '\n' ' ')" = "publish " ] || fail "release.yml: id-token: write must be in job publish only" "$(jobs "$REL" | grep id-token)"
  [ "$(jobs "$NPM" | grep 'id-token: write' | cut -f1 | sort -u | tr '\n' ' ')" = "npm " ] || fail "npm-publish.yml: id-token: write must be in job npm only"
  ! grep -n "id-token" <(block "$REL" permissions) <(block "$NPM" permissions) || fail "id-token at the top level"
  jobs "$REL" | awk -F '\t' '$1 == "build"' | grep "write" >/dev/null && fail "release.yml: job build must not have any write permission"
  return 0
}
test_no_id_token_in_other_workflows() {
  local f
  for f in "$WF"/*.yml; do
    case "$f" in "$REL"|"$NPM"|"$SC") continue ;; esac
    ! grep -nE '^[^#]*id-token' "$f" || fail "$f: id-token outside the release workflows"
  done
}
# cli#98: the Scorecard badge needs id-token: write to publish. Only one job may hold it, the one
# running ossf/scorecard-action, with no run steps and only the actions Scorecard's API accepts,
# and no workflow-level env, defaults or write permission. A token from it cannot pass the
# release checks: they pin release.yml as the signer and npm trusted publishing names npm-publish.yml.
test_scorecard_id_token_is_confined() {
  need "$SC"
  local j
  j="$(jobs "$SC" | awk -F '\t' '$2 ~ /^[ \t]+id-token:/ { print $1 }' | sort -u)"
  [ "$(printf '%s\n' "$j" | grep -c .)" = 1 ] || fail "scorecard.yml: id-token must be in exactly one job" "$j"
  jobs "$SC" | awk -F '\t' -v j="$j" '$1 == j' | grep -F 'uses: ossf/scorecard-action@' >/dev/null \
    || fail "scorecard.yml: the id-token job must run ossf/scorecard-action"
  ! jobs "$SC" | awk -F '\t' -v j="$j" '$1 == j { print $2 }' | grep -nE '^[ \t-]*["'"'"']?run["'"'"']?[ \t]*:|^    (env|defaults|container|services):' \
    || fail "scorecard.yml: the id-token job may not have run steps, env, defaults, container or services"
  # Allow-listed, not only deny-listed: every step starts with uses: or if:,
  # the job's permissions, trigger, guard and runner are exact.
  ! jobs "$SC" | awk -F '\t' -v j="$j" '$1 == j { print $2 }' | grep -E '^      - ' | grep -vE '^      - (uses|if):' \
    || fail "scorecard.yml: every step of the id-token job starts with uses: or if:"
  ! jobs "$SC" | awk -F '\t' -v j="$j" '$1 == j { print $2 }' | grep -nE '^[ \t-]*\?' \
    || fail "scorecard.yml: no YAML explicit keys (? key) in the id-token job"
  [ "$(jobs "$SC" | awk -F '\t' -v j="$j" '$1 == j { print $2 }' | awk '$0 == "    permissions:" { on = 1; next } on && /^    [^ ]/ { on = 0 } on' | sed 's/[[:space:]]*$//')" \
    = "$(printf '      contents: read\n      security-events: write\n      id-token: write')" ] \
    || fail "scorecard.yml: the id-token job's permissions must be exactly contents: read, security-events: write, id-token: write"
  jobs "$SC" | awk -F '\t' -v j="$j" '$1 == j { print $2 }' | grep -xF "    if: github.repository == 'FastAssert/fastassert-cli'" >/dev/null \
    || fail "scorecard.yml: the id-token job runs only on FastAssert/fastassert-cli"
  jobs "$SC" | awk -F '\t' -v j="$j" '$1 == j { print $2 }' | grep -xE '    runs-on: ubuntu-[0-9a-z.]+' >/dev/null \
    || fail "scorecard.yml: the id-token job runs on a GitHub-hosted Ubuntu runner"
  [ "$(block "$SC" on | sed 's/[[:space:]]*#.*//' | grep -v '^[[:space:]]*$')" = "$(printf 'on:\n  push:\n    branches: [main]\n  schedule:\n    - cron: "27 4 * * 1"\n  workflow_dispatch:')" ] \
    || fail "scorecard.yml: on: must be exactly push to main, the weekly schedule and workflow_dispatch" "$(block "$SC" on)"
  ! jobs "$SC" | awk -F '\t' -v j="$j" '$1 == j { print $2 }' | grep -E 'uses:' \
    | grep -vE 'uses: (actions/checkout|actions/upload-artifact|github/codeql-action/upload-sarif|ossf/scorecard-action)@[0-9a-f]{40}$' \
    || fail "scorecard.yml: the id-token job may use only checkout, upload-artifact, upload-sarif and scorecard-action"
  ! grep -nE '^(env|defaults):' "$SC" || fail "scorecard.yml: no workflow-level env or defaults"
  [ "$(block "$SC" permissions | sed 's/[[:space:]]*#.*//' | grep -v '^[[:space:]]*$')" = "$(printf 'permissions:\n  contents: read')" ] \
    || fail "scorecard.yml: workflow permissions must be exactly contents: read" "$(block "$SC" permissions)"
}
# cli#10: Scorecard's SAST check counts merged commits whose pull request ran CodeQL, so the
# analysis must run on pull requests, see the Go code the CLI builds, and hold no more than it needs
# to upload results.
test_codeql_analyses_go_on_every_pull_request() {
  need "$CQ"
  local on init analyze
  on="$(block "$CQ" on | sed 's/[[:space:]]*#.*//' | grep -v '^[[:space:]]*$')"
  [ "$on" = "$(printf 'on:\n  pull_request:\n    branches: [main]\n  push:\n    branches: [main]\n  schedule:\n    - cron: "41 5 * * 2"')" ] \
    || fail "codeql.yml: on: must be exactly pull_request and push to main, and the weekly schedule" "$on"
  [ "$(jobs "$CQ" | cut -f1 | sort -u | tr '\n' ' ')" = "analyze " ] || fail "codeql.yml: exactly one job, analyze"
  [ "$(jobs "$CQ" | cut -f2 | awk '$0 == "    permissions:" { on = 1; next } on && /^    [^ ]/ { on = 0 } on' | sed 's/[[:space:]]*$//')" \
    = "$(printf '      contents: read\n      security-events: write')" ] \
    || fail "codeql.yml: the job's permissions must be exactly contents: read, security-events: write"
  jobs "$CQ" | cut -f2 | grep -xF "    if: github.repository == 'FastAssert/fastassert-cli'" >/dev/null \
    || fail "codeql.yml: the job runs only in the canonical repository"
  ! grep -nE '^[^#]*(id-token|secrets\.|pull_request_target|continue-on-error)' "$CQ" \
    || fail "codeql.yml: no id-token, secrets, pull_request_target or continue-on-error"
  [ "$(jobs "$CQ" | cut -f2 | grep -E '^      - |^        run:' | sed -E 's/@[0-9a-f]{40}$/@<sha>/; s/[[:space:]]*$//')" \
    = "$(printf '%s\n' '      - uses: actions/checkout@<sha>' '      - uses: actions/setup-go@<sha>' \
      '      - uses: github/codeql-action/init@<sha>' '      - name: build' '        run: go build ./...' \
      '      - uses: github/codeql-action/analyze@<sha>')" ] \
    || fail "codeql.yml: steps must be exactly checkout, setup-go, codeql init, go build ./..., codeql analyze, each action pinned by SHA"
  init="$(grep -oE 'uses: github/codeql-action/init@[0-9a-f]{40}' "$CQ" | sed 's/.*@//')"
  analyze="$(grep -oE 'uses: github/codeql-action/analyze@[0-9a-f]{40}' "$CQ" | sed 's/.*@//')"
  [ -n "$init" ] && [ "$init" = "$analyze" ] || fail "codeql.yml: init and analyze must be pinned to the same SHA" "init=$init analyze=$analyze"
  grep -xF '          languages: go' "$CQ" >/dev/null || fail "codeql.yml: languages: go"
  grep -xF '          build-mode: manual' "$CQ" >/dev/null || fail "codeql.yml: build-mode: manual"
  grep -xF '          persist-credentials: false' "$CQ" >/dev/null || fail "codeql.yml: checkout without credentials"
}
# cli#15: CodeQL refuses a run whose init and analyze steps differ in version, and the test above
# refuses such a workflow, so a pull request that bumps one github/codeql-action step alone can
# never go green (pull requests #12 and #14). Dependabot must bump every such step in one pull
# request.
test_dependabot_bumps_codeql_action_steps_together() {
  need "$DB"
  local entry groups
  [ "$(sed 's/[[:space:]]*#.*//' "$DB" | grep -c 'github-actions')" = 1 ] \
    || fail "dependabot.yml: github-actions must be named exactly once, as an entry's package-ecosystem"
  # The github-actions entry, comments stripped: from its first line up to the next entry.
  entry="$(sed 's/[[:space:]]*#.*//' "$DB" | awk '/^  - / { on = ($0 == "  - package-ecosystem: github-actions") } on')"
  [ -n "$entry" ] || fail "dependabot.yml: the github-actions entry must start with '  - package-ecosystem: github-actions'"
  [ "$(printf '%s\n' "$entry" | grep -c 'codeql-action')" = 2 ] \
    || fail "dependabot.yml: only the codeql-action group may name codeql-action (an ignore or allow rule for one step splits them)"
  groups="$(printf '%s\n' "$entry" | awk '$0 == "    groups:" { on = 1; print; next } on && /^    [^ ]/ { on = 0 } on' | grep -v '^[[:space:]]*$')"
  [ "$groups" = "$(printf '%s\n' '    groups:' '      codeql-action:' '        patterns:' '          - "github/codeql-action*"')" ] \
    || fail "dependabot.yml: the github-actions entry must have exactly one group, codeql-action, with the single pattern \"github/codeql-action*\"" "$groups"
}
# cli#10: Scorecard's Security-Policy check wants linked content; the link is the private form.
test_security_policy_links_private_reporting() {
  need "$ROOT/SECURITY.md"
  grep -qF '<https://github.com/FastAssert/fastassert-cli/security/advisories/new>' "$ROOT/SECURITY.md" \
    || fail "SECURITY.md must link https://github.com/FastAssert/fastassert-cli/security/advisories/new"
}
# A tag moved between build and publish must not get the old commit's bytes signed onto it.
test_publish_rechecks_the_tag_commit() {
  need "$REL"
  # shellcheck disable=SC2016 # matched literally
  jobs "$REL" | awk -F '\t' '$1 == "publish" { print $2 }' | grep -F '"$(git rev-parse "refs/remote-tags/$TAG^{commit}")" = "$(git rev-parse HEAD)"' >/dev/null \
    || fail "release.yml publish must re-fetch the tag and require it to point at the checked-out commit"
}
test_verification_binds_the_commit() {
  local f
  for f in "$REL" "$NPM"; do
    need "$f"
    grep -n "cosign verify-blob" -A3 "$f" | grep -- "--certificate-github-workflow-sha" >/dev/null || fail "$f: cosign verify without --certificate-github-workflow-sha"
    [ "$(grep -c "gh attestation verify" "$f")" = "$(grep -c -- '--source-digest "' "$f")" ] || fail "$f: a gh attestation verify without --source-digest"
  done
  return 0
}
test_publish_downloads_from_this_run() {
  need "$REL"
  # shellcheck disable=SC2016 # matched literally
  grep -q 'run-id: ${{ github.run_id }}' "$REL" || fail "release.yml: download-artifact must name this run (re-run of only publish)"
}

# grep -E '\t' is a tab only in BSD grep (GNU reads it as "t"): split on tabs with awk instead.
test_signing_jobs_have_an_environment() {
  need "$REL"; need "$NPM"
  jobs "$REL" | awk -F '\t' '$1 == "publish" { print $2 }' | grep -xF '    environment: release' >/dev/null || fail "release.yml: job publish needs environment: release"
  jobs "$NPM" | awk -F '\t' '$1 == "npm" { print $2 }' | grep -xF '    environment: npm' >/dev/null || fail "npm-publish.yml: job npm needs environment: npm"
}
test_npm_trigger_and_gate() {
  need "$NPM"
  [ "$(block "$NPM" on | sed 's/[[:space:]]*#.*//' | grep -v '^[[:space:]]*$')" = "$(printf 'on:\n  release:\n    types: [published]')" ] \
    || fail "npm-publish.yml on: must be exactly release: types: [published]" "$(block "$NPM" on)"
  grep -q "if: vars.NPM_PUBLISH == 'true'" "$NPM" || fail "the publish step is not gated on vars.NPM_PUBLISH == 'true'"
  grep -q -- "--tag next" "$NPM" || fail "a prerelease must publish with --tag next"
  ! grep -nE '^[^#]*registry-url' "$NPM" || fail "registry-url makes npm send a literal \${NODE_AUTH_TOKEN}; npm does OIDC itself"
}
# npm reads a bare `dir/file.tgz` as GitHub shorthand (`user/repo`) and tries to git clone it, which
# failed the first real publish (v0.1.0); a tarball path must start with ./ to be read as a file.
test_npm_publish_names_a_local_file() {
  need "$NPM"
  local lines bad
  # Every npm publish command, wherever it sits on a line (after `- run:`, `if !`, `;`, `||`, an env
  # prefix); comment lines and the echo of the skipped step are not commands.
  lines="$(grep -nE '(^|[^[:alnum:]_-])npm[[:space:]]+publish([[:space:]]|$)' "$NPM" | grep -vE '^[0-9]+:[[:space:]]*#' | grep -vE 'echo "[^"]*npm publish')"
  [ -n "$lines" ] || fail "npm-publish.yml has no npm publish command"
  # Each occurrence on its own: the word after npm publish must be "./<path>".
  bad="$(printf '%s\n' "$lines" | while IFS= read -r l; do
    printf '%s\n' "$l" | grep -oE 'npm[[:space:]]+publish([[:space:]]+[^[:space:]]*)?' | grep -vxE 'npm publish "\./[^"]*"' | sed "s|^|${l%%:*}: |"
  done)"
  [ -z "$bad" ] || fail "npm publish must name its tarball as \"./<path>\", or npm takes dir/file for a GitHub repo" "$bad"
}
test_event_values_only_via_env() {
  local f
  for f in "$REL" "$NPM"; do
    need "$f"
    grep -nE 'github\.ref_name|github\.event\.release\.tag_name|github\.head_ref' "$f" | grep -vE '^[0-9]+:[[:space:]]+TAG: \$\{\{ (github\.ref_name|github\.event\.release\.tag_name) \}\}$' \
      && fail "$f: an event value is used outside a TAG env entry"
  done
  return 0
}
# actions/checkout resolves an unqualified ref as a branch first, so `ref: v0.1.0` would run a
# branch named like the tag. The release event already checks out refs/tags/<tag>; any explicit
# ref must be fully qualified, and the npm job asserts HEAD is the tag's commit.
test_no_unqualified_checkout_ref() {
  local f
  for f in "$REL" "$NPM"; do
    need "$f"
    grep -nE '^[[:space:]]+ref:' "$f" | grep -vE 'ref: refs/tags/' && fail "$f: a checkout ref that is not refs/tags/…"
  done
  return 0
}
test_npm_asserts_head_is_the_tag() {
  need "$NPM"
  # shellcheck disable=SC2016 # matched literally against the workflow text
  grep -qF '[ "$(git rev-parse HEAD)" = "$(git rev-parse "refs/tags/$TAG^{commit}")" ]' "$NPM" || fail "npm-publish.yml must assert HEAD is the tag's commit"
}
test_jobs_run_only_in_the_canonical_repo() {
  local f
  for f in "$REL" "$NPM"; do need "$f"; grep -qF "github.repository == 'FastAssert/fastassert-cli'" "$f" || fail "$f: forks must not run the release"; done
}
test_attestation_verify_names_the_signer_workflow() {
  local f
  for f in "$REL" "$NPM"; do
    need "$f"
    grep -n "gh attestation verify" "$f" | grep -v -- "--signer-workflow FastAssert/fastassert-cli/.github/workflows/release.yml" && fail "$f: gh attestation verify without --signer-workflow"
  done
  return 0
}
# cli#132: a job's permissions block sets every unlisted scope to none, so a job that runs
# gh attestation verify (or its alias gh at verify) must grant attestations: read in that block.
# Only release.yml's signing job may hold write (it mints them; write includes read).
# Limit: the command and verify on one line, and workflows named *.yml, as in the tests above.
test_attestation_verify_jobs_can_read_attestations() {
  local f j want n=0
  for f in "$WF"/*.yml; do
    case "$f" in "$REL") want='      attestations: (read|write)' ;; *) want='      attestations: read' ;; esac
    for j in $(jobs "$f" | awk -F '\t' '$2 ~ /gh at(testation)?[ \t]+verify/ { print $1 }' | sort -u); do
      n=$((n + 1))
      jobs "$f" | awk -F '\t' -v j="$j" '$1 != j { next } $2 ~ /^    [^ ]/ { on = ($2 == "    permissions:"); next } on { print $2 }' | grep -xE "$want" >/dev/null \
        || fail "$f: job $j runs gh attestation verify without attestations: read in its permissions"
    done
  done
  [ "$n" -ge 3 ] || fail "found $n jobs running gh attestation verify; expected release publish, nightly rebuild and npm-publish npm"
}
test_publish_binds_every_staged_file() {
  need "$REL"
  grep -q 'stage_sha256' "$REL" || fail "release.yml: build must output a hash over every staged file"
  grep -q 'STAGE_SHA256' "$REL" || fail "release.yml: publish must compare it"
  grep -q 'retention-days: 7' "$REL" || fail "release.yml: the release artifact must outlive a slow approval (7 days)"
}

# A binary run as the same user can read its parent's /proc/<pid>/environ, so env -i does not
# keep tokens from it: jobs with id-token: write must never execute a release binary.
test_token_jobs_never_execute_the_binary() {
  local f j
  for f in "$REL" "$NPM"; do
    need "$f"
    for j in $(jobs "$f" | grep 'id-token: write' | cut -f1 | sort -u); do
      jobs "$f" | awk -F '\t' -v j="$j" '$1 == j { print $2 }' | grep 'check-dist.sh' | grep -v -- '--no-exec' \
        && fail "$f: job $j runs check-dist.sh without --no-exec"
    done
  done
  return 0
}

test_release_verifies_exact_identity() {
  need "$REL"; need "$NPM"
  # shellcheck disable=SC2016 # $TAG is matched literally, as the workflow text spells it
  local id='--certificate-identity "https://github.com/FastAssert/fastassert-cli/.github/workflows/release.yml@refs/tags/$TAG"'
  grep -qF -- "$id" "$REL" || fail "release.yml must verify with the exact identity for \$TAG"
  grep -qF -- "$id" "$NPM" || fail "npm-publish.yml must verify with the exact identity for \$TAG"
  ! grep -n "certificate-identity-regexp" "$REL" "$NPM" || fail "our workflows verify a known tag; no regexp"
}

# cli#113: under pipefail, a quiet grep (-q) reading a pipe fails when grep exits on its first match while the
# producer still has output to write (SIGPIPE, exit 141): mawk writes a job block over 4 KiB in two
# parts. In every script that sets pipefail, a grep that reads a pipe must read all of it
# (grep ... >/dev/null). Not caught: a pipe that ends a line, with grep on the next one.
test_no_grep_q_reads_a_pipe() {
  local f
  for f in "$ROOT"/*.sh "$ROOT"/scripts/*.sh "$ROOT"/scripts/*/*.sh; do
    grep -q pipefail "$f" || continue
    ! grep -nE '[|]&?[[:space:]]*([A-Z_]+=[^[:space:]]+[[:space:]]+|command[[:space:]]+)*[ef]?grep[^|;&]*[[:space:]](-[A-Za-z]*q[A-Za-z]*|--quiet|--silent)([[:space:]]|$)' "$f" || fail "$f: a piped grep -q can fail by SIGPIPE under pipefail"
  done
}

# --- nightly.yml (cli#107): rebuild the latest published tag, verify it, smoke-test it ---------

test_nightly_trigger_is_schedule_and_dispatch() {
  need "$NIGHTLY"
  [ "$(block "$NIGHTLY" on | sed 's/[[:space:]]*#.*//' | grep -v '^[[:space:]]*$')" = "$(printf 'on:\n  schedule:\n    - cron: "41 3 * * *"\n  workflow_dispatch:')" ] \
    || fail "nightly.yml on: must be exactly the schedule and an input-less workflow_dispatch" "$(block "$NIGHTLY" on)"
}
test_nightly_writes_nothing() {
  need "$NIGHTLY"
  ! grep -nE '^[^#]*: write' "$NIGHTLY" || fail "nightly.yml must not hold any write permission"
}
test_nightly_jobs_run_only_in_the_canonical_repo() {
  local j
  need "$NIGHTLY"
  for j in $(jobs "$NIGHTLY" | cut -f1 | sort -u); do
    jobs "$NIGHTLY" | awk -F '\t' -v j="$j" '$1 == j { print $2 }' | grep -E "^    if: github\.repository == 'FastAssert/fastassert-cli'( &&|$)" >/dev/null \
      || fail "nightly.yml: job $j must start its if: with the canonical-repo guard"
  done
}
test_nightly_checkouts_drop_credentials() {
  need "$NIGHTLY"
  local n p
  n="$(grep -c 'uses: actions/checkout@' "$NIGHTLY")"; p="$(grep -c 'persist-credentials: false' "$NIGHTLY")"
  [ "$n" -gt 0 ] && [ "$n" = "$p" ] || fail "nightly.yml: $n checkouts, $p with persist-credentials: false"
}
test_nightly_checkouts_name_the_tag() {
  need "$NIGHTLY"
  [ "$(grep -c 'uses: actions/checkout@' "$NIGHTLY")" = "$(grep -cE '^[[:space:]]+ref: refs/tags/' "$NIGHTLY")" ] \
    || fail "nightly.yml: every checkout must name ref: refs/tags/<tag>"
}
# A token in a job's env reaches every step, the build and the release binaries included.
test_nightly_token_only_on_steps() {
  need "$NIGHTLY"
  [ -z "$(block "$NIGHTLY" env)" ] || fail "nightly.yml: no workflow-level env (it reaches every job)"
  ! grep -nE '^ {2,6}[A-Za-z_]+:.*(github\.token|secrets\.)' "$NIGHTLY" || fail "nightly.yml: a token in a job or workflow env; set it on the step that needs it"
  jobs "$NIGHTLY" | awk -F '\t' '$1 == "smoke" { print $2 }' | grep -E 'GH_TOKEN|github\.token|secrets\.' >/dev/null \
    && fail "nightly.yml: the smoke job runs release binaries and must hold no token"
  # Exactly the three steps that call the API: find, download, and verify (whose canary runs in the
  # same step, so it cannot be left without the token and pass by failing).
  # shellcheck disable=SC2016 # matched literally
  [ "$(grep -c 'github\.token' "$NIGHTLY")" -eq 3 ] && [ "$(grep -cxF '          GH_TOKEN: ${{ github.token }}' "$NIGHTLY")" -eq 3 ] \
    || fail "nightly.yml: GH_TOKEN on exactly three steps (find, download, verify)"
  return 0
}
test_nightly_rebuilds_on_another_image() {
  need "$NIGHTLY"; need "$REL"
  local a b
  a="$(jobs "$REL" | awk -F '\t' '$1 == "build" && $2 ~ /^    runs-on:/ { print $2 }')"
  b="$(jobs "$NIGHTLY" | awk -F '\t' '$1 == "rebuild" && $2 ~ /^    runs-on:/ { print $2 }')"
  [ -n "$a" ] && [ -n "$b" ] && [ "$a" != "$b" ] || fail "rebuild must run on another image than release.yml build ($a / $b)"
}
test_nightly_tag_output_only_in_env_or_ref() {
  need "$NIGHTLY"
  grep -n 'needs\.latest\.outputs\.tag' "$NIGHTLY" \
    | grep -vE '^[0-9]+:[[:space:]]+(TAG: \$\{\{ needs\.latest\.outputs\.tag \}\}|ref: refs/tags/\$\{\{ needs\.latest\.outputs\.tag \}\})$' \
    && fail "nightly.yml: the tag output is used outside a TAG env entry or a checkout ref"
  return 0
}
test_nightly_smoke_runs_after_verification() {
  need "$NIGHTLY"
  jobs "$NIGHTLY" | awk -F '\t' '$1 == "smoke" { print $2 }' | grep -xF '    needs: [latest, rebuild]' >/dev/null \
    || fail "nightly.yml: smoke must need [latest, rebuild], so unverified bytes never run"
}
# Two of each, the check and its canary, each with every flag: a canary alone cannot satisfy it.
test_nightly_verifies_exact_identity() {
  need "$NIGHTLY"
  local flag
  ! grep -n 'certificate-identity-regexp' "$NIGHTLY" || fail "nightly.yml: the signer identity is exact, never a regexp"
  [ "$(grep -c 'cosign verify-blob' "$NIGHTLY")" -eq 2 ] || fail "nightly.yml: cosign verify-blob twice, the check and its canary"
  # The canary runs after the loop, in the step that verified with the same token and flags.
  local step loop canary
  step="$(grep -n 'name: signatures and provenance' "$NIGHTLY" | cut -d: -f1)"
  loop="$(grep -nx '[[:space:]]*done' "$NIGHTLY" | awk -F: -v s="$step" '$1 > s { print $1; exit }')"
  canary="$(grep -n 'accepted a changed archive' "$NIGHTLY" | head -n 1 | cut -d: -f1)"
  [ -n "$step" ] && [ -n "$loop" ] && [ -n "$canary" ] && [ "$canary" -gt "$loop" ] \
    || fail "nightly.yml: the canary runs after the verify loop"
  [ "$(awk -v a="$step" -v b="$canary" 'NR > a && NR < b && /^      - / { n++ } END { print n + 0 }' "$NIGHTLY")" -eq 0 ] \
    || fail "nightly.yml: the canary runs in the verify step"
  [ "$(grep -c 'gh attestation verify' "$NIGHTLY")" -eq 2 ] || fail "nightly.yml: gh attestation verify twice, the check and its canary"
  # shellcheck disable=SC2016 # matched literally
  for flag in '--certificate-identity "https://github.com/FastAssert/fastassert-cli/.github/workflows/release.yml@refs/tags/$TAG"' \
    '--certificate-oidc-issuer https://token.actions.githubusercontent.com' '--certificate-github-workflow-sha "$sha"' \
    '--signer-workflow FastAssert/fastassert-cli/.github/workflows/release.yml' '--source-ref "refs/tags/$TAG"' \
    '--source-digest "$sha"' '--signer-digest "$sha"' '--deny-self-hosted-runners'; do
    [ "$(grep -cF -- "$flag" "$NIGHTLY")" -eq 2 ] || fail "nightly.yml: the check and its canary each need: $flag"
  done
}
# A job that holds a token never runs a release binary: check-dist.sh always gets --no-exec.
test_nightly_check_dist_never_runs_binaries() {
  need "$NIGHTLY"
  [ "$(grep -c 'check-dist.sh' "$NIGHTLY")" -gt 0 ] && [ "$(grep -c 'check-dist.sh' "$NIGHTLY")" = "$(grep -c 'check-dist.sh .*--no-exec' "$NIGHTLY")" ] \
    || fail "nightly.yml: every check-dist.sh run needs --no-exec"
}
# rebuild proves the tag's commit before it runs any of the tag's scripts and passes that commit
# on; smoke checks it out by tag again, so it must find the same commit (a moved tag stops it).
test_nightly_smoke_runs_the_rebuilt_commit() {
  need "$NIGHTLY"
  local pin onmain co check recipe
  # shellcheck disable=SC2016 # matched literally
  pin="$(grep -nF '[ "$(git rev-parse HEAD)" = "$(git rev-parse "refs/tags/$TAG^{commit}")" ]' "$NIGHTLY" | cut -d: -f1)"
  onmain="$(grep -n 'check-tag.sh --on-main' "$NIGHTLY" | cut -d: -f1)"
  [ -n "$pin" ] && [ -n "$onmain" ] && [ "$pin" -lt "$onmain" ] || fail "nightly.yml: rebuild checks HEAD is the tag's commit before check-tag.sh"
  # shellcheck disable=SC2016 # matched literally
  grep -qxF '      sha: ${{ steps.compare.outputs.sha }}' "$NIGHTLY" || fail "nightly.yml: rebuild outputs the commit it rebuilt"
  # shellcheck disable=SC2016 # matched literally
  grep -qF 'echo "sha=$(git rev-parse HEAD)" >> "$GITHUB_OUTPUT"' "$NIGHTLY" || fail "nightly.yml: the compare step writes sha"
  # shellcheck disable=SC2016 # matched literally
  grep -qxF '      SHA: ${{ needs.rebuild.outputs.sha }}' "$NIGHTLY" || fail "nightly.yml: smoke gets the rebuilt commit as SHA"
  co="$(grep -n 'uses: actions/checkout@' "$NIGHTLY" | tail -n 1 | cut -d: -f1)"
  # shellcheck disable=SC2016 # matched literally
  check="$(grep -nxF '        run: '"'"'[ "$(git rev-parse HEAD)" = "$SHA" ]'"'"'' "$NIGHTLY" | cut -d: -f1)"
  recipe="$(grep -n 'name: pin the tag' "$NIGHTLY" | cut -d: -f1)"
  [ -n "$check" ] && [ "$check" -gt "$co" ] && [ "$check" -lt "$recipe" ] || fail "nightly.yml: smoke checks HEAD = SHA right after its checkout"
}
# A release can hold only the 13 assets release.yml publishes; any other is refused before compare.
test_nightly_refuses_other_assets() {
  need "$NIGHTLY"
  local set cmp
  # shellcheck disable=SC2016 # matched literally
  set="$(grep -nxE '[[:space:]]+release_assets published "\$TAG"' "$NIGHTLY" | cut -d: -f1)"
  cmp="$(grep -nxE '[[:space:]]+compare_dists dist published' "$NIGHTLY" | cut -d: -f1)"
  [ -n "$set" ] && [ -n "$cmp" ] && [ "$set" -lt "$cmp" ] || fail "nightly.yml: the exact asset set is checked before compare_dists"
}
# rc.1 and the final can share a commit, and a release's createdAt is its commit's date.
test_nightly_picks_the_newest_published() {
  need "$NIGHTLY"
  grep -qF 'sort_by(.publishedAt)' "$NIGHTLY" || fail "nightly.yml: the newest release is picked by publishedAt"
}
# npx runs on a pinned Node, with no install scripts.
test_nightly_npm_leg_is_pinned() {
  need "$NIGHTLY"
  jobs "$NIGHTLY" | awk -F '\t' '$1 == "smoke" { print $2 }' | grep -E 'uses: actions/setup-node@[0-9a-f]{40}$' >/dev/null \
    || fail "nightly.yml: smoke sets up a pinned Node before npx"
  grep -qF 'npm_config_ignore_scripts=true npx' "$NIGHTLY" || fail "nightly.yml: npx runs with install scripts off"
}
test_nightly_compares_and_smokes() {
  need "$NIGHTLY"
  local cmp sums onmain merge
  # The rebuild's own SHA256SUMS drives the compare, never the downloaded one.
  cmp="$(grep -nxE '[[:space:]]+compare_dists dist published' "$NIGHTLY" | cut -d: -f1)"
  sums="$(grep -n 'echo "sums_sha256=' "$NIGHTLY" | cut -d: -f1)"
  [ -n "$cmp" ] && [ -n "$sums" ] && [ "$sums" -gt "$cmp" ] \
    || fail "nightly.yml must run compare_dists dist published on a line of its own, and write sums_sha256 only after it"
  merge="$(grep -nxE '[[:space:]]+git merge-base --is-ancestor HEAD refs/remotes/origin/main' "$NIGHTLY" | cut -d: -f1)"
  onmain="$(grep -n 'check-tag.sh --on-main' "$NIGHTLY" | cut -d: -f1)"
  [ -n "$merge" ] && [ -n "$onmain" ] && [ "$merge" -lt "$onmain" ] \
    || fail "nightly.yml must prove the tag is on main with git before it runs any of the tag's scripts"
  grep -q '# Canary, with the same token and flags: a changed archive fails both checks.' "$NIGHTLY" || fail "nightly.yml must keep the canary"
  ! grep -nE 'always\(\)|continue-on-error' "$NIGHTLY" || fail "nightly.yml: no always() or continue-on-error; a failed check must stop what follows"
  grep -q 'scripts/release/smoke.sh' "$NIGHTLY" || fail "nightly.yml must run smoke.sh"
  grep -q 'CHECKSUM MISMATCH for fastassert_' "$NIGHTLY" || fail "nightly.yml must require the installer's tampered-archive refusal"
  grep -q 'does not match the hash pinned in this installer' "$NIGHTLY" || fail "nightly.yml must require the installer's wrong-pin refusal"
}
# The rebuild and smoke jobs run only in the canonical repo and only when latest says so: no
# always(), cancelled() or failure() that would let them run after a failed step.
test_nightly_job_conditions_are_exact() {
  need "$NIGHTLY"
  local want="    if: github.repository == 'FastAssert/fastassert-cli' && needs.latest.outputs.run == 'true'"
  [ "$(grep -cxF "$want" "$NIGHTLY")" -eq 2 ] || fail "nightly.yml: rebuild and smoke must each have exactly: $want"
  [ "$(grep -cE '^    if:' "$NIGHTLY")" -eq 3 ] || fail "nightly.yml: expected three job conditions (latest, rebuild, smoke)"
}
test_nightly_jobs_have_timeouts() {
  need "$NIGHTLY"
  local j
  for j in $(jobs "$NIGHTLY" | cut -f1 | sort -u); do
    jobs "$NIGHTLY" | awk -F '\t' -v j="$j" '$1 == j { print $2 }' | grep -E '^    timeout-minutes: [0-9]+$' >/dev/null \
      || fail "nightly.yml: job $j needs timeout-minutes (the default 6 h would queue the next night behind a hang)"
  done
}
# No check may be made to pass by swallowing its failure.
test_nightly_no_swallowed_failures() {
  need "$NIGHTLY"
  ! grep -nE '\|\|[[:space:]]*(true|:)([[:space:];]|$)' "$NIGHTLY" || fail "nightly.yml: no || true"
}
# Under bash -e a failing `! cmd` does not stop a step; a check that must fail is `if cmd; then exit 1; fi`.
test_nightly_no_bang_checks() {
  need "$NIGHTLY"
  ! grep -nE '^[[:space:]]+!( |$)' "$NIGHTLY" || fail "nightly.yml: use if cmd; then exit 1; fi, not ! cmd"
}

FILTER="${1:-}"
pass=0; failed=0
echo "release workflow invariants"
for t in $(compgen -A function test_); do
  case "$t" in *"$FILTER"*) ;; *) continue ;; esac
  if result="$( ( "$t" ) 2>&1 )"; then pass=$((pass + 1)); printf '  PASS  %s\n' "$t"
  else failed=$((failed + 1)); printf '  FAIL  %s\n' "$t"; printf '%s\n' "$result" | head -n 20 | sed 's/^/        /'; fi
done
echo "passed=$pass failed=$failed"
[ "$failed" -eq 0 ]
