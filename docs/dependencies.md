# Dependencies

Every direct dependency is recorded here before it is added.

| Dependency | Version | Licence | Why | Reviewed on |
| --- | --- | --- | --- | --- |
| go.yaml.in/yaml/v3 | v3.0.6 | MIT and Apache-2.0 | Loads `fastassert.yaml` (`internal/config`): users write real YAML, so a hand-written subset parser is rejected. No dependencies of its own. v3 is the maintenance line; v4 is the planned Dependabot move after its cooldown. | 2026-11-06 |
| golang.org/x/sys | v0.47.0 | BSD-3-Clause (the Go Authors) | `unix.SysctlKinfoProcSlice("kern.proc.all")` lists processes for the macOS probe's containment walk (`internal/probe`, cli#81): agent sandboxes refuse to exec the setuid `/bin/ps`, and the syscall package exposes no typed `kinfo_proc`. Maintained by the Go team; pure Go on darwin and linux (no cgo); no dependencies of its own. | 2026-11-15 |

## CI tools and actions

Pinned by version or commit SHA; Dependabot proposes updates after a 7-day cooldown. The `github/codeql-action` steps (`init`, `analyze`, `upload-sarif`) are one Dependabot group, so a single pull request bumps them together: CodeQL refuses a run whose steps differ in version.

| Dependency | Version | Licence | Why | Reviewed on |
| --- | --- | --- | --- | --- |
| actions/checkout | v7.0.1 (`3d3c42e5`) | MIT | Checkout in every job, `persist-credentials: false`. | 2026-10-29 |
| actions/setup-go | v7.0.0 (`b7ad1dad`) | MIT | Go toolchain, from `go.mod`. | 2026-10-29 |
| actionlint (CI tool, `go run …@v1.7.12`) | v1.7.12 | MIT | Lints the workflows. | 2026-10-29 |
| golangci/golangci-lint-action | v9.3.0 (`ba0d7d2e`) | MIT | Runs golangci-lint. | 2026-10-29 |
| golangci-lint (CI tool) | v2.12.2 | GPL-3.0 | Lint; same version locally and in CI. A tool we run, not code we ship. | 2026-10-29 |
| govulncheck (CI tool, `golang.org/x/vuln`) | v1.9.0 | BSD-3-Clause | Reachable-vulnerability check (spec, CI/CD security). | 2026-10-29 |
| actions/setup-node | v7.1.0 (`949feb24`) | MIT | Node 24 for the npm launcher tests (CI) and npm pack/publish (npm-publish.yml). | 2026-11-17 |
| actions/upload-artifact | v7.0.2 (`cf430e03`) | MIT | Hands the release bytes from `build` to `publish`; keeps npm tarballs when publishing is off. | 2026-11-17 |
| actions/download-artifact | v8.0.2 (`9000827c`) | MIT | `publish` receives build's bytes (checked against build's SHA256SUMS hash). | 2026-11-17 |
| sigstore/cosign-installer | v4.1.3 (`756fe2d2`) | Apache-2.0 | Installs cosign v3.1.4 for keyless signing and verification of the release archives. | 2026-11-17 |
| actions/attest-build-provenance | v4.2.2 (`4d101475`) | MIT | SLSA build-provenance attestations for the four archives. | 2026-11-17 |
| ossf/scorecard-action | v2.6.0 (`23f22cd4`) | Apache-2.0 | OpenSSF Scorecard in `scorecard.yml` (public repo only); publishes the result with the job's OIDC token. | 2026-12-17 |
| github/codeql-action/upload-sarif | v4.39.6 (`81959589`) | MIT | Uploads the Scorecard SARIF to code scanning. v4.39.7 skipped: inside the 7-day cooldown. | 2026-12-17 |
| github/codeql-action/init, analyze | v4.39.6 (`81959589`) | MIT | CodeQL in `codeql.yml` (cli#10): `init` downloads the CodeQL bundle GitHub publishes for this action version, `analyze` runs the default Go queries and uploads to code scanning. Same SHA as `upload-sarif`. Job holds only `contents: read` and `security-events: write`. | 2026-12-21 |
| GoReleaser (release tool, `go install …/v2@v2.20.0`, built with `GOTOOLCHAIN=go1.27.4`) | v2.20.0 | MIT | Builds, archives, checksums and SBOMs the release (`.goreleaser.yaml`); never signs or publishes. It needs go ≥ 1.27.3 to build, so its toolchain is pinned; our binaries still build with go.mod's. A tool we run, not code we ship. | 2026-11-17 |
| syft (release tool, `go install …@v1.57.0`) | v1.57.0 | Apache-2.0 | CycloneDX SBOM per archive, run by GoReleaser. | 2026-11-17 |
| cosign (release tool, via cosign-installer) | v3.1.4 | Apache-2.0 | Sigstore keyless `sign-blob` (bundle format) and `verify-blob` with the exact signer identity. | 2026-11-17 |
