# Verify a release

From v0.1.0, every `fastassert` release on GitHub is built by `.github/workflows/release.yml` from a `v*` tag on `main`. It holds, for each platform archive `fastassert_<tag>_<os>_<arch>.tar.gz`:

- a line in `SHA256SUMS` (`<sha256>  <archive>`);
- a Sigstore bundle, `<archive>.sigstore.json`, from cosign keyless signing in that workflow;
- a GitHub build-provenance attestation (SLSA);
- a CycloneDX SBOM, `<archive>.sbom.cdx.json`.

The installer at `mcp.fastassert.ai/install.sh` checks `SHA256SUMS` against a hash pinned in the installer itself, then the archive against `SHA256SUMS`. The two checks below also prove who built it.

## Signature (cosign)

With cosign v3, for the release you downloaded (here `v0.1.0`, linux/amd64):

```sh
cosign verify-blob \
  --bundle fastassert_v0.1.0_linux_amd64.tar.gz.sigstore.json \
  --certificate-identity "https://github.com/FastAssert/fastassert-cli/.github/workflows/release.yml@refs/tags/v0.1.0" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  fastassert_v0.1.0_linux_amd64.tar.gz
```

Use the exact tag in `--certificate-identity`: a bundle signed for another tag (a release candidate, say) then fails. Scripts that must accept any release tag can use `--certificate-identity-regexp '^https://github\.com/FastAssert/fastassert-cli/\.github/workflows/release\.yml@refs/tags/v'` instead, and should check the version separately.

## Provenance (GitHub)

```sh
gh attestation verify fastassert_v0.1.0_linux_amd64.tar.gz --repo FastAssert/fastassert-cli \
  --signer-workflow FastAssert/fastassert-cli/.github/workflows/release.yml --source-ref refs/tags/v0.1.0
```

## Reproducibility

From v0.1.0, the release workflow builds every tag twice, from two paths with two build caches, timezones, locales and umasks, and publishes only when the archives are byte-identical. `make release-check` runs the same comparison on a snapshot of any checkout.
