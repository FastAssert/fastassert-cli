# Contributing

FastAssert is open source but not open contribution. Issues and discussions are welcome; pull requests come from the maintainers. The project is small, and code that runs in other people's CI needs every line reviewed by someone who will answer for it, so we keep the code path narrow for now. If you have a change in mind, open an issue first: if we agree, we will make it and credit you.

## Reporting

- **A security problem:** never in a public issue. See [SECURITY.md](SECURITY.md).
- **A false positive or a missed finding:** open a **False positive** or **Bug** issue with the tool's schema (from `fastassert dump`) and the output of `fastassert audit`. Remove secrets and anything private first.
- **A question or an idea:** start a discussion in the Discussions tab.

## Working on the code

Go (version in `go.mod`) and `golangci-lint` (version in the README). One command runs every check CI runs:

```
make check
```

Every change starts with a failing test, and a rule never ships without positive and negative fixtures. Commits on `main` are signed and every pull request is squash-merged.

## References in the code

Comments, the changelog and the precision report mention `cli#N` (an issue number) and `TECH-SPEC` rows such as `B22`. They point to the issue tracker and design document used before the code was published, which are not public. The behaviour they describe is in [rules/core/SCHEMA.md](rules/core/SCHEMA.md), the guides in [docs/guides](docs/guides) and the [changelog](CHANGELOG.md).

## Conduct

Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).
