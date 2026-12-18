# One local check, the same commands CI runs (.github/workflows/ci.yml).
GOVULNCHECK := golang.org/x/vuln/cmd/govulncheck@v1.9.0
ACTIONLINT := github.com/rhysd/actionlint/cmd/actionlint@v1.7.12
# Release tools (cli#6): installed once into $(TOOLS) with `go install`, then run from PATH, so a
# build with an empty GOCACHE never recompiles them. Versions are at least 7 days old (Dependabot
# cooldown, docs/dependencies.md).
GORELEASER := github.com/goreleaser/goreleaser/v2@v2.20.0
# GoReleaser v2.20 needs go >= 1.27.3 to build; pin the toolchain that builds it (not our binaries,
# which use go.mod's) instead of letting GOTOOLCHAIN=auto pick the newest.
GORELEASER_GO := go1.27.4
SYFT := github.com/anchore/syft/cmd/syft@v1.57.0
TOOLS ?= $(or $(TMPDIR),/tmp)/fastassert-release-tools
export TOOLS

.PHONY: check fmt vet verify lint test memtest vuln actionlint pins shellcheck installer check-readme precision release-test release-tools release-check

check: fmt vet verify lint test vuln actionlint pins shellcheck installer check-readme precision release-test memtest

fmt:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt needs to run on:"; echo "$$out"; exit 1; fi

vet:
	go vet ./...

verify:
	go mod verify

lint:
	golangci-lint run ./...

test:
	go test ./... -race -count=1

# Peak RSS of the CLI at the value caps (cli#46), in a plain build: -race triples the peak.
memtest:
	go test ./cmd/fastassert -run '^TestPeakRSS$$' -count=1 -v

vuln:
	go run $(GOVULNCHECK) ./...

actionlint:
	go run $(ACTIONLINT)

# The installer: shellcheck clean, and its offline test suite (fakes on PATH, no network).
shellcheck:
	shellcheck install.sh install_test.sh scripts/check-readme.sh scripts/check-readme-test.sh scripts/check-prereg.sh scripts/precision/run-a.sh scripts/precision/labellers/run-labellers.sh scripts/release/*.sh

installer:
	bash install_test.sh

# Every non-comment line that mentions u-s-e-s must be the plain form `uses: ./local` or
# `uses: owner/repo@<40-hex SHA>`; anything else (a tag, docker://, a flow mapping, a quoted or
# explicit key, a quoted value) fails. The regex spells it u[s]es so this check never matches itself. Same text as the CI step.
pins:
	@if grep -rnE '^[[:space:]]*[^#[:space:]].*u[s]es' .github/workflows | grep -vE ':[[:space:]]*(-[[:space:]]+)?u[s]es:[[:space:]]+(\./[^[:space:]]*|[^@[:space:]"'\'']+@[0-9a-f]{40})([[:space:]]+#.*)?$$'; then echo "an action is not pinned to a commit SHA in plain form"; exit 1; fi

# README claims must match the code: commands, flags, links, banned words, length.
check-readme:
	@sh scripts/check-readme.sh
	@CHECK_README_FULL=0 README=npm/fastassert/README.md sh scripts/check-readme.sh
	@sh scripts/check-readme-test.sh

# The precision-sample harness and numbers (cli#21): standard-library Python, no network, no Docker.
precision:
	python3 -I -B -m unittest discover -s scripts/precision
	python3 -I -B scripts/precision/harness.py check
	bash -n scripts/precision/run-a.sh
	sh scripts/check-prereg.sh

# The release pipeline's own checks (cli#6): the asset contract and its hostile cases, no network.
release-test:
	bash scripts/release/check-dist_test.sh
	bash scripts/release/build-twice_test.sh
	bash scripts/release/npm-pack_test.sh
	bash scripts/release/check-tag_test.sh
	bash scripts/release/released_test.sh
	bash scripts/release/smoke_test.sh
	bash scripts/release/workflow_test.sh
	bash scripts/release/notes_test.sh
	node --test npm/fastassert/test/*.test.js

release-tools:
	GOTOOLCHAIN=$(GORELEASER_GO) GOBIN="$(TOOLS)" go install $(GORELEASER)
	GOBIN="$(TOOLS)" go install $(SYFT)

# A snapshot release built twice and compared, then checked against the asset contract. Needs the
# module proxy; CI runs it on every PR (job `release`).
release-check: release-tools
	PATH="$(TOOLS):$$PATH" goreleaser check
	sh scripts/release/build-twice.sh
	sh scripts/release/check-dist.sh dist "$$(sh scripts/release/build-twice.sh --print-tag dist)"
	sh scripts/release/npm-pack.sh dist "$$(sh scripts/release/build-twice.sh --print-tag dist)" dist/npm
	$(MAKE) release-test
