# ADR-9: The surface hand-off — one stdin contract in, one canonical file out

**Status:** Accepted (2026-11-06)
**Date:** 2026-11-06
**Deciders:** the maintainers
**Numbering:** ADR-1 to ADR-8 were recorded in the internal product document before the code was published; this is the first ADR kept as its own file, so it continues that sequence.

## Context

Every producer of a surface (the TypeScript helper, later the Python helper, `dump`, spec ingestion and the live check) has to hand a role's tool, prompt and resource lists to `audit` and `lock`. The spec fixes the output: `.fastassert/surface/<role>[@<view>].json`, canonicalised by the binary, with `method`, `role`, `producer` and `schemaVersion`, never committed, and wiped by the Action before a CI run. It also fixes the caps, the tool-name pattern and the rule that the helpers never canonicalise anything themselves.

The spec leaves three things open, and they are hard to change once helpers ship:

1. The **input contract**: what the helpers send on stdin. Its open question proposes that the format be "public and versioned" so a third language can join.
2. **Where findings raised while building a surface go.** A tool with an invalid name is skipped, so nothing is left for `audit` to find later. Every rule must be a YAML file with positive and negative fixtures (spec, Rules), and a planted surface file must not be able to inject trusted text.
3. **What happens at a cap**: truncate the surface, or refuse it.

Forces at work:
- **Determinism:** the laptop and CI must produce the same bytes (R26, D1–D8).
- **Hostile input:** server strings, and in CI the files in `.fastassert/` themselves, which a PR can plant.
- **Fail closed:** a partial surface must never pass a gate.
- **One-person team:** v0.1 ships at week 6.

## System design

### Requirements

| Kind | Requirement |
|---|---|
| Functional | Accept raw SDK list pages for one (role, view). Validate and canonicalise them. Write one file per (role, view). Read a run's files back, merge them, and expose entries keyed by (kind, role, view, key) to `internal/lock`. |
| Non-functional | Byte-identical output on macOS and Linux. Memory bounded by 32 MiB of input per `surface --stdin` call; the run total (32 MiB over all files) is enforced when `audit` reads them, so a run that crosses it fails at `audit`, not at the helper. Stdlib only. A 5,000-tool surface within the 10 s audit budget (spec, Reliability). |
| Security | Every byte read is untrusted: stdin, and the files in `.fastassert/surface/`. No server string ever reaches a file path. No symlink is followed. Every limit fails closed. |
| Constraints | v0.1 by week 6. One writing agent. The `canon` bytes are already a contract and are reused, never re-implemented. |

### Components and data flow

```
 developer's test suite (helpers#14)                 fastassert binary
 ┌─────────────────────────────────┐                 ┌───────────────────────────────────────────┐
 │ factory(role,view) → server     │  stdin v1 JSON  │ cmd: surface --stdin --role r --view v    │
 │ in-memory client: tools/list,   │ ──────────────▶ │   LimitReader(32 MiB+1)                   │
 │ prompts/list, resources/list,   │  raw pages,     │   decode envelope strictly (S3)           │
 │ resources/templates/list        │  producer,runId │        │                                   │
 │ (≤500 pages, cursor set — R25)  │                 │        ▼                                   │
 └─────────────────────────────────┘                 │ surface.Build                              │
                                                     │   names (S5) · descriptions (S6)           │
 dump / spec / live (later) ──── surface.Build ────▶ │   caps (S7) · pagination (S8)              │
                                                     │   canon.Canonicalize  (shared with lock)   │
                                                     │        │ File + evidence (S9)              │
                                                     │        ▼                                   │
                                                     │ surface.Encode → WriteFile (tmp+rename)    │
                                                     └────────┬──────────────────────────────────┘
                                                              ▼
                                         .fastassert/surface/viewer.json, viewer@repos.json …
                                                              │   (untrusted on read, S10)
                                                              ▼
                       surface.ReadDir (files.Walk, no symlinks) → Decode (revalidate,
                       re-encode must be byte-identical) → Merge (one run, one method,
                       no case collisions, 5,000 tools per (role, view)) → Set.Entries()
                                                              │
                                                              ▼
                                         internal/lock (cli#9): diff against fastassert.lock
```

### The data model, in short

- **Stdin v1:** `{stdinVersion, producer{name,version}, runId, server{name,version,protocolVersion}?, pages{tools[], prompts[], resources[], resourceTemplates[]}}`. Pages are SDK list results as received.
- **Surface file:** `{schemaVersion, method, role, view, runId, producer, server?, tools[], prompts[], resources[], evidence[]}`. Entries are byte-identical to lockfile entries. Evidence items are `{ruleId, kind, key, digest}` from a closed set of three rule IDs; severity and message come from the rule pack at audit time. `digest` is `sha256:<64 lower-case hex>`: of the raw entry (`canon.Hash`) for a skipped tool, of the whole original description for a cut one, and absent for an incomplete listing. A skipped or cut entry must still change the file when its content changes, and the key alone (cut to 256 bytes; since cli#128, cut to at most 189 bytes and followed by `…` and the sha256 of the whole key) and the cut description cannot show that.
- **Run marker:** `.fastassert/run.json` = `{runId}`, written by the helper's setup file (R1), read by `lock --update`. It is never inside `surface/`.
- **The interface `lock` sees:** `Set{Method, RunID, Server, ProtocolVersions, Files}` and `Set.Entries() []Entry{Kind, Role, View, Key, Value}`.

### Error handling

| Condition | Result | Exit (`surface --stdin`) |
|---|---|---|
| Bad flag, bad envelope, unknown `stdinVersion`, bad role, view or run ID, case collision with an existing file | refused, with one line | 2 |
| A page has the wrong shape, a duplicate key, or a missing or non-string name | refused, the key named with `%q` | 3 |
| Over 32 MiB (in or encoded), over 500 pages, over 5,000 raw tools for a (role, view), a symlinked or non-directory `.fastassert`/`surface` | refused | 4 |
| Bad tool name, description over 64 KiB, incomplete listing | kept as evidence in the file, and printed | 0 |
| On read: a symlink, a subdirectory, a non-`.json` file, non-canonical bytes, a name that doesn't match the content, mixed runs or methods, a case collision | error naming the file (`audit` maps it to an exit code in its own issue) | — |

### Scale

The upper bound is 5,000 tools per (role, view), and 32 MiB per run. Parsing is one pass with `canon.Parse` (depth ≤ 128), and canonicalisation sorts n log n entries. Memory is bounded by the input cap times a small constant: the parsed tree is held once and pretty-printed once. Nothing here grows with the number of runs or repos. There is no cache, queue or retry: a failed run is rerun by the test suite.

## Decision

1. **The stdin contract is public and versioned from v1** (`stdinVersion`), separate from the surface file's `schemaVersion`. The helpers send SDK output unmodified. The binary owns every rule about bytes.
2. **Build-time evidence is stored in the surface file** (`evidence[]`, only `{ruleId, kind, key, digest}` from a closed set; the digest makes a change to a skipped or cut entry change the file), so `audit` reports it from data and never has to re-derive what was skipped. The rule pack owns severity and message, so the rules keep their YAML and fixtures (they land with cli#19 and cli#20), and a planted file can carry no trusted text.
3. **The hand-off carries the server's identity** (optional `server`), so `lock --update` can fill the lockfile's `server` block on the test path. `protocolVersion` is informational (R23).
4. **Caps refuse.** Over-cap input exits 4. Nothing is truncated except an individual description (S6), which the spec requires and which is recorded as evidence.
5. **Surface files are untrusted on read.** They are revalidated and must re-encode to the same bytes, so a planted or hand-edited file is refused rather than trusted.

## Options considered

### Input contract

**A. Versioned JSON envelope of raw pages (chosen)**

| Dimension | Assessment |
|---|---|
| Complexity | Low: one strict decoder |
| Cost | One small format to document for helpers#14 |
| Scalability | New page kinds or fields are added by bumping `stdinVersion` |
| Familiarity | Plain JSON, the same `canon.Parse` |

Pros: any language can join; helpers stay trivial; pagination is visible to the binary (S8). Cons: we commit to a public format; a version bump needs a coordinated helper release.

**B. Helpers concatenate pages and send a pre-shaped surface**

Pros: a smaller binary. Cons: logic moves into every helper language; S8 cannot be detected in Go; violates "helpers never canonicalise."

**C. One process call per list method (`surface --stdin --kind tools` …)**

Pros: simpler envelope. Cons: three or four process launches per role, partial writes between calls, and the run atomicity per (role, view) is lost.

### Where build-time findings go

**A. Evidence in the surface file, judged by the rule pack (chosen).** The file stores only `{ruleId, kind, key, digest}`. `Decode` refuses any rule ID outside the closed set. `audit` in the Action's required job (R3) gets the evidence from the uploaded artifact, and the rule pack supplies severity and message. Con: one more field for `lock` to store and compare, and three rule IDs are reserved before their YAML exists.

**A′. Full findings (`severity`, `message`) in the surface file.** Rejected after review: the file is attacker-controllable in the surface job, and re-encoding to identical bytes would faithfully reproduce an injected message or severity, which the required job would then print as trusted. It also hard-codes rules outside the rule pack.

**B. Printed only by `surface --stdin`.** Lost in CI: the audit job runs no repo code and never sees the helper's stderr (R3, R12: stderr never reaches the summary). Rejected.

**C. A sidecar `findings.json`.** Two files to keep consistent, and a planted sidecar is one more replay vector. Rejected.

### Caps

**A. Refuse with exit 4 (chosen).** Fail closed. Con: a legitimate server with more than 5,000 tools cannot be audited until the cap is raised. That is a deliberate spec number, and the error says so.

**B. Keep the first N with a HIGH finding.** The finding would fail a default `failOn: high` run, but the lockfile written from that run is partial: a lower `failOn` or a suppression lets it pass, and every tool past N is then never compared. Rejected for the gate.

## Trade-off analysis

The choices trade a little up-front format work (a versioned envelope and an evidence array) for two properties the product is sold on: the CI verdict depends only on data the required job can read, and nothing partial or planted is ever trusted. The cost of getting the envelope wrong is a `stdinVersion` bump coordinated with helpers#14. That is cheap now and expensive after the npm package ships, which is why it is decided in this issue and not later.

## Consequences

- **Easier:** helpers in any language (Python in v0.1.x; Go and Java later, per the spec's open question); `audit` and `lock` read one shape; the Action's replay defence (it wipes `.fastassert/`) is backed by a reader that refuses foreign bytes anyway.
- **Harder:** the stdin format is now a compatibility promise. Any change needs a version bump and a helper release. `lock` stores and compares evidence (cli#9, L1). Three rule IDs are reserved here and must be given YAML and fixtures by cli#19 and cli#20.
- **To revisit:**
  - Whether the 5,000-tool and 32 MiB caps need flags once the 10-server precision sample (cli#21) is in.
  - Whether `_meta` (kept lossless here) churns lockfiles in real servers; if it does, drop it in canon with a new D-decision and a golden update.
  - Whether `resources` needs its own key check beyond canon's `uri`/`uriTemplate` rule.

## Action items

1. [ ] Land this ADR with cli#8 (Task 1 adds the file).
2. [ ] Comment on helpers#14 with the stdin v1 format and a link to this ADR (the user posts it).
3. [ ] The docs PR (cli#17) adds the stdin format, the `evidence` field, the `server` block and the run marker to "Surface files — the hand-off", and closes the spec's open question on `surface --stdin` as "public and versioned".
4. [ ] cli#9: `lock` stores and compares evidence (cli#9, L1), reads `Set.Entries()`, fills `server` from `Set.Server`/`ProtocolVersions`, and reads the run marker.
5. [ ] cli#19, cli#20: rule YAML and positive/negative fixtures for `SURFACE.pagination-unbounded`, `MCP03.poison.tool-name-invalid` and `MCP03.poison.description-truncated`.
